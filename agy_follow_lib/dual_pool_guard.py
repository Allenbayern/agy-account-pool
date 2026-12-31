# -*- coding: utf-8 -*-
"""Independent dual-pool (Astra / Neon) concurrency limiter, queue, switch guard,
generation fence, and classified 429 backoff engine.

Pure Python 3 standard library. Does NOT touch credentials, sessions, Git,
core daemons, or third-party binaries. Each pool owns an isolated directory,
state file (0600), state flock, switch flock, FIFO wait queue, lease table,
429 backoff state, and monotonic generation counter.

Default hard cap is 4 per pool (4+4 total). A cap of 6 per pool is only active
when explicitly unlocked manually (`manual_cap=6` with `confirm=True`) AND
fresh remaining quota is strictly > 30%.
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

SCHEMA_VERSION = 1
POOLS = ("astra", "neon")

# After an Orca account switch, a mismatched-label low/paused snapshot is
# treated as "switch pending" (probe cap) only for this many seconds.
SWITCH_PENDING_GRACE_SEC = 900.0

DEFAULT_STATE_ROOT = Path(
    os.environ.get("POOL_GUARD_STATE_DIR") or os.path.expanduser("~/.local/state/pool44-1231")
)
DEFAULT_NEON_SNAPSHOT = Path(
    os.path.expanduser("~/.local/state/agy-account-follow/active-quota-snapshot.json")
)
DEFAULT_ASTRA_STATE = Path(
    os.path.expanduser("~/.local/share/codex-usage-monitor/state.json")
)
DEFAULT_ORCA_AUTOSWITCH_STATE = Path(
    os.path.expanduser("~/.local/state/codex-orca-autoswitch/state.json")
)
DEFAULT_ORCA_AUTH_PROVENANCE = Path(
    os.path.expanduser("~/.config/orca/codex-runtime-home/shared-runtime-auth-provenance.json")
)

AUTHORIZED_SWITCH_MECHANISMS: Dict[str, Dict[str, Any]] = {
    "neon": {
        "mechanism": "agy-account-follow",
        "switch_available": True,
        "execution_mode": "dry_run_only_by_default",
        "note": "Uses existing authorized agy-account-follow daemon/CLI; real switch disabled in guard by default.",
    },
    "astra": {
        "mechanism": "manual_or_orca_managed",
        "switch_available": False,
        "execution_mode": "manual_only",
        "gap": "no_authorized_astra_switcher",
        "note": "No authorized automated Codex account-switcher CLI exists; Orca owns codex-accounts and runtime provenance.",
    },
}

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_SECRET_LIKE_RE = re.compile(
    r"(?i)(bearer\s+\S+|sk-[a-z0-9_-]{8,}|ya29\.[a-z0-9._-]+|wl_tok_\S+|api[_-]?key\s*[:=]\s*\S+)"
)


def redact_text(value: Any, max_len: int = 160) -> str:
    text = str(value or "")
    text = _EMAIL_RE.sub("<email>", text)
    text = _SECRET_LIKE_RE.sub("<redacted>", text)
    text = " ".join(text.split())
    return text[:max_len]


def redact_alias(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if re.fullmatch(r"acct-[a-f0-9]{6,16}", text):
        return text
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"acct-{digest}"


def _is_finite_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _clamp_pct(val: Any) -> Optional[float]:
    if not _is_finite_num(val):
        return None
    f = float(val)
    if f < 0.0 or f > 100.0:
        return None
    return round(f, 4)


def percentile_nearest_rank(values: List[float], q: float = 0.95) -> Optional[float]:
    clean = sorted(float(v) for v in values if _is_finite_num(v) and float(v) >= 0.0)
    if not clean:
        return None
    q_clamped = max(0.0, min(1.0, float(q)))
    idx = max(0, min(len(clean) - 1, math.ceil(q_clamped * len(clean)) - 1))
    return clean[idx]


def _atomic_write_json(path: Path, payload: Dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    raw = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        os.write(fd, raw)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(str(tmp), str(path))


@dataclasses.dataclass(frozen=True)
class PoolPolicy:
    """Immutable per-pool concurrency, lead-line, hysteresis, lease, and backoff policy."""

    default_max_cap: int = 4
    manual_ceiling_cap: int = 6
    tier_high_pct: float = 30.0     # > 30% -> 4 (or 6 when manually unlocked)
    tier_mid_pct: float = 15.0      # (15, 30] -> 4
    tier_low_pct: float = 10.0      # (10, 15] -> 3
    tier_crit_pct: float = 5.0      # (5, 10] -> 2; <= 5% -> 0 (stop new)
    static_stop_pct: float = 5.0
    hysteresis_pct: float = 2.0
    safety_factor: float = 1.25
    max_lead_pct: float = 50.0
    est_pct_per_inflight: float = 0.5
    stale_quota_sec: float = 300.0
    max_future_skew_sec: float = 60.0
    cold_start_min_samples: int = 3
    cold_start_burn_p95_pct_per_s: float = 0.02
    cold_start_sample_delay_s: float = 30.0
    cold_start_switch_p95_s: float = 15.0
    cold_start_drain_s: float = 15.0
    cold_start_unknown_cap: int = 0  # fail-closed when no valid quota exists yet
    max_sample_age_for_lead_sec: float = 300.0  # cap snapshot age used in lead line
    default_lease_ttl_sec: float = 120.0
    min_lease_ttl_sec: float = 10.0
    max_lease_ttl_sec: float = 1800.0
    max_total_lease_ttl_sec: float = 3600.0
    default_queue_ttl_sec: float = 300.0
    switch_lock_ttl_sec: float = 120.0
    max_samples: int = 64
    max_recent_completed: int = 256
    max_recent_handoffs: int = 128
    max_retry_after_sec: float = 3600.0
    max_burn_rate_pct_per_s: float = 5.0

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "PoolPolicy":
        if not isinstance(raw, dict):
            return cls()
        allowed = {f.name for f in dataclasses.fields(cls)}
        kwargs = {k: v for k, v in raw.items() if k in allowed}
        return cls(**kwargs)


def classify_429(
    *,
    error_kind: str = "",
    message_hint: str = "",
    http_status: int = 429,
    retry_after_sec: Optional[float] = None,
    streak: int = 1,
    max_retry_after_sec: float = 3600.0,
) -> Dict[str, Any]:
    """Classify a 429/limit error into deterministic backoff parameters."""
    text = f"{error_kind} {message_hint}".lower()
    s = max(1, int(streak))
    ra = float(retry_after_sec) if (_is_finite_num(retry_after_sec) and float(retry_after_sec) > 0.0) else 0.0
    ra = min(ra, max_retry_after_sec)

    if (
        http_status in (401, 403)
        or any(k in text for k in ("invalid_grant", "unauthorized", "unauthenticated", "forbidden", "ineligible", "auth_error"))
    ):
        cls_name = "auth_or_ineligible"
        base = 600.0
        cap = 3600.0
        switch_rec = True
    elif any(k in text for k in ("quota_exhausted", "quota exceeded", "resource_exhausted", "insufficient_quota", "billing", "daily limit", "weekly limit")):
        cls_name = "quota_exhausted"
        base = 300.0
        cap = 1800.0
        switch_rec = True
    elif any(k in text for k in ("rate_limit", "rate limit", "rpm", "tpm", "too many requests", "retry-after", "retry_after", "throttl")):
        cls_name = "rate_limit_rpm"
        base = min(cap := 120.0, 10.0 * (2 ** min(s - 1, 5)))
        switch_rec = False
    elif http_status == 503 or any(k in text for k in ("overload", "capacity", "temporarily unavailable", "server_busy", "transient")):
        cls_name = "transient_overload"
        base = min(cap := 60.0, 5.0 * (2 ** min(s - 1, 5)))
        switch_rec = False
    else:
        cls_name = "unknown_429"
        base = min(cap := 300.0, 30.0 * (2 ** min(s - 1, 4)))
        switch_rec = False

    backoff_sec = min(max_retry_after_sec, max(base, ra))
    return {
        "error_class": cls_name,
        "backoff_sec": round(backoff_sec, 3),
        "cap": cap,
        "retry_after_applied": ra > base,
        "switch_recommended": switch_rec,
        "streak": s,
    }


def _raw_tier_cap(rem_pct: float, manual_cap: int, policy: PoolPolicy) -> int:
    effective_ceiling = 6 if manual_cap >= 6 else min(policy.default_max_cap, manual_cap)
    effective_ceiling = max(0, min(policy.manual_ceiling_cap, effective_ceiling))
    if rem_pct > policy.tier_high_pct:
        return effective_ceiling
    if rem_pct > policy.tier_mid_pct:
        return min(4, effective_ceiling)
    if rem_pct > policy.tier_low_pct:
        return min(3, effective_ceiling)
    if rem_pct > policy.tier_crit_pct:
        return min(2, effective_ceiling)
    return 0


def _tier_entry_threshold(tier_cap: int, policy: PoolPolicy) -> float:
    if tier_cap >= 6:
        return policy.tier_high_pct
    if tier_cap >= 4:
        return policy.tier_mid_pct
    if tier_cap >= 3:
        return policy.tier_low_pct
    if tier_cap >= 2:
        return policy.tier_crit_pct
    return 0.0


def _step_up_with_hysteresis(
    prev_cap: int,
    target_cap: int,
    rem_pct: float,
    policy: PoolPolicy,
) -> int:
    """Immediate drop; upward step requires rem_pct >= threshold + hysteresis_pct."""
    if target_cap <= prev_cap:
        return target_cap
    # Walk candidate tiers upward and stop at highest cleared with hysteresis.
    allowed = prev_cap
    for cand in (2, 3, 4, 6):
        if cand <= prev_cap:
            continue
        if cand > target_cap:
            break
        thr = _tier_entry_threshold(cand, policy)
        if rem_pct >= thr + policy.hysteresis_pct:
            allowed = cand
        else:
            break
    return allowed


class DualPoolGuardError(RuntimeError):
    pass


class PoolGuard:
    """Isolated guard controller for a single pool (`astra` or `neon`)."""

    def __init__(
        self,
        pool_name: str,
        state_root: Optional[Path] = None,
        policy: Optional[PoolPolicy] = None,
        clock: Optional[Callable[[], float]] = None,
        create: bool = True,
    ) -> None:
        if pool_name not in POOLS:
            raise ValueError(f"unsupported pool: {pool_name!r} (expected one of {POOLS})")
        self.pool_name = pool_name
        self.state_root = Path(state_root) if state_root is not None else DEFAULT_STATE_ROOT
        self.pool_dir = self.state_root / pool_name
        self.state_path = self.pool_dir / "state.json"
        self.state_lock_path = self.pool_dir / "state.lock"
        self.switch_lock_path = self.pool_dir / "switch.lock"
        self.audit_path = self.pool_dir / "audit.jsonl"
        self.policy = policy or PoolPolicy()
        self._clock = clock or time.time
        # create=False is a strictly read-only mode: no mkdir, no chmod, no
        # lock-file creation, no audit writes (used by read-only triage tools).
        self._readonly_fs = not create
        if create:
            self.pool_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.state_root, 0o700)
            except OSError:
                pass
            try:
                os.chmod(self.pool_dir, 0o700)
            except OSError:
                pass

    def _now(self, override: Optional[float] = None) -> float:
        return float(self._clock() if override is None else override)

    @contextlib.contextmanager
    def _state_lock(self) -> Iterator[None]:
        if self._readonly_fs:
            try:
                fd = os.open(str(self.state_lock_path), os.O_RDONLY)
            except OSError:
                # No lock file and we must not create one: proceed unlocked.
                yield
                return
        else:
            fd = os.open(str(self.state_lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _try_acquire_switch_flock(self) -> Optional[int]:
        fd = os.open(str(self.switch_lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                return None
            raise

    def _audit(self, event: str, payload: Dict[str, Any], ts: float) -> None:
        if self._readonly_fs:
            return
        rec = {"ts": round(ts, 3), "pool": self.pool_name, "event": event}
        for k, v in payload.items():
            if isinstance(v, str):
                rec[k] = redact_text(v)
            else:
                rec[k] = v
        try:
            fd = os.open(str(self.audit_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
            finally:
                os.close(fd)
        except OSError:
            pass

    def _empty_state(self, now: float) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "pool": self.pool_name,
            "updated_at": round(now, 3),
            "generation": 1,
            "account_alias": "",
            "manual_cap": self.policy.default_max_cap,
            "manual_cap_reason": "default_4",
            "manual_cap_updated_at": round(now, 3),
            "quota": {
                "remaining_pct": None,
                "sampled_epoch": None,
                "resets_at": None,
                "source": "",
                "external_paused": False,
                "external_pause_reason": "",
                "valid": False,
                "prev_remaining_pct": None,
                "prev_sampled_epoch": None,
                "value_since_epoch": None,
                "prev_account_alias": "",
            },
            "hysteresis": {
                "latched_tier_cap": None,
                "lead_stop_active": False,
                "last_generation": 1,
            },
            "samples": {
                "burn_rate_pct_per_s": [],
                "sample_delay_s": [],
                "switch_latency_s": [],
                "drain_s": [],
            },
            "active_leases": {},
            "wait_queue": [],
            "recent_completed": {},
            "recent_handoffs": {},
            "switch": {
                "in_progress": False,
                "owner_id": "",
                "started_ts": None,
                "lock_ttl_sec": self.policy.switch_lock_ttl_sec,
                "reason": "",
                "target_alias": "",
                "drain_started_ts": None,
            },
            "backoff": {
                "generation": 0,
                "until_ts": 0.0,
                "error_class": "",
                "streak": 0,
                "reason": "",
                "switch_recommended": False,
            },
            "metrics": {
                "acquired_total": 0,
                "queued_total": 0,
                "promoted_total": 0,
                "released_total": 0,
                "reclaimed_leases_total": 0,
                "reclaimed_waiters_total": 0,
                "deduplicated_total": 0,
                "handoffs_total": 0,
                "switches_total": 0,
                "switch_lock_expired_total": 0,
                "accepted_429_total": 0,
                "stale_429_ignored_total": 0,
                "corruption_fail_safe_total": 0,
            },
        }

    def _load_state_locked(self, now: float) -> Tuple[Dict[str, Any], Optional[str]]:
        if not self.state_path.exists():
            return self._empty_state(now), None
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            st = self._empty_state(now)
            st["metrics"]["corruption_fail_safe_total"] = 1
            self._audit("state_corrupted_fail_safe", {"reason": "json_decode_error"}, now)
            return st, "state_corrupted"
        if not isinstance(data, dict) or data.get("pool") != self.pool_name:
            st = self._empty_state(now)
            st["metrics"]["corruption_fail_safe_total"] = 1
            self._audit("state_corrupted_fail_safe", {"reason": "schema_or_pool_mismatch"}, now)
            return st, "state_corrupted"
        # Fill missing keys defensively for forward compatibility.
        base = self._empty_state(now)
        for k, v in base.items():
            if k not in data:
                data[k] = v
            elif isinstance(v, dict) and isinstance(data[k], dict):
                for sk, sv in v.items():
                    data[k].setdefault(sk, sv)
        return data, None

    def _save_state_locked(self, state: Dict[str, Any], now: float) -> None:
        state["updated_at"] = round(now, 3)
        _atomic_write_json(self.state_path, state, mode=0o600)

    def _append_sample(self, state: Dict[str, Any], key: str, value: float) -> None:
        if not _is_finite_num(value) or float(value) < 0.0:
            return
        arr = state["samples"].setdefault(key, [])
        arr.append(round(float(value), 6))
        if len(arr) > self.policy.max_samples:
            del arr[: len(arr) - self.policy.max_samples]

    def _record_completed(self, state: Dict[str, Any], request_id: str, info: Dict[str, Any]) -> None:
        rc = state["recent_completed"]
        rc[request_id] = info
        if len(rc) > self.policy.max_recent_completed:
            oldest = sorted(rc.items(), key=lambda kv: float((kv[1] or {}).get("ts") or 0.0))
            for k, _ in oldest[: len(rc) - self.policy.max_recent_completed]:
                rc.pop(k, None)

    def _record_handoff(self, state: Dict[str, Any], handoff_id: str, info: Dict[str, Any]) -> None:
        rh = state["recent_handoffs"]
        rh[handoff_id] = info
        if len(rh) > self.policy.max_recent_handoffs:
            oldest = sorted(rh.items(), key=lambda kv: float((kv[1] or {}).get("ts") or 0.0))
            for k, _ in oldest[: len(rh) - self.policy.max_recent_handoffs]:
                rh.pop(k, None)

    def _compute_lead_line(self, state: Dict[str, Any], now: float) -> Dict[str, Any]:
        samples = state["samples"]
        burn_arr = samples.get("burn_rate_pct_per_s") or []
        delay_arr = samples.get("sample_delay_s") or []
        switch_arr = samples.get("switch_latency_s") or []
        drain_arr = samples.get("drain_s") or []

        cold_burn = len(burn_arr) < self.policy.cold_start_min_samples
        cold_delay = len(delay_arr) < self.policy.cold_start_min_samples
        cold_switch = len(switch_arr) < self.policy.cold_start_min_samples
        cold_drain = len(drain_arr) < self.policy.cold_start_min_samples

        burn_p95 = (
            self.policy.cold_start_burn_p95_pct_per_s
            if cold_burn
            else max(0.0, percentile_nearest_rank(burn_arr, 0.95) or 0.0)
        )
        # Include current sample age only while turns are actually in flight.
        # When the pool is idle the snapshot cannot refresh (the monitor only
        # writes on model responses), so letting the age grow unbounded would
        # push the lead line up and zero the cap with no way to recover.
        q = state["quota"]
        inflight = len(state["active_leases"])
        cur_delay = None
        if inflight > 0 and _is_finite_num(q.get("sampled_epoch")):
            cur_delay = min(
                max(0.0, now - float(q["sampled_epoch"])),
                self.policy.max_sample_age_for_lead_sec,
            )
        delay_p95 = (
            max(self.policy.cold_start_sample_delay_s, cur_delay or 0.0)
            if cold_delay
            else max(percentile_nearest_rank(delay_arr, 0.95) or 0.0, cur_delay or 0.0)
        )
        # Historical delay samples can also come from old snapshots; bound them
        # the same way so an idle period cannot inflate the lead line.
        delay_p95 = min(delay_p95, self.policy.max_sample_age_for_lead_sec)
        switch_p95 = (
            self.policy.cold_start_switch_p95_s
            if cold_switch
            else (percentile_nearest_rank(switch_arr, 0.95) or self.policy.cold_start_switch_p95_s)
        )
        drain_s = (
            self.policy.cold_start_drain_s
            if cold_drain
            else (percentile_nearest_rank(drain_arr, 0.95) or self.policy.cold_start_drain_s)
        )
        inflight_est_pct = inflight * self.policy.est_pct_per_inflight
        dynamic_raw = burn_p95 * (delay_p95 + switch_p95 + drain_s) * self.policy.safety_factor + inflight_est_pct
        lead_pct = min(self.policy.max_lead_pct, max(self.policy.static_stop_pct, dynamic_raw))
        return {
            "lead_pct": round(lead_pct, 4),
            "dynamic_raw_pct": round(dynamic_raw, 4),
            "static_floor_pct": self.policy.static_stop_pct,
            "burn_p95_pct_per_s": round(burn_p95, 6),
            "sample_delay_s": round(delay_p95, 3),
            "switch_p95_s": round(switch_p95, 3),
            "drain_s": round(drain_s, 3),
            "safety_factor": self.policy.safety_factor,
            "inflight_count": inflight,
            "inflight_est_pct": round(inflight_est_pct, 4),
            "cold_start_priors_active": any((cold_burn, cold_delay, cold_switch, cold_drain)),
        }

    def _evaluate_cap_locked(
        self,
        state: Dict[str, Any],
        now: float,
        *,
        corrupted_reason: Optional[str] = None,
        mutate_hysteresis: bool = True,
    ) -> Dict[str, Any]:
        gen = int(state["generation"])
        q = state["quota"]
        hyst = state["hysteresis"]
        if int(hyst.get("last_generation") or 0) != gen:
            hyst["latched_tier_cap"] = None
            hyst["lead_stop_active"] = False
            hyst["last_generation"] = gen

        lead_info = self._compute_lead_line(state, now)
        lead_pct = float(lead_info["lead_pct"])
        manual_cap = int(state.get("manual_cap") or self.policy.default_max_cap)
        if manual_cap not in (4, 6):
            manual_cap = self.policy.default_max_cap

        reasons: List[str] = []
        switch_rec = False
        backoff_active = False
        retry_after_s = 0.0

        bo = state["backoff"]
        if int(bo.get("generation") or 0) == gen and float(bo.get("until_ts") or 0.0) > now:
            backoff_active = True
            retry_after_s = round(float(bo["until_ts"]) - now, 3)
            reasons.append(f"backoff:{bo.get('error_class') or 'unknown_429'}")
            switch_rec = bool(bo.get("switch_recommended"))

        sw = state["switch"]
        switching = bool(sw.get("in_progress"))
        if switching:
            reasons.append("switch_in_progress")

        if corrupted_reason:
            reasons.append(corrupted_reason)

        rem_pct = _clamp_pct(q.get("remaining_pct"))
        sampled_ep = q.get("sampled_epoch")
        ext_paused = bool(q.get("external_paused"))
        quota_fresh = False
        quota_reason = ""
        if ext_paused:
            quota_reason = str(q.get("external_pause_reason") or "external_paused")
        elif rem_pct is None or not _is_finite_num(sampled_ep):
            quota_reason = "quota_missing" if not q.get("valid") and sampled_ep is None else "quota_invalid"
        else:
            age = now - float(sampled_ep)
            if age > self.policy.stale_quota_sec:
                quota_reason = "quota_stale"
            elif age < -self.policy.max_future_skew_sec:
                quota_reason = "quota_future_skew"
            else:
                quota_fresh = True

        if not quota_fresh:
            reasons.append(quota_reason)

        raw_tier_cap = 0
        tier_cap = 0
        lead_stop = bool(hyst.get("lead_stop_active"))

        if corrupted_reason:
            effective_cap = 0
        elif ext_paused:
            raw_tier_cap = 0
            tier_cap = 0
            effective_cap = 0
        elif not quota_fresh:
            resets_at = q.get("resets_at")
            known_exhausted_before_reset = (
                rem_pct is not None
                and rem_pct <= self.policy.static_stop_pct
                and (not _is_finite_num(resets_at) or now < float(resets_at))
            )
            if known_exhausted_before_reset:
                raw_tier_cap = 0
                tier_cap = 0
                effective_cap = 0
                reasons.append("quota_le_5pct")
                switch_rec = True
            else:
                raw_tier_cap = max(0, min(self.policy.default_max_cap, self.policy.cold_start_unknown_cap))
                tier_cap = raw_tier_cap
                effective_cap = raw_tier_cap
        else:
            assert rem_pct is not None
            raw_tier_cap = _raw_tier_cap(rem_pct, manual_cap, self.policy)
            prev_latched = hyst.get("latched_tier_cap")
            if prev_latched is None:
                tier_cap = raw_tier_cap
            else:
                tier_cap = _step_up_with_hysteresis(int(prev_latched), raw_tier_cap, rem_pct, self.policy)
            if mutate_hysteresis:
                hyst["latched_tier_cap"] = tier_cap

            if rem_pct <= lead_pct:
                lead_stop = True
                switch_rec = True
                reasons.append("dynamic_lead_line_reached")
            elif lead_stop and rem_pct < lead_pct + self.policy.hysteresis_pct:
                reasons.append("lead_stop_hysteresis_hold")
            else:
                lead_stop = False

            if mutate_hysteresis:
                hyst["lead_stop_active"] = lead_stop

            if rem_pct <= self.policy.static_stop_pct:
                reasons.append("quota_le_5pct")
                switch_rec = True
            elif tier_cap < raw_tier_cap:
                reasons.append("tier_hysteresis_hold")

            effective_cap = 0 if (lead_stop or rem_pct <= self.policy.static_stop_pct) else tier_cap

        if switching or backoff_active:
            effective_cap = 0

        return {
            "pool": self.pool_name,
            "generation": gen,
            "account_alias": state.get("account_alias") or "",
            "manual_cap": manual_cap,
            "effective_cap": int(effective_cap),
            "tier_cap": int(tier_cap),
            "raw_tier_cap": int(raw_tier_cap),
            "quota_fresh": quota_fresh,
            "remaining_pct": rem_pct,
            "sampled_epoch": sampled_ep,
            "lead_line": lead_info,
            "lead_stop_active": lead_stop,
            "switch_in_progress": switching,
            "switch_recommended": switch_rec,
            "backoff_active": backoff_active,
            "backoff_retry_after_s": retry_after_s,
            "backoff_class": bo.get("error_class") if backoff_active else "",
            "reasons": reasons,
            "active_lease_count": len(state["active_leases"]),
            "queue_depth": len(state["wait_queue"]),
            "switch_mechanism": AUTHORIZED_SWITCH_MECHANISMS[self.pool_name],
        }

    def _reclaim_expired_locked(self, state: Dict[str, Any], now: float) -> Dict[str, int]:
        reclaimed_leases = 0
        reclaimed_waiters = 0
        switch_lock_expired = 0

        leases = state["active_leases"]
        expired_ids = [
            lid for lid, rec in leases.items()
            if float(rec.get("expires_at") or 0.0) <= now
        ]
        for lid in expired_ids:
            rec = leases.pop(lid)
            reclaimed_leases += 1
            state["metrics"]["reclaimed_leases_total"] += 1
            req_id = str(rec.get("request_id") or "")
            if req_id:
                self._record_completed(state, req_id, {"status": "reclaimed_ttl", "lease_id": lid, "ts": round(now, 3)})
            self._audit("lease_reclaimed_ttl", {"lease_id": lid, "request_id": req_id, "generation": rec.get("generation")}, now)

        new_q: List[Dict[str, Any]] = []
        for w in state["wait_queue"]:
            if float(w.get("queue_expires_at") or 0.0) <= now:
                reclaimed_waiters += 1
                state["metrics"]["reclaimed_waiters_total"] += 1
                self._audit("waiter_reclaimed_ttl", {"request_id": w.get("request_id")}, now)
            else:
                new_q.append(w)
        state["wait_queue"] = new_q

        sw = state["switch"]
        if sw.get("in_progress") and _is_finite_num(sw.get("started_ts")):
            ttl = float(sw.get("lock_ttl_sec") or self.policy.switch_lock_ttl_sec)
            if now >= float(sw["started_ts"]) + ttl:
                sw["in_progress"] = False
                sw["owner_id"] = ""
                sw["started_ts"] = None
                sw["drain_started_ts"] = None
                sw["reason"] = "expired"
                switch_lock_expired = 1
                state["metrics"]["switch_lock_expired_total"] += 1
                self._audit("switch_lock_expired", {}, now)

        return {
            "reclaimed_leases": reclaimed_leases,
            "reclaimed_waiters": reclaimed_waiters,
            "switch_lock_expired": switch_lock_expired,
        }

    def _grant_lease_locked(
        self,
        state: Dict[str, Any],
        *,
        request_id: str,
        owner_id: str,
        ttl_sec: float,
        now: float,
        promoted_from_queue: bool = False,
        enqueued_at: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        lease_id = f"ls_{self.pool_name}_{secrets.token_hex(6)}"
        ttl = max(self.policy.min_lease_ttl_sec, min(self.policy.max_lease_ttl_sec, float(ttl_sec)))
        wait_ms = round(max(0.0, (now - float(enqueued_at)) * 1000.0), 2) if _is_finite_num(enqueued_at) else 0.0
        rec = {
            "lease_id": lease_id,
            "request_id": request_id,
            "owner_id": owner_id,
            "generation": int(state["generation"]),
            "account_alias": state.get("account_alias") or "",
            "acquired_at": round(now, 3),
            "heartbeat_at": round(now, 3),
            "expires_at": round(now + ttl, 3),
            "max_expires_at": round(now + self.policy.max_total_lease_ttl_sec, 3),
            "ttl_sec": round(ttl, 3),
            "promoted_from_queue": bool(promoted_from_queue),
            "wait_ms": wait_ms,
            "metadata": dict(metadata or {}),
        }
        state["active_leases"][lease_id] = rec
        state["metrics"]["acquired_total"] += 1
        if promoted_from_queue:
            state["metrics"]["promoted_total"] += 1
        return rec

    def _promote_queue_locked(self, state: Dict[str, Any], now: float, cap_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        promoted: List[Dict[str, Any]] = []
        eff_cap = int(cap_info["effective_cap"])
        while state["wait_queue"] and len(state["active_leases"]) < eff_cap:
            waiter = state["wait_queue"].pop(0)
            lease = self._grant_lease_locked(
                state,
                request_id=str(waiter["request_id"]),
                owner_id=str(waiter["owner_id"]),
                ttl_sec=float(waiter.get("ttl_sec") or self.policy.default_lease_ttl_sec),
                now=now,
                promoted_from_queue=True,
                enqueued_at=waiter.get("enqueued_at"),
                metadata=waiter.get("metadata"),
            )
            promoted.append(lease)
            self._audit("queue_promoted", {"request_id": waiter["request_id"], "lease_id": lease["lease_id"], "wait_ms": lease["wait_ms"]}, now)
        return promoted

    def _find_active_by_request(self, state: Dict[str, Any], request_id: str) -> Optional[Dict[str, Any]]:
        for rec in state["active_leases"].values():
            if rec.get("request_id") == request_id:
                return rec
        return None

    def _find_waiter_by_request(self, state: Dict[str, Any], request_id: str) -> Tuple[Optional[int], Optional[Dict[str, Any]]]:
        for idx, w in enumerate(state["wait_queue"]):
            if w.get("request_id") == request_id:
                return idx, w
        return None, None

    # ---- Public API ----

    def status(self, *, now: Optional[float] = None, readonly: bool = True) -> Dict[str, Any]:
        ts = self._now(now)
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if not readonly:
                self._reclaim_expired_locked(state, ts)
            cap = self._evaluate_cap_locked(state, ts, corrupted_reason=err, mutate_hysteresis=not readonly)
            if not readonly and not err:
                self._save_state_locked(state, ts)
            return {
                **cap,
                "active_leases": list(state["active_leases"].values()),
                "wait_queue": [
                    {
                        "position": i + 1,
                        "request_id": w.get("request_id"),
                        "owner_id": w.get("owner_id"),
                        "enqueued_at": w.get("enqueued_at"),
                        "queue_expires_at": w.get("queue_expires_at"),
                    }
                    for i, w in enumerate(state["wait_queue"])
                ],
                "metrics": dict(state["metrics"]),
            }

    def update_quota(
        self,
        *,
        remaining_pct: Optional[float],
        sampled_epoch: Optional[float],
        account_alias: str = "",
        resets_at: Optional[int] = None,
        source: str = "external",
        external_paused: bool = False,
        external_pause_reason: str = "",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self._now(now)
        alias = redact_alias(account_alias) if account_alias else ""
        rem = _clamp_pct(remaining_pct)
        samp = float(sampled_epoch) if _is_finite_num(sampled_epoch) else None
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                state, _ = self._empty_state(ts), None
            self._reclaim_expired_locked(state, ts)

            q = state["quota"]
            prev_rem = _clamp_pct(q.get("remaining_pct"))
            prev_samp = q.get("sampled_epoch")
            prev_alias = str(q.get("prev_account_alias") or state.get("account_alias") or "")
            prev_resets = q.get("resets_at")

            account_changed = bool(alias and prev_alias and alias != prev_alias)
            reset_jumped = bool(
                _is_finite_num(resets_at)
                and _is_finite_num(prev_resets)
                and int(resets_at) > int(prev_resets) + 60
            )
            if account_changed:
                state["generation"] = int(state["generation"]) + 1
                state["hysteresis"]["latched_tier_cap"] = None
                state["hysteresis"]["lead_stop_active"] = False
                state["hysteresis"]["last_generation"] = state["generation"]
                self._audit("generation_bumped_account_change", {"from": prev_alias, "to": alias, "generation": state["generation"]}, ts)
            elif reset_jumped:
                state["hysteresis"]["latched_tier_cap"] = None
                state["hysteresis"]["lead_stop_active"] = False
                self._audit("quota_reset_detected", {"prev_resets_at": prev_resets, "resets_at": int(resets_at)}, ts)

            if alias:
                state["account_alias"] = alias

            # Record sample delay and burn rate for fresh valid observations.
            if rem is not None and samp is not None:
                delay = ts - samp
                if -self.policy.max_future_skew_sec <= delay <= self.policy.stale_quota_sec:
                    # Cap the recorded delay: reading an old snapshot is not a
                    # predictor of future sample delay.
                    self._append_sample(
                        state, "sample_delay_s",
                        min(max(0.0, delay), self.policy.max_sample_age_for_lead_sec),
                    )
                    prev_since = q.get("value_since_epoch")
                    if (
                        not account_changed
                        and not reset_jumped
                        and prev_rem is not None
                        and _is_finite_num(prev_samp)
                        and samp > float(prev_samp) + 0.5
                        and rem < prev_rem
                    ):
                        # Measure the drop over the whole span the previous value
                        # was held (value_since_epoch), not just since the last
                        # snapshot rewrite: writers re-emit the same value every
                        # few seconds, so using prev_sampled_epoch inflated burn
                        # ~20x (e.g. 3.5%/60s recorded as 3.5%/3s -> 1.19%/s).
                        base_epoch = float(prev_since) if _is_finite_num(prev_since) else float(prev_samp)
                        dt = samp - base_epoch
                        if dt > 0.5:
                            burn = (prev_rem - rem) / dt
                            if 0.0 <= burn <= self.policy.max_burn_rate_pct_per_s:
                                self._append_sample(state, "burn_rate_pct_per_s", burn)
                    if (
                        account_changed
                        or reset_jumped
                        or prev_rem is None
                        or rem != prev_rem
                        or not _is_finite_num(prev_since)
                    ):
                        q["value_since_epoch"] = samp

            q["prev_remaining_pct"] = prev_rem
            q["prev_sampled_epoch"] = prev_samp
            q["prev_account_alias"] = alias or prev_alias
            q["remaining_pct"] = rem
            q["sampled_epoch"] = samp
            q["resets_at"] = int(resets_at) if _is_finite_num(resets_at) else prev_resets
            q["source"] = redact_text(source, 48)
            q["external_paused"] = bool(external_paused)
            q["external_pause_reason"] = redact_text(external_pause_reason, 64)
            q["valid"] = bool(rem is not None and samp is not None)

            cap = self._evaluate_cap_locked(state, ts, mutate_hysteresis=True)
            promoted = self._promote_queue_locked(state, ts, cap)
            cap["active_lease_count"] = len(state["active_leases"])
            cap["queue_depth"] = len(state["wait_queue"])
            self._save_state_locked(state, ts)
            return {**cap, "promoted": promoted}

    def set_manual_cap(
        self,
        cap: int,
        *,
        confirm: bool = False,
        reason: str = "",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self._now(now)
        if cap not in (4, 6):
            raise ValueError("manual cap must be 4 or 6")
        if cap == 6 and not confirm:
            return {
                "ok": False,
                "reason": "confirm_required_for_cap_6",
                "pool": self.pool_name,
            }
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"ok": False, "reason": err, "pool": self.pool_name}
            self._reclaim_expired_locked(state, ts)
            state["manual_cap"] = int(cap)
            state["manual_cap_reason"] = redact_text(reason or f"manual_set_{cap}", 80)
            state["manual_cap_updated_at"] = round(ts, 3)
            cap_info = self._evaluate_cap_locked(state, ts, mutate_hysteresis=True)
            promoted = self._promote_queue_locked(state, ts, cap_info)
            self._audit("manual_cap_changed", {"cap": cap, "reason": state["manual_cap_reason"]}, ts)
            self._save_state_locked(state, ts)
            return {"ok": True, **cap_info, "promoted": promoted}

    def acquire(
        self,
        *,
        request_id: str,
        owner_id: str,
        ttl_sec: Optional[float] = None,
        queue_ttl_sec: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        if not request_id or not owner_id:
            raise ValueError("request_id and owner_id are required")
        ts = self._now(now)
        eff_ttl = self.policy.default_lease_ttl_sec if ttl_sec is None else float(ttl_sec)
        q_ttl = self.policy.default_queue_ttl_sec if queue_ttl_sec is None else float(queue_ttl_sec)

        with self._state_lock():
            state, err = self._load_state_locked(ts)
            reclaim = self._reclaim_expired_locked(state, ts)
            cap = self._evaluate_cap_locked(state, ts, corrupted_reason=err, mutate_hysteresis=True)
            promoted = self._promote_queue_locked(state, ts, cap)

            # Idempotency checks
            existing = self._find_active_by_request(state, request_id)
            if existing is not None:
                state["metrics"]["deduplicated_total"] += 1
                self._save_state_locked(state, ts)
                return {
                    "granted": True,
                    "status": "already_acquired",
                    "deduplicated": True,
                    "lease": existing,
                    "cap": cap,
                    "reclaimed": reclaim,
                    "promoted": promoted,
                }
            pos, waiter = self._find_waiter_by_request(state, request_id)
            if waiter is not None and pos is not None:
                state["metrics"]["deduplicated_total"] += 1
                self._save_state_locked(state, ts)
                return {
                    "granted": False,
                    "status": "already_queued",
                    "deduplicated": True,
                    "position": pos + 1,
                    "waiter": waiter,
                    "cap": cap,
                    "reclaimed": reclaim,
                    "promoted": promoted,
                }
            completed = state["recent_completed"].get(request_id)
            if isinstance(completed, dict):
                state["metrics"]["deduplicated_total"] += 1
                self._save_state_locked(state, ts)
                return {
                    "granted": False,
                    "status": "already_completed",
                    "deduplicated": True,
                    "completed": completed,
                    "cap": cap,
                    "reclaimed": reclaim,
                    "promoted": promoted,
                }

            eff_cap = int(cap["effective_cap"])
            if eff_cap > 0 and not state["wait_queue"] and len(state["active_leases"]) < eff_cap:
                lease = self._grant_lease_locked(
                    state,
                    request_id=request_id,
                    owner_id=owner_id,
                    ttl_sec=eff_ttl,
                    now=ts,
                    metadata=metadata,
                )
                cap["active_lease_count"] = len(state["active_leases"])
                self._audit("lease_acquired", {"request_id": request_id, "lease_id": lease["lease_id"], "generation": lease["generation"]}, ts)
                self._save_state_locked(state, ts)
                return {
                    "granted": True,
                    "status": "acquired",
                    "deduplicated": False,
                    "lease": lease,
                    "cap": cap,
                    "reclaimed": reclaim,
                    "promoted": promoted,
                }

            # Enqueue FIFO
            waiter_rec = {
                "request_id": request_id,
                "owner_id": owner_id,
                "ttl_sec": max(self.policy.min_lease_ttl_sec, min(self.policy.max_lease_ttl_sec, eff_ttl)),
                "enqueued_at": round(ts, 3),
                "queue_expires_at": round(ts + max(1.0, q_ttl), 3),
                "metadata": dict(metadata or {}),
            }
            state["wait_queue"].append(waiter_rec)
            state["metrics"]["queued_total"] += 1
            position = len(state["wait_queue"])
            cap["active_lease_count"] = len(state["active_leases"])
            cap["queue_depth"] = position
            self._audit("request_queued", {"request_id": request_id, "position": position, "reasons": cap["reasons"]}, ts)
            self._save_state_locked(state, ts)
            return {
                "granted": False,
                "status": "queued",
                "deduplicated": False,
                "position": position,
                "waiter": waiter_rec,
                "cap": cap,
                "reclaimed": reclaim,
                "promoted": promoted,
            }

    def heartbeat(
        self,
        *,
        lease_id: str,
        owner_id: str,
        ttl_sec: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self._now(now)
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"ok": False, "reason": err}
            self._reclaim_expired_locked(state, ts)
            rec = state["active_leases"].get(lease_id)
            if rec is None:
                self._save_state_locked(state, ts)
                return {"ok": False, "reason": "lease_not_found_or_expired"}
            if rec.get("owner_id") != owner_id:
                self._save_state_locked(state, ts)
                return {"ok": False, "reason": "owner_mismatch"}
            ttl = float(rec.get("ttl_sec") or self.policy.default_lease_ttl_sec) if ttl_sec is None else float(ttl_sec)
            ttl = max(self.policy.min_lease_ttl_sec, min(self.policy.max_lease_ttl_sec, ttl))
            max_exp = float(rec.get("max_expires_at") or (ts + self.policy.max_total_lease_ttl_sec))
            new_exp = min(max_exp, ts + ttl)
            rec["heartbeat_at"] = round(ts, 3)
            rec["expires_at"] = round(new_exp, 3)
            stale_gen = int(rec.get("generation") or 0) < int(state["generation"])
            self._save_state_locked(state, ts)
            return {
                "ok": True,
                "lease": rec,
                "stale_generation": stale_gen,
                "current_generation": int(state["generation"]),
            }

    def release(
        self,
        *,
        lease_id: str,
        owner_id: str,
        outcome: str = "released",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self._now(now)
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"ok": False, "reason": err}
            reclaim = self._reclaim_expired_locked(state, ts)
            rec = state["active_leases"].get(lease_id)
            if rec is None:
                cap = self._evaluate_cap_locked(state, ts, mutate_hysteresis=True)
                promoted = self._promote_queue_locked(state, ts, cap)
                self._save_state_locked(state, ts)
                return {"ok": False, "reason": "lease_not_found_or_expired", "reclaimed": reclaim, "promoted": promoted}
            if rec.get("owner_id") != owner_id:
                self._save_state_locked(state, ts)
                return {"ok": False, "reason": "owner_mismatch"}
            state["active_leases"].pop(lease_id, None)
            state["metrics"]["released_total"] += 1
            req_id = str(rec.get("request_id") or "")
            if req_id:
                self._record_completed(state, req_id, {"status": redact_text(outcome, 32), "lease_id": lease_id, "ts": round(ts, 3)})

            sw = state["switch"]
            if sw.get("in_progress") and not state["active_leases"] and _is_finite_num(sw.get("drain_started_ts")):
                self._append_sample(state, "drain_s", max(0.0, ts - float(sw["drain_started_ts"])))

            cap = self._evaluate_cap_locked(state, ts, mutate_hysteresis=True)
            promoted = self._promote_queue_locked(state, ts, cap)
            cap["active_lease_count"] = len(state["active_leases"])
            cap["queue_depth"] = len(state["wait_queue"])
            self._audit("lease_released", {"lease_id": lease_id, "request_id": req_id, "outcome": outcome}, ts)
            self._save_state_locked(state, ts)
            return {"ok": True, "released_lease_id": lease_id, "reclaimed": reclaim, "promoted": promoted, "cap": cap}

    def cancel_wait(self, *, request_id: str, owner_id: str, now: Optional[float] = None) -> Dict[str, Any]:
        ts = self._now(now)
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"ok": False, "reason": err}
            idx, w = self._find_waiter_by_request(state, request_id)
            if w is None or idx is None:
                return {"ok": False, "reason": "waiter_not_found"}
            if w.get("owner_id") != owner_id:
                return {"ok": False, "reason": "owner_mismatch"}
            state["wait_queue"].pop(idx)
            self._audit("waiter_cancelled", {"request_id": request_id}, ts)
            self._save_state_locked(state, ts)
            return {"ok": True, "request_id": request_id}

    def cancel_or_release_wait(
        self,
        *,
        request_id: str,
        owner_id: str,
        outcome: str = "wait_cancelled",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Atomically cancel a queued waiter or release it if it raced into active_leases."""
        ts = self._now(now)
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"ok": False, "reason": err}
            idx, w = self._find_waiter_by_request(state, request_id)
            if w is not None and idx is not None:
                if w.get("owner_id") != owner_id:
                    return {"ok": False, "reason": "owner_mismatch"}
                state["wait_queue"].pop(idx)
                self._audit("waiter_cancelled", {"request_id": request_id, "outcome": outcome}, ts)
                self._save_state_locked(state, ts)
                return {"ok": True, "action": "cancelled_waiter", "request_id": request_id}

            active = self._find_active_by_request(state, request_id)
            if active is not None:
                if active.get("owner_id") != owner_id:
                    return {"ok": False, "reason": "owner_mismatch"}
                lease_id = str(active.get("lease_id") or "")
                state["active_leases"].pop(lease_id, None)
                state["metrics"]["released_total"] += 1
                self._record_completed(
                    state,
                    request_id,
                    {"status": redact_text(outcome, 32), "lease_id": lease_id, "ts": round(ts, 3)},
                )
                cap = self._evaluate_cap_locked(state, ts, mutate_hysteresis=True)
                promoted = self._promote_queue_locked(state, ts, cap)
                self._audit("lease_released_on_wait_cancel", {"request_id": request_id, "lease_id": lease_id, "outcome": outcome}, ts)
                self._save_state_locked(state, ts)
                return {
                    "ok": True,
                    "action": "released_raced_lease",
                    "request_id": request_id,
                    "released_lease_id": lease_id,
                    "promoted": promoted,
                }
            return {"ok": False, "action": "not_found", "reason": "waiter_or_lease_not_found"}

    def acquire_wait(
        self,
        *,
        request_id: str,
        owner_id: str,
        ttl_sec: Optional[float] = None,
        queue_ttl_sec: Optional[float] = None,
        wait_timeout_sec: float = 300.0,
        poll_interval_sec: float = 0.1,
        sync_fn: Optional[Callable[[], Any]] = None,
        sync_interval_sec: float = 5.0,
        stop_event: Optional[threading.Event] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Reserve a slot or wait FIFO until promoted, timed out, or interrupted."""
        t_start = time.monotonic()
        timeout = max(0.0, float(wait_timeout_sec))
        poll = max(0.02, float(poll_interval_sec))
        sync_every = max(0.2, float(sync_interval_sec))
        deadline = t_start + timeout
        last_sync = 0.0
        polls = 0
        was_queued = False

        def _maybe_sync() -> None:
            nonlocal last_sync
            if sync_fn is None:
                return
            mono_now = time.monotonic()
            if last_sync == 0.0 or (mono_now - last_sync) >= sync_every:
                last_sync = mono_now
                try:
                    sync_fn()
                except Exception:
                    pass

        while True:
            _maybe_sync()
            res = self.acquire(
                request_id=request_id,
                owner_id=owner_id,
                ttl_sec=ttl_sec,
                queue_ttl_sec=queue_ttl_sec,
                metadata=metadata,
            )
            polls += 1
            if res.get("granted"):
                out = dict(res)
                out["waited_sec"] = round(max(0.0, time.monotonic() - t_start), 4)
                out["was_queued"] = was_queued
                out["polls"] = polls
                return out

            status_str = str(res.get("status") or "")
            if status_str == "already_completed":
                out = dict(res)
                out["waited_sec"] = round(max(0.0, time.monotonic() - t_start), 4)
                out["was_queued"] = was_queued
                out["polls"] = polls
                return out

            was_queued = True
            if stop_event is not None and stop_event.is_set():
                cancel_res = self.cancel_or_release_wait(
                    request_id=request_id,
                    owner_id=owner_id,
                    outcome="wait_interrupted",
                )
                return {
                    "granted": False,
                    "status": "wait_interrupted",
                    "cancel": cancel_res,
                    "last_cap": res.get("cap"),
                    "waited_sec": round(max(0.0, time.monotonic() - t_start), 4),
                    "was_queued": was_queued,
                    "polls": polls,
                }

            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                cancel_res = self.cancel_or_release_wait(
                    request_id=request_id,
                    owner_id=owner_id,
                    outcome="wait_timeout",
                )
                return {
                    "granted": False,
                    "status": "wait_timeout",
                    "cancel": cancel_res,
                    "last_cap": res.get("cap"),
                    "position": res.get("position"),
                    "waited_sec": round(max(0.0, time.monotonic() - t_start), 4),
                    "was_queued": was_queued,
                    "polls": polls,
                }

            sleep_for = min(poll, remaining)
            if stop_event is not None:
                stop_event.wait(sleep_for)
            else:
                time.sleep(sleep_for)

    def run_command(
        self,
        cmd: List[str],
        *,
        request_id: Optional[str] = None,
        owner_id: Optional[str] = None,
        ttl_sec: Optional[float] = None,
        queue_ttl_sec: Optional[float] = None,
        wait_timeout_sec: float = 300.0,
        poll_interval_sec: float = 0.1,
        heartbeat_interval_sec: Optional[float] = None,
        sync_fn: Optional[Callable[[], Any]] = None,
        sync_interval_sec: float = 5.0,
        pass_env: bool = True,
        env: Optional[Dict[str, str]] = None,
        install_signal_handlers: bool = False,
        stdin: Any = None,
        stdout: Any = None,
        stderr: Any = None,
    ) -> Dict[str, Any]:
        """Wrap a request/command with auto-sampling, FIFO queueing, heartbeat, and guaranteed release."""
        if not cmd:
            raise ValueError("command is required")

        req_id = request_id or f"{self.pool_name}-{int(time.time() * 1000)}-{os.getpid()}-{secrets.token_hex(4)}"
        own_id = owner_id or f"pid-{os.getpid()}-{secrets.token_hex(3)}"
        eff_ttl = self.policy.default_lease_ttl_sec if ttl_sec is None else float(ttl_sec)
        hb_interval = (
            max(0.05, min(eff_ttl / 3.0, 15.0))
            if heartbeat_interval_sec is None
            else max(0.05, float(heartbeat_interval_sec))
        )
        eff_queue_ttl = (
            max(self.policy.default_queue_ttl_sec, float(wait_timeout_sec) + 30.0)
            if queue_ttl_sec is None
            else float(queue_ttl_sec)
        )

        stop_event = threading.Event()
        got_sig: List[int] = []
        proc_holder: List[Optional[subprocess.Popen[bytes]]] = [None]
        prev_handlers: Dict[int, Any] = {}

        def _on_signal(signum: int, _frame: Any) -> None:
            if not got_sig:
                got_sig.append(signum)
            stop_event.set()
            child = proc_holder[0]
            if child is not None and child.poll() is None:
                try:
                    child.send_signal(signum)
                except OSError:
                    pass

        can_handle_sig = install_signal_handlers and threading.current_thread() is threading.main_thread()
        if can_handle_sig:
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    prev_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, _on_signal)
                except (ValueError, OSError):
                    pass

        def _restore_signals() -> None:
            for sig, handler in prev_handlers.items():
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass

        try:
            acq = self.acquire_wait(
                request_id=req_id,
                owner_id=own_id,
                ttl_sec=eff_ttl,
                queue_ttl_sec=eff_queue_ttl,
                wait_timeout_sec=wait_timeout_sec,
                poll_interval_sec=poll_interval_sec,
                sync_fn=sync_fn,
                sync_interval_sec=sync_interval_sec,
                stop_event=stop_event,
                metadata={"pid": os.getpid(), "wrapper": "pool-guard-run"},
            )
            if not acq.get("granted"):
                status_str = str(acq.get("status") or "denied")
                if status_str == "wait_interrupted" and got_sig:
                    exit_code = 128 + got_sig[0]
                elif status_str == "wait_timeout":
                    exit_code = 124
                else:
                    exit_code = 75
                return {
                    "ok": False,
                    "pool": self.pool_name,
                    "request_id": req_id,
                    "owner_id": own_id,
                    "status": status_str,
                    "exit_code": exit_code,
                    "waited_sec": acq.get("waited_sec", 0.0),
                    "was_queued": acq.get("was_queued", False),
                    "polls": acq.get("polls", 0),
                    "last_cap": acq.get("last_cap"),
                    "cancel": acq.get("cancel"),
                    "released": False,
                }

            lease = acq["lease"]
            lease_id = str(lease["lease_id"])
            generation = int(lease["generation"])

            hb_stop = threading.Event()
            hb_stats = {"sent": 0, "failures": 0, "stale_generation": False}

            def _hb_loop() -> None:
                while not hb_stop.wait(hb_interval):
                    hb_res = self.heartbeat(lease_id=lease_id, owner_id=own_id, ttl_sec=eff_ttl)
                    if hb_res.get("ok"):
                        hb_stats["sent"] += 1
                        if hb_res.get("stale_generation"):
                            hb_stats["stale_generation"] = True
                    else:
                        hb_stats["failures"] += 1

            hb_thread = threading.Thread(target=_hb_loop, name=f"pool-hb-{self.pool_name}", daemon=True)
            hb_thread.start()

            child_env = dict(os.environ if env is None else env)
            if pass_env:
                child_env["POOL_GUARD_POOL"] = self.pool_name
                child_env["POOL_GUARD_LEASE_ID"] = lease_id
                child_env["POOL_GUARD_REQUEST_ID"] = req_id
                child_env["POOL_GUARD_GENERATION"] = str(generation)
                child_env["POOL_GUARD_OWNER_ID"] = own_id

            child_rc: Optional[int] = None
            exit_code = 1
            outcome = "unknown"
            rel_res: Dict[str, Any] = {}
            run_start = time.monotonic()
            try:
                try:
                    proc = subprocess.Popen(
                        cmd,
                        env=child_env,
                        stdin=stdin,
                        stdout=stdout,
                        stderr=stderr,
                    )
                    proc_holder[0] = proc
                    if got_sig and proc.poll() is None:
                        try:
                            proc.send_signal(got_sig[0])
                        except OSError:
                            pass
                    child_rc = proc.wait()
                    if child_rc == 0:
                        exit_code = 0
                        outcome = "ok"
                    elif child_rc < 0:
                        exit_code = 128 + abs(child_rc)
                        outcome = f"signal_{abs(child_rc)}"
                    else:
                        exit_code = child_rc
                        outcome = f"exit_{child_rc}"
                except FileNotFoundError:
                    exit_code = 127
                    outcome = "command_not_found"
                except PermissionError:
                    exit_code = 126
                    outcome = "permission_denied"
                except OSError:
                    exit_code = 126
                    outcome = "spawn_error"
            finally:
                hb_stop.set()
                hb_thread.join(timeout=2.0)
                proc_holder[0] = None
                rel_res = self.release(lease_id=lease_id, owner_id=own_id, outcome=outcome)

            return {
                "ok": exit_code == 0,
                "pool": self.pool_name,
                "request_id": req_id,
                "owner_id": own_id,
                "lease_id": lease_id,
                "generation": generation,
                "status": "completed",
                "child_exit_code": child_rc,
                "exit_code": exit_code,
                "outcome": outcome,
                "waited_sec": acq.get("waited_sec", 0.0),
                "was_queued": acq.get("was_queued", False),
                "polls": acq.get("polls", 0),
                "run_sec": round(max(0.0, time.monotonic() - run_start), 4),
                "heartbeats_sent": hb_stats["sent"],
                "heartbeat_failures": hb_stats["failures"],
                "stale_generation_seen": hb_stats["stale_generation"],
                "released": bool(rel_res.get("ok")),
                "release_reason": rel_res.get("reason", ""),
                "promoted_count": len(rel_res.get("promoted") or []),
            }
        finally:
            _restore_signals()

    def handoff(
        self,
        *,
        handoff_id: str,
        old_lease_id: str,
        old_owner_id: str,
        new_request_id: str,
        new_owner_id: str,
        ttl_sec: Optional[float] = None,
        bump_generation: bool = False,
        new_account_alias: str = "",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Atomically transfer an active slot from an old window to a new window."""
        if not all((handoff_id, old_lease_id, old_owner_id, new_request_id, new_owner_id)):
            raise ValueError("handoff requires handoff_id, old_lease_id, old_owner_id, new_request_id, new_owner_id")
        ts = self._now(now)
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"ok": False, "reason": err}
            self._reclaim_expired_locked(state, ts)

            prev_ho = state["recent_handoffs"].get(handoff_id)
            if isinstance(prev_ho, dict):
                state["metrics"]["deduplicated_total"] += 1
                self._save_state_locked(state, ts)
                return {"ok": True, "status": "already_handed_off", "deduplicated": True, **prev_ho}

            old = state["active_leases"].get(old_lease_id)
            if old is None:
                self._save_state_locked(state, ts)
                return {"ok": False, "reason": "old_lease_not_found_or_expired"}
            if old.get("owner_id") != old_owner_id:
                self._save_state_locked(state, ts)
                return {"ok": False, "reason": "old_owner_mismatch"}
            if self._find_active_by_request(state, new_request_id) is not None:
                self._save_state_locked(state, ts)
                return {"ok": False, "reason": "new_request_id_already_active"}

            if bump_generation:
                state["generation"] = int(state["generation"]) + 1
                state["hysteresis"]["latched_tier_cap"] = None
                state["hysteresis"]["lead_stop_active"] = False
                state["hysteresis"]["last_generation"] = state["generation"]
            if new_account_alias:
                state["account_alias"] = redact_alias(new_account_alias)

            old_req_id = str(old.get("request_id") or "")
            eff_ttl = float(old.get("ttl_sec") or self.policy.default_lease_ttl_sec) if ttl_sec is None else float(ttl_sec)
            eff_ttl = max(self.policy.min_lease_ttl_sec, min(self.policy.max_lease_ttl_sec, eff_ttl))

            # Atomic slot swap: active_count invariant preserved inside single flock.
            state["active_leases"].pop(old_lease_id)
            new_lease = self._grant_lease_locked(
                state,
                request_id=new_request_id,
                owner_id=new_owner_id,
                ttl_sec=eff_ttl,
                now=ts,
                metadata={"handed_off_from": old_lease_id, "handoff_id": handoff_id},
            )
            # Undo double count in acquired_total? Keep acquired_total tracking grants; handoffs_total tracks swaps.
            if old_req_id:
                self._record_completed(state, old_req_id, {"status": "handed_off", "handoff_id": handoff_id, "ts": round(ts, 3)})
            state["metrics"]["handoffs_total"] += 1
            result = {
                "handoff_id": handoff_id,
                "old_lease_id": old_lease_id,
                "new_lease": new_lease,
                "generation": int(state["generation"]),
                "active_lease_count": len(state["active_leases"]),
                "ts": round(ts, 3),
            }
            self._record_handoff(state, handoff_id, result)
            self._audit("window_handoff", {"handoff_id": handoff_id, "old_lease_id": old_lease_id, "new_lease_id": new_lease["lease_id"], "generation": state["generation"]}, ts)
            self._save_state_locked(state, ts)
            return {"ok": True, "status": "handed_off", "deduplicated": False, **result}

    def record_429(
        self,
        *,
        request_generation: Optional[int],
        account_alias: str = "",
        error_kind: str = "",
        message_hint: str = "",
        http_status: int = 429,
        retry_after_sec: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self._now(now)
        alias = redact_alias(account_alias) if account_alias else ""
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"accepted": False, "reason": err}
            self._reclaim_expired_locked(state, ts)
            cur_gen = int(state["generation"])
            cur_alias = str(state.get("account_alias") or "")

            if request_generation is not None and int(request_generation) < cur_gen:
                state["metrics"]["stale_429_ignored_total"] += 1
                self._audit("stale_429_ignored", {"req_gen": int(request_generation), "cur_gen": cur_gen}, ts)
                self._save_state_locked(state, ts)
                return {
                    "accepted": False,
                    "reason": "stale_generation_429",
                    "request_generation": int(request_generation),
                    "current_generation": cur_gen,
                }
            if alias and cur_alias and alias != cur_alias:
                state["metrics"]["stale_429_ignored_total"] += 1
                self._audit("stale_429_ignored_alias", {"req_alias": alias, "cur_alias": cur_alias}, ts)
                self._save_state_locked(state, ts)
                return {
                    "accepted": False,
                    "reason": "stale_account_alias_429",
                    "request_alias": alias,
                    "current_alias": cur_alias,
                }

            bo = state["backoff"]
            same_gen = int(bo.get("generation") or 0) == cur_gen
            streak = (int(bo.get("streak") or 0) + 1) if same_gen else 1
            classified = classify_429(
                error_kind=error_kind,
                message_hint=message_hint,
                http_status=http_status,
                retry_after_sec=retry_after_sec,
                streak=streak,
                max_retry_after_sec=self.policy.max_retry_after_sec,
            )
            until_ts = max(float(bo.get("until_ts") or 0.0) if same_gen else 0.0, ts + classified["backoff_sec"])
            bo["generation"] = cur_gen
            bo["until_ts"] = round(until_ts, 3)
            bo["error_class"] = classified["error_class"]
            bo["streak"] = streak
            bo["reason"] = redact_text(error_kind or message_hint or classified["error_class"], 80)
            bo["switch_recommended"] = bool(classified["switch_recommended"])
            state["metrics"]["accepted_429_total"] += 1
            self._audit("429_backoff_applied", {"class": classified["error_class"], "streak": streak, "backoff_sec": classified["backoff_sec"], "generation": cur_gen}, ts)
            cap = self._evaluate_cap_locked(state, ts, mutate_hysteresis=True)
            self._save_state_locked(state, ts)
            return {
                "accepted": True,
                "generation": cur_gen,
                "until_ts": bo["until_ts"],
                "classification": classified,
                "cap": cap,
            }

    def begin_switch(
        self,
        *,
        owner_id: str,
        reason: str = "proactive",
        target_alias: str = "",
        switch_lock_ttl_sec: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        if not owner_id:
            raise ValueError("owner_id is required")
        ts = self._now(now)
        mech = AUTHORIZED_SWITCH_MECHANISMS[self.pool_name]
        lock_fd = self._try_acquire_switch_flock()
        if lock_fd is None:
            return {"ok": False, "reason": "switch_lock_busy", "pool": self.pool_name, "switch_mechanism": mech}
        try:
            with self._state_lock():
                state, err = self._load_state_locked(ts)
                if err:
                    return {"ok": False, "reason": err, "pool": self.pool_name}
                self._reclaim_expired_locked(state, ts)
                sw = state["switch"]
                if sw.get("in_progress") and sw.get("owner_id") != owner_id:
                    return {
                        "ok": False,
                        "reason": "switch_already_in_progress",
                        "held_by": sw.get("owner_id"),
                        "pool": self.pool_name,
                        "switch_mechanism": mech,
                    }
                ttl = self.policy.switch_lock_ttl_sec if switch_lock_ttl_sec is None else float(switch_lock_ttl_sec)
                sw["in_progress"] = True
                sw["owner_id"] = owner_id
                sw["started_ts"] = round(ts, 3)
                sw["lock_ttl_sec"] = max(5.0, ttl)
                sw["reason"] = redact_text(reason, 80)
                sw["target_alias"] = redact_alias(target_alias) if target_alias else ""
                sw["drain_started_ts"] = round(ts, 3) if state["active_leases"] else None
                self._audit("switch_begun", {"owner_id": owner_id, "reason": sw["reason"], "active_leases": len(state["active_leases"])}, ts)
                self._save_state_locked(state, ts)
                return {
                    "ok": True,
                    "pool": self.pool_name,
                    "generation": int(state["generation"]),
                    "drain_required": len(state["active_leases"]) > 0,
                    "active_lease_count": len(state["active_leases"]),
                    "switch_mechanism": mech,
                    "execute_performed": False,
                }
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)

    def complete_switch(
        self,
        *,
        owner_id: str,
        new_account_alias: str = "",
        new_remaining_pct: Optional[float] = None,
        sampled_epoch: Optional[float] = None,
        success: bool = True,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self._now(now)
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"ok": False, "reason": err}
            sw = state["switch"]
            if not sw.get("in_progress"):
                return {"ok": False, "reason": "no_switch_in_progress"}
            if sw.get("owner_id") != owner_id:
                return {"ok": False, "reason": "switch_owner_mismatch"}

            if _is_finite_num(sw.get("started_ts")):
                self._append_sample(state, "switch_latency_s", max(0.0, ts - float(sw["started_ts"])))

            sw["in_progress"] = False
            sw["owner_id"] = ""
            sw["started_ts"] = None
            sw["drain_started_ts"] = None
            sw["reason"] = ""
            sw["target_alias"] = ""

            if success:
                state["generation"] = int(state["generation"]) + 1
                state["metrics"]["switches_total"] += 1
                if new_account_alias:
                    state["account_alias"] = redact_alias(new_account_alias)
                    state["quota"]["prev_account_alias"] = state["account_alias"]
                # Clear old-generation backoff & hysteresis latch
                state["backoff"] = {
                    "generation": 0,
                    "until_ts": 0.0,
                    "error_class": "",
                    "streak": 0,
                    "reason": "",
                    "switch_recommended": False,
                }
                state["hysteresis"] = {
                    "latched_tier_cap": None,
                    "lead_stop_active": False,
                    "last_generation": state["generation"],
                }
                rem = _clamp_pct(new_remaining_pct)
                if rem is not None:
                    state["quota"]["remaining_pct"] = rem
                    state["quota"]["sampled_epoch"] = float(sampled_epoch) if _is_finite_num(sampled_epoch) else ts
                    state["quota"]["value_since_epoch"] = state["quota"]["sampled_epoch"]
                    state["quota"]["valid"] = True
                    state["quota"]["external_paused"] = False
                    state["quota"]["external_pause_reason"] = ""
                self._audit("switch_completed", {"new_generation": state["generation"], "account_alias": state["account_alias"]}, ts)
            else:
                self._audit("switch_aborted", {"generation": state["generation"]}, ts)

            cap = self._evaluate_cap_locked(state, ts, mutate_hysteresis=True)
            promoted = self._promote_queue_locked(state, ts, cap)
            cap["active_lease_count"] = len(state["active_leases"])
            cap["queue_depth"] = len(state["wait_queue"])
            self._save_state_locked(state, ts)
            return {"ok": True, "success": bool(success), "cap": cap, "promoted": promoted}

    def reclaim(self, *, now: Optional[float] = None) -> Dict[str, Any]:
        ts = self._now(now)
        with self._state_lock():
            state, err = self._load_state_locked(ts)
            if err:
                return {"ok": False, "reason": err}
            reclaim = self._reclaim_expired_locked(state, ts)
            cap = self._evaluate_cap_locked(state, ts, mutate_hysteresis=True)
            promoted = self._promote_queue_locked(state, ts, cap)
            cap["active_lease_count"] = len(state["active_leases"])
            cap["queue_depth"] = len(state["wait_queue"])
            self._save_state_locked(state, ts)
            return {"ok": True, "reclaimed": reclaim, "promoted": promoted, "cap": cap}


def read_live_neon_quota(snapshot_path: Optional[Path] = None) -> Dict[str, Any]:
    """Read redacted live Neon quota from active-quota-snapshot.json (no secrets/emails)."""
    p = Path(snapshot_path) if snapshot_path is not None else DEFAULT_NEON_SNAPSHOT
    if not p.is_file():
        return {"ok": False, "reason": "snapshot_missing", "source_path": str(p)}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {"ok": False, "reason": "snapshot_unreadable", "source_path": str(p)}
    if not isinstance(raw, dict):
        return {"ok": False, "reason": "snapshot_invalid", "source_path": str(p)}
    frac = raw.get("effective_frac")
    if not _is_finite_num(frac):
        frac = raw.get("gemini_5h_frac")
    rem_pct = round(float(frac) * 100.0, 4) if (_is_finite_num(frac) and 0.0 <= float(frac) <= 1.0) else None
    sampled = float(raw["sampled_epoch"]) if _is_finite_num(raw.get("sampled_epoch")) else None
    return {
        "ok": rem_pct is not None and sampled is not None,
        "pool": "neon",
        "account_alias": redact_alias(raw.get("active_acct") or ""),
        "remaining_pct": rem_pct,
        "sampled_epoch": sampled,
        "source": redact_text(raw.get("source") or "active-quota-snapshot", 40),
        "external_paused": False,
        "external_pause_reason": "",
        "source_path": str(p),
    }


def read_orca_auth_provenance(provenance_path: Optional[Path] = None) -> Dict[str, Any]:
    """Read Orca shared runtime auth provenance (owner/accountId only; no secrets)."""
    p = Path(provenance_path) if provenance_path is not None else DEFAULT_ORCA_AUTH_PROVENANCE
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    owner = str(raw.get("owner") or "").strip()
    account_id = str(raw.get("accountId") or "").strip()
    if not account_id:
        return {}
    return {"owner": owner, "account_id": account_id}


def read_orca_autoswitch_hint(state_path: Optional[Path] = None) -> Dict[str, Any]:
    """Last Orca codex account switch made by codex-orca-autoswitch (redacted, optional)."""
    p = Path(state_path) if state_path is not None else DEFAULT_ORCA_AUTOSWITCH_STATE
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    to = raw.get("last_switch_to") if isinstance(raw.get("last_switch_to"), dict) else {}
    short = str(to.get("short") or "").strip()
    to_id = str(to.get("id") or "").strip()
    last_active_id = str(raw.get("last_active_id") or "").strip()
    ts = raw.get("last_switch_ts")
    if not short or not _is_finite_num(ts):
        return {}
    if last_active_id and to_id and last_active_id != to_id:
        return {}
    return {
        "short": short,
        "ts": float(ts),
        "active_id": last_active_id or to_id,
    }


def read_live_astra_quota(state_path: Optional[Path] = None, *, now: Optional[float] = None) -> Dict[str, Any]:
    """Read redacted live Astra quota from codex-usage-monitor state.json (no sessions/emails)."""
    p = Path(state_path) if state_path is not None else DEFAULT_ASTRA_STATE
    if not p.is_file():
        return {"ok": False, "reason": "monitor_state_missing", "source_path": str(p)}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {"ok": False, "reason": "monitor_state_unreadable", "source_path": str(p)}
    if not isinstance(raw, dict):
        return {"ok": False, "reason": "monitor_state_invalid", "source_path": str(p)}
    rem = _clamp_pct(raw.get("account_5h_remaining_pct"))
    sampled = float(raw["account_5h_snapshot_ts"]) if _is_finite_num(raw.get("account_5h_snapshot_ts")) else None
    is_stale = bool(raw.get("account_5h_is_stale"))
    status_str = str(raw.get("account_status") or "")
    raw_pause_reason = str(raw.get("account_quota_pause_reason") or "")
    # A staleness-only pause (monitor's own 600s snapshot age limit) is NOT a
    # real quota pause: the guard evaluates freshness itself and turns a stale
    # snapshot into the probe cap. Treating it as external_paused zeroed the
    # pool after 10 idle minutes, and the snapshot can only refresh after a
    # turn runs -> deadlock.
    stale_pause = raw_pause_reason == "quota_stale" or (
        status_str == "stale" and raw_pause_reason in ("", "quota_stale")
    )
    hard_paused = (
        (bool(raw.get("account_quota_paused")) and not stale_pause)
        or (status_str not in ("ok", "") and not stale_pause)
    )
    resets_at = int(raw["account_5h_resets_at"]) if _is_finite_num(raw.get("account_5h_resets_at")) else None
    now_ts = float(now) if now is not None else time.time()
    stale_exhausted = (
        is_stale
        and rem is not None
        and rem <= 5.0
        and (resets_at is None or now_ts < float(resets_at))
    )
    paused = hard_paused or stale_exhausted
    # After an Orca account switch the monitor's newest snapshot can still
    # describe the previous account (e.g. a long-running session that keeps
    # emitting rollout logs) until a turn on the new account lands its own
    # rate_limits snapshot. Compare both sides in the same redacted alias space
    # and cross-check Orca auth provenance when present, but only treat a
    # mismatched snapshot as unknown when it is unusable for gating:
    #   - no snapshot / snapshot predates the switch, or
    #   - the snapshot would block (paused, missing or <=5% remaining).
    # A fresh, healthy snapshot is always trusted: resumed sessions keep the
    # creator_account_id written when they were created, so the monitor's
    # account label can lag behind the account that actually produced the
    # snapshot; discarding it deadlocked every codex turn on the probe cap.
    hint = read_orca_autoswitch_hint()
    raw_monitor_short = str(raw.get("account_short") or "").strip()
    provenance = read_orca_auth_provenance()
    hint_matches_active = True
    if hint and provenance:
        hint_active_id = str(hint.get("active_id") or "").strip()
        if hint_active_id and provenance.get("account_id") != hint_active_id:
            hint_matches_active = False
    account_mismatch = bool(
        hint
        and hint_matches_active
        and raw_monitor_short
        and redact_alias(raw_monitor_short) != redact_alias(hint["short"])
    )
    # A mismatched label only relaxes gating for a bounded window right after a
    # switch (so one probe turn can land a fresh snapshot under the new
    # account). After the grace period a low/paused mismatched snapshot is
    # treated as a real pause again -- we must not hand out probe slots to a
    # genuinely exhausted account forever.
    switch_age = (now_ts - float(hint["ts"])) if hint and _is_finite_num(hint.get("ts")) else None
    in_switch_grace = switch_age is not None and 0.0 <= switch_age <= SWITCH_PENDING_GRACE_SEC
    if account_mismatch and (
        sampled is None
        or sampled < hint["ts"]
        or (
            in_switch_grace
            and (paused or rem is None or rem <= 5.0)
        )
    ):
        return {
            "ok": False,
            "pool": "astra",
            # Keep the alias stable with the snapshot's own account so the
            # guard does not bump generation on every pending<->trusted toggle.
            "account_alias": redact_alias(raw_monitor_short or hint["short"]),
            "remaining_pct": None,
            "sampled_epoch": None,
            "resets_at": None,
            "source": "orca_account_switch_pending",
            "is_stale": True,
            "external_paused": False,
            "external_pause_reason": "",
            "observed_active_astra_windows": int(raw.get("current_active_astra_count") or 0),
            "source_path": str(p),
        }
    pause_reason = raw_pause_reason
    if not pause_reason and stale_exhausted:
        pause_reason = "monitor_stale_exhausted"
    elif not pause_reason and is_stale:
        pause_reason = "monitor_marked_stale"
    elif not pause_reason and status_str not in ("ok", ""):
        pause_reason = f"monitor_status_{redact_text(status_str, 24)}"
    return {
        "ok": rem is not None and sampled is not None,
        "pool": "astra",
        "account_alias": redact_alias(raw.get("account_short") or ""),
        "remaining_pct": rem,
        "sampled_epoch": sampled,
        "resets_at": resets_at,
        "source": "codex-usage-monitor",
        "is_stale": is_stale,
        "external_paused": paused,
        "external_pause_reason": redact_text(pause_reason, 64),
        "observed_active_astra_windows": int(raw.get("current_active_astra_count") or 0),
        "source_path": str(p),
    }


class DualPoolGuard:
    """Facade holding two completely independent PoolGuard instances (`astra`, `neon`)."""

    def __init__(
        self,
        state_root: Optional[Path] = None,
        policies: Optional[Dict[str, PoolPolicy]] = None,
        clock: Optional[Callable[[], float]] = None,
        create: bool = True,
    ) -> None:
        pol = policies or {}
        self.state_root = Path(state_root) if state_root is not None else DEFAULT_STATE_ROOT
        self.astra = PoolGuard("astra", state_root=self.state_root, policy=pol.get("astra"), clock=clock, create=create)
        self.neon = PoolGuard("neon", state_root=self.state_root, policy=pol.get("neon"), clock=clock, create=create)

    def pool(self, name: str) -> PoolGuard:
        if name == "astra":
            return self.astra
        if name == "neon":
            return self.neon
        raise ValueError(f"unsupported pool: {name!r}")

    def sync_pool_live_readonly(self, pool_name: str) -> Dict[str, Any]:
        """Pull redacted live snapshot for a single pool (preserves strict pool isolation)."""
        if pool_name == "neon":
            neon_q = read_live_neon_quota()
            return self.neon.update_quota(
                remaining_pct=neon_q.get("remaining_pct"),
                sampled_epoch=neon_q.get("sampled_epoch"),
                account_alias=str(neon_q.get("account_alias") or ""),
                source=str(neon_q.get("source") or "snapshot"),
                external_paused=bool(neon_q.get("external_paused")),
                external_pause_reason=str(neon_q.get("external_pause_reason") or neon_q.get("reason") or ""),
            )
        if pool_name == "astra":
            astra_q = read_live_astra_quota()
            res = self.astra.update_quota(
                remaining_pct=astra_q.get("remaining_pct"),
                sampled_epoch=astra_q.get("sampled_epoch"),
                account_alias=str(astra_q.get("account_alias") or ""),
                resets_at=astra_q.get("resets_at"),
                source=str(astra_q.get("source") or "monitor"),
                external_paused=bool(astra_q.get("external_paused")),
                external_pause_reason=str(astra_q.get("external_pause_reason") or astra_q.get("reason") or ""),
            )
            res["observed_active_astra_windows"] = astra_q.get("observed_active_astra_windows", 0)
            return res
        raise ValueError(f"unsupported pool: {pool_name!r}")

    def sync_live_readonly(self) -> Dict[str, Any]:
        """Pull redacted live snapshots into isolated guard state (no switching, no creds)."""
        return {
            "neon": self.sync_pool_live_readonly("neon"),
            "astra": self.sync_pool_live_readonly("astra"),
        }

    def status_all(self, *, readonly: bool = True) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "state_root": str(self.state_root),
            "pools": {
                "astra": self.astra.status(readonly=readonly),
                "neon": self.neon.status(readonly=readonly),
            },
        }

    def live_status_readonly(self, *, now: Optional[float] = None) -> Dict[str, Any]:
        """Read-only status evaluated with the LIVE quota snapshots overlaid in memory.

        ``status_all`` reports the quota from the last proxy sync (which may be
        minutes old when the pool is idle). This variant re-reads the monitor /
        follow-daemon snapshots and evaluates the cap without writing anything.
        """
        pools: Dict[str, Any] = {}
        for name, guard, reader in (
            ("astra", self.astra, read_live_astra_quota),
            ("neon", self.neon, read_live_neon_quota),
        ):
            try:
                live = reader()
            except Exception:  # noqa: BLE001 - triage must stay resilient
                live = {}
            ts = guard._now(now)
            with guard._state_lock():
                state, err = guard._load_state_locked(ts)
                if isinstance(live, dict) and live:
                    q = state["quota"]
                    q["remaining_pct"] = live.get("remaining_pct")
                    q["sampled_epoch"] = live.get("sampled_epoch")
                    q["resets_at"] = live.get("resets_at")
                    if live.get("account_alias"):
                        q["account_alias"] = live.get("account_alias")
                    q["external_paused"] = bool(live.get("external_paused"))
                    q["external_pause_reason"] = live.get("external_pause_reason") or ""
                    q["valid"] = bool(
                        live.get("remaining_pct") is not None
                        and live.get("sampled_epoch") is not None
                    )
                cap = guard._evaluate_cap_locked(state, ts, corrupted_reason=err, mutate_hysteresis=False)
                cap["active_lease_count"] = len(state["active_leases"])
                cap["queue_depth"] = len(state["wait_queue"])
            pools[name] = cap
        return {"pools": pools}
