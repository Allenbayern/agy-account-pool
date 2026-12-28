# -*- coding: utf-8 -*-
"""Active account low-quota fast refresh via local antigravity-tools headless API.

Only refreshes the SINGLE currently active account when:
    active_floor < effective_frac <= threshold (default 0.25)
with throttling (default 150s), exponential failure backoff, timeout protection,
and a background daemon thread so the main 3s log watcher loop is never blocked.
"""

import copy
import email.utils
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request

from .config import (
    DEFAULT_LOW_QUOTA_REFRESH,
    account_alias,
    atomic_write_json,
    extract_switch_epoch,
    get_paths,
    load_state,
    log,
    read_json,
    redact_text,
    write_active_quota_snapshot,
)
from .model_entitlement import (
    is_account_entitlement_eligible,
    is_dual_model_gate_enabled,
)
from .quota import (
    extract_raw_5h_reset_snapshot,
    is_raw_5h_bucket_recovered,
    list_accounts,
    normalize_group,
    quota_score,
    tools_active_account,
    usable,
)
from .switcher import cli_identity

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_RETRY_AFTER_RE = re.compile(r"retry_after=(\d+)")
_POST_5H_FLOOR = 0.05


def _parse_retry_after_seconds(headers, now=None):
    """Parse HTTP Retry-After header (delta-seconds or HTTP-date) into positive int seconds."""
    if not headers:
        return None
    raw = headers.get("Retry-After") if hasattr(headers, "get") else None
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        secs = int(float(text))
        return secs if secs > 0 else None
    except (TypeError, ValueError):
        pass
    try:
        dt = email.utils.parsedate_to_datetime(text)
        now_ts = float(time.time() if now is None else now)
        secs = int(dt.timestamp() - now_ts)
        return secs if secs > 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


def _extract_retry_after_from_info(info):
    m = _RETRY_AFTER_RE.search(str(info or ""))
    if not m:
        return None
    try:
        val = int(m.group(1))
        return val if val > 0 else None
    except (TypeError, ValueError):
        return None


def _is_http_status(info, *codes):
    text = str(info or "")
    for code in codes:
        if text == ("http_%d" % int(code)) or text.startswith("http_%d;" % int(code)):
            return True
    return False


def evaluate_post_5h_reset_candidate(
    acct,
    active_score,
    now,
    *,
    group="gemini",
    active_email=None,
    initial_delay_s=90,
    window_s=900,
    weekly_advantage_s=21600,
    weekly_imminent_s=14400,
    ent_state=None,
    gate_enabled=False,
):
    """Pure predicate deciding if a non-active account is due for post-5h-reset raw refresh."""
    now_ts = float(now)
    if normalize_group(group) != "gemini":
        return False, "non_gemini_group", None
    if not isinstance(acct, dict) or not usable(acct):
        return False, "unusable", None
    aid = _safe_account_id(acct.get("id"))
    if not aid:
        return False, "invalid_account_id", None
    em = (acct.get("email") or "").strip().lower()
    if not em:
        return False, "no_email", None
    if active_email and em == str(active_email).strip().lower():
        return False, "is_active", None
    if gate_enabled and ent_state is not None:
        if not is_account_entitlement_eligible(ent_state, acct, now=now_ts)[0]:
            return False, "entitlement_ineligible", None

    raw = extract_raw_5h_reset_snapshot(acct, group=group)
    if not raw.get("has_5h"):
        return False, "no_5h_bucket", None
    h5_frac = raw.get("h5_frac")
    h5_obs = float(raw.get("h5_observed_ts") or 0.0)
    h5_rts = raw.get("h5_reset_ts")
    if h5_frac is None or h5_frac > _POST_5H_FLOOR + 1e-12:
        return False, "h5_not_depleted", None
    if h5_rts is None or h5_obs <= 0.0 or h5_obs >= float(h5_rts):
        return False, "h5_obs_not_before_reset", None

    if not raw.get("has_weekly"):
        return False, "no_weekly_bucket", None
    wk_frac = raw.get("weekly_frac")
    wk_rts = raw.get("weekly_reset_ts")
    if wk_frac is None or wk_frac <= _POST_5H_FLOOR + 1e-12:
        return False, "weekly_not_healthy", None
    if wk_rts is None or float(wk_rts) <= now_ts:
        return False, "weekly_reset_not_future", None

    elapsed = now_ts - float(h5_rts)
    if elapsed < float(initial_delay_s):
        return False, "before_initial_delay", None
    if elapsed > float(window_s):
        return False, "window_expired", None

    wk_left = float(wk_rts) - now_ts
    imminent = wk_left < float(weekly_imminent_s)
    advantage = False
    if isinstance(active_score, dict) and active_score.get("known"):
        active_ok = bool(
            (not active_score.get("stale"))
            and (not active_score.get("projected_reset"))
            and active_score.get("has_weekly_bucket")
            and active_score.get("weekly_frac") is not None
            and int(active_score.get("weekly_reset_left_s") or 0) > 0
        )
        if active_ok:
            active_wk_left = float(active_score.get("weekly_reset_left_s") or 0)
            advantage = (wk_left + float(weekly_advantage_s)) <= active_wk_left
    if not (imminent or advantage):
        return False, "weekly_not_prioritized", None

    return True, "due", {
        "account_id": aid,
        "email": em,
        "reset_ts": int(h5_rts),
        "weekly_reset_ts": int(wk_rts),
        "weekly_left_s": int(wk_left),
        "elapsed_s": elapsed,
    }


def is_raw_weekly_reset_refreshed(acct, old_reset_ts, group="gemini", now=None):
    """True only when a post-reset measured weekly bucket shows a future new weekly reset_time."""
    if not isinstance(acct, dict) or old_reset_ts is None:
        return False
    try:
        old_rts = float(old_reset_ts)
    except (TypeError, ValueError):
        return False
    if not math.isfinite(old_rts) or old_rts <= 0.0:
        return False
    now_ts = float(time.time() if now is None else now)
    raw = extract_raw_5h_reset_snapshot(acct, group=group)
    if not raw.get("has_weekly"):
        return False
    wk_obs = float(raw.get("weekly_observed_ts") or 0.0)
    wk_rts = raw.get("weekly_reset_ts")
    if wk_rts is None or not math.isfinite(wk_obs) or wk_obs <= old_rts:
        return False
    return float(wk_rts) > now_ts


def evaluate_active_weekly_reset_refresh(
    acct,
    now,
    *,
    group="gemini",
    initial_delay_s=90,
    window_s=900,
):
    """Pure predicate deciding if the currently active account just passed its weekly reset and needs refresh."""
    now_ts = float(now)
    if normalize_group(group) != "gemini":
        return False, "non_gemini_group", None
    if not isinstance(acct, dict) or not usable(acct):
        return False, "unusable", None
    aid = _safe_account_id(acct.get("id"))
    if not aid:
        return False, "invalid_account_id", None
    em = (acct.get("email") or "").strip().lower()
    if not em:
        return False, "no_email", None
    raw = extract_raw_5h_reset_snapshot(acct, group=group)
    if not raw.get("has_weekly"):
        return False, "no_weekly_bucket", None
    wk_obs = float(raw.get("weekly_observed_ts") or 0.0)
    wk_rts = raw.get("weekly_reset_ts")
    if wk_rts is None or not math.isfinite(wk_obs) or wk_obs <= 0.0 or wk_obs >= float(wk_rts):
        return False, "weekly_obs_not_before_reset", None
    elapsed = now_ts - float(wk_rts)
    if elapsed < float(initial_delay_s):
        return False, "before_initial_delay", None
    if elapsed > float(window_s):
        return False, "window_expired", None
    return True, "due", {
        "account_id": aid,
        "email": em,
        "reset_ts": int(wk_rts),
        "weekly_reset_ts": int(wk_rts),
        "weekly_left_s": 0,
        "elapsed_s": elapsed,
        "kind": "weekly_reset",
    }


def _finite_nonneg_float(val):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    if not math.isfinite(f) or f < 0.0:
        return None
    return f


def _strict_nonneg_int(val):
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    if val < 0:
        return None
    return int(val)


def _safe_account_id(account_id):
    aid = str(account_id or "").strip()
    if not aid or ".." in aid or not _SAFE_ID_RE.fullmatch(aid):
        return None
    return aid


def _read_local_auth_header(gui_config_path=None):
    path = gui_config_path or os.path.join(get_paths()["TOOLS_DIR"], "gui_config.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    proxy = data.get("proxy") if isinstance(data, dict) else None
    field = "api_" + "key"
    val = proxy.get(field) if isinstance(proxy, dict) else None
    if isinstance(val, str) and val.strip():
        return "Bearer " + val.strip()
    return None


def should_refresh_active_low_quota(
    score,
    active_floor,
    *,
    threshold=0.25,
    interval_seconds=150,
    last_attempt_ts=0.0,
    cooldown_seconds=None,
    now=None,
):
    """Pure predicate deciding whether active account low-quota refresh is due."""
    now_ts = float(time.time() if now is None else now)
    if not isinstance(score, dict) or not score.get("known"):
        return False, "unknown_score"
    eff = score.get("effective_frac")
    if eff is None:
        return False, "no_effective_frac"
    try:
        eff_val = float(eff)
        floor_val = float(active_floor or 0.0)
        thresh_val = float(threshold)
    except (TypeError, ValueError):
        return False, "invalid_threshold"
    if eff_val <= floor_val + 1e-12:
        return False, "at_or_below_floor"
    if eff_val > thresh_val + 1e-12:
        return False, "above_low_threshold"

    min_interval = max(30.0, float(interval_seconds))
    observed = float(score.get("newest_observed_ts") or 0.0)
    if observed > 0.0 and (now_ts - observed) < min_interval:
        return False, "snapshot_fresh"

    eff_cd = float(cooldown_seconds if cooldown_seconds is not None else min_interval)
    if float(last_attempt_ts or 0.0) > 0.0 and (now_ts - float(last_attempt_ts)) < eff_cd:
        return False, "throttled"
    return True, "due"


def refresh_single_account_quota(
    account_id,
    *,
    api_base=None,
    timeout_seconds=20.0,
    gui_config_path=None,
    urlopen_fn=None,
):
    """Trigger a single-account quota refresh via local headless API (metadata only)."""
    safe_id = _safe_account_id(account_id)
    if not safe_id:
        return False, "invalid_account_id"
    auth_hdr = _read_local_auth_header(gui_config_path=gui_config_path)
    if not auth_hdr:
        return False, "missing_local_auth"
    base = (api_base or DEFAULT_LOW_QUOTA_REFRESH["api_base"]).strip().rstrip("/")
    url = "%s/api/accounts/%s/quota" % (base, safe_id)
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Authorization": auth_hdr},
    )
    opener = urlopen_fn or urllib.request.urlopen
    try:
        with opener(req, timeout=float(timeout_seconds)) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            resp.read(4096)
            headers = getattr(resp, "headers", None)
        if 200 <= status < 300:
            return True, "http_%d" % status
        if status == 429:
            ra = _parse_retry_after_seconds(headers)
            if ra:
                return False, "http_429;retry_after=%d" % ra
        return False, "http_%d" % status
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        if code == 429:
            ra = _parse_retry_after_seconds(getattr(exc, "headers", None))
            if ra:
                return False, "http_429;retry_after=%d" % ra
        return False, "http_%d" % code
    except TimeoutError:
        return False, "timeout"
    except Exception as exc:
        name = type(exc).__name__
        if "timeout" in name.lower() or "timeout" in str(exc).lower():
            return False, "timeout"
        return False, redact_text(name)[:48] or "network_error"


class ActiveLowQuotaRefresher:
    """Non-blocking, throttled single-account refresher shared by active low-quota & post-5h-reset."""

    def __init__(self, cfg=None, refresh_fn=None, state_path=None, clock=None):
        raw = dict(DEFAULT_LOW_QUOTA_REFRESH)
        if isinstance(cfg, dict):
            raw.update(cfg)
        self.enabled = bool(raw.get("enabled", True))
        self.threshold = max(0.0, min(1.0, float(raw.get("threshold", 0.25))))
        self.interval_seconds = max(30, int(raw.get("interval_seconds", 150)))
        self.backoff_max_seconds = max(self.interval_seconds, int(raw.get("backoff_max_seconds", 900)))
        self.timeout_seconds = max(1.0, float(raw.get("timeout_seconds", 20.0)))
        self.api_base = str(raw.get("api_base") or DEFAULT_LOW_QUOTA_REFRESH["api_base"]).strip().rstrip("/")
        self.post_5h_enabled = bool(raw.get("post_5h_reset_refresh_enabled", True))
        self.post_5h_initial_delay_s = max(0, int(raw.get("post_5h_reset_initial_delay_seconds", 90)))
        self.post_5h_retry_interval_s = max(120, int(raw.get("post_5h_reset_retry_interval_seconds", 120)))
        self.post_5h_max_attempts = max(1, min(3, int(raw.get("post_5h_reset_max_attempts", 3))))
        self.post_5h_window_s = max(self.post_5h_initial_delay_s, int(raw.get("post_5h_reset_window_seconds", 900)))
        self.global_min_interval_s = max(60, int(raw.get("post_5h_reset_global_min_interval_seconds", 60)))
        self.backoff_429_s = max(300, int(raw.get("post_5h_reset_429_backoff_seconds", 300)))
        self.post_5h_weekly_advantage_s = max(0, int(raw.get("post_5h_reset_weekly_advantage_seconds", 21600)))
        self.post_5h_weekly_imminent_s = max(0, int(raw.get("post_5h_reset_weekly_imminent_seconds", 14400)))
        self._state_path = state_path
        self._refresh_fn = refresh_fn or refresh_single_account_quota
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._inflight = False
        self._last_attempt = {}
        self._failures = {}
        self._last_thread = None
        self._last_global_attempt = 0.0
        self._global_backoff_until = 0.0
        self._cycles = {}
        self._weekly_cycles = {}
        self._state_corrupt = False
        self._state_corrupt_reason = ""
        self._last_corrupt_log_ts = 0.0
        self._last_missing_auth_log_ts = 0.0
        self._load_refresh_state_locked()

    def _now(self):
        return float(self._clock())

    def _effective_state_path(self):
        return self._state_path or get_paths()["REFRESH_STATE_PATH"]

    def _enter_protection_mode_locked(self, reason, now_ts=None):
        self._state_corrupt = True
        self._state_corrupt_reason = str(reason or "corrupt_state")
        ts = self._now() if now_ts is None else float(now_ts)
        if self._last_corrupt_log_ts <= 0.0 or (ts - self._last_corrupt_log_ts) >= 300.0:
            self._last_corrupt_log_ts = ts
            log(
                "WARN REFRESH_STATE_PROTECTED reason=%s path=%s action=pause_background_refresh"
                % (self._state_corrupt_reason, self._effective_state_path())
            )

    def _is_protected_locked(self, now_ts):
        if not self._state_corrupt:
            return False
        if self._last_corrupt_log_ts <= 0.0 or (now_ts - self._last_corrupt_log_ts) >= 300.0:
            self._last_corrupt_log_ts = now_ts
            log(
                "WARN REFRESH_STATE_PROTECTED reason=%s path=%s action=pause_background_refresh"
                % (self._state_corrupt_reason, self._effective_state_path())
            )
        return True

    def _parse_cycles_map(self, raw_cycles, label):
        if raw_cycles is None:
            return {}, True
        if not isinstance(raw_cycles, dict):
            return None, False
        cycles = {}
        for aid, cyc in raw_cycles.items():
            if not isinstance(cyc, dict) or not _safe_account_id(aid):
                return None, False
            reset_ts = _strict_nonneg_int(cyc.get("reset_ts", 0))
            attempts = _strict_nonneg_int(cyc.get("attempts", 0))
            last_attempt = _finite_nonneg_float(cyc.get("last_attempt", 0.0))
            next_attempt = _finite_nonneg_float(cyc.get("next_attempt", 0.0))
            done = cyc.get("done", False)
            if (
                reset_ts is None
                or attempts is None
                or last_attempt is None
                or next_attempt is None
                or not isinstance(done, bool)
            ):
                return None, False
            cycles[str(aid)] = {
                "reset_ts": reset_ts,
                "attempts": attempts,
                "last_attempt": last_attempt,
                "next_attempt": next_attempt,
                "done": done,
                "done_reason": str(cyc.get("done_reason") or ""),
                "last_status": str(cyc.get("last_status") or ""),
            }
        return cycles, True

    def _load_refresh_state_locked(self):
        path = self._effective_state_path()
        self._last_global_attempt = 0.0
        self._global_backoff_until = 0.0
        self._cycles = {}
        self._weekly_cycles = {}
        self._state_corrupt = False
        self._state_corrupt_reason = ""

        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw_text = fh.read()
        except FileNotFoundError:
            return
        except OSError as exc:
            self._enter_protection_mode_locked("state_unreadable:%s" % redact_text(type(exc).__name__))
            return

        try:
            data = json.loads(raw_text)
        except ValueError:
            self._enter_protection_mode_locked("state_invalid_json")
            return

        if not isinstance(data, dict):
            self._enter_protection_mode_locked("state_not_object")
            return

        last_global = _finite_nonneg_float(data.get("last_global_attempt", 0.0))
        backoff_until = _finite_nonneg_float(data.get("global_backoff_until", 0.0))
        if last_global is None or backoff_until is None:
            self._enter_protection_mode_locked("state_invalid_timestamps")
            return

        cycles, ok_c = self._parse_cycles_map(data.get("cycles"), "cycles")
        if not ok_c:
            self._enter_protection_mode_locked("state_invalid_cycles")
            return
        weekly_cycles, ok_w = self._parse_cycles_map(data.get("weekly_cycles"), "weekly_cycles")
        if not ok_w:
            self._enter_protection_mode_locked("state_invalid_weekly_cycles")
            return

        self._last_global_attempt = last_global
        self._global_backoff_until = backoff_until
        self._cycles = cycles
        self._weekly_cycles = weekly_cycles

    def _persist_refresh_state_locked(self):
        if self._state_corrupt:
            return False
        payload = {
            "last_global_attempt": float(self._last_global_attempt or 0.0),
            "global_backoff_until": float(self._global_backoff_until or 0.0),
            "cycles": copy.deepcopy(self._cycles),
            "weekly_cycles": copy.deepcopy(self._weekly_cycles),
        }
        try:
            atomic_write_json(self._effective_state_path(), payload)
            return True
        except OSError as exc:
            log("ERROR REFRESH_STATE_WRITE_FAILED path=%s err=%s" % (self._effective_state_path(), redact_text(exc)))
            return False

    def _is_enabled(self):
        return self.enabled and (os.environ.get("AGY_NO_LOW_QUOTA_REFRESH") != "1")

    def _is_post_5h_enabled(self):
        return (
            self.post_5h_enabled
            and (os.environ.get("AGY_NO_POST_5H_RESET_REFRESH") != "1")
            and (os.environ.get("AGY_NO_LOW_QUOTA_REFRESH") != "1")
        )

    def _global_gate_ok_locked(self, now_ts):
        if now_ts < float(self._global_backoff_until or 0.0):
            return False, "global_backoff"
        last_g = float(self._last_global_attempt or 0.0)
        if last_g > 0.0 and (now_ts - last_g) < float(self.global_min_interval_s):
            return False, "global_min_interval"
        return True, "ok"

    def _cooldown_for(self, aid):
        fails = int(self._failures.get(aid) or 0)
        if fails <= 0:
            return float(self.interval_seconds)
        return float(min(self.backoff_max_seconds, self.interval_seconds * (2 ** min(fails, 3))))

    def maybe_trigger(self, acct, score, active_floor, now=None, async_run=True, group="gemini", *, cli_only=True, active_acct_checker=None):
        """Evaluate trigger condition for the active account only and spawn refresh if due."""
        if not self._is_enabled():
            return False
        if not isinstance(acct, dict) or not usable(acct):
            return False
        aid = _safe_account_id(acct.get("id"))
        if not aid:
            return False
        sched_ts = self._now() if now is None else float(now)
        with self._lock:
            if self._is_protected_locked(sched_ts):
                return False
            if self._inflight:
                return False
            g_ok, _g_reason = self._global_gate_ok_locked(sched_ts)
            if not g_ok:
                return False
            last_ts = self._last_attempt.get(aid, 0.0)
            cd_s = self._cooldown_for(aid)
            due, _reason = should_refresh_active_low_quota(
                score,
                active_floor,
                threshold=self.threshold,
                interval_seconds=self.interval_seconds,
                last_attempt_ts=last_ts,
                cooldown_seconds=cd_s,
                now=sched_ts,
            )
            if not due:
                return False
            prev_last_global = self._last_global_attempt
            self._last_global_attempt = sched_ts
            if not self._persist_refresh_state_locked():
                self._last_global_attempt = prev_last_global
                return False
            self._inflight = True
            self._last_attempt[aid] = sched_ts

        alias = account_alias(acct.get("email") or "")
        eff = score.get("effective_frac")
        eff_pct = (float(eff) * 100.0) if eff is not None else -1.0
        start_state = load_state()
        start_sw_epoch, _start_sw_ts = extract_switch_epoch(start_state)
        expected_sw_epoch = 0.0 if start_sw_epoch is None else float(start_sw_epoch)
        if active_acct_checker is not None:
            _check_active = active_acct_checker
        elif cli_only:
            def _check_active():
                return cli_identity()[0]
        else:
            def _check_active():
                cur_acct, _r, _m = tools_active_account("classic")
                return cur_acct.get("email") if isinstance(cur_acct, dict) else None

        def _worker():
            t0 = time.monotonic()
            ok = False
            info = "error"
            try:
                ok, info = self._refresh_fn(
                    aid,
                    api_base=self.api_base,
                    timeout_seconds=self.timeout_seconds,
                )
            except Exception as exc:
                ok = False
                info = redact_text(type(exc).__name__)[:48] or "error"
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            finish_ts = self._now() if now is None else max(sched_ts, self._now())
            with self._lock:
                self._inflight = False
                if ok:
                    self._failures.pop(aid, None)
                    next_cd = self.interval_seconds
                else:
                    fails = int(self._failures.get(aid) or 0) + 1
                    self._failures[aid] = fails
                    next_cd = int(self._cooldown_for(aid))
                    if _is_http_status(info, 429):
                        ra = _extract_retry_after_from_info(info) or self.backoff_429_s
                        self._global_backoff_until = max(
                            self._global_backoff_until,
                            finish_ts + float(max(self.backoff_429_s, ra)),
                        )
                        if not self._persist_refresh_state_locked():
                            self._enter_protection_mode_locked("persist_after_429_failed", now_ts=finish_ts)
            if ok:
                log(
                    "LOW_QUOTA_REFRESH ok acct=%s eff=%.1f%% dt=%dms next>=%ds (%s)"
                    % (alias, eff_pct, elapsed_ms, next_cd, info)
                )
                try:
                    acct_path = os.path.join(get_paths()["ACCOUNTS_DIR"], aid + ".json")
                    refreshed_acct = read_json(acct_path)
                    if not isinstance(refreshed_acct, dict):
                        refreshed_acct = acct
                    refreshed_score = quota_score(refreshed_acct, now=finish_ts, group=group)
                    g5h = (
                        refreshed_score.get("w5h_frac")
                        if normalize_group(group) == "gemini"
                        else quota_score(refreshed_acct, now=finish_ts, group="gemini").get("w5h_frac")
                    )
                    write_active_quota_snapshot(
                        refreshed_acct.get("email") or acct.get("email"),
                        refreshed_score,
                        work_state=None,
                        now=finish_ts,
                        source="quota_refresh",
                        gemini_5h_frac=g5h,
                        expected_active_acct=alias,
                        expected_switch_epoch=expected_sw_epoch,
                        active_acct_checker=_check_active,
                        current_state_loader=load_state,
                    )
                except Exception as exc:
                    log("WARN ACTIVE_QUOTA_SNAPSHOT_REFRESH_FAILED acct=%s err=%s" % (alias, redact_text(exc)))
            else:
                log(
                    "LOW_QUOTA_REFRESH fail acct=%s eff=%.1f%% dt=%dms backoff=%ds (%s)"
                    % (alias, eff_pct, elapsed_ms, next_cd, info)
                )

        if not async_run:
            _worker()
            return True
        t = threading.Thread(target=_worker, name="low-quota-refresh", daemon=True)
        self._last_thread = t
        t.start()
        return True

    def _resolve_active_context(self, args):
        cli_only = bool(getattr(args, "cli_only", False))
        pool = list_accounts()
        if cli_only:
            email, _ = cli_identity()
            if not email:
                return None, pool
            em_low = email.strip().lower()
            acct = next((a for a in pool if (a.get("email") or "").strip().lower() == em_low), None)
        else:
            source = getattr(args, "source", None) or "classic"
            acct, _reason, _meta = tools_active_account(source)
        return acct, pool

    def maybe_trigger_for_active(self, args, eval_result=None, now=None, async_run=True):
        """Resolve currently active account from args/pool and trigger refresh if low."""
        if not self._is_enabled():
            return False
        acct, _pool = self._resolve_active_context(args)
        if acct is None or not usable(acct):
            return False
        now_ts = self._now() if now is None else float(now)
        active_floor = float(getattr(args, "threshold", 0.0) or 0.0)
        if isinstance(eval_result, dict):
            stage = eval_result.get("active_stage")
            if eval_result.get("stair_enabled") and isinstance(stage, dict) and stage.get("floor") is not None:
                active_floor = float(stage["floor"])
        grp = getattr(args, "group", "gemini")
        score = quota_score(acct, now_ts, grp, threshold=active_floor)
        cli_only = bool(getattr(args, "cli_only", False))
        source = getattr(args, "source", None) or "classic"
        if cli_only:
            checker = lambda: cli_identity()[0]
        else:
            def checker():
                cur_acct, _r, _m = tools_active_account(source)
                return cur_acct.get("email") if isinstance(cur_acct, dict) else None
        return self.maybe_trigger(
            acct,
            score,
            active_floor,
            now=now,
            async_run=async_run,
            group=grp,
            cli_only=cli_only,
            active_acct_checker=checker,
        )

    def maybe_trigger_post_5h_reset(self, args, eval_result=None, now=None, async_run=True):
        """Trigger at most one single-account refresh for active post-weekly-reset or non-active post-5h-reset."""
        if not self._is_post_5h_enabled():
            return False
        group = getattr(args, "group", "gemini")
        if normalize_group(group) != "gemini":
            return False
        sched_ts = self._now() if now is None else float(now)
        active_acct, pool = self._resolve_active_context(args)
        active_email = (active_acct.get("email") or "").strip().lower() if isinstance(active_acct, dict) else None
        active_floor = float(getattr(args, "threshold", 0.0) or 0.0)
        if isinstance(eval_result, dict):
            stage = eval_result.get("active_stage")
            if eval_result.get("stair_enabled") and isinstance(stage, dict) and stage.get("floor") is not None:
                active_floor = float(stage["floor"])
        active_score = quota_score(active_acct, sched_ts, group, threshold=active_floor) if active_acct else None
        gate_enabled = is_dual_model_gate_enabled()
        ent_state = load_state() if gate_enabled else None

        candidates = []
        active_wk_chosen = None
        state_dirty = False
        chosen = None
        chosen_kind = "5h_reset"
        with self._lock:
            if self._is_protected_locked(sched_ts):
                return False
            if self._inflight:
                return False

            # Finalize & evaluate active account weekly-reset proactive refresh first (shares lock/budget/interval).
            if isinstance(active_acct, dict):
                act_aid = _safe_account_id(active_acct.get("id"))
                if act_aid:
                    wcyc = self._weekly_cycles.get(act_aid)
                    if isinstance(wcyc, dict) and not wcyc.get("done"):
                        wcyc_rts = int(wcyc.get("reset_ts") or 0)
                        if not usable(active_acct):
                            wcyc["done"] = True
                            wcyc["done_reason"] = "unusable"
                            state_dirty = True
                        elif is_raw_weekly_reset_refreshed(active_acct, wcyc_rts, group=group, now=sched_ts):
                            wcyc["done"] = True
                            wcyc["done_reason"] = "weekly_reset_refreshed"
                            state_dirty = True
                            log(
                                "ACTIVE_WEEKLY_RESET_REFRESH_DONE acct=%s reset_ts=%d attempts=%d reason=weekly_reset_refreshed"
                                % (account_alias(active_acct.get("email") or ""), wcyc_rts, int(wcyc.get("attempts") or 0))
                            )
                        elif wcyc_rts > 0 and (sched_ts - float(wcyc_rts)) > float(self.post_5h_window_s):
                            wcyc["done"] = True
                            wcyc["done_reason"] = "window_expired"
                            state_dirty = True

                    wk_elig, _wk_reason, wk_info = evaluate_active_weekly_reset_refresh(
                        active_acct,
                        sched_ts,
                        group=group,
                        initial_delay_s=self.post_5h_initial_delay_s,
                        window_s=self.post_5h_window_s,
                    )
                    if wk_elig:
                        wcyc = self._weekly_cycles.get(act_aid)
                        if isinstance(wcyc, dict) and int(wcyc.get("reset_ts") or 0) == wk_info["reset_ts"]:
                            if wcyc.get("done"):
                                pass
                            elif int(wcyc.get("attempts") or 0) >= self.post_5h_max_attempts:
                                wcyc["done"] = True
                                wcyc["done_reason"] = "max_attempts"
                                state_dirty = True
                            elif is_raw_weekly_reset_refreshed(active_acct, wk_info["reset_ts"], group=group, now=sched_ts):
                                wcyc["done"] = True
                                wcyc["done_reason"] = "weekly_reset_refreshed"
                                state_dirty = True
                            else:
                                last_a = float(wcyc.get("last_attempt") or 0.0)
                                next_a = float(wcyc.get("next_attempt") or 0.0)
                                if sched_ts >= next_a and not (last_a > 0.0 and (sched_ts - last_a) < float(self.post_5h_retry_interval_s)):
                                    active_wk_chosen = wk_info
                        else:
                            active_wk_chosen = wk_info

            # Clean up / finalize existing 5h cycles against latest disk snapshots
            for acct in pool:
                aid = _safe_account_id(acct.get("id"))
                if not aid:
                    continue
                cyc = self._cycles.get(aid)
                if isinstance(cyc, dict) and not cyc.get("done"):
                    cyc_rts = int(cyc.get("reset_ts") or 0)
                    raw = extract_raw_5h_reset_snapshot(acct, group=group)
                    wk_rts = raw.get("weekly_reset_ts")
                    if not usable(acct):
                        cyc["done"] = True
                        cyc["done_reason"] = "unusable"
                        state_dirty = True
                    elif wk_rts is not None and float(wk_rts) <= sched_ts:
                        cyc["done"] = True
                        cyc["done_reason"] = "weekly_reset_passed"
                        state_dirty = True
                    elif is_raw_5h_bucket_recovered(acct, cyc_rts, group=group, now=sched_ts):
                        cyc["done"] = True
                        cyc["done_reason"] = "recovered_measured"
                        state_dirty = True
                        log(
                            "POST_5H_RESET_REFRESH_DONE acct=%s reset_ts=%d attempts=%d reason=recovered_measured"
                            % (account_alias(acct.get("email") or ""), cyc_rts, int(cyc.get("attempts") or 0))
                        )
                    elif cyc_rts > 0 and (sched_ts - float(cyc_rts)) > float(self.post_5h_window_s):
                        cyc["done"] = True
                        cyc["done_reason"] = "window_expired"
                        state_dirty = True

                elig, _reason, info = evaluate_post_5h_reset_candidate(
                    acct,
                    active_score,
                    sched_ts,
                    group=group,
                    active_email=active_email,
                    initial_delay_s=self.post_5h_initial_delay_s,
                    window_s=self.post_5h_window_s,
                    weekly_advantage_s=self.post_5h_weekly_advantage_s,
                    weekly_imminent_s=self.post_5h_weekly_imminent_s,
                    ent_state=ent_state,
                    gate_enabled=gate_enabled,
                )
                if not elig:
                    continue
                cyc = self._cycles.get(aid)
                if isinstance(cyc, dict) and int(cyc.get("reset_ts") or 0) == info["reset_ts"]:
                    if cyc.get("done"):
                        continue
                    if int(cyc.get("attempts") or 0) >= self.post_5h_max_attempts:
                        cyc["done"] = True
                        cyc["done_reason"] = "max_attempts"
                        state_dirty = True
                        continue
                    if is_raw_5h_bucket_recovered(acct, info["reset_ts"], group=group, now=sched_ts):
                        cyc["done"] = True
                        cyc["done_reason"] = "recovered_measured"
                        state_dirty = True
                        continue
                    last_a = float(cyc.get("last_attempt") or 0.0)
                    next_a = float(cyc.get("next_attempt") or 0.0)
                    if sched_ts < next_a or (last_a > 0.0 and (sched_ts - last_a) < float(self.post_5h_retry_interval_s)):
                        continue
                    attempts = int(cyc.get("attempts") or 0)
                else:
                    attempts = 0
                candidates.append((info["weekly_reset_ts"], attempts, aid, info))

            g_ok, _g_reason = self._global_gate_ok_locked(sched_ts)
            if (active_wk_chosen is None and not candidates) or not g_ok:
                if state_dirty:
                    self._persist_refresh_state_locked()
                return False

            if active_wk_chosen is not None:
                chosen = active_wk_chosen
                chosen_aid = chosen["account_id"]
                chosen_kind = "weekly_reset"
                cycles_map = self._weekly_cycles
            else:
                candidates.sort(key=lambda x: (x[0], x[1], x[2]))
                _wk_rts, _att, chosen_aid, chosen = candidates[0]
                chosen_kind = "5h_reset"
                cycles_map = self._cycles

            prev_global = self._last_global_attempt
            prev_cycle = copy.deepcopy(cycles_map.get(chosen_aid))
            new_attempts = (
                int(prev_cycle.get("attempts") or 0) + 1
                if (isinstance(prev_cycle, dict) and int(prev_cycle.get("reset_ts") or 0) == chosen["reset_ts"])
                else 1
            )
            cycles_map[chosen_aid] = {
                "reset_ts": chosen["reset_ts"],
                "attempts": new_attempts,
                "last_attempt": sched_ts,
                "next_attempt": sched_ts + float(self.post_5h_retry_interval_s),
                "done": False,
                "done_reason": "",
                "last_status": "inflight",
            }
            self._last_global_attempt = sched_ts
            # Persist budget BEFORE network call; refuse to send request if write fails.
            if not self._persist_refresh_state_locked():
                self._last_global_attempt = prev_global
                if prev_cycle is None:
                    cycles_map.pop(chosen_aid, None)
                else:
                    cycles_map[chosen_aid] = prev_cycle
                return False
            self._inflight = True

        alias = account_alias(chosen["email"])
        chosen_rts = chosen["reset_ts"]
        chosen_aid = chosen["account_id"]
        is_wk = chosen_kind == "weekly_reset"
        log_prefix = "ACTIVE_WEEKLY_RESET_REFRESH" if is_wk else "POST_5H_RESET_REFRESH"

        def _worker():
            t0 = time.monotonic()
            ok = False
            info = "error"
            try:
                ok, info = self._refresh_fn(
                    chosen_aid,
                    api_base=self.api_base,
                    timeout_seconds=self.timeout_seconds,
                )
            except Exception as exc:
                ok = False
                info = redact_text(type(exc).__name__)[:48] or "error"
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            finish_ts = self._now() if now is None else max(sched_ts, self._now())

            recovered = False
            if ok:
                try:
                    fresh_acct = next((a for a in list_accounts() if _safe_account_id(a.get("id")) == chosen_aid), None)
                    if fresh_acct is not None:
                        if is_wk:
                            recovered = is_raw_weekly_reset_refreshed(fresh_acct, chosen_rts, group=group, now=finish_ts)
                        else:
                            recovered = is_raw_5h_bucket_recovered(fresh_acct, chosen_rts, group=group, now=finish_ts)
                except Exception:
                    recovered = False

            log_msg = None
            with self._lock:
                self._inflight = False
                target_cycles = self._weekly_cycles if is_wk else self._cycles
                cur_cyc = target_cycles.get(chosen_aid)
                if not isinstance(cur_cyc, dict) or int(cur_cyc.get("reset_ts") or 0) != chosen_rts:
                    return
                attempts_now = int(cur_cyc.get("attempts") or 1)
                cur_cyc["last_status"] = str(info or "")
                if ok:
                    if recovered:
                        cur_cyc["done"] = True
                        cur_cyc["done_reason"] = "weekly_reset_refreshed" if is_wk else "recovered_measured"
                        log_msg = (
                            "%s ok_recovered acct=%s reset_ts=%d attempt=%d/%d dt=%dms reason=%s (%s)"
                            % (log_prefix, alias, chosen_rts, attempts_now, self.post_5h_max_attempts, elapsed_ms, cur_cyc["done_reason"], info)
                        )
                    else:
                        cur_cyc["next_attempt"] = max(
                            float(cur_cyc.get("next_attempt") or 0.0),
                            finish_ts + float(self.post_5h_retry_interval_s),
                        )
                        if attempts_now >= self.post_5h_max_attempts:
                            cur_cyc["done"] = True
                            cur_cyc["done_reason"] = "max_attempts"
                        log_msg = (
                            "%s ok_pending_cache acct=%s reset_ts=%d attempt=%d/%d dt=%dms next>=%.0fs (%s)"
                            % (log_prefix, alias, chosen_rts, attempts_now, self.post_5h_max_attempts, elapsed_ms, cur_cyc["next_attempt"] - finish_ts, info)
                        )
                elif _is_http_status(info, 429):
                    ra = _extract_retry_after_from_info(info) or self.backoff_429_s
                    delay = float(max(self.backoff_429_s, ra))
                    self._global_backoff_until = max(self._global_backoff_until, finish_ts + delay)
                    cur_cyc["next_attempt"] = max(float(cur_cyc.get("next_attempt") or 0.0), finish_ts + delay)
                    if attempts_now >= self.post_5h_max_attempts:
                        cur_cyc["done"] = True
                        cur_cyc["done_reason"] = "max_attempts"
                    log_msg = (
                        "%s rate_limited acct=%s reset_ts=%d attempt=%d/%d dt=%dms global_backoff=%.0fs (%s)"
                        % (log_prefix, alias, chosen_rts, attempts_now, self.post_5h_max_attempts, elapsed_ms, delay, info)
                    )
                elif _is_http_status(info, 401, 403):
                    cur_cyc["done"] = True
                    cur_cyc["done_reason"] = "auth_error_%s" % str(info)
                    log_msg = (
                        "%s auth_stop acct=%s reset_ts=%d attempt=%d/%d dt=%dms (%s)"
                        % (log_prefix, alias, chosen_rts, attempts_now, self.post_5h_max_attempts, elapsed_ms, info)
                    )
                elif str(info or "") == "missing_local_auth":
                    self._global_backoff_until = max(self._global_backoff_until, finish_ts + float(self.backoff_429_s))
                    cur_cyc["next_attempt"] = max(float(cur_cyc.get("next_attempt") or 0.0), finish_ts + float(self.backoff_429_s))
                    if (finish_ts - self._last_missing_auth_log_ts) >= 300.0:
                        self._last_missing_auth_log_ts = finish_ts
                        log_msg = (
                            "%s paused_missing_local_auth acct=%s reset_ts=%d backoff=%.0fs"
                            % (log_prefix, alias, chosen_rts, float(self.backoff_429_s))
                        )
                else:
                    # timeout / 5xx / network error: budget already consumed, backoff 120s / 240s from response time
                    backoff = float(self.post_5h_retry_interval_s * (2 ** max(0, attempts_now - 1)))
                    cur_cyc["next_attempt"] = max(float(cur_cyc.get("next_attempt") or 0.0), finish_ts + backoff)
                    if attempts_now >= self.post_5h_max_attempts:
                        cur_cyc["done"] = True
                        cur_cyc["done_reason"] = "max_attempts"
                    log_msg = (
                        "%s fail acct=%s reset_ts=%d attempt=%d/%d dt=%dms backoff=%.0fs (%s)"
                        % (log_prefix, alias, chosen_rts, attempts_now, self.post_5h_max_attempts, elapsed_ms, backoff, info)
                    )
                if not self._persist_refresh_state_locked():
                    self._enter_protection_mode_locked("persist_after_response_failed", now_ts=finish_ts)
            if log_msg:
                log(log_msg)

        if not async_run:
            _worker()
            return True
        t = threading.Thread(target=_worker, name=("active-weekly-refresh" if is_wk else "post-5h-reset-refresh"), daemon=True)
        self._last_thread = t
        t.start()
        return True

    def maybe_trigger_for_daemon(self, args, eval_result=None, now=None, async_run=True):
        """Shared daemon entrypoint: active low-quota first, else weekly/post-5h reset background refresh."""
        if self.maybe_trigger_for_active(args, eval_result=eval_result, now=now, async_run=async_run):
            return True
        return self.maybe_trigger_post_5h_reset(args, eval_result=eval_result, now=now, async_run=async_run)
