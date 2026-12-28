# -*- coding: utf-8 -*-
"""Active account low-quota fast refresh via local antigravity-tools headless API.

Only refreshes the SINGLE currently active account when:
    active_floor < effective_frac <= threshold (default 0.25)
with throttling (default 150s), exponential failure backoff, timeout protection,
and a background daemon thread so the main 3s log watcher loop is never blocked.
"""

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from .config import (
    DEFAULT_LOW_QUOTA_REFRESH,
    account_alias,
    get_paths,
    log,
    redact_text,
)
from .quota import list_accounts, quota_score, tools_active_account, usable
from .switcher import cli_identity

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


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
        if 200 <= status < 300:
            return True, "http_%d" % status
        return False, "http_%d" % status
    except urllib.error.HTTPError as exc:
        return False, "http_%d" % int(getattr(exc, "code", 0) or 0)
    except TimeoutError:
        return False, "timeout"
    except Exception as exc:
        name = type(exc).__name__
        if "timeout" in name.lower() or "timeout" in str(exc).lower():
            return False, "timeout"
        return False, redact_text(name)[:48] or "network_error"


class ActiveLowQuotaRefresher:
    """Non-blocking, throttled single-account low-quota refresher for daemon watch loop."""

    def __init__(self, cfg=None, refresh_fn=None):
        raw = dict(DEFAULT_LOW_QUOTA_REFRESH)
        if isinstance(cfg, dict):
            raw.update(cfg)
        self.enabled = bool(raw.get("enabled", True))
        self.threshold = max(0.0, min(1.0, float(raw.get("threshold", 0.25))))
        self.interval_seconds = max(30, int(raw.get("interval_seconds", 150)))
        self.backoff_max_seconds = max(self.interval_seconds, int(raw.get("backoff_max_seconds", 900)))
        self.timeout_seconds = max(1.0, float(raw.get("timeout_seconds", 20.0)))
        self.api_base = str(raw.get("api_base") or DEFAULT_LOW_QUOTA_REFRESH["api_base"]).strip().rstrip("/")
        self._refresh_fn = refresh_fn or refresh_single_account_quota
        self._lock = threading.Lock()
        self._inflight = False
        self._last_attempt = {}
        self._failures = {}
        self._last_thread = None

    def _is_enabled(self):
        return self.enabled and (os.environ.get("AGY_NO_LOW_QUOTA_REFRESH") != "1")

    def _cooldown_for(self, aid):
        fails = int(self._failures.get(aid) or 0)
        if fails <= 0:
            return float(self.interval_seconds)
        return float(min(self.backoff_max_seconds, self.interval_seconds * (2 ** min(fails, 3))))

    def maybe_trigger(self, acct, score, active_floor, now=None, async_run=True):
        """Evaluate trigger condition for the active account only and spawn refresh if due."""
        if not self._is_enabled():
            return False
        if not isinstance(acct, dict) or not usable(acct):
            return False
        aid = _safe_account_id(acct.get("id"))
        if not aid:
            return False
        now_ts = float(time.time() if now is None else now)
        with self._lock:
            if self._inflight:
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
                now=now_ts,
            )
            if not due:
                return False
            self._inflight = True
            self._last_attempt[aid] = now_ts

        alias = account_alias(acct.get("email") or "")
        eff = score.get("effective_frac")
        eff_pct = (float(eff) * 100.0) if eff is not None else -1.0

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
            with self._lock:
                self._inflight = False
                if ok:
                    self._failures.pop(aid, None)
                    next_cd = self.interval_seconds
                else:
                    fails = int(self._failures.get(aid) or 0) + 1
                    self._failures[aid] = fails
                    next_cd = int(self._cooldown_for(aid))
            if ok:
                log(
                    "LOW_QUOTA_REFRESH ok acct=%s eff=%.1f%% dt=%dms next>=%ds (%s)"
                    % (alias, eff_pct, elapsed_ms, next_cd, info)
                )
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

    def maybe_trigger_for_active(self, args, eval_result=None, now=None, async_run=True):
        """Resolve currently active account from args/pool and trigger refresh if low."""
        if not self._is_enabled():
            return False
        cli_only = bool(getattr(args, "cli_only", False))
        if cli_only:
            email, _ = cli_identity()
            if not email:
                return False
            em_low = email.strip().lower()
            acct = next((a for a in list_accounts() if (a.get("email") or "").strip().lower() == em_low), None)
        else:
            source = getattr(args, "source", None) or "classic"
            acct, _reason, _meta = tools_active_account(source)
        if acct is None or not usable(acct):
            return False
        now_ts = float(time.time() if now is None else now)
        active_floor = float(getattr(args, "threshold", 0.0) or 0.0)
        if isinstance(eval_result, dict):
            stage = eval_result.get("active_stage")
            if eval_result.get("stair_enabled") and isinstance(stage, dict) and stage.get("floor") is not None:
                active_floor = float(stage["floor"])
        score = quota_score(acct, now_ts, getattr(args, "group", "gemini"), threshold=active_floor)
        return self.maybe_trigger(acct, score, active_floor, now=now_ts, async_run=async_run)
