# -*- coding: utf-8 -*-
"""Cooldown policy, manual-pin TTL/unlock rules, 429 attribution, and anti-chimera verification."""

import time

from .config import (
    DEFAULT_MANUAL_PIN_TTL_SECONDS,
    DEFAULT_QUARANTINE_SECONDS,
    MAX_QUARANTINE_SECONDS,
    MIN_QUARANTINE_SECONDS,
    MIN_SWITCH_INTERVAL_ERROR,
    account_alias,
    acquire_lock,
    emit_failure_alert,
    get_effective_policy,
    log,
    redact_text,
)
from .work_lease import gate_switch_locked
from .quota import (
    _group_low_reset_times,
    account_cooldown_until_set,
    get_account_stage_info,
    infer_429_group,
    prune_cooldowns,
    quarantine_left,
    quota_score,
    reconcile_cooldowns,
    set_account_cooldown,
)
from .switcher import (
    cli_identity,
    desired_payloads,
    extract_id_token_email,
    sync_cli_only,
)


def _empty_score_fallback():
    return {
        "known": False,
        "min_frac": None,
        "weekly_5h": None,
        "w5h_frac": None,
        "w5h_reset_ts": None,
        "w5h_reset_left_s": 0,
        "weekly_frac": None,
        "weekly_reset_ts": None,
        "weekly_reset_left_s": 0,
        "models_min_frac": None,
        "effective_frac": None,
        "zero_models": [],
        "reset_ts": None,
        "reset_left_s": 0,
        "bottleneck_window": None,
        "bottleneck_reset_ts": None,
        "bottleneck_reset_left_s": 0,
        "stale": True,
        "group_name": None,
        "has_weekly_bucket": False,
        "newest_observed_ts": 0,
    }


def _quarantine_decision_from_score(score, now, hit_reset_secs=None, is_429=False):
    """Return (quarantine_seconds, reset_source) where source is explicit_429 | observed_zero | inferred."""
    candidates = []
    explicit_reset = False
    observed_zero = False
    if hit_reset_secs:
        try:
            hr = int(hit_reset_secs)
            if hr > 0:
                candidates.append(hr)
                explicit_reset = True
        except (TypeError, ValueError):
            pass
    if isinstance(score, dict):
        wk_frac = score.get("weekly_frac")
        w5h_frac = score.get("w5h_frac")
        mod_frac = score.get("models_min_frac")
        wk_rts = score.get("weekly_reset_ts")
        w5h_rts = score.get("w5h_reset_ts")
        rts = score.get("reset_ts")
        bn_rts = score.get("bottleneck_reset_ts")

        if wk_frac is not None and wk_frac <= 0.0 and wk_rts and wk_rts > now:
            candidates.append(int(wk_rts - now))
            observed_zero = True
        elif w5h_frac is not None and w5h_frac <= 0.0 and (wk_frac is None or wk_frac > 0.0):
            if w5h_rts and w5h_rts > now:
                candidates.append(int(w5h_rts - now))
                observed_zero = True
            if mod_frac is not None and mod_frac <= 0.0 and rts and rts > now:
                candidates.append(int(rts - now))
                observed_zero = True
        elif mod_frac is not None and mod_frac <= 0.0:
            if bn_rts and bn_rts > now:
                candidates.append(int(bn_rts - now))
                observed_zero = True
            if rts and rts > now:
                candidates.append(int(rts - now))
                observed_zero = True
        elif is_429 and not candidates:
            # Phase 1: 429 without reset_after on a lagging (non-zero) snapshot -> pre-lock to best known reset window
            if (
                wk_frac is not None
                and wk_frac <= 0.10
                and (w5h_frac is None or wk_frac <= w5h_frac)
                and wk_rts
                and wk_rts > now
            ):
                candidates.append(int(wk_rts - now))
            elif w5h_rts and w5h_rts > now:
                candidates.append(int(w5h_rts - now))
            elif bn_rts and bn_rts > now:
                candidates.append(int(bn_rts - now))
            elif rts and rts > now:
                candidates.append(int(rts - now))
        elif rts and rts > now:
            candidates.append(int(rts - now))
    if observed_zero:
        source = "observed_zero"
    elif explicit_reset:
        source = "explicit_429"
    else:
        source = "inferred"
    if candidates:
        secs = max(MIN_QUARANTINE_SECONDS, min(MAX_QUARANTINE_SECONDS, max(candidates)))
    else:
        secs = DEFAULT_QUARANTINE_SECONDS
    return secs, source


def _quarantine_secs_from_score(score, now, hit_reset_secs=None, is_429=False):
    secs, _source = _quarantine_decision_from_score(score, now, hit_reset_secs=hit_reset_secs, is_429=is_429)
    return secs


def _safe_sync_cli_only(acct, from_email, no_reload=False, sync_cursor_flag=True, force=False):
    want_email = acct.get("email")
    with acquire_lock(nonblocking=False):
        gate = gate_switch_locked("low_level:_safe_sync_cli_only", trigger_reason="low_level_sync")
        if not gate.get("allowed"):
            return False, {
                "error": gate.get("reason"),
                "work_lease_blocked": True,
                "action": "none",
                "acp_reload_requested": False,
            }
        try:
            res = sync_cli_only(
                acct,
                no_reload=no_reload,
                sync_cursor_flag=sync_cursor_flag,
                force=force,
            )
        except RuntimeError as exc:
            err = redact_text(exc)
            log("ERROR CLI 凭据预检失败 (%s -> %s): %s" % (from_email, want_email, err))
            return False, {"error": err}
        if not res.get("verified", True):
            err = "CLI 凭据写入后回读校验失败"
            log("ERROR %s (%s -> %s)" % (err, from_email, want_email))
            return False, {"error": err}
        return True, res


def _resolve_pin_ttl(args):
    raw = getattr(args, "pin_ttl", None)
    if raw is None:
        return DEFAULT_MANUAL_PIN_TTL_SECONDS
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return DEFAULT_MANUAL_PIN_TTL_SECONDS


def _is_pin_expired(pin_info, now):
    if not isinstance(pin_info, dict):
        return False
    exp = pin_info.get("expires_at")
    if exp is None:
        return False
    try:
        return float(now) >= float(exp)
    except (TypeError, ValueError):
        return True


def _format_manual_pin_status(pin_info, now=None):
    now = now if now is not None else time.time()
    if not isinstance(pin_info, dict) or not pin_info.get("email"):
        return {
            "active": False,
            "email": None,
            "source": None,
            "pinned_at": None,
            "expires_at": None,
            "ttl_seconds": None,
            "remaining_seconds": 0,
        }
    expires_at = pin_info.get("expires_at")
    remaining = 0
    if expires_at is not None:
        try:
            remaining = max(0, int(float(expires_at) - float(now)))
        except (TypeError, ValueError):
            remaining = 0
    active = not _is_pin_expired(pin_info, now)
    return {
        "active": active,
        "email": pin_info.get("email"),
        "source": pin_info.get("source"),
        "pinned_at": pin_info.get("pinned_at"),
        "expires_at": expires_at,
        "ttl_seconds": pin_info.get("ttl_seconds"),
        "remaining_seconds": remaining if active else 0,
    }


def _is_claude_realtime_exhausted(acct, now):
    if not acct:
        return False
    score = quota_score(acct, now=now, group="claude", threshold=0.0)
    if not score["known"] or score["stale"]:
        return False
    eff = score.get("effective_frac")
    models_min = score.get("models_min_frac")
    return bool(
        (eff is not None and eff <= 0.0)
        or (models_min is not None and models_min <= 0.0)
    )


def _classify_delayed_prev_hit(
    work_state, hit, affected, aff_score, now, stair_enabled, pool_tier_floor, score_threshold
):
    last_ts = work_state.get("last_switch_ts") or 0
    last_sw = work_state.get("last_switch") or {}
    from_last = (last_sw.get("from") or "").lower()
    to_last = (last_sw.get("to") or "").lower()
    aff_low = (affected or "").lower()
    since_last = now - last_ts

    same_as_from = bool(aff_low and aff_low == from_last and since_last < MIN_SWITCH_INTERVAL_ERROR)
    delayed_from_prev_reset = False
    if aff_low and aff_low == to_last and since_last < max(MIN_SWITCH_INTERVAL_ERROR, 60) and hit.get("reset_secs"):
        hit_until = now + int(hit["reset_secs"])
        prev_untils = account_cooldown_until_set(work_state, from_last, now=now)
        if any(abs(u - hit_until) <= 120 for u in prev_untils):
            delayed_from_prev_reset = True

    grace_floor = pool_tier_floor if (stair_enabled and pool_tier_floor is not None) else score_threshold
    desktop_reload_grace = bool(
        aff_low
        and aff_low == to_last
        and since_last < 10
        and hit.get("source") == "desktop"
        and aff_score["known"]
        and aff_score.get("effective_frac") is not None
        and aff_score["effective_frac"] > grace_floor
    )
    return same_as_from, delayed_from_prev_reset, desktop_reload_grace


def _hit_is_claude_for_pin(
    work_state,
    hit,
    aff_acct,
    affected,
    aff_score,
    args,
    now,
    stair_enabled,
    pool_tier_floor,
    score_threshold,
    stairs,
    burn_through_s,
    pin_email,
    pinned_at,
):
    aff_low = (affected or "").strip().lower()
    if not aff_low or aff_low != pin_email:
        return False, 0
    det_at = hit.get("detected_at")
    if pinned_at is not None and det_at is not None:
        try:
            if float(det_at) < float(pinned_at):
                return False, 0
        except (TypeError, ValueError):
            pass
    same_as_from, delayed_from_prev_reset, _desktop_reload_grace = _classify_delayed_prev_hit(
        work_state, hit, affected, aff_score, now, stair_enabled, pool_tier_floor, score_threshold
    )
    if same_as_from or delayed_from_prev_reset:
        return False, 0
    if stair_enabled:
        aff_stage = get_account_stage_info(
            work_state, affected, aff_score, stairs, burn_through_seconds=burn_through_s
        )
        infer_threshold = float(aff_stage["floor"])
    else:
        infer_threshold = float(score_threshold)
    inferred_group, match_reason = infer_429_group(
        aff_acct,
        args.group,
        hit.get("reset_secs"),
        now,
        threshold=infer_threshold,
        line_summary=hit.get("line_summary") or "",
    )
    if inferred_group != "claude" and match_reason == "default" and aff_acct and hit.get("reset_secs"):
        hit_reset_ts = float(now) + float(hit["reset_secs"])
        _cs, claude_resets = _group_low_reset_times(aff_acct, "claude", now, threshold=1.0)
        if any(abs(rts - hit_reset_ts) <= 300 for rts in claude_resets):
            inferred_group = "claude"
    if inferred_group != "claude":
        return False, 0
    claude_score = (
        quota_score(aff_acct, now=now, group="claude", threshold=score_threshold)
        if aff_acct
        else _empty_score_fallback()
    )
    q_secs = _quarantine_secs_from_score(claude_score, now, hit_reset_secs=hit.get("reset_secs"), is_429=True)
    return True, q_secs


def _cb_config(cb_cfg=None):
    if isinstance(cb_cfg, dict):
        base = dict(get_effective_policy()["circuit_breaker"])
        base.update(cb_cfg)
        return base
    return get_effective_policy()["circuit_breaker"]


def _ensure_cb(state):
    cb = state.get("circuit_breaker")
    if not isinstance(cb, dict):
        cb = {}
        state["circuit_breaker"] = cb
    cb.setdefault("auto_switch_timestamps", [])
    cb.setdefault("l1_open_until", 0)
    cb.setdefault("l1_reason", None)
    cb.setdefault("l2_freeze_until", 0)
    cb.setdefault("l2_reason", None)
    cb.setdefault("risk_events", [])
    return cb


def _explicit_until_from_hit(now, hit_reset_secs):
    """Return explicit 429 deadline epoch seconds when hit_reset_secs is a positive int, else 0."""
    if not hit_reset_secs:
        return 0
    try:
        hr = int(hit_reset_secs)
    except (TypeError, ValueError):
        return 0
    if hr <= 0:
        return 0
    return int(now) + max(MIN_QUARANTINE_SECONDS, min(MAX_QUARANTINE_SECONDS, hr))


WEEKLY_RESET_RECENT_SWITCH_WINDOW_SECONDS = 600


def get_circuit_breaker_status(state, now=None, cb_cfg=None):
    now_ts = float(time.time() if now is None else now)
    cfg = _cb_config(cb_cfg)
    cb = state.get("circuit_breaker") if isinstance(state, dict) else None
    if not isinstance(cb, dict):
        return {
            "mode": "NORMAL",
            "l1_open": False,
            "l1_remaining_seconds": 0,
            "l1_reason": None,
            "l2_frozen": False,
            "l2_remaining_seconds": 0,
            "l2_reason": None,
            "recent_auto_switches": 0,
            "weekly_upgrade_recent_auto_switches": 0,
        }
    l1_until = float(cb.get("l1_open_until") or 0)
    l2_until = float(cb.get("l2_freeze_until") or 0)
    l1_rem = max(0, int(l1_until - now_ts))
    l2_rem = max(0, int(l2_until - now_ts))
    l1_open = l1_rem > 0
    l2_frozen = l2_rem > 0
    l1_win = max(60, int(cfg.get("l1_window_seconds") or 600))
    weekly_pause_win = max(WEEKLY_RESET_RECENT_SWITCH_WINDOW_SECONDS, l1_win)
    recent_sw = sum(
        1
        for ts in (cb.get("auto_switch_timestamps") or [])
        if isinstance(ts, (int, float)) and 0 <= (now_ts - float(ts)) <= l1_win
    )
    weekly_recent_sw = sum(
        1
        for ts in (cb.get("auto_switch_timestamps") or [])
        if isinstance(ts, (int, float)) and 0 <= (now_ts - float(ts)) <= weekly_pause_win
    )
    if l2_frozen:
        mode = "RISK_FREEZE"
    elif l1_open:
        mode = "L1_DEGRADED"
    else:
        mode = "NORMAL"
    return {
        "mode": mode,
        "l1_open": l1_open,
        "l1_remaining_seconds": l1_rem,
        "l1_reason": cb.get("l1_reason") if l1_open else None,
        "l2_frozen": l2_frozen,
        "l2_remaining_seconds": l2_rem,
        "l2_reason": cb.get("l2_reason") if l2_frozen else None,
        "recent_auto_switches": recent_sw,
        "weekly_upgrade_recent_auto_switches": weekly_recent_sw,
    }


def record_auto_switch(state, now=None, cb_cfg=None, no_notify=False):
    now_ts = float(time.time() if now is None else now)
    cfg = _cb_config(cb_cfg)
    cb = _ensure_cb(state)
    l1_win = max(60, int(cfg.get("l1_window_seconds") or 600))
    keep_win = max(WEEKLY_RESET_RECENT_SWITCH_WINDOW_SECONDS, l1_win)
    l1_max = max(1, int(cfg.get("l1_max_switches") or 3))
    l1_cool = max(60, int(cfg.get("l1_cooldown_seconds") or 1800))

    kept_stamps = [
        int(ts)
        for ts in (cb.get("auto_switch_timestamps") or [])
        if isinstance(ts, (int, float)) and (now_ts - float(ts)) <= keep_win and float(ts) <= (now_ts + 5)
    ]
    kept_stamps.append(int(now_ts))
    cb["auto_switch_timestamps"] = kept_stamps[-20:]
    stamps = [ts for ts in kept_stamps if (now_ts - float(ts)) <= l1_win]
    if len(stamps) >= l1_max:
        new_until = int(now_ts) + l1_cool
        prev_until = int(cb.get("l1_open_until") or 0)
        cb["l1_open_until"] = max(prev_until, new_until)
        cb["l1_reason"] = "auto_switches_%d_in_%ds" % (len(stamps), l1_win)
        if prev_until < int(now_ts):
            log(
                "CIRCUIT_BREAKER_L1_OPEN switches=%d window=%ds cooldown=%ds"
                % (len(stamps), l1_win, l1_cool)
            )
            emit_failure_alert(
                "agy-account-pool L1 circuit breaker",
                "%ds 内自动切号 %d 次，已挂起日志429快通道与非0%%阶梯切号 %ds（保留8045实测0%%兜底及手动--rotate）"
                % (l1_win, len(stamps), l1_cool),
                no_notify=no_notify,
            )
        return True
    return False


def record_fatal_risk_hits(state, fatal_hits, active_email=None, now=None, cb_cfg=None, no_notify=False):
    if not fatal_hits:
        return False
    now_ts = float(time.time() if now is None else now)
    cfg = _cb_config(cb_cfg)
    cb = _ensure_cb(state)
    l2_win = max(60, int(cfg.get("l2_window_seconds") or 600))
    l2_ig_accts = max(1, int(cfg.get("l2_invalid_grant_accounts") or 2))
    l2_freeze = max(60, int(cfg.get("l2_freeze_seconds") or 7200))

    events = [
        ev
        for ev in (cb.get("risk_events") or [])
        if isinstance(ev, dict) and (now_ts - float(ev.get("ts") or 0)) <= l2_win
    ]

    freeze_reason = None
    for hit in fatal_hits:
        kind = str(hit.get("kind") or "unknown")
        acct = hit.get("log_acct") or account_alias(hit.get("log_email") or active_email or "") or "unknown"
        events.append({"ts": int(now_ts), "kind": kind, "account": acct})
        if kind == "uberproxy":
            freeze_reason = "uberproxy_403"
        elif kind == "account_banned":
            freeze_reason = "account_banned:%s" % acct

    cb["risk_events"] = events[-50:]

    if freeze_reason is None:
        ig_accounts = {
            ev.get("account")
            for ev in events
            if ev.get("kind") == "invalid_grant" and ev.get("account")
        }
        if len(ig_accounts) >= l2_ig_accts:
            freeze_reason = "cross_account_invalid_grant:%d" % len(ig_accounts)

    if freeze_reason is not None:
        prev_until = int(cb.get("l2_freeze_until") or 0)
        cb["l2_freeze_until"] = max(prev_until, int(now_ts) + l2_freeze)
        cb["l2_reason"] = freeze_reason
        if prev_until < int(now_ts):
            log(
                "CIRCUIT_BREAKER_L2_RISK_FREEZE reason=%s freeze=%ds"
                % (freeze_reason, l2_freeze)
            )
            emit_failure_alert(
                "agy-account-pool L2 RISK_FREEZE",
                "捕获风控异常 (%s)，已硬冻结全部自动切号 %ds，请人工排查后解锁"
                % (freeze_reason, l2_freeze),
                no_notify=no_notify,
            )
        return True
    return False


def clear_circuit_breaker(state):
    if isinstance(state, dict):
        state.pop("circuit_breaker", None)


def mark_acp_immediate_pid(state, pid, reason="acp_429", acct_email=None, now=None):
    if not isinstance(state, dict) or not pid:
        return
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return
    if pid_int <= 0:
        return
    now_ts = int(time.time() if now is None else now)
    bucket = state.setdefault("acp_immediate_pids", {})
    # Prune stale entries (>3600s)
    for k in list(bucket.keys()):
        v = bucket.get(k)
        if not isinstance(v, dict) or (now_ts - int(v.get("ts") or 0)) > 3600:
            bucket.pop(k, None)
    bucket[str(pid_int)] = {
        "ts": now_ts,
        "reason": str(reason or "acp_429"),
        "acct": account_alias(acct_email) if acct_email else None,
    }


__all__ = [
    "_classify_delayed_prev_hit",
    "_format_manual_pin_status",
    "_hit_is_claude_for_pin",
    "_is_claude_realtime_exhausted",
    "_is_pin_expired",
    "_quarantine_decision_from_score",
    "_quarantine_secs_from_score",
    "_resolve_pin_ttl",
    "_safe_sync_cli_only",
    "account_cooldown_until_set",
    "clear_circuit_breaker",
    "cli_identity",
    "desired_payloads",
    "extract_id_token_email",
    "get_circuit_breaker_status",
    "infer_429_group",
    "mark_acp_immediate_pid",
    "prune_cooldowns",
    "quarantine_left",
    "reconcile_cooldowns",
    "record_auto_switch",
    "record_fatal_risk_hits",
    "set_account_cooldown",
]
