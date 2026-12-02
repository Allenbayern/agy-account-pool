# -*- coding: utf-8 -*-
"""Cooldown policy, manual-pin TTL/unlock rules, 429 attribution, and anti-chimera verification."""

import time

from .config import (
    DEFAULT_MANUAL_PIN_TTL_SECONDS,
    DEFAULT_QUARANTINE_SECONDS,
    MAX_QUARANTINE_SECONDS,
    MIN_QUARANTINE_SECONDS,
    MIN_SWITCH_INTERVAL_ERROR,
    log,
    redact_text,
)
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
        "weekly_frac": None,
        "weekly_reset_ts": None,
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


def _quarantine_secs_from_score(score, now, hit_reset_secs=None):
    candidates = []
    if hit_reset_secs:
        try:
            candidates.append(int(hit_reset_secs))
        except (TypeError, ValueError):
            pass
    rts = score.get("reset_ts") if isinstance(score, dict) else None
    if rts and rts > now:
        candidates.append(int(rts - now))
    if candidates:
        return max(MIN_QUARANTINE_SECONDS, min(MAX_QUARANTINE_SECONDS, max(candidates)))
    return DEFAULT_QUARANTINE_SECONDS


def _safe_sync_cli_only(acct, from_email, no_reload=False, sync_cursor_flag=True, force=False):
    want_email = acct.get("email")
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
    q_secs = _quarantine_secs_from_score(claude_score, now, hit_reset_secs=hit.get("reset_secs"))
    return True, q_secs


__all__ = [
    "_classify_delayed_prev_hit",
    "_format_manual_pin_status",
    "_hit_is_claude_for_pin",
    "_is_claude_realtime_exhausted",
    "_is_pin_expired",
    "_quarantine_secs_from_score",
    "_resolve_pin_ttl",
    "_safe_sync_cli_only",
    "account_cooldown_until_set",
    "cli_identity",
    "desired_payloads",
    "extract_id_token_email",
    "infer_429_group",
    "prune_cooldowns",
    "quarantine_left",
    "reconcile_cooldowns",
    "set_account_cooldown",
]
