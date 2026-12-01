# -*- coding: utf-8 -*-
"""Unified Desktop + CLI pool engine, legacy modes, watch daemon, and CLI entrypoint."""

import argparse
import copy
import errno
import fcntl
import json
import os
import signal
import sys
import time
import traceback

from .config import (
    DEFAULT_MANUAL_PIN_TTL_SECONDS,
    DEFAULT_QUARANTINE_SECONDS,
    MAX_QUARANTINE_SECONDS,
    MIN_QUARANTINE_SECONDS,
    MIN_SWITCH_INTERVAL_ERROR,
    MIN_SWITCH_INTERVAL_THRESHOLD,
    STAIR_BURN_THROUGH_SECONDS,
    STAIR_DEBOUNCE_SECONDS,
    STAIR_MIN_DELTA,
    acquire_lock,
    get_paths,
    is_account_allowed,
    load_state,
    log,
    read_json,
    redact_text,
    save_state,
)
from .monitor import advance_log_cursors_to_eof, is_desktop_busy, scan_logs_for_quota_errors
from .quota import (
    _group_low_reset_times,
    account_cooldown_until_set,
    advance_gemini_stage,
    align_gemini_stage_on_enter,
    describe_table,
    format_duration_short,
    format_tier_label,
    get_account_stage_info,
    infer_429_group,
    list_accounts,
    normalize_group,
    parse_stair_thresholds,
    pick_healthy,
    pick_healthy_stair,
    pick_rotate_candidate,
    prune_cooldowns,
    quarantine_left,
    quota_score,
    reconcile_cooldowns,
    reconcile_gemini_stages,
    set_account_cooldown,
    tools_active_account,
    usable,
)
from .switcher import (
    cli_identity,
    reap_orphan_sidecars,
    switch_desktop_and_cli,
    sync_cli_only,
    sync_cursor,
)


def _empty_score():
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


def _log_pool_exhausted(state, group, active_email, note, now, dry_run):
    if dry_run:
        return
    last_ex = state.get("last_exhausted_log_ts") or 0
    if (now - last_ex) >= 300:
        log(
            "POOL_EXHAUSTED group=%s active=%s note=%s"
            % (group or "gemini", active_email or "?", note or "")
        )
        state["last_exhausted_log_ts"] = int(now)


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


def _classify_delayed_prev_hit(work_state, hit, affected, aff_score, now, stair_enabled, pool_tier_floor, score_threshold):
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
    claude_score = quota_score(aff_acct, now=now, group="claude", threshold=score_threshold) if aff_acct else _empty_score()
    q_secs = _quarantine_secs_from_score(claude_score, now, hit_reset_secs=hit.get("reset_secs"))
    return True, q_secs


def run_jit(args):
    with acquire_lock(nonblocking=True) as acquired:
        if not acquired:
            return 0
        cli_only = bool(getattr(args, "cli_only", False))
        cli_email, _ = cli_identity()
        if cli_only:
            now = time.time()
            state = load_state()
            by_email = {(a.get("email") or "").lower(): a for a in list_accounts()}
            jit_stairs = parse_stair_thresholds(getattr(args, "stair_thresholds", None), group=args.group)
            jit_burn_s = int(getattr(args, "burn_through_seconds", STAIR_BURN_THROUGH_SECONDS))
            jit_stair_enabled = bool(jit_stairs)
            jit_threshold = jit_stairs[0] if jit_stair_enabled else args.threshold
            healed = reconcile_cooldowns(state, by_email, args.group, jit_threshold, now=now, stairs=jit_stairs)
            cds = state.get("account_cooldowns") or {}
            stage_resets = reconcile_gemini_stages(state, by_email, jit_stairs, now=now) if jit_stair_enabled else []
            if healed:
                log("COOLDOWN_RECONCILE %s" % ", ".join("%s:%s" % (em, act) for em, act in healed))
            if stage_resets:
                log("STAIR_STAGE_RESET %s" % ", ".join("%s:%s" % (em, act) for em, act in stage_resets))
            if healed or stage_resets:
                save_state(state)
            cur_acct = by_email.get((cli_email or "").lower())
            cur_score = quota_score(cur_acct, now=now, group=args.group, threshold=jit_threshold) if cur_acct else _empty_score()
            cur_eff = cur_score.get("effective_frac")
            if jit_stair_enabled:
                cur_floor = float(
                    get_account_stage_info(
                        state,
                        cli_email,
                        cur_score,
                        jit_stairs,
                        burn_through_seconds=jit_burn_s,
                    )["floor"]
                )
            else:
                cur_floor = float(args.threshold)
            cur_below = bool(cur_score["known"] and cur_eff is not None and cur_eff <= cur_floor)
            pin_info = state.get("manual_pin")
            pin_active = False
            if isinstance(pin_info, dict) and cli_email and (pin_info.get("email") or "").strip().lower() == cli_email.strip().lower():
                if _is_pin_expired(pin_info, now):
                    state.pop("manual_pin", None)
                    log("MANUAL_PIN_EXPIRED email=%s" % cli_email)
                    save_state(state)
                elif _is_claude_realtime_exhausted(cur_acct, now):
                    state.pop("manual_pin", None)
                    log("MANUAL_PIN_CLEARED email=%s reason=claude_quota_exhausted" % cli_email)
                    save_state(state)
                else:
                    pin_active = True
            healthy = bool(
                cli_email
                and is_account_allowed(cli_email)
                and cur_acct is not None
                and usable(cur_acct)
                and (pin_active or (quarantine_left(cds, cli_email, now, group=args.group) <= 0 and not cur_below))
            )
            if not healthy:
                if jit_stair_enabled:
                    picked, picked_score, _, _, _ = pick_healthy_stair(
                        jit_stairs,
                        exclude_email=cli_email,
                        now=now,
                        group=args.group,
                        cooldowns=cds,
                        require_upgrade=False,
                    )
                else:
                    picked, picked_score, _ = pick_healthy(
                        args.threshold,
                        exclude_email=cli_email,
                        now=now,
                        group=args.group,
                        cooldowns=cds,
                        allow_fallback=False,
                    )
                if picked is not None:
                    ok, res = _safe_sync_cli_only(
                        picked,
                        cli_email,
                        no_reload=args.no_reload,
                        sync_cursor_flag=True,
                        force=False,
                    )
                    if ok:
                        if jit_stair_enabled:
                            if align_gemini_stage_on_enter(state, picked.get("email"), picked_score, jit_stairs, now=now):
                                save_state(state)
                        log(
                            "JIT_CLI_SYNC %s -> %s (hub_reload=%s)"
                            % (cli_email, picked.get("email"), "yes" if res.get("hub_reload") else "no")
                        )
            return 0

        desktop_acct, _, _ = tools_active_account("classic")
        if desktop_acct is None:
            return 0
        want_email = desktop_acct.get("email") or ""
        if (cli_email or "").strip().lower() != want_email.strip().lower():
            ok, res = _safe_sync_cli_only(
                desktop_acct,
                cli_email,
                no_reload=args.no_reload,
                sync_cursor_flag=True,
                force=False,
            )
            if ok:
                log(
                    "JIT_SYNC %s -> %s (hub_reload=%s)"
                    % (cli_email, want_email, "yes" if res.get("hub_reload") else "no")
                )
        return 0


def evaluate_pool_once(args, state, now=None, dry_run=False, init_log_eof=True, pre_hits=None):
    now = now if now is not None else time.time()
    cli_only = bool(getattr(args, "cli_only", False))
    extra_logs = getattr(args, "extra_log", None) or []
    stairs = parse_stair_thresholds(getattr(args, "stair_thresholds", None), group=args.group)
    burn_through_s = int(getattr(args, "burn_through_seconds", STAIR_BURN_THROUGH_SECONDS))
    stair_enabled = bool(stairs)
    score_threshold = stairs[0] if stair_enabled else args.threshold

    cli_email, cli_src = cli_identity()
    work_state = copy.deepcopy(state) if dry_run else state
    pool = list_accounts()
    by_email = {(a.get("email") or "").lower(): a for a in pool}
    healed = reconcile_cooldowns(
        work_state,
        by_email,
        args.group,
        score_threshold,
        now=now,
        stairs=stairs if stair_enabled else None,
    )
    cds = work_state.get("account_cooldowns") or {}
    if healed and not dry_run:
        log("COOLDOWN_RECONCILE %s" % ", ".join("%s:%s" % (em, act) for em, act in healed))
    stage_resets = reconcile_gemini_stages(work_state, by_email, stairs, now=now) if stair_enabled else []
    if stage_resets and not dry_run:
        log("STAIR_STAGE_RESET %s" % ", ".join("%s:%s" % (em, act) for em, act in stage_resets))

    if cli_only:
        desktop_acct, desktop_reason, desktop_meta = None, "", {"reason_code": "cli_only"}
        desktop_email = None
        schema_drift = False
        raw_acct = by_email.get((cli_email or "").lower())
        if cli_email and not is_account_allowed(cli_email):
            active_acct = None
            active_reason = "Account %s is excluded or not allowed by policy" % cli_email
            active_reason_code = "whitelist_blocked"
        elif raw_acct is None:
            active_acct = None
            active_reason = (
                ("CLI 当前账号 %s 不在账号池中" % cli_email)
                if cli_email
                else "未检测到当前 CLI 账号"
            )
            active_reason_code = "cli_not_in_pool"
        elif not usable(raw_acct):
            active_acct = None
            active_reason = "当前 CLI 账号 %s 不可用" % cli_email
            active_reason_code = "account_disabled"
        else:
            active_acct = raw_acct
            active_reason = ""
            active_reason_code = "ok"
        active_email = cli_email
        score_acct = raw_acct
    else:
        source = args.source or "classic"
        desktop_acct, desktop_reason, desktop_meta = tools_active_account(source)
        desktop_email = desktop_acct.get("email") if desktop_acct else desktop_meta.get("raw_email")
        schema_drift = (desktop_meta.get("reason_code") == "missing_field") and bool(pool)
        active_acct = desktop_acct
        active_email = desktop_email
        active_reason = desktop_reason
        active_reason_code = desktop_meta.get("reason_code")
        score_acct = desktop_acct or by_email.get((desktop_email or "").lower())

    error_hits = (
        pre_hits
        if pre_hits is not None
        else scan_logs_for_quota_errors(
            work_state,
            now=now,
            init_to_eof=init_log_eof,
            cli_only=cli_only,
            extra_logs=extra_logs,
        )
    )

    active_score = quota_score(score_acct, now=now, group=args.group, threshold=score_threshold) if score_acct else _empty_score()
    if stair_enabled:
        active_stage = get_account_stage_info(
            work_state,
            active_email,
            active_score,
            stairs,
            burn_through_seconds=burn_through_s,
        )
        _, _, full_table, pool_tier_floor, _ = pick_healthy_stair(
            stairs,
            exclude_email=None,
            now=now,
            group=args.group,
            cooldowns=cds,
        )
    else:
        active_stage = None
        pool_tier_floor = None
        _p, _ps, full_table = pick_healthy(
            args.threshold,
            exclude_email=None,
            now=now,
            group=args.group,
            cooldowns=cds,
        )

    decision = "pool_keep"
    target_acct = active_acct
    note = ""
    action = "none"
    sync_cursor_flag = bool(args.sync_cursor or args.mode == "pool")
    last_ts = work_state.get("last_switch_ts") or 0
    last_sw = work_state.get("last_switch") or {}
    in_sync_cli = (
        bool(cli_email)
        and bool(desktop_email)
        and cli_email.strip().lower() == desktop_email.strip().lower()
    )
    state_dirty = False
    saved_in_eval = False
    gui_switch_handled = False
    pin_hold_handled = False
    pin_unlocked_now = False

    if (not cli_only) and desktop_acct is not None and desktop_email and (not schema_drift):
        prev_observed = (work_state.get("last_observed_desktop_email") or "").strip()
        cur_desktop = desktop_email.strip()
        if not prev_observed:
            work_state["last_observed_desktop_email"] = cur_desktop
            state_dirty = True
        elif cur_desktop.lower() != prev_observed.lower() and not dry_run:
            pin_ttl = _resolve_pin_ttl(args)
            work_state["last_observed_desktop_email"] = cur_desktop
            work_state["manual_pin"] = {
                "email": cur_desktop,
                "pinned_at": int(now),
                "expires_at": int(now) + pin_ttl,
                "ttl_seconds": pin_ttl,
                "source": "gui",
            }
            work_state.pop("pending_switch", None)
            log("MANUAL_PIN_SET email=%s source=gui ttl=%ds (from=%s)" % (cur_desktop, pin_ttl, prev_observed))
            ok_cli, res_cli = _safe_sync_cli_only(
                desktop_acct,
                cli_email,
                no_reload=args.no_reload,
                sync_cursor_flag=sync_cursor_flag,
                force=True,
            )
            advance_log_cursors_to_eof(work_state, cli_only=cli_only, extra_logs=extra_logs)
            if ok_cli:
                decision = "sync_cli_to_desktop"
                action = "cli_synced"
                target_acct = desktop_acct
                note = "检测到 GUI 手动切号至 %s，已强制同步 CLI/Hub 并锁定 Manual Pin (%ds)" % (cur_desktop, pin_ttl)
                log(
                    "CLI_SYNC_TO_DESKTOP %s -> %s (hub_reload=%s, manual_pin=yes)"
                    % (cli_email, cur_desktop, "yes" if res_cli.get("hub_reload") else "no")
                )
            else:
                decision = "switch_failed"
                action = "error"
                note = res_cli.get("error") or "GUI 手动切号后 CLI 凭据同步失败"
            save_state(work_state)
            saved_in_eval = True
            gui_switch_handled = True

    if (not gui_switch_handled) and isinstance(work_state.get("manual_pin"), dict):
        pin_info = work_state["manual_pin"]
        pin_email = (pin_info.get("email") or "").strip().lower()
        active_low = (active_email or "").strip().lower()
        if (
            (not pin_email)
            or (active_low and active_low != pin_email)
            or ((not schema_drift) and (active_acct is None or not usable(active_acct)))
        ):
            work_state.pop("manual_pin", None)
            state_dirty = True
            if not dry_run and pin_email:
                log("MANUAL_PIN_CLEARED email=%s reason=account_mismatch_or_unusable" % pin_email)
        elif active_low == pin_email:
            if _is_pin_expired(pin_info, now):
                work_state.pop("manual_pin", None)
                state_dirty = True
                pin_unlocked_now = True
                if not dry_run:
                    log("MANUAL_PIN_EXPIRED email=%s" % active_email)
            elif _is_claude_realtime_exhausted(score_acct, now):
                work_state.pop("manual_pin", None)
                state_dirty = True
                pin_unlocked_now = True
                if not dry_run:
                    log("MANUAL_PIN_CLEARED email=%s reason=claude_quota_exhausted" % active_email)
            else:
                claude_unlock_q = None
                for h in error_hits:
                    h_aff = (
                        cli_email
                        if cli_only
                        else (desktop_email if h.get("source") == "desktop" else (cli_email or desktop_email))
                    )
                    h_acct = by_email.get((h_aff or "").lower())
                    h_score = (
                        quota_score(h_acct, now=now, group=args.group, threshold=score_threshold)
                        if h_acct
                        else _empty_score()
                    )
                    is_claude, q_secs = _hit_is_claude_for_pin(
                        work_state,
                        h,
                        h_acct,
                        h_aff,
                        h_score,
                        args,
                        now,
                        stair_enabled,
                        pool_tier_floor,
                        score_threshold,
                        stairs,
                        burn_through_s,
                        pin_email,
                        pin_info.get("pinned_at"),
                    )
                    if is_claude:
                        claude_unlock_q = q_secs
                        break
                if claude_unlock_q is not None:
                    if not dry_run:
                        set_account_cooldown(
                            work_state,
                            active_email,
                            now + claude_unlock_q,
                            "quota_error_429",
                            now=now,
                            group="claude",
                        )
                        log("MANUAL_PIN_CLEARED email=%s reason=claude_429" % active_email)
                    work_state.pop("manual_pin", None)
                    state_dirty = True
                    pin_unlocked_now = True
                    error_hits = []
                else:
                    pin_hold_handled = True
                    if (not cli_only) and desktop_acct is not None and not in_sync_cli:
                        decision = "sync_cli_to_desktop"
                        target_acct = desktop_acct
                        note = "Manual Pin 锁定中 (%s)，对齐 CLI 凭据" % active_email
                        if not dry_run:
                            work_state.pop("pending_switch", None)
                            ok_cli, res_cli = _safe_sync_cli_only(
                                desktop_acct,
                                cli_email,
                                no_reload=args.no_reload,
                                sync_cursor_flag=sync_cursor_flag,
                                force=args.force,
                            )
                            if ok_cli:
                                action = "cli_synced"
                                log("CLI_SYNC_TO_DESKTOP %s -> %s (manual_pin=yes)" % (cli_email, desktop_email))
                            else:
                                decision = "switch_failed"
                                action = "error"
                                note = res_cli.get("error") or "CLI 凭据同步失败"
                            save_state(work_state)
                            saved_in_eval = True
                    else:
                        decision = "manual_pin_hold"
                        target_acct = active_acct
                        mp_st = _format_manual_pin_status(work_state.get("manual_pin"), now=now)
                        note = "Manual Pin 锁定中 (%s, 剩余 %ds)" % (active_email, mp_st["remaining_seconds"])
                        if not dry_run:
                            work_state.pop("pending_switch", None)
                            if args.force and active_acct is not None:
                                ok_cli, res_cli = _safe_sync_cli_only(
                                    active_acct,
                                    cli_email,
                                    no_reload=args.no_reload,
                                    sync_cursor_flag=sync_cursor_flag,
                                    force=True,
                                )
                                if ok_cli:
                                    action = "forced"
                                else:
                                    decision = "switch_failed"
                                    action = "error"
                                    note = res_cli.get("error") or "CLI 强制同步失败"
                            elif cli_only and sync_cursor_flag and active_acct is not None:
                                sync_cursor(active_acct)
                            save_state(work_state)
                            saved_in_eval = True

    if gui_switch_handled or pin_hold_handled:
        pass
    elif error_hits:
        if cli_only:
            hit = error_hits[-1]
            affected = cli_email
        else:
            desktop_hits = [h for h in error_hits if h.get("source") == "desktop"]
            hit = desktop_hits[-1] if desktop_hits else error_hits[-1]
            affected = desktop_email if hit.get("source") == "desktop" else (cli_email or desktop_email)
        aff_acct = by_email.get((affected or "").lower())
        aff_score = quota_score(aff_acct, now=now, group=args.group, threshold=score_threshold) if aff_acct else _empty_score()

        same_as_from, delayed_from_prev_reset, desktop_reload_grace = _classify_delayed_prev_hit(
            work_state, hit, affected, aff_score, now, stair_enabled, pool_tier_floor, score_threshold
        )

        if same_as_from or delayed_from_prev_reset or desktop_reload_grace:
            decision = "error_cooldown"
            if delayed_from_prev_reset or desktop_reload_grace:
                note = "切号后旧账号延迟 429 日志，忽略重复隔离新账号"
            else:
                note = "刚切换过的旧账号缓冲日志，忽略重复切换"
            if not dry_run:
                save_state(work_state)
                saved_in_eval = True
        else:
            norm_target = normalize_group(args.group)
            if stair_enabled:
                aff_stage = get_account_stage_info(
                    work_state,
                    affected,
                    aff_score,
                    stairs,
                    burn_through_seconds=burn_through_s,
                )
                infer_threshold = float(aff_stage["floor"])
            else:
                infer_threshold = float(score_threshold)
            inferred_group, _match_reason = infer_429_group(
                aff_acct,
                args.group,
                hit.get("reset_secs"),
                now,
                threshold=infer_threshold,
                line_summary=hit.get("line_summary") or "",
            )
            inferred_score = (
                aff_score
                if inferred_group == norm_target
                else (quota_score(aff_acct, now=now, group=inferred_group, threshold=score_threshold) if aff_acct else _empty_score())
            )
            q_secs = _quarantine_secs_from_score(inferred_score, now, hit_reset_secs=hit.get("reset_secs"))
            if not dry_run and affected:
                set_account_cooldown(
                    work_state,
                    affected,
                    now + q_secs,
                    "quota_error_429",
                    now=now,
                    group=inferred_group,
                )

            if inferred_group != norm_target:
                if inferred_group == "claude":
                    decision = "cross_group_429_isolated"
                    note = "检测到 claude 组 429（已仅隔离 claude 组，策略禁止因 Claude 额度自动切号，请改用备用复核模型）"
                    if not dry_run:
                        log(
                            "CROSS_GROUP_429_ISOLATED active=%s inferred_group=%s target_group=%s policy=no_claude_auto_switch"
                            % (affected or "?", inferred_group, norm_target)
                        )
                        save_state(work_state)
                else:
                    picked, _ps2, _tbl2, warn = pick_rotate_candidate(
                        args.threshold,
                        exclude_email=affected,
                        now=now,
                        group=inferred_group,
                        cooldowns=cds,
                        gemini_guard=True,
                    )
                    if picked is not None and warn is None:
                        target_acct = picked
                        decision = "quota_error_429_switch"
                        note = hit.get("line_summary") or ("检测到 %s 组 429，切换至双组健康账号" % inferred_group)
                        if not dry_run:
                            ok, _res = switch_desktop_and_cli(
                                picked,
                                work_state,
                                "quota_error_429",
                                active_email,
                                now=now,
                                cli_only=cli_only,
                                no_reload=args.no_reload,
                                sync_cursor_flag=sync_cursor_flag,
                                notify=not args.no_notify,
                                force=args.force,
                                extra_logs=extra_logs,
                            )
                            action = "switched" if ok else "error"
                            if not ok:
                                decision = "switch_failed"
                                save_state(work_state)
                    else:
                        decision = "cross_group_429_isolated"
                        note = "检测到 %s 组 429（已仅隔离 %s 组），%s 组仍健康暂不切号" % (
                            inferred_group,
                            inferred_group,
                            norm_target,
                        )
                        if not dry_run:
                            log(
                                "CROSS_GROUP_429_ISOLATED active=%s inferred_group=%s target_group=%s"
                                % (affected or "?", inferred_group, norm_target)
                            )
                            save_state(work_state)
            else:
                if stair_enabled:
                    picked, picked_score, _, _, _ = pick_healthy_stair(
                        stairs,
                        exclude_email=affected,
                        now=now,
                        group=args.group,
                        cooldowns=cds,
                        require_upgrade=False,
                    )
                else:
                    picked, picked_score, _ = pick_healthy(
                        args.threshold,
                        exclude_email=affected,
                        now=now,
                        group=args.group,
                        cooldowns=cds,
                        allow_fallback=False,
                    )
                if picked is not None:
                    target_acct = picked
                    decision = "quota_error_429_switch"
                    note = hit.get("line_summary") or "检测到 429 额度错误"
                    if not dry_run:
                        ok, _res = switch_desktop_and_cli(
                            picked,
                            work_state,
                            "quota_error_429",
                            active_email,
                            now=now,
                            cli_only=cli_only,
                            no_reload=args.no_reload,
                            sync_cursor_flag=sync_cursor_flag,
                            notify=not args.no_notify,
                            force=args.force,
                            extra_logs=extra_logs,
                        )
                        action = "switched" if ok else "error"
                        if not ok:
                            decision = "switch_failed"
                            save_state(work_state)
                        elif stair_enabled:
                            if align_gemini_stage_on_enter(work_state, picked.get("email"), picked_score, stairs, now=now):
                                save_state(work_state)
                else:
                    decision = "pool_exhausted"
                    note = "检测到 429 额度错误，但池中无其他未隔离健康账号"
                    _log_pool_exhausted(work_state, args.group, active_email, note, now, dry_run)
                    if not dry_run:
                        work_state.pop("pending_switch", None)
                        save_state(work_state)
    elif schema_drift:
        decision = "schema_drift_hold"
        note = desktop_reason or "accounts.json 结构异常，暂不切换"
        if (healed or stage_resets) and not dry_run:
            save_state(work_state)
    else:
        a_quarantined = quarantine_left(cds, active_email, now, group=args.group) > 0
        a_unusable = (active_acct is None) or (not usable(active_acct))
        a_eff = active_score.get("effective_frac")
        a_models_min = active_score.get("models_min_frac")
        effective_floor = float(active_stage["floor"]) if stair_enabled else float(args.threshold)
        a_below = bool(active_score["known"] and a_eff is not None and a_eff <= effective_floor)

        if a_unusable or a_quarantined or a_below:
            is_zero_depleted = bool(
                active_score["known"]
                and (
                    (a_eff is not None and a_eff <= 0.0)
                    or (a_models_min is not None and a_models_min <= 0.0)
                )
            )
            if stair_enabled:
                urgent = a_unusable or a_quarantined or is_zero_depleted
                is_stair_step = bool(
                    (not a_unusable)
                    and (not a_quarantined)
                    and (not is_zero_depleted)
                    and a_below
                )
                picked, picked_score, _, _, _picked_tier_floor = pick_healthy_stair(
                    stairs,
                    exclude_email=active_email,
                    now=now,
                    group=args.group,
                    cooldowns=cds,
                    active_eff=a_eff,
                    require_upgrade=is_stair_step,
                    min_delta=STAIR_MIN_DELTA,
                )
            else:
                urgent = (
                    a_unusable
                    or a_quarantined
                    or bool(
                        active_score["known"]
                        and (
                            (a_eff is not None and a_eff <= args.urgent_threshold)
                            or (a_models_min is not None and a_models_min <= 0.0)
                        )
                    )
                )
                is_stair_step = False
                picked, picked_score, _ = pick_healthy(
                    args.threshold,
                    exclude_email=active_email,
                    now=now,
                    group=args.group,
                    cooldowns=cds,
                    allow_fallback=False,
                )
                if (
                    picked is not None
                    and (not a_unusable)
                    and (not a_quarantined)
                    and picked_score["known"]
                    and active_score["known"]
                    and (picked_score.get("effective_frac") or 0.0) <= (a_eff or 0.0)
                    and (picked_score.get("effective_frac") or 0.0) <= args.threshold
                ):
                    picked = None

            if picked is None:
                decision = "pool_exhausted"
                if stair_enabled:
                    note = active_reason or (
                        "当前账号触发阶梯下限 %.0f%%，但池中无更高档或至少高 %.0f%% 的健康候选"
                        % (effective_floor * 100, STAIR_MIN_DELTA * 100)
                    )
                else:
                    note = active_reason or "当前账号额度低于阈值，但池中无更健康账号"
                _log_pool_exhausted(work_state, args.group, active_email, note, now, dry_run)
                if not dry_run:
                    work_state.pop("pending_switch", None)
                    save_state(work_state)
            elif (
                (not a_unusable)
                and (not pin_unlocked_now)
                and (last_sw.get("trigger") != "manual_switch_to")
                and (now - last_ts) < MIN_SWITCH_INTERVAL_THRESHOLD
            ):
                decision = "threshold_cooldown"
                note = "触发阈值但处于 %ds 防抖冷却期" % MIN_SWITCH_INTERVAL_THRESHOLD
                if not dry_run:
                    save_state(work_state)
            else:
                deferred = False
                trigger = "threshold_urgent" if urgent else ("threshold_cli" if cli_only else "threshold_idle")
                if (not urgent) and (not cli_only):
                    busy, busy_reason = is_desktop_busy(idle_seconds=args.idle_seconds, now=now)
                    if busy:
                        pend = work_state.get("pending_switch") or {}
                        first_ts = int(pend.get("first_seen_ts") or now)
                        if (now - first_ts) < args.idle_max_wait:
                            deferred = True
                            decision = "deferred_busy"
                            note = "客户端正在生成中(%s)，等待空闲(已等 %ds/%ds)" % (
                                busy_reason,
                                int(now - first_ts),
                                int(args.idle_max_wait),
                            )
                            if not dry_run:
                                work_state["pending_switch"] = {
                                    "first_seen_ts": first_ts,
                                    "target": picked.get("email"),
                                    "reason": busy_reason,
                                }
                                save_state(work_state)
                        else:
                            trigger = "threshold_max_wait"

                if not deferred:
                    target_acct = picked
                    decision = trigger
                    if not dry_run:
                        prev_cds = copy.deepcopy(work_state.get("account_cooldowns"))
                        q_s = 0
                        if active_email:
                            q_s = STAIR_DEBOUNCE_SECONDS if is_stair_step else _quarantine_secs_from_score(active_score, now)
                            set_account_cooldown(
                                work_state,
                                active_email,
                                now + q_s,
                                trigger,
                                now=now,
                                group=args.group,
                            )
                        ok, _res = switch_desktop_and_cli(
                            picked,
                            work_state,
                            trigger,
                            active_email,
                            now=now,
                            cli_only=cli_only,
                            no_reload=args.no_reload,
                            sync_cursor_flag=sync_cursor_flag,
                            notify=not args.no_notify,
                            force=args.force,
                            extra_logs=extra_logs,
                        )
                        action = "switched" if ok else "error"
                        if not ok:
                            if prev_cds is None:
                                work_state.pop("account_cooldowns", None)
                            else:
                                work_state["account_cooldowns"] = prev_cds
                            decision = "switch_failed"
                            if healed or stage_resets:
                                save_state(work_state)
                        elif stair_enabled:
                            advanced = False
                            if a_below and (not a_unusable) and (not a_quarantined):
                                new_stage = advance_gemini_stage(
                                    work_state,
                                    active_email,
                                    active_score,
                                    stairs,
                                    now=now,
                                )
                                advanced = True
                                log(
                                    "STAIR_STEP_OUT from=%s to=%s eff=%s next_stage=%s(%.0f%%) debounce=%ds"
                                    % (
                                        active_email,
                                        picked.get("email"),
                                        a_eff,
                                        format_tier_label(new_stage["floor"]),
                                        new_stage["floor"] * 100,
                                        q_s if active_email else 0,
                                    )
                                )
                            aligned = align_gemini_stage_on_enter(
                                work_state,
                                picked.get("email"),
                                picked_score,
                                stairs,
                                now=now,
                            )
                            if advanced or aligned:
                                save_state(work_state)
        else:
            if (not cli_only) and desktop_acct is not None and not in_sync_cli:
                decision = "sync_cli_to_desktop"
                target_acct = desktop_acct
                note = "桌面端健康，仅对齐 CLI 凭据（不重启桌面端）"
                if not dry_run:
                    work_state.pop("pending_switch", None)
                    ok_cli, res_cli = _safe_sync_cli_only(
                        desktop_acct,
                        cli_email,
                        no_reload=args.no_reload,
                        sync_cursor_flag=sync_cursor_flag,
                        force=args.force,
                    )
                    if ok_cli:
                        save_state(work_state)
                        log("CLI_SYNC_TO_DESKTOP %s -> %s" % (cli_email, desktop_email))
                        action = "cli_synced"
                    else:
                        decision = "switch_failed"
                        action = "error"
                        note = res_cli.get("error") or "CLI 凭据同步失败"
                        save_state(work_state)
            else:
                decision = "pool_keep"
                target_acct = active_acct
                if not dry_run:
                    work_state.pop("pending_switch", None)
                    if args.force and active_acct is not None:
                        ok_cli, res_cli = _safe_sync_cli_only(
                            active_acct,
                            cli_email,
                            no_reload=args.no_reload,
                            sync_cursor_flag=sync_cursor_flag,
                            force=True,
                        )
                        if ok_cli:
                            action = "forced"
                        else:
                            decision = "switch_failed"
                            action = "error"
                            note = res_cli.get("error") or "CLI 强制同步失败"
                    elif cli_only and sync_cursor_flag and active_acct is not None:
                        sync_cursor(active_acct)
                    save_state(work_state)

    if state_dirty and not dry_run and not saved_in_eval:
        save_state(work_state)

    want_email = target_acct.get("email") if target_acct else None
    if cli_only:
        in_sync = bool(
            cli_email
            and want_email
            and cli_email.strip().lower() == want_email.strip().lower()
        )
    else:
        in_sync = bool(
            desktop_email
            and cli_email
            and want_email
            and desktop_email.strip().lower() == cli_email.strip().lower() == want_email.strip().lower()
        )
    score_summary = {
        "weekly_5h": None if active_score["weekly_5h"] is None else round(active_score["weekly_5h"], 4),
        "models_min_frac": None if active_score["models_min_frac"] is None else round(active_score["models_min_frac"], 4),
        "effective_frac": None if active_score["effective_frac"] is None else round(active_score["effective_frac"], 4),
        "zero_models": active_score.get("zero_models") or [],
        "stale": active_score["stale"],
    }
    cds = work_state.get("account_cooldowns") or {}
    gemini_stages = copy.deepcopy(work_state.get("gemini_stages") or {}) if stair_enabled else {}
    manual_pin_status = _format_manual_pin_status(work_state.get("manual_pin"), now=now)
    status = {
        "ok": True,
        "mode": args.mode,
        "cli_only": cli_only,
        "decision": decision,
        "action": action,
        "desktop_account": desktop_email,
        "desktop_reason": (active_reason or None) if cli_only else (desktop_reason or None),
        "desktop_reason_code": active_reason_code if cli_only else desktop_meta.get("reason_code"),
        "cli_account": cli_email,
        "cli_source": cli_src,
        "cli_reason": (active_reason or None) if cli_only else None,
        "active_account": cli_email if cli_only else desktop_email,
        "target_account": want_email,
        "in_sync": in_sync,
        "threshold": args.threshold,
        "urgent_threshold": args.urgent_threshold,
        "quota_group": args.group,
        "stair_enabled": stair_enabled,
        "stair_thresholds": [round(float(x), 4) for x in stairs] if stair_enabled else None,
        "pool_tier": format_tier_label(pool_tier_floor) if stair_enabled else None,
        "pool_tier_floor": pool_tier_floor if stair_enabled else None,
        "active_stage": active_stage,
        "gemini_stages": gemini_stages if stair_enabled else None,
        "manual_pin": manual_pin_status,
        "active_quota": score_summary,
        "desktop_quota": score_summary,
        "cooldowns": cds,
        "pending_switch": work_state.get("pending_switch"),
        "pool": describe_table(
            full_table,
            desktop_email,
            cli_email,
            cooldowns=cds,
            now=now,
            threshold=score_threshold,
            group=args.group,
            stairs=stairs if stair_enabled else None,
            gemini_stages=gemini_stages if stair_enabled else None,
            burn_through_seconds=burn_through_s,
        ),
        "note": note or None,
    }
    if schema_drift:
        status["warning"] = "schema_drift"
    return status


def _evaluate_legacy(args, state, now, dry_run=False):
    source = args.source or "auto"
    follow_acct, reason, meta = tools_active_account(source)
    have_email, have_src = cli_identity()
    pool = list_accounts()
    by_email = {(a.get("email") or "").lower(): a for a in pool}
    cur_acct = by_email.get((have_email or "").lower())
    cur_score = quota_score(cur_acct, now, args.group) if cur_acct else {"known": False, "effective_frac": None, "weekly_5h": None, "models_min_frac": None, "stale": True}
    tgt_score = quota_score(follow_acct, now, args.group) if follow_acct else {"known": False, "effective_frac": None, "weekly_5h": None, "models_min_frac": None, "stale": True}
    schema_drift = (meta.get("reason_code") == "missing_field") and bool(pool)
    cds = prune_cooldowns(state, now=now)
    _p, _ps, table = pick_healthy(args.threshold, exclude_email=None, now=now, group=args.group, cooldowns=cds)

    def depleted(score, acct):
        if acct is None or not usable(acct):
            return True
        if not score["known"]:
            return False
        eff = score.get("effective_frac")
        return eff is not None and eff <= args.threshold

    desired, decision, note = None, None, None
    if args.mode == "follow":
        desired, decision = follow_acct, "follow_tools"
    elif args.mode == "quota":
        if depleted(cur_score, cur_acct):
            picked, _, _ = pick_healthy(args.threshold, exclude_email=have_email, now=now, group=args.group, cooldowns=cds)
            if picked is not None:
                desired, decision = picked, "quota_switch"
            else:
                desired, decision = cur_acct or follow_acct, "quota_hold"
                note = "当前账号额度不足，但池子里没有更健康的账号"
        else:
            desired, decision = cur_acct, "quota_keep"
    else:  # hybrid
        if follow_acct is not None and not depleted(tgt_score, follow_acct):
            desired, decision = follow_acct, "follow_tools"
        elif cur_acct is not None and not depleted(cur_score, cur_acct):
            desired, decision = cur_acct, "keep_healthy_cli"
            note = "Tools 目标账号不可用或额度耗尽，保持 CLI 现有健康账号"
        else:
            picked, _, _ = pick_healthy(args.threshold, exclude_email=have_email, now=now, group=args.group, cooldowns=cds)
            desired = picked or cur_acct or follow_acct
            decision = "quota_switch" if picked else ("quota_hold" if desired else None)

    if desired is None:
        return {"ok": False, "reason": reason, "meta": meta, "cli_account": have_email}, 3

    want_email = desired.get("email")
    in_sync = bool(have_email) and have_email.strip().lower() == (want_email or "").strip().lower()
    if not dry_run and (not in_sync or args.force):
        sync_cli_only(desired, no_reload=args.no_reload, sync_cursor_flag=args.sync_cursor, force=args.force)
        state["last_switch_ts"] = int(now)
        state["last_switch"] = {"from": have_email, "to": want_email, "decision": decision}
        save_state(state)

    return {
        "ok": True,
        "mode": args.mode,
        "decision": decision,
        "desktop_account": follow_acct.get("email") if follow_acct else meta.get("raw_email"),
        "cli_account": have_email,
        "cli_source": have_src,
        "target_account": want_email,
        "in_sync": in_sync,
        "threshold": args.threshold,
        "quota_group": args.group,
        "warning": "schema_drift" if schema_drift else None,
        "pool": describe_table(table, meta.get("raw_email"), have_email, cooldowns=cds, now=now, threshold=args.threshold, group=args.group),
        "note": note,
    }, (0 if in_sync else 2)


def _print_check(status):
    if status.get("cli_only"):
        print("模式           : %s (cli-only)" % status.get("mode"))
        print("CLI   当前账号 : %s  (来源 %s)%s" % (
            status.get("cli_account"),
            status.get("cli_source"),
            ("  (%s)" % status["cli_reason"]) if status.get("cli_reason") else "",
        ))
        aq = status.get("active_quota") or status.get("desktop_quota")
        if aq:
            print("CLI   额度     : weekly_5h=%s models_min=%s effective=%s zero=%s" % (
                aq.get("weekly_5h"), aq.get("models_min_frac"), aq.get("effective_frac"), aq.get("zero_models"),
            ))
    else:
        print("模式           : %s" % status.get("mode"))
        print("桌面端当前账号 : %s%s" % (
            status.get("desktop_account"),
            ("  (%s)" % status["desktop_reason"]) if status.get("desktop_reason") else "",
        ))
        print("CLI   当前账号 : %s  (来源 %s)" % (status.get("cli_account"), status.get("cli_source")))
        dq = status.get("desktop_quota")
        if dq:
            print("桌面端额度     : weekly_5h=%s models_min=%s effective=%s zero=%s" % (
                dq.get("weekly_5h"), dq.get("models_min_frac"), dq.get("effective_frac"), dq.get("zero_models"),
            ))
    stair_enabled = bool(status.get("stair_enabled"))
    if stair_enabled:
        ast = status.get("active_stage") or {}
        print("阶梯水位       : pool_tier=%s  stage=%s  floor=%.0f%%  burn_through=%s" % (
            status.get("pool_tier") or "exhausted",
            ast.get("stage_label") or "-",
            float(ast.get("floor") or 0.0) * 100,
            "是" if ast.get("burn_through") else "否",
        ))
    pool_rows = status.get("pool") or []
    if pool_rows:
        if stair_enabled:
            stairs_desc = "/".join("%.0f%%" % (float(x) * 100) for x in (status.get("stair_thresholds") or []))
            print("额度池 (%s)    : 阶梯=[%s]  pool_tier=%s" % (
                status.get("quota_group"), stairs_desc, status.get("pool_tier") or "exhausted",
            ))
        else:
            print("额度池 (%s)    : 阈值=%.0f%%" % (status.get("quota_group"), (status.get("threshold") or 0) * 100))
        for row in pool_rows:
            marks = []
            if row.get("is_desktop_account"):
                marks.append("桌面端")
            if row.get("is_cli_account"):
                marks.append("CLI")
            if stair_enabled:
                t_lbl = row.get("tier_label") or ""
                s_lbl = row.get("stage_label") or ""
                if t_lbl:
                    marks.append(t_lbl if (not s_lbl or s_lbl == t_lbl) else "%s(档:%s)" % (t_lbl, s_lbl))
                if row.get("burn_through"):
                    marks.append("直烧")
            if row.get("quarantine_left_s"):
                q_s = int(row["quarantine_left_s"])
                marks.append("隔离%ds(%s)" % (q_s, format_duration_short(q_s) or ("%ds" % q_s)))
                if row.get("below_threshold") and (row.get("reset_left_s") or 0) > q_s:
                    marks.append("待重置%s(%ds)" % (row.get("reset_left_human"), row["reset_left_s"]))
            elif stair_enabled and row.get("bottleneck_reset_left_human"):
                win_tag = row.get("bottleneck_window") or ""
                win_prefix = "wk" if win_tag == "weekly" else (win_tag or "rst")
                marks.append("%s剩%s" % (win_prefix, row["bottleneck_reset_left_human"]))
            elif row.get("below_threshold"):
                if row.get("reset_left_s"):
                    marks.append("待重置%s(%ds)" % (row.get("reset_left_human"), row["reset_left_s"]))
                else:
                    marks.append("低于阈值(待刷新)")
            tag = ("  ← " + "/".join(marks)) if marks else ""
            print("  %-28s w5h=%-7s mod=%-7s eff=%-7s%s" % (
                row.get("email"), row.get("weekly_5h"), row.get("models_min_frac"), row.get("effective_frac"), tag,
            ))
    mp = status.get("manual_pin") or {}
    if mp.get("active"):
        rem_s = mp.get("remaining_seconds") or 0
        print("Manual Pin     : 锁定中 (%s, 来源=%s, 剩余=%s)" % (
            mp.get("email"),
            mp.get("source") or "?",
            format_duration_short(rem_s) or ("%ds" % rem_s),
        ))
    if status.get("warning") == "schema_drift":
        print("⚠ 读不到 accounts.json 当前账号字段，保持凭据不动")
    print("决策           : %s -> %s" % (status.get("decision"), status.get("target_account")))
    print("状态           : %s" % ("一致 ✅" if status.get("in_sync") else "不一致 ❌ 需要同步"))
    if status.get("note"):
        print("备注           : %s" % status["note"])


def _handle_switch_to(args):
    email = (args.switch_to or "").strip().lower()
    if not is_account_allowed(email):
        msg = "Account excluded or not allowed by policy: %s" % email
        if args.json:
            print(json.dumps({"ok": False, "action": "error", "error": msg}, ensure_ascii=False))
        else:
            print("ERROR %s" % msg, file=sys.stderr)
        return 4
    by_email = {(a.get("email") or "").lower(): a for a in list_accounts()}
    acct = by_email.get(email)
    if not acct or not usable(acct):
        msg = "账号不存在或不可用: %s" % email
        if args.json:
            print(json.dumps({"ok": False, "action": "error", "error": msg}, ensure_ascii=False))
        else:
            print("ERROR %s" % msg, file=sys.stderr)
        return 3
    extra_logs = getattr(args, "extra_log", None) or []
    pin_ttl = _resolve_pin_ttl(args)
    with acquire_lock(nonblocking=False):
        now = time.time()
        state = load_state()
        if args.cli_only:
            from_email, _ = cli_identity()
        else:
            _, _, meta = tools_active_account("classic")
            from_email = meta.get("raw_email")
        ok, res = switch_desktop_and_cli(
            acct,
            state,
            "manual_switch_to",
            from_email,
            now=now,
            cli_only=args.cli_only,
            no_reload=args.no_reload,
            sync_cursor_flag=True,
            notify=not args.no_notify,
            force=True,
            extra_logs=extra_logs,
        )
        if not ok:
            if args.json:
                print(json.dumps({"ok": False, "action": "error", "error": res.get("error")}, ensure_ascii=False))
            else:
                print("ERROR 切换失败: %s" % res.get("error"), file=sys.stderr)
            return 4
        pin_obj = {
            "email": acct.get("email"),
            "pinned_at": int(now),
            "expires_at": int(now) + pin_ttl,
            "ttl_seconds": pin_ttl,
            "source": "cli",
        }
        state["manual_pin"] = pin_obj
        save_state(state)
        log("MANUAL_PIN_SET email=%s source=cli ttl=%ds" % (acct.get("email"), pin_ttl))
        if args.json:
            print(json.dumps({
                "ok": True,
                "switched_to": acct.get("email"),
                "cli_only": args.cli_only,
                "manual_pin": _format_manual_pin_status(pin_obj, now=now),
            }, ensure_ascii=False))
        elif args.cli_only:
            print("已切换 CLI 账号至: %s (cli_only=True, manual_pin=%ds)" % (acct.get("email"), pin_ttl))
        else:
            print("已切换双端账号至: %s (cli_only=%s, manual_pin=%ds)" % (acct.get("email"), args.cli_only, pin_ttl))
        return 0


def _handle_unpin(args):
    with acquire_lock(nonblocking=False):
        now = time.time()
        state = load_state()
        prev_pin = state.pop("manual_pin", None)
        if prev_pin is not None:
            save_state(state)
            prev_email = prev_pin.get("email") if isinstance(prev_pin, dict) else "?"
            log("MANUAL_PIN_CLEARED email=%s reason=manual_unpin" % (prev_email or "?"))
        else:
            prev_email = None
        if args.json:
            print(json.dumps({
                "ok": True,
                "action": "unpinned" if prev_pin else "not_pinned",
                "unpinned_email": prev_email,
                "manual_pin": _format_manual_pin_status(None, now=now),
            }, ensure_ascii=False))
        elif prev_pin:
            print("已解除 Manual Pin 锁定: %s（交回 Gemini 池守护）" % (prev_email or "?"))
        else:
            print("当前未处于 Manual Pin 锁定状态")
        return 0


def _handle_rotate(args):
    def _emit(payload, human_msg=None, is_error=False):
        if args.json:
            print(json.dumps(payload, ensure_ascii=False))
        elif human_msg:
            print(human_msg, file=(sys.stderr if is_error else sys.stdout))

    cli_only = bool(getattr(args, "cli_only", False))
    extra_logs = getattr(args, "extra_log", None) or []
    expected_raw = (getattr(args, "expected_current", None) or "").strip()
    expected_low = expected_raw.lower()
    rotate_reason = getattr(args, "rotate_reason", None) or "manual"
    trigger = "rotate_%s" % rotate_reason

    with acquire_lock(nonblocking=False):
        now = time.time()
        state = load_state()
        cli_email, _ = cli_identity()
        by_email = {(a.get("email") or "").lower(): a for a in list_accounts()}
        rot_stairs = parse_stair_thresholds(getattr(args, "stair_thresholds", None), group=args.group)
        rot_threshold = rot_stairs[0] if rot_stairs else args.threshold
        healed = reconcile_cooldowns(state, by_email, args.group, rot_threshold, now=now, stairs=rot_stairs)
        cds = state.get("account_cooldowns") or {}
        if healed:
            log("COOLDOWN_RECONCILE %s" % ", ".join("%s:%s" % (em, act) for em, act in healed))
            save_state(state)

        if cli_only:
            desktop_email = None
            cur_email = cli_email
            cur_acct = by_email.get((cur_email or "").lower())
        else:
            cur_acct, _, meta = tools_active_account("classic")
            desktop_email = (cur_acct or {}).get("email") or meta.get("raw_email")
            cur_email = desktop_email or cli_email
            if cur_acct is None and cur_email:
                cur_acct = by_email.get(cur_email.lower())

        # Branch 1: already rotated by background daemon (prevent A -> B -> C double-hop)
        if expected_low and cur_email and cur_email.strip().lower() != expected_low:
            final_cli = cli_email
            if (
                not cli_only
                and cur_acct is not None
                and usable(cur_acct)
                and (cli_email or "").strip().lower() != (desktop_email or "").strip().lower()
            ):
                sync_cli_only(
                    cur_acct,
                    no_reload=args.no_reload,
                    sync_cursor_flag=True,
                    force=False,
                )
                reap_orphan_sidecars()
                final_cli = cur_acct.get("email") or cur_email
            elif not final_cli:
                final_cli = cur_email

            payload = {
                "ok": True,
                "action": "already_rotated",
                "from_account": expected_raw,
                "to_account": cur_email,
                "desktop_account": desktop_email,
                "cli_account": final_cli,
                "group": args.group,
            }
            _emit(payload, "后台守护已提前切号: %s -> %s" % (expected_raw, cur_email))
            return 0

        # Branch 2: desktop streaming busy guard
        if (
            not cli_only
            and getattr(args, "respect_busy", False)
            and not getattr(args, "force_desktop", False)
        ):
            busy, busy_reason = is_desktop_busy(idle_seconds=args.idle_seconds, now=now)
            if busy:
                payload = {
                    "ok": False,
                    "action": "desktop_busy",
                    "reason": busy_reason,
                    "from_account": cur_email,
                    "desktop_account": desktop_email,
                    "cli_account": cli_email,
                    "idle_seconds": args.idle_seconds,
                }
                _emit(
                    payload,
                    "桌面端正在流式生成中 (%s)，暂未切号（可加 --force-desktop 强制切换）" % busy_reason,
                    is_error=True,
                )
                return 3

        # Branch 3: select healthy candidate (prefer gemini-safe on claude/gpt)
        best, _best_score, table, warn = pick_rotate_candidate(
            args.threshold,
            exclude_email=cur_email,
            now=now,
            group=args.group,
            cooldowns=cds,
            gemini_guard=True,
        )
        if best is None and rot_stairs:
            best, _best_score, table, _, _ = pick_healthy_stair(
                rot_stairs,
                exclude_email=cur_email,
                now=now,
                group="gemini",
                cooldowns=cds,
                require_upgrade=False,
            )
        if best is None:
            payload = {
                "ok": False,
                "action": "no_healthy_candidate",
                "from_account": cur_email,
                "desktop_account": desktop_email,
                "cli_account": cli_email,
                "group": args.group,
                "threshold": args.threshold,
                "accounts": describe_table(
                    table,
                    desktop_email,
                    cli_email,
                    cooldowns=cds,
                    now=now,
                    threshold=args.threshold,
                    group=args.group,
                ),
            }
            _emit(
                payload,
                "池中无可用健康候选账号（group=%s, threshold=%.0f%%）" % (args.group, args.threshold * 100),
                is_error=True,
            )
            return 2

        # Branch 4: compute quarantine & execute switch
        q_arg = getattr(args, "quarantine_seconds", None)
        if q_arg is not None:
            quarantine_s = max(0, int(q_arg))
        elif rotate_reason == "quota_error":
            cur_score = quota_score(cur_acct, now=now, group=args.group, threshold=args.threshold) if cur_acct else _empty_score()
            quarantine_s = max(DEFAULT_QUARANTINE_SECONDS, _quarantine_secs_from_score(cur_score, now))
        else:
            quarantine_s = MIN_QUARANTINE_SECONDS

        if cur_email and quarantine_s > 0:
            cooldown_group = args.group if rotate_reason == "quota_error" else None
            set_account_cooldown(
                state,
                cur_email,
                now + quarantine_s,
                trigger,
                now=now,
                group=cooldown_group,
            )

        state.pop("manual_pin", None)
        ok, res = switch_desktop_and_cli(
            best,
            state,
            trigger,
            cur_email,
            now=now,
            cli_only=cli_only,
            no_reload=args.no_reload,
            sync_cursor_flag=True,
            notify=not args.no_notify,
            force=True,
            extra_logs=extra_logs,
        )
        if not ok:
            payload = {
                "ok": False,
                "action": "error",
                "error": res.get("error"),
                "from_account": cur_email,
                "to_account": best.get("email"),
            }
            _emit(payload, "切号失败: %s" % res.get("error"), is_error=True)
            return 4

        to_email = best.get("email")
        payload = {
            "ok": True,
            "action": "switched",
            "from_account": cur_email,
            "to_account": to_email,
            "desktop_account": None if cli_only else to_email,
            "cli_account": to_email,
            "group": args.group,
            "quarantined_seconds": quarantine_s,
            "cli_only": cli_only,
        }
        if warn:
            payload["warning"] = warn
        _emit(payload, "已切换账号: %s -> %s (group=%s)" % (cur_email or "?", to_email, args.group))
        return 0


def _pool_mtime_signature(paths):
    sig = []
    try:
        sig.append(("idx", os.stat(paths["ACCOUNTS_INDEX"]).st_mtime))
    except OSError:
        sig.append(("idx", 0.0))
    acct_dir = paths["ACCOUNTS_DIR"]
    try:
        dir_mtime = os.stat(acct_dir).st_mtime
        entries = []
        for name in sorted(os.listdir(acct_dir)):
            if not name.endswith(".json"):
                continue
            try:
                st = os.stat(os.path.join(acct_dir, name))
                entries.append((name, st.st_mtime, st.st_size))
            except OSError:
                pass
        sig.append(("dir", dir_mtime, tuple(entries)))
    except OSError:
        sig.append(("dir", 0.0, ()))
    return tuple(sig)


def run_watch(args):
    paths = get_paths()
    cli_only = bool(getattr(args, "cli_only", False))
    extra_logs = getattr(args, "extra_log", None) or []
    watch_lock_path = paths["LOCK_PATH"] + ".watch"
    os.makedirs(os.path.dirname(watch_lock_path), exist_ok=True)
    wfd = os.open(watch_lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(wfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(wfd)
        if exc.errno in (errno.EACCES, errno.EAGAIN):
            log("WARN 已有 watch 实例在运行，退出当前重复实例")
            return 0
        raise

    flags = {"stop": False, "wake": False}

    def _on_stop(_signum, _frame):
        flags["stop"] = True

    def _on_wake(_signum, _frame):
        flags["wake"] = True

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)
    signal.signal(signal.SIGUSR1, _on_wake)

    watch_stairs = parse_stair_thresholds(getattr(args, "stair_thresholds", None), group=args.group)
    stairs_str = ",".join("%.2f" % x for x in watch_stairs) if watch_stairs else "off"
    log("WATCH 启动 (mode=%s, cli_only=%s, threshold=%.2f, stairs=%s, poll=%.1fs, quota_poll=%.1fs, extra_logs=%d)" % (
        args.mode, cli_only, args.threshold, stairs_str, args.poll_seconds, args.quota_poll_seconds, len(extra_logs),
    ))

    with acquire_lock(nonblocking=False):
        st = load_state()
        scan_logs_for_quota_errors(st, now=time.time(), init_to_eof=True, cli_only=cli_only, extra_logs=extra_logs)
        evaluate_pool_once(args, st, now=time.time(), dry_run=False, init_log_eof=True, pre_hits=[])

    last_full_ts = time.time()
    last_sig = _pool_mtime_signature(paths)

    try:
        while not flags["stop"]:
            slept = 0.0
            while slept < args.poll_seconds and not flags["stop"] and not flags["wake"]:
                step = min(0.5, max(0.05, args.poll_seconds - slept))
                time.sleep(step)
                slept += step
            if flags["stop"]:
                break

            try:
                now = time.time()
                cur_sig = _pool_mtime_signature(paths)
                mtime_changed = cur_sig != last_sig
                last_sig = cur_sig

                with acquire_lock(nonblocking=False):
                    state = load_state()
                    hits = scan_logs_for_quota_errors(
                        state,
                        now=now,
                        init_to_eof=True,
                        cli_only=cli_only,
                        extra_logs=extra_logs,
                    )
                    due_full = (now - last_full_ts) >= args.quota_poll_seconds
                    pin_info = state.get("manual_pin")
                    pin_expired = _is_pin_expired(pin_info, now)
                    need_eval = bool(hits) or flags["wake"] or mtime_changed or bool(state.get("pending_switch")) or pin_expired or due_full
                    if need_eval:
                        evaluate_pool_once(args, state, now=now, dry_run=False, init_log_eof=True, pre_hits=hits)
                        last_full_ts = now
                        flags["wake"] = False
                    else:
                        save_state(state)
            except Exception as exc:
                log("ERROR watch 循环异常: %s | %s" % (redact_text(exc), redact_text(traceback.format_exc(limit=2))))
    finally:
        try:
            fcntl.flock(wfd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(wfd)
        log("WATCH 退出")
    return 0


def build_parser():
    ap = argparse.ArgumentParser(description="Antigravity 客户端 + CLI 统一账号池自动切换守护")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="只读检查当前双端状态与额度池")
    g.add_argument("--apply", action="store_true", help="执行一次检查并在需要时切换/同步")
    g.add_argument("--force", action="store_true", help="强制重写 CLI 凭据文件")
    g.add_argument("--watch", action="store_true", help="常驻守护监听 429 日志与额度变化")
    g.add_argument("--switch-to", metavar="EMAIL", help="手动双端切换到指定邮箱账号")
    g.add_argument("--rotate", action="store_true", help="切离当前账号并切换至下一个健康账号")
    g.add_argument("--unpin", action="store_true", help="解除当前 Manual Pin 手动切号锁定并交回守护")
    g.add_argument("--clear-cooldowns", action="store_true", help="清空单账号隔离冷却记录")
    ap.add_argument(
        "--pin-ttl",
        type=int,
        default=DEFAULT_MANUAL_PIN_TTL_SECONDS,
        metavar="SECONDS",
        help="手动切号 Manual Pin 锁定超时秒数（默认 %d）" % DEFAULT_MANUAL_PIN_TTL_SECONDS,
    )
    ap.add_argument("--expected-current", default="", metavar="EMAIL", help="--rotate 防双跳：若当前账号已不是该邮箱则返回 already_rotated")
    ap.add_argument("--rotate-reason", choices=["manual", "quota_error"], default="manual", help="--rotate 切号原因（决定默认原号冷却时长）")
    ap.add_argument("--quarantine-seconds", type=int, default=None, help="--rotate 显式指定原号冷却秒数（0 表示不写入冷却）")
    ap.add_argument("--respect-busy", action="store_true", help="--rotate 切号前检查桌面端是否在流式生成")
    ap.add_argument("--force-desktop", action="store_true", help="--rotate 无视 --respect-busy 强制双端切号")
    ap.add_argument("--mode", choices=["pool", "follow", "quota", "hybrid"], default="pool")
    ap.add_argument("--source", choices=["classic", "auto", "agy-binding", "target"], default=None)
    ap.add_argument("--group", default="gemini", help="监控额度分组（默认 gemini）")
    ap.add_argument("--threshold", type=float, default=0.15, help="百分比切换阈值（默认 0.15）")
    ap.add_argument("--stair-thresholds", default="0.20,0.10,0.05,0.00", help="Gemini 阶梯递减水位（逗号分隔降序，传 off 关闭）")
    ap.add_argument("--burn-through-seconds", type=int, default=STAIR_BURN_THROUGH_SECONDS, help="瓶颈重置临期直烧窗口秒数（默认 7200）")
    ap.add_argument("--urgent-threshold", type=float, default=0.05, help="紧急无视忙碌阈值（默认 0.05）")
    ap.add_argument("--poll-seconds", type=float, default=3.0, help="watch 模式日志轮询周期（秒）")
    ap.add_argument("--quota-poll-seconds", type=float, default=30.0, help="watch 模式全量额度巡检周期（秒）")
    ap.add_argument("--idle-seconds", type=float, default=60.0, help="判断桌面端生成空闲的静默秒数")
    ap.add_argument("--idle-max-wait", type=float, default=300.0, help="等待桌面端空闲最长秒数")
    ap.add_argument("--sync-cursor", action="store_true", help="同步 current_agy_account_id 游标")
    ap.add_argument("--no-reload", action="store_true", help="不触发 hub 重载标记")
    ap.add_argument("--no-notify", action="store_true", help="关闭桌面系统通知（Linux 纯 CLI 模式建议开启）")
    ap.add_argument("--cli-only", action="store_true", help="纯 CLI 主锚点模式（Linux/无桌面环境用：以 cli_identity() 为主锚点，跳过 antigravity-tools）")
    ap.add_argument("--extra-log", action="append", default=[], metavar="PATH_OR_GLOB", help="额外监听的 429 日志文件或通配路径（如 dsh/gemini CLI 日志），可重复指定")
    ap.add_argument("--jit", action="store_true", help="快速 JIT 路径：非阻塞对齐 CLI 凭据")
    ap.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.jit:
        return run_jit(args)

    if args.clear_cooldowns:
        with acquire_lock(nonblocking=False):
            state = load_state()
            state["account_cooldowns"] = {}
            state.pop("pending_switch", None)
            save_state(state)
        print("已清空所有账号隔离冷却记录")
        return 0

    if args.unpin:
        return _handle_unpin(args)

    if args.switch_to:
        return _handle_switch_to(args)

    if args.rotate:
        return _handle_rotate(args)

    if args.watch:
        return run_watch(args)

    dry_run = args.check or not (args.apply or args.force)
    if args.mode != "pool":
        now = time.time()
        if dry_run:
            status, rc = _evaluate_legacy(args, load_state(), now, dry_run=True)
        else:
            with acquire_lock(nonblocking=False):
                reap_orphan_sidecars()
                status, rc = _evaluate_legacy(args, load_state(), now, dry_run=False)
                if status.get("ok"):
                    rc = 0
        if not status.get("ok"):
            log("ABORT 找不到可用账号：%s" % status.get("reason"))
            if args.json:
                print(json.dumps(status, ensure_ascii=False))
            return rc
        if args.json:
            print(json.dumps(status, ensure_ascii=False))
        elif dry_run:
            _print_check(status)
        return rc

    if dry_run:
        status = evaluate_pool_once(args, load_state(), now=time.time(), dry_run=True, init_log_eof=True)
        if args.json:
            print(json.dumps(status, ensure_ascii=False))
        else:
            _print_check(status)
        return 0 if status.get("in_sync") else 2

    with acquire_lock(nonblocking=False):
        reap_orphan_sidecars()
        state = load_state()
        status = evaluate_pool_once(args, state, now=time.time(), dry_run=False, init_log_eof=True)
    if args.json:
        print(json.dumps(status, ensure_ascii=False))
    return 0 if status.get("action") != "error" else 4
