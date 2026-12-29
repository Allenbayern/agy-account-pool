# -*- coding: utf-8 -*-
"""Staircase switch decision engine (20%->10%->5%->0%), desktop busy guard, JIT sync, and manual actions."""

import contextlib
import copy
import datetime as _dt
import json
import sys
import time

from .config import (
    account_alias,
    DEFAULT_INELIGIBLE_QUARANTINE_SECONDS,
    DEFAULT_QUARANTINE_SECONDS,
    INELIGIBLE_CB_DEDUPE_SECONDS,
    MIN_QUARANTINE_SECONDS,
    MIN_SWITCH_INTERVAL_ERROR,
    MIN_SWITCH_INTERVAL_THRESHOLD,
    CURSOR_ROLLBACK_GUARD_SECONDS,
    SAFE_TARGET_FLOOR,
    STAIR_BURN_THROUGH_SECONDS,
    STAIR_DEBOUNCE_SECONDS,
    STAIR_MIN_DELTA,
    WEEKLY_RESET_SWITCH_MIN_ADVANTAGE_SECONDS,
    acquire_lock,
    get_effective_policy,
    is_account_allowed,
    is_work_lease_enabled,
    load_state,
    log,
    redact_text,
    save_state,
    write_active_quota_snapshot,
)
from .cooldown_policy import (
    _classify_delayed_prev_hit,
    _explicit_until_from_hit,
    _format_manual_pin_status,
    _hit_is_claude_for_pin,
    _is_claude_realtime_exhausted,
    _is_pin_expired,
    _quarantine_decision_from_score,
    _quarantine_secs_from_score,
    _resolve_pin_ttl,
    _safe_sync_cli_only,
    get_circuit_breaker_status,
    mark_acp_immediate_pid,
    record_auto_switch,
    record_fatal_risk_hits,
)
from .monitor import (
    advance_log_cursors_to_eof,
    is_cli_busy,
    is_desktop_busy,
    scan_logs_for_events,
    scan_logs_for_quota_errors,
)
from .quota import (
    _weekly_priority_key,
    advance_gemini_stage,
    align_gemini_stage_on_enter,
    cooldown_meta_from_score,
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
    tier_index_for_eff,
    tools_active_account,
    usable,
)
from .model_entitlement import (
    emit_gate_no_candidate_alert,
    is_account_entitlement_eligible,
    is_active_account_confirmed_invalid,
    is_dual_model_gate_enabled,
    should_probe_account,
    summarize_pool_entitlements,
    sync_pool_entitlements,
)
from .quota_probe import _empty_score
from .switcher import (
    cli_identity,
    reap_orphan_sidecars,
    switch_desktop_and_cli,
    sync_cli_only,
    sync_cursor,
    trigger_acp_reload_async,
)
from .work_lease import gate_switch_locked


def evaluate_weekly_reset_upgrade(
    active_score,
    cand_score,
    *,
    group="gemini",
    min_advantage_s=WEEKLY_RESET_SWITCH_MIN_ADVANTAGE_SECONDS,
    burn_through_seconds=STAIR_BURN_THROUGH_SECONDS,
    min_target_eff=SAFE_TARGET_FLOOR,
    recent_auto_switches=0,
    l1_open=False,
    l2_frozen=False,
    active_burn_through=False,
):
    """Unified pure guardrail for non-urgent proactive weekly_reset_upgrade."""
    if normalize_group(group) != "gemini":
        return False, "non_gemini_group"
    if l2_frozen:
        return False, "l2_frozen"
    if l1_open:
        return False, "l1_open"
    if int(recent_auto_switches or 0) > 0:
        return False, "recent_auto_switch_cooldown"
    if active_burn_through:
        return False, "active_burn_through"
    if not isinstance(active_score, dict) or not active_score.get("known"):
        return False, "active_unknown"
    if active_score.get("stale") or active_score.get("projected_reset"):
        return False, "active_untrusted_snapshot"
    if not active_score.get("has_weekly_bucket") or active_score.get("weekly_frac") is None:
        return False, "active_missing_weekly"
    active_wk_left = int(active_score.get("weekly_reset_left_s") or 0)
    if active_wk_left <= 0:
        return False, "active_weekly_not_future"
    active_eff = active_score.get("effective_frac")
    active_models_min = active_score.get("models_min_frac")
    active_usable = bool(
        active_eff is not None
        and float(active_eff) > 0.0
        and (active_models_min is None or float(active_models_min) > 0.0)
    )
    if active_usable and 0 < active_wk_left <= int(burn_through_seconds):
        return False, "active_weekly_imminent_burn"

    if not isinstance(cand_score, dict) or not cand_score.get("known"):
        return False, "cand_unknown"
    if cand_score.get("stale") or cand_score.get("projected_reset"):
        return False, "cand_untrusted_snapshot"
    if not cand_score.get("has_weekly_bucket") or cand_score.get("weekly_frac") is None:
        return False, "cand_missing_weekly"
    cand_wk_left = int(cand_score.get("weekly_reset_left_s") or 0)
    if cand_wk_left <= 0:
        return False, "cand_weekly_not_future"
    cand_eff = cand_score.get("effective_frac")
    cand_models_min = cand_score.get("models_min_frac")
    if cand_eff is None or float(cand_eff) <= float(min_target_eff) + 1e-12:
        return False, "cand_below_safe_floor"
    if cand_models_min is not None and float(cand_models_min) <= 0.0:
        return False, "cand_zero_model"
    if (cand_wk_left + max(0, int(min_advantage_s))) > active_wk_left:
        return False, "insufficient_weekly_advantage"
    return True, "ok"


def _has_meaningfully_shorter_weekly_reset(
    active_score,
    cand_score,
    min_advantage_s=WEEKLY_RESET_SWITCH_MIN_ADVANTAGE_SECONDS,
    burn_through_seconds=STAIR_BURN_THROUGH_SECONDS,
    min_target_eff=SAFE_TARGET_FLOOR,
):
    """True when both active and fresh candidate have future weekly resets and candidate is meaningfully sooner."""
    ok, _reason = evaluate_weekly_reset_upgrade(
        active_score,
        cand_score,
        group="gemini",
        min_advantage_s=min_advantage_s,
        burn_through_seconds=burn_through_seconds,
        min_target_eff=min_target_eff,
    )
    return ok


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



def _merge_probed_entitlements(target_state, snap_state, probed_emails):
    if not probed_emails or not isinstance(target_state, dict):
        return False
    snap_accts = ((snap_state or {}).get("entitlement_gate") or {}).get("accounts") or {}
    if not isinstance(snap_accts, dict):
        return False
    eg = target_state.setdefault("entitlement_gate", {})
    if not isinstance(eg, dict):
        eg = {}
        target_state["entitlement_gate"] = eg
    eg_accts = eg.setdefault("accounts", {})
    if not isinstance(eg_accts, dict):
        eg_accts = {}
        eg["accounts"] = eg_accts
    merged = False
    for em in probed_emails:
        if em in snap_accts:
            eg_accts[em] = copy.deepcopy(snap_accts[em])
            merged = True
    return merged


def _should_count_auto_switch_cb(work_state, from_email, to_email, trigger, now):
    """Avoid tripping L1 circuit breaker when re-syncing the exact same ineligible account."""
    if not isinstance(work_state, dict):
        return True
    from_low = (from_email or "").strip().lower()
    to_low = (to_email or "").strip().lower()
    if not from_low or not to_low:
        return True
    last_inelig = work_state.get("last_ineligible_switch")
    if isinstance(last_inelig, dict):
        li_from = (last_inelig.get("from") or "").strip().lower()
        li_to = (last_inelig.get("to") or "").strip().lower()
        li_ts = float(last_inelig.get("ts") or 0.0)
        if li_from == from_low and li_to == to_low and 0 <= (float(now) - li_ts) < float(INELIGIBLE_CB_DEDUPE_SECONDS):
            return False
    return True


def _has_active_ineligible_cooldown(cds, email, min_remaining_s, now):
    em_low = (email or "").strip().lower()
    if not em_low or not isinstance(cds, dict):
        return False
    info = cds.get(em_low)
    if not isinstance(info, dict):
        return False
    if str(info.get("reason") or "") != "account_ineligible":
        return False
    return (float(info.get("until") or 0.0) - float(now)) >= float(min_remaining_s)


def _merge_disk_state_diff(work_state, pre_disk, fresh_disk):
    """Apply concurrent disk mutations (pre_disk -> fresh_disk) onto work_state."""
    if not isinstance(work_state, dict) or not isinstance(fresh_disk, dict):
        return False
    pre = pre_disk if isinstance(pre_disk, dict) else {}
    changed = False
    for k in list(pre.keys()):
        if k not in fresh_disk and k in work_state:
            work_state.pop(k, None)
            changed = True
    for k, fval in fresh_disk.items():
        pval = pre.get(k)
        if fval == pval:
            continue
        if isinstance(fval, dict) and isinstance(pval, dict) and isinstance(work_state.get(k), dict):
            wsub = work_state[k]
            for sk in list(pval.keys()):
                if sk not in fval and sk in wsub:
                    wsub.pop(sk, None)
                    changed = True
            for sk, sfval in fval.items():
                if sfval != pval.get(sk):
                    wsub[sk] = copy.deepcopy(sfval)
                    changed = True
        else:
            work_state[k] = copy.deepcopy(fval)
            changed = True
    return changed


def run_jit(args):
    trigger_reload = False
    cli_only = bool(getattr(args, "cli_only", False))
    probe_acct = None
    snap_state = None
    jit_cli_email = None
    now = time.time()

    with acquire_lock(nonblocking=True) as acquired:
        if not acquired:
            return 0
        cli_email, _ = cli_identity()
        jit_cli_email = cli_email
        gate = gate_switch_locked("jit:cli_only" if cli_only else "jit:sync", trigger_reason="jit")
        if not gate.get("allowed"):
            return 0
        if cli_only:
            state = load_state()
            cb_status = get_circuit_breaker_status(state, now=now)
            if cb_status["l2_frozen"]:
                return 0
            by_email = {(a.get("email") or "").lower(): a for a in list_accounts()}
            gate_enabled = is_dual_model_gate_enabled()
            cur_acct = by_email.get((cli_email or "").lower())
            if gate_enabled and cur_acct is not None:
                need_p, why_p = should_probe_account(state, cur_acct, now=now)
                if why_p in ("new_account", "account_id_changed", "token_reimported", "recovered_from_external_disable", "reimported_file_changed"):
                    probe_acct = copy.deepcopy(cur_acct)
                    snap_state = copy.deepcopy(state)
            if probe_acct is None:
                jit_stairs = parse_stair_thresholds(getattr(args, "stair_thresholds", None), group=args.group)
                jit_burn_s = int(getattr(args, "burn_through_seconds", STAIR_BURN_THROUGH_SECONDS))
                jit_stair_enabled = bool(jit_stairs)
                jit_threshold = jit_stairs[0] if jit_stair_enabled else args.threshold
                healed = reconcile_cooldowns(state, by_email, args.group, jit_threshold, now=now, stairs=jit_stairs, emit_log=False)
                cds = state.get("account_cooldowns") or {}
                stage_resets = reconcile_gemini_stages(state, by_email, jit_stairs, now=now) if jit_stair_enabled else []
                if healed:
                    log("COOLDOWN_RECONCILE %s" % ", ".join("%s:%s" % (em, act) for em, act in healed))
                if stage_resets:
                    log("STAIR_STAGE_RESET %s" % ", ".join("%s:%s" % (em, act) for em, act in stage_resets))
                if healed or stage_resets:
                    save_state(state)
                trigger_reload = _run_jit_cli_decision_locked(
                    args, state, by_email, cds, cli_email, cur_acct, jit_stairs, jit_stair_enabled, jit_threshold, jit_burn_s, now
                )
        else:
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
                    trigger_reload = True
                    log(
                        "JIT_SYNC %s -> %s (hub_reload=%s)"
                        % (cli_email, want_email, "yes" if res.get("hub_reload") else "no")
                    )

    if probe_acct is not None and snap_state is not None:
        sync_res = sync_pool_entitlements(snap_state, [probe_acct], now=now, only_emails=[jit_cli_email])
        probed_emails = set((sync_res.get("reasons") or {}).keys())
        with acquire_lock(nonblocking=True) as acquired2:
            if not acquired2:
                return 0
            cli_email, _ = cli_identity()
            gate2 = gate_switch_locked("jit:cli_only", trigger_reason="jit")
            if not gate2.get("allowed"):
                return 0
            now2 = time.time()
            state = load_state()
            if sync_res.get("changed") and _merge_probed_entitlements(state, snap_state, probed_emails):
                save_state(state)
            cb_status = get_circuit_breaker_status(state, now=now2)
            if cb_status["l2_frozen"]:
                return 0
            by_email = {(a.get("email") or "").lower(): a for a in list_accounts()}
            cur_acct = by_email.get((cli_email or "").lower())
            jit_stairs = parse_stair_thresholds(getattr(args, "stair_thresholds", None), group=args.group)
            jit_burn_s = int(getattr(args, "burn_through_seconds", STAIR_BURN_THROUGH_SECONDS))
            jit_stair_enabled = bool(jit_stairs)
            jit_threshold = jit_stairs[0] if jit_stair_enabled else args.threshold
            healed = reconcile_cooldowns(state, by_email, args.group, jit_threshold, now=now2, stairs=jit_stairs, emit_log=False)
            cds = state.get("account_cooldowns") or {}
            stage_resets = reconcile_gemini_stages(state, by_email, jit_stairs, now=now2) if jit_stair_enabled else []
            if healed:
                log("COOLDOWN_RECONCILE %s" % ", ".join("%s:%s" % (em, act) for em, act in healed))
            if stage_resets:
                log("STAIR_STAGE_RESET %s" % ", ".join("%s:%s" % (em, act) for em, act in stage_resets))
            if healed or stage_resets:
                save_state(state)
            trigger_reload = _run_jit_cli_decision_locked(
                args, state, by_email, cds, cli_email, cur_acct, jit_stairs, jit_stair_enabled, jit_threshold, jit_burn_s, now2
            )

    if trigger_reload:
        trigger_acp_reload_async()
    return 0


def _run_jit_cli_decision_locked(
    args, state, by_email, cds, cli_email, cur_acct, jit_stairs, jit_stair_enabled, jit_threshold, jit_burn_s, now
):
    trigger_reload = False
    cb_status = get_circuit_breaker_status(state, now=now)
    cur_gate_invalid, cur_gate_reason = is_active_account_confirmed_invalid(state, cur_acct)
    cur_score = quota_score(cur_acct, now=now, group=args.group, threshold=jit_threshold) if cur_acct else _empty_score()
    cur_eff = cur_score.get("effective_frac")
    cur_models_min = cur_score.get("models_min_frac")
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
    cur_zero_depleted = bool(
        cur_score["known"]
        and (
            (cur_eff is not None and cur_eff <= 0.0)
            or (cur_models_min is not None and cur_models_min <= 0.0)
        )
    )
    cur_below = bool(
        cur_score["known"]
        and (
            (cur_eff is not None and cur_eff <= cur_floor)
            or ((not jit_stair_enabled) and cur_floor <= 0.0 and cur_zero_depleted)
        )
    )
    cur_unusable = (
        (cur_acct is None)
        or (not usable(cur_acct))
        or (bool(cli_email) and not is_account_allowed(cli_email))
        or cur_gate_invalid
    )
    pin_info = state.get("manual_pin")
    pin_active = False
    if isinstance(pin_info, dict) and cli_email and (pin_info.get("email") or "").strip().lower() == cli_email.strip().lower():
        if cur_gate_invalid:
            state.pop("manual_pin", None)
            log("MANUAL_PIN_CLEARED email=%s reason=dual_model_entitlement_invalid (%s)" % (cli_email, cur_gate_reason))
            save_state(state)
        elif _is_pin_expired(pin_info, now):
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
        and (not cur_gate_invalid)
        and (pin_active or (quarantine_left(cds, cli_email, now, group=args.group) <= 0 and not cur_below))
    )
    if not healthy:
        if cb_status["l1_open"] and not (cur_unusable or cur_zero_depleted):
            return False
        if jit_stair_enabled:
            picked, picked_score, _, _, _ = pick_healthy_stair(
                jit_stairs,
                exclude_email=cli_email,
                now=now,
                group=args.group,
                cooldowns=cds,
                require_upgrade=False,
                state=state,
            )
        else:
            picked, picked_score, _ = pick_healthy(
                args.threshold,
                exclude_email=cli_email,
                now=now,
                group=args.group,
                cooldowns=cds,
                allow_fallback=False,
                state=state,
            )
        if picked is None and cur_gate_invalid:
            emit_gate_no_candidate_alert(
                state,
                cli_email,
                cur_gate_reason,
                now=now,
                no_notify=bool(getattr(args, "no_notify", False)),
            )
            save_state(state)
        if picked is not None:
            ok, res = _safe_sync_cli_only(
                picked,
                cli_email,
                no_reload=args.no_reload,
                sync_cursor_flag=True,
                force=False,
            )
            if ok:
                state["last_switch_ts"] = int(now)
                state["last_switch"] = {
                    "from": cli_email,
                    "to": picked.get("email"),
                    "trigger": "jit_cli",
                    "ts": int(now),
                    "cli_only": True,
                }
                if jit_stair_enabled:
                    if cli_email and cur_below and (not cur_unusable):
                        advance_gemini_stage(
                            state,
                            cli_email,
                            cur_score,
                            jit_stairs,
                            now=now,
                        )
                    align_gemini_stage_on_enter(state, picked.get("email"), picked_score, jit_stairs, now=now)
                elif cli_email and (cur_zero_depleted or cur_below) and (not cur_unusable):
                    q_s = _quarantine_secs_from_score(cur_score, now)
                    set_account_cooldown(
                        state,
                        cli_email,
                        now + q_s,
                        "jit_zero_depleted" if cur_zero_depleted else "jit_below_threshold",
                        now=now,
                        group=args.group,
                        meta=cooldown_meta_from_score(cur_score),
                    )
                record_auto_switch(
                    state,
                    now=now,
                    no_notify=bool(getattr(args, "no_notify", False)),
                )
                save_state(state)
                trigger_reload = True
                log(
                    "JIT_CLI_SYNC %s -> %s (hub_reload=%s)"
                    % (cli_email, picked.get("email"), "yes" if res.get("hub_reload") else "no")
                )
    return trigger_reload


def _has_explicit_switch_intent(work_state, active_email, now):
    """Return True if an unexpired explicit manual switch intent targets active_email."""
    if not isinstance(work_state, dict):
        return False
    active_low = (active_email or "").strip().lower()
    if not active_low:
        return False
    intent = work_state.get("manual_switch_intent")
    if not isinstance(intent, dict):
        return False
    intent_email = (intent.get("email") or "").strip().lower()
    if not intent_email or intent_email != active_low:
        return False
    expires_at = intent.get("expires_at")
    if expires_at is not None:
        try:
            return float(now) < float(expires_at)
        except (TypeError, ValueError):
            return False
    ts = intent.get("ts")
    if ts is not None:
        try:
            ttl = float(intent.get("ttl_seconds") or 300)
            age = float(now) - float(ts)
            return 0.0 <= age < max(0.0, ttl)
        except (TypeError, ValueError):
            return False
    return False


def _cursor_rollback_intent_flags(work_state, active_email, now):
    """Return (is_manual_pin, is_explicit_intent) for active_email."""
    if not isinstance(work_state, dict):
        return False, False
    active_low = (active_email or "").strip().lower()
    if not active_low:
        return False, False
    pin_info = work_state.get("manual_pin")
    is_pin = (
        isinstance(pin_info, dict)
        and (pin_info.get("email") or "").strip().lower() == active_low
        and not _is_pin_expired(pin_info, now)
    )
    is_explicit = _has_explicit_switch_intent(work_state, active_low, now)
    return is_pin, is_explicit


def _audit_external_cred_change(
    expected_email,
    curr_email,
    work_state,
    *,
    now,
    in_guard_window,
    guard_age_s,
    is_manual_pin,
    is_explicit_intent,
    guard_blocked,
    rollback_action=None,
):
    """Emit structured redacted audit log when active CLI credential changes externally."""
    prev_low = (expected_email or "").strip().lower()
    curr_low = (curr_email or "").strip().lower()
    if not prev_low or not curr_low or prev_low == curr_low:
        return False
    last_sw = work_state.get("last_switch") if (isinstance(work_state, dict) and isinstance(work_state.get("last_switch"), dict)) else {}
    last_to = (last_sw.get("to") or "").strip().lower()
    payload = {
        "prev": account_alias(prev_low),
        "curr": account_alias(curr_low),
        "ts": _dt.datetime.fromtimestamp(float(now), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epoch": round(float(now), 3),
        "in_guard_window": bool(in_guard_window),
        "guard_age_s": None if guard_age_s is None else int(guard_age_s),
        "manual_pin": bool(is_manual_pin),
        "explicit_intent": bool(is_explicit_intent),
        "guard_blocked": bool(guard_blocked),
        "rollback_action": rollback_action,
        "last_switch_to": account_alias(last_to) if last_to else None,
        "last_switch_trigger": last_sw.get("trigger") or None,
    }
    log("EXTERNAL_CRED_CHANGE %s" % json.dumps(payload, ensure_ascii=False, sort_keys=True))
    return True


def _check_cursor_rollback_guard(
    work_state,
    active_acct,
    active_score,
    by_email,
    cds,
    group,
    score_threshold,
    now,
):
    """Protect a freshly switched healthy account from external CLI overwrite + cursor rollback."""
    if not isinstance(work_state, dict) or active_acct is None:
        return False, None, ""
    last_sw = work_state.get("last_switch")
    if not isinstance(last_sw, dict):
        return False, None, ""
    last_to = (last_sw.get("to") or "").strip().lower()
    active_email = (active_acct.get("email") or "").strip().lower()
    if not last_to or not active_email or last_to == active_email:
        return False, None, ""
    last_ts = float(work_state.get("last_switch_ts") or last_sw.get("ts") or 0)
    age_s = float(now) - last_ts
    if last_ts <= 0 or age_s < 0 or age_s >= float(CURSOR_ROLLBACK_GUARD_SECONDS):
        return False, None, ""
    is_pin, is_explicit = _cursor_rollback_intent_flags(work_state, active_email, now)
    if is_pin or is_explicit:
        return False, None, ""
    to_acct = by_email.get(last_to)
    if to_acct is None or not is_account_allowed(last_to) or not usable(to_acct):
        return False, None, ""
    if quarantine_left(cds, last_to, now, group=group) > 0:
        return False, None, ""
    if is_dual_model_gate_enabled() and not is_account_entitlement_eligible(work_state, last_to):
        return False, None, ""
    to_score = quota_score(to_acct, now=now, group=group, threshold=score_threshold)
    if not to_score.get("known"):
        return False, None, ""
    to_eff = to_score.get("effective_frac")
    active_eff = active_score.get("effective_frac") if isinstance(active_score, dict) else None
    min_healthy = max(float(score_threshold or 0.0), float(SAFE_TARGET_FLOOR))
    if to_eff is None or float(to_eff) <= min_healthy:
        return False, None, ""
    if active_eff is not None and float(active_eff) >= float(to_eff) - 0.05:
        return False, None, ""
    detail = "from=%s(eff=%s) kept=%s(eff=%s) age=%ds" % (
        account_alias(active_email),
        "n/a" if active_eff is None else ("%.1f%%" % (float(active_eff) * 100.0)),
        account_alias(last_to),
        "%.1f%%" % (float(to_eff) * 100.0),
        int(age_s),
    )
    return True, to_acct, detail


def _work_lease_hold_status(
    args,
    work_state,
    cli_only,
    stairs,
    stair_enabled,
    score_threshold,
    burn_through_s,
    now,
    gate,
):
    cli_email, cli_src = cli_identity()
    pool = list_accounts()
    by_email = {(a.get("email") or "").lower(): a for a in pool}
    if cli_only:
        desktop_email = None
        active_acct = by_email.get((cli_email or "").lower())
        active_email = cli_email
        in_sync = bool(cli_email)
    else:
        desktop_acct, _, desktop_meta = tools_active_account(args.source or "classic")
        desktop_email = desktop_acct.get("email") if desktop_acct else desktop_meta.get("raw_email")
        active_acct = desktop_acct or by_email.get((desktop_email or "").lower())
        active_email = desktop_email
        in_sync = bool(
            desktop_email
            and cli_email
            and desktop_email.strip().lower() == cli_email.strip().lower()
        )
    cds = work_state.get("account_cooldowns") or {}
    active_score = quota_score(active_acct, now=now, group=args.group, threshold=score_threshold) if active_acct else _empty_score()
    _, _, full_table = pick_healthy(score_threshold, exclude_email=None, now=now, group=args.group, cooldowns=cds)
    score_summary = {
        "weekly_5h": None if active_score["weekly_5h"] is None else round(active_score["weekly_5h"], 4),
        "models_min_frac": None if active_score["models_min_frac"] is None else round(active_score["models_min_frac"], 4),
        "effective_frac": None if active_score["effective_frac"] is None else round(active_score["effective_frac"], 4),
        "zero_models": active_score.get("zero_models") or [],
        "stale": active_score["stale"],
    }
    gemini_stages = copy.deepcopy(work_state.get("gemini_stages") or {}) if stair_enabled else {}
    return {
        "ok": True,
        "mode": args.mode,
        "cli_only": cli_only,
        "decision": "work_lease_hold",
        "action": "none",
        "desktop_account": desktop_email,
        "desktop_reason": None,
        "desktop_reason_code": "cli_only" if cli_only else None,
        "cli_account": cli_email,
        "cli_source": cli_src,
        "cli_reason": None,
        "active_account": active_email,
        "target_account": active_email,
        "in_sync": in_sync,
        "threshold": args.threshold,
        "urgent_threshold": args.urgent_threshold,
        "quota_group": args.group,
        "stair_enabled": stair_enabled,
        "stair_thresholds": [round(float(x), 4) for x in stairs] if stair_enabled else None,
        "pool_tier": None,
        "pool_tier_floor": None,
        "active_stage": None,
        "gemini_stages": gemini_stages if stair_enabled else None,
        "manual_pin": _format_manual_pin_status(work_state.get("manual_pin"), now=now),
        "circuit_breaker": get_circuit_breaker_status(work_state, now=now),
        "acp_reload_requested": False,
        "work_lease": gate,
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
        "note": "work_lease 租约生效中 (%s)，禁止自动切号或改写凭据" % gate.get("reason"),
    }


def evaluate_pool_once(
    args,
    state,
    now=None,
    dry_run=False,
    init_log_eof=True,
    pre_hits=None,
    pre_fatal_hits=None,
):
    now = now if now is not None else time.time()
    cli_only = bool(getattr(args, "cli_only", False))
    extra_logs = getattr(args, "extra_log", None) or []
    stairs = parse_stair_thresholds(getattr(args, "stair_thresholds", None), group=args.group)
    burn_through_s = int(getattr(args, "burn_through_seconds", STAIR_BURN_THROUGH_SECONDS))
    stair_enabled = bool(stairs)
    score_threshold = stairs[0] if stair_enabled else args.threshold

    gate_enabled = is_dual_model_gate_enabled()
    ent_sync = {"changed": False}
    snap_state = None
    pre_disk_state = None
    probed_emails = set()

    if not dry_run and gate_enabled:
        with acquire_lock(nonblocking=False):
            gate = gate_switch_locked("daemon:evaluate_pool_once", trigger_reason="daemon")
            if not gate.get("allowed"):
                return _work_lease_hold_status(
                    args,
                    state,
                    cli_only,
                    stairs,
                    stair_enabled,
                    score_threshold,
                    burn_through_s,
                    now,
                    gate,
                )
            pre_disk_state = load_state()
            snap_state = copy.deepcopy(state)
            pool = list_accounts()

        if snap_state is not None:
            ent_sync = sync_pool_entitlements(snap_state, pool, now=now)
            probed_emails = set((ent_sync.get("reasons") or {}).keys())

    with contextlib.ExitStack() as lock_stack:
        if not dry_run:
            lock_stack.enter_context(acquire_lock(nonblocking=False))
            gate2 = gate_switch_locked("daemon:evaluate_pool_once", trigger_reason="daemon")
            if not gate2.get("allowed"):
                return _work_lease_hold_status(
                    args,
                    state,
                    cli_only,
                    stairs,
                    stair_enabled,
                    score_threshold,
                    burn_through_s,
                    now,
                    gate2,
                )

        cli_email, cli_src = cli_identity()
        work_state = copy.deepcopy(state) if dry_run else state
        if not dry_run:
            if pre_disk_state is not None:
                fresh_disk_state = load_state()
                _merge_disk_state_diff(work_state, pre_disk_state, fresh_disk_state)
            if ent_sync.get("changed") and probed_emails:
                _merge_probed_entitlements(work_state, snap_state, probed_emails)
        pool = list_accounts()
        by_email = {(a.get("email") or "").lower(): a for a in pool}
        healed = reconcile_cooldowns(
            work_state,
            by_email,
            args.group,
            score_threshold,
            now=now,
            stairs=stairs if stair_enabled else None,
            allow_false_429_heal=bool(get_effective_policy().get("false_429_fast_heal_enabled", False)),
            emit_log=not dry_run,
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

        if pre_hits is not None:
            error_hits = list(pre_hits)
            fatal_hits = list(pre_fatal_hits or [])
        else:
            error_hits, fatal_hits = scan_logs_for_events(
                work_state,
                now=now,
                init_to_eof=init_log_eof,
                cli_only=cli_only,
                extra_logs=extra_logs,
            )

        acp_reload_requested = False
        state_dirty = bool(ent_sync.get("changed"))
        a_gate_invalid, a_gate_reason = is_active_account_confirmed_invalid(work_state, active_acct)
        if a_gate_invalid and not active_reason:
            active_reason = "当前账号缺失 Hydrogen+Neon 双模型权限 (%s)" % a_gate_reason
            active_reason_code = "dual_model_gate_invalid"
        if fatal_hits and not dry_run:
            record_fatal_risk_hits(
                work_state,
                fatal_hits,
                active_email=active_email,
                now=now,
                no_notify=bool(getattr(args, "no_notify", False)),
            )
            state_dirty = True

        cb_status = get_circuit_breaker_status(work_state, now=now)

        # Partition account_ineligible events from quota 429 events.
        raw_ineligible_hits = [h for h in error_hits if h.get("kind") == "account_ineligible"]
        raw_quota_hits = [h for h in error_hits if h.get("kind") != "account_ineligible"]

        # Strict 3-state attribution for acp-server-*.log 429 hits and account_ineligible hits:
        # 1) log_email == active_email -> actionable (isolate + switch + mark PID IMMEDIATE)
        # 2) log_email != active_email -> stale old session (refresh old cooldown + mark PID IMMEDIATE, NO switch)
        # 3) log_email is None -> unattributed for ACP (NO isolate, NO switch); cli/extra fallback to active
        actionable_hits = []
        stale_acp_hits = []
        unattributed_acp_hits = []
        actionable_ineligible_hits = []
        stale_ineligible_hits = []
        unattributed_ineligible_hits = []
        active_low_check = (active_email or "").strip().lower()
        for h in raw_ineligible_hits:
            log_em = (h.get("log_email") or "").strip().lower()
            if h.get("source") == "acp":
                if not log_em:
                    unattributed_ineligible_hits.append(h)
                elif active_low_check and log_em != active_low_check:
                    stale_ineligible_hits.append(h)
                elif active_low_check and log_em == active_low_check:
                    actionable_ineligible_hits.append(h)
                else:
                    unattributed_ineligible_hits.append(h)
            elif log_em and (not active_low_check or log_em != active_low_check):
                stale_ineligible_hits.append(h)
            else:
                actionable_ineligible_hits.append(h)

        for h in raw_quota_hits:
            log_em = (h.get("log_email") or "").strip().lower()
            if h.get("source") == "acp":
                if not log_em:
                    unattributed_acp_hits.append(h)
                elif active_low_check and log_em != active_low_check:
                    stale_acp_hits.append(h)
                elif active_low_check and log_em == active_low_check:
                    actionable_hits.append(h)
                else:
                    unattributed_acp_hits.append(h)
            elif log_em and (not active_low_check or log_em != active_low_check):
                stale_acp_hits.append(h)
            else:
                actionable_hits.append(h)

        if stale_ineligible_hits:
            for sh in stale_ineligible_hits:
                old_em = (sh.get("log_email") or "").strip().lower()
                if not dry_run and old_em:
                    set_account_cooldown(
                        work_state,
                        old_em,
                        now + DEFAULT_INELIGIBLE_QUARANTINE_SECONDS,
                        "account_ineligible",
                        now=now,
                        group=None,
                    )
                    if sh.get("source") == "acp" and sh.get("acp_pid"):
                        mark_acp_immediate_pid(
                            work_state,
                            sh.get("acp_pid"),
                            reason="stale_acp_ineligible",
                            acct_email=old_em,
                            now=now,
                        )
                        acp_reload_requested = True
                    log(
                        "STALE_ACCOUNT_INELIGIBLE_ISOLATED old=%s active=%s source=%s q=%ds"
                        % (old_em, active_email or "?", sh.get("source"), DEFAULT_INELIGIBLE_QUARANTINE_SECONDS)
                    )
                    state_dirty = True

        if unattributed_ineligible_hits and not dry_run:
            log(
                "ACP_INELIGIBLE_IGNORED_NO_IDENTITY count=%d active=%s"
                % (len(unattributed_ineligible_hits), active_email or "?")
            )

        if stale_acp_hits:
            norm_target_pre = normalize_group(args.group)
            for sh in stale_acp_hits:
                old_em = (sh.get("log_email") or "").strip().lower()
                old_acct = by_email.get(old_em)
                old_score = (
                    quota_score(old_acct, now=now, group=args.group, threshold=score_threshold)
                    if old_acct
                    else _empty_score()
                )
                inf_g, _ = infer_429_group(
                    old_acct,
                    args.group,
                    sh.get("reset_secs"),
                    now,
                    threshold=score_threshold,
                    line_summary=sh.get("line_summary") or "",
                )
                inf_sc = (
                    old_score
                    if inf_g == norm_target_pre
                    else (quota_score(old_acct, now=now, group=inf_g, threshold=score_threshold) if old_acct else _empty_score())
                )
                q_s, q_src = _quarantine_decision_from_score(inf_sc, now, hit_reset_secs=sh.get("reset_secs"), is_429=True)
                if not dry_run:
                    stale_reason = (
                        "quota_error_429_stale_acp"
                        if sh.get("source") == "acp"
                        else "quota_error_429_stale_cli"
                    )
                    set_account_cooldown(
                        work_state,
                        old_em,
                        now + q_s,
                        stale_reason,
                        now=now,
                        group=inf_g,
                        meta=cooldown_meta_from_score(
                            inf_sc,
                            is_429=True,
                            reset_source=q_src,
                            explicit_until=_explicit_until_from_hit(now, sh.get("reset_secs")),
                        ),
                    )
                    if sh.get("source") == "acp" and sh.get("acp_pid"):
                        mark_acp_immediate_pid(
                            work_state,
                            sh.get("acp_pid"),
                            reason="stale_acp_429",
                            acct_email=old_em,
                            now=now,
                        )
                        acp_reload_requested = True
                    log(
                        "STALE_ACP_429_ISOLATED old=%s active=%s source=%s pid=%s group=%s q=%ds"
                        % (
                            old_em,
                            active_email or "?",
                            sh.get("source") or "?",
                            sh.get("acp_pid"),
                            inf_g,
                            q_s,
                        )
                    )
                    state_dirty = True

        if unattributed_acp_hits and not dry_run:
            log(
                "ACP_429_IGNORED_NO_IDENTITY count=%d active=%s"
                % (len(unattributed_acp_hits), active_email or "?")
            )

        error_hits = actionable_hits
        if stale_ineligible_hits or stale_acp_hits:
            cds = work_state.get("account_cooldowns") or {}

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
                state=work_state,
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
                state=work_state,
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
        saved_in_eval = False
        gui_switch_handled = False
        pin_hold_handled = False
        pin_unlocked_now = False
        rollback_restore_failed = False
        ext_obs_prev = (work_state.get("last_observed_cli_email") or "").strip().lower()
        ext_last_to = (last_sw.get("to") or "").strip().lower() if isinstance(last_sw, dict) else ""
        ext_expected_cli = ext_obs_prev or ext_last_to
        ext_cli_low = (cli_email or "").strip().lower()
        ext_guard_age_s = (float(now) - float(last_ts)) if float(last_ts or 0) > 0 else None
        ext_in_guard = bool(
            ext_guard_age_s is not None
            and 0.0 <= ext_guard_age_s < float(CURSOR_ROLLBACK_GUARD_SECONDS)
        )
        ext_is_pin, ext_is_explicit = _cursor_rollback_intent_flags(work_state, ext_cli_low, now)
        ext_cli_changed = bool(
            cli_only
            and (not dry_run)
            and ext_expected_cli
            and ext_cli_low
            and ext_cli_low != ext_expected_cli
        )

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
                or ((not schema_drift) and (active_acct is None or not usable(active_acct) or a_gate_invalid))
            ):
                work_state.pop("manual_pin", None)
                state_dirty = True
                if not dry_run and pin_email:
                    log(
                        "MANUAL_PIN_CLEARED email=%s reason=%s"
                        % (pin_email, ("dual_model_entitlement_invalid" if a_gate_invalid else "account_mismatch_or_unusable"))
                    )
            elif active_low == pin_email:
                if _is_pin_expired(pin_info, now):
                    work_state.pop("manual_pin", None)
                    state_dirty = True
                    pin_unlocked_now = True
                    if not dry_run:
                        log("MANUAL_PIN_EXPIRED email=%s" % active_email)
                elif actionable_ineligible_hits and any(
                    pin_info.get("pinned_at") is None
                    or h.get("detected_at") is None
                    or float(h.get("detected_at")) >= float(pin_info.get("pinned_at"))
                    for h in actionable_ineligible_hits
                ):
                    work_state.pop("manual_pin", None)
                    state_dirty = True
                    pin_unlocked_now = True
                    if not dry_run:
                        log("MANUAL_PIN_CLEARED email=%s reason=account_ineligible" % active_email)
                elif _is_claude_realtime_exhausted(score_acct, now):
                    work_state.pop("manual_pin", None)
                    state_dirty = True
                    pin_unlocked_now = True
                    if not dry_run:
                        log("MANUAL_PIN_CLEARED email=%s reason=claude_quota_exhausted" % active_email)
                else:
                    claude_unlock_q = None
                    claude_unlock_hit_reset_s = None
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
                            claude_unlock_hit_reset_s = h.get("reset_secs")
                            break
                    if claude_unlock_q is not None:
                        if not dry_run:
                            claude_unlock_acct = by_email.get((active_email or "").lower())
                            claude_unlock_sc = (
                                quota_score(claude_unlock_acct, now=now, group="claude", threshold=score_threshold)
                                if claude_unlock_acct
                                else None
                            )
                            _cu_q, _cu_src = _quarantine_decision_from_score(
                                claude_unlock_sc,
                                now,
                                hit_reset_secs=claude_unlock_hit_reset_s,
                                is_429=True,
                            )
                            set_account_cooldown(
                                work_state,
                                active_email,
                                now + claude_unlock_q,
                                "quota_error_429",
                                now=now,
                                group="claude",
                                meta=cooldown_meta_from_score(
                                    claude_unlock_sc,
                                    is_429=True,
                                    reset_source=_cu_src,
                                    explicit_until=_explicit_until_from_hit(now, claude_unlock_hit_reset_s),
                                ),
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
        elif cb_status["l2_frozen"]:
            decision = "risk_freeze_hold"
            target_acct = active_acct
            note = "L2 风控冻结中 (%s, 剩余 %ds)，暂停全部自动切号" % (
                cb_status.get("l2_reason") or "risk",
                cb_status["l2_remaining_seconds"],
            )
            if not dry_run:
                work_state.pop("pending_switch", None)
                save_state(work_state)
                saved_in_eval = True
        elif actionable_ineligible_hits:
            hit = actionable_ineligible_hits[-1]
            affected = (
                (hit.get("log_email") or "").strip()
                or (
                    cli_email
                    if cli_only
                    else (desktop_email if hit.get("source") == "desktop" else (cli_email or desktop_email))
                )
            )
            last_from = (last_sw.get("from") or "").lower()
            aff_low = (affected or "").lower()
            recent_same_from_inelig = bool(
                aff_low
                and aff_low == last_from
                and (now - last_ts) < MIN_SWITCH_INTERVAL_ERROR
                and (
                    (not hit.get("log_email"))
                    or str(last_sw.get("trigger") or "") == "account_ineligible"
                )
            )
            if recent_same_from_inelig:
                decision = "error_cooldown"
                note = "刚切换过的旧账号缓冲不可用日志，忽略重复切换"
                if not dry_run:
                    save_state(work_state)
                    saved_in_eval = True
            else:
                q_secs = DEFAULT_INELIGIBLE_QUARANTINE_SECONDS
                if not dry_run:
                    batch_emails = []
                    for ah in actionable_ineligible_hits:
                        em_cand = (
                            (ah.get("log_email") or "").strip()
                            or (
                                cli_email
                                if cli_only
                                else (desktop_email if ah.get("source") == "desktop" else (cli_email or desktop_email))
                            )
                        )
                        if em_cand and em_cand.lower() not in {x.lower() for x in batch_emails}:
                            batch_emails.append(em_cand)
                    if affected and affected.lower() not in {x.lower() for x in batch_emails}:
                        batch_emails.append(affected)
                    for em_bad in batch_emails:
                        already_isolated = _has_active_ineligible_cooldown(cds, em_bad, q_secs - 60, now)
                        set_account_cooldown(
                            work_state,
                            em_bad,
                            now + q_secs,
                            "account_ineligible",
                            now=now,
                            group=None,
                        )
                        cds = work_state.get("account_cooldowns") or {}
                        if already_isolated:
                            log(
                                "ACCOUNT_INELIGIBLE_RESYNC email=%s q_left=%ds source=%s"
                                % (em_bad, quarantine_left(cds, em_bad, now=now), hit.get("source"))
                            )
                        else:
                            log(
                                "ACCOUNT_INELIGIBLE_ISOLATED email=%s q=%ds source=%s"
                                % (em_bad, q_secs, hit.get("source"))
                            )
                if stair_enabled:
                    picked, picked_score, _, _, _ = pick_healthy_stair(
                        stairs,
                        exclude_email=affected,
                        now=now,
                        group=args.group,
                        cooldowns=cds,
                        require_upgrade=False,
                        state=work_state,
                    )
                    if picked is None and stairs[-1] <= 0.0:
                        picked, picked_score, _ = pick_healthy(
                            0.0,
                            exclude_email=affected,
                            now=now,
                            group=args.group,
                            cooldowns=cds,
                            allow_fallback=False,
                            state=work_state,
                        )
                else:
                    picked, picked_score, _ = pick_healthy(
                        args.threshold,
                        exclude_email=affected,
                        now=now,
                        group=args.group,
                        cooldowns=cds,
                        allow_fallback=False,
                        state=work_state,
                    )
                if picked is not None:
                    target_acct = picked
                    decision = "account_ineligible_switch"
                    note = hit.get("line_summary") or "检测到账号不可用/地区受限/资格校验失败，已隔离并切号"
                    if not dry_run:
                        count_for_cb = _should_count_auto_switch_cb(
                            work_state, affected, picked.get("email"), "account_ineligible", now
                        )
                        ok, _res = switch_desktop_and_cli(
                            picked,
                            work_state,
                            "account_ineligible",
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
                            if hit.get("source") == "acp" and hit.get("acp_pid"):
                                mark_acp_immediate_pid(
                                    work_state,
                                    hit.get("acp_pid"),
                                    reason="active_acp_ineligible",
                                    acct_email=affected,
                                    now=now,
                                )
                            if stair_enabled:
                                align_gemini_stage_on_enter(work_state, picked.get("email"), picked_score, stairs, now=now)
                            if count_for_cb:
                                record_auto_switch(work_state, now=now, no_notify=bool(getattr(args, "no_notify", False)))
                            work_state["last_ineligible_switch"] = {
                                "from": (affected or "").strip().lower(),
                                "to": (picked.get("email") or "").strip().lower(),
                                "ts": int(now),
                            }
                            acp_reload_requested = True
                            save_state(work_state)
                else:
                    decision = "pool_exhausted"
                    note = "检测到账号不可用/地区受限/资格校验失败，但池中无其他未隔离健康账号"
                    _log_pool_exhausted(work_state, args.group, active_email, note, now, dry_run)
                    if not dry_run:
                        work_state.pop("pending_switch", None)
                        save_state(work_state)
        elif error_hits and (not cb_status["l1_open"]):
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
                q_secs, q_src = _quarantine_decision_from_score(inferred_score, now, hit_reset_secs=hit.get("reset_secs"), is_429=True)
                if not dry_run and affected:
                    set_account_cooldown(
                        work_state,
                        affected,
                        now + q_secs,
                        "quota_error_429",
                        now=now,
                        group=inferred_group,
                        meta=cooldown_meta_from_score(
                            inferred_score,
                            is_429=True,
                            reset_source=q_src,
                            explicit_until=_explicit_until_from_hit(now, hit.get("reset_secs")),
                        ),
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
                            state=work_state,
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
                                    if hit.get("source") == "acp" and hit.get("acp_pid"):
                                        mark_acp_immediate_pid(work_state, hit.get("acp_pid"), reason="active_acp_429", acct_email=affected, now=now)
                                    record_auto_switch(work_state, now=now, no_notify=bool(getattr(args, "no_notify", False)))
                                    acp_reload_requested = True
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
                            state=work_state,
                        )
                    else:
                        picked, picked_score, _ = pick_healthy(
                            args.threshold,
                            exclude_email=affected,
                            now=now,
                            group=args.group,
                            cooldowns=cds,
                            allow_fallback=False,
                            state=work_state,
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
                            else:
                                if hit.get("source") == "acp" and hit.get("acp_pid"):
                                    mark_acp_immediate_pid(work_state, hit.get("acp_pid"), reason="active_acp_429", acct_email=affected, now=now)
                                if stair_enabled:
                                    align_gemini_stage_on_enter(work_state, picked.get("email"), picked_score, stairs, now=now)
                                record_auto_switch(work_state, now=now, no_notify=bool(getattr(args, "no_notify", False)))
                                acp_reload_requested = True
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
            a_unusable = (active_acct is None) or (not usable(active_acct)) or a_gate_invalid
            a_eff = active_score.get("effective_frac")
            a_models_min = active_score.get("models_min_frac")
            effective_floor = float(active_stage["floor"]) if stair_enabled else float(args.threshold)
            a_models_zero = bool(active_score["known"] and a_models_min is not None and a_models_min <= 0.0)
            a_below = bool(
                active_score["known"]
                and (
                    (a_eff is not None and a_eff <= effective_floor)
                    or ((not stair_enabled) and effective_floor <= 0.0 and a_models_zero)
                )
            )
            active_tier_floor = None
            a_stair_upgrade = False
            if (
                stair_enabled
                and (not a_unusable)
                and (not a_quarantined)
                and (not a_below)
                and active_score["known"]
                and a_eff is not None
                and a_eff <= float(stairs[0]) + 1e-12
                and (not (active_stage and active_stage.get("burn_through")))
                and pool_tier_floor is not None
            ):
                active_tier_idx = tier_index_for_eff(a_eff, stairs)
                active_tier_floor = float(stairs[min(active_tier_idx, len(stairs) - 1)])
                if float(pool_tier_floor) > active_tier_floor + 1e-12:
                    a_stair_upgrade = True

            raw_wru = getattr(args, "weekly_reset_upgrade", None)
            if raw_wru is None:
                weekly_reset_upgrade_enabled = bool(get_effective_policy().get("weekly_reset_upgrade", False))
            else:
                weekly_reset_upgrade_enabled = bool(raw_wru)

            a_weekly_reset_upgrade = False
            wk_upgrade_candidate = None
            wk_upgrade_score = None
            active_bt = bool(stair_enabled and active_stage and active_stage.get("burn_through"))
            if (
                weekly_reset_upgrade_enabled
                and normalize_group(args.group) == "gemini"
                and (not a_unusable)
                and (not a_quarantined)
                and (not a_below)
                and (not a_stair_upgrade)
                and active_score["known"]
            ):
                if stair_enabled:
                    _wk_cand, _wk_cand_score, _, _, _ = pick_healthy_stair(
                        stairs,
                        exclude_email=active_email,
                        now=now,
                        group=args.group,
                        cooldowns=cds,
                        require_upgrade=False,
                        state=work_state,
                    )
                else:
                    _wk_cand, _wk_cand_score, _ = pick_healthy(
                        args.threshold,
                        exclude_email=active_email,
                        now=now,
                        group=args.group,
                        cooldowns=cds,
                        allow_fallback=False,
                        state=work_state,
                    )
                if _wk_cand is not None:
                    _wru_ok, _wru_reason = evaluate_weekly_reset_upgrade(
                        active_score,
                        _wk_cand_score,
                        group=args.group,
                        min_advantage_s=WEEKLY_RESET_SWITCH_MIN_ADVANTAGE_SECONDS,
                        burn_through_seconds=burn_through_s,
                        min_target_eff=SAFE_TARGET_FLOOR,
                        recent_auto_switches=cb_status.get("weekly_upgrade_recent_auto_switches", cb_status.get("recent_auto_switches", 0)),
                        l1_open=cb_status.get("l1_open", False),
                        l2_frozen=cb_status.get("l2_frozen", False),
                        active_burn_through=active_bt,
                    )
                    if _wru_ok:
                        a_weekly_reset_upgrade = True
                        wk_upgrade_candidate = _wk_cand
                        wk_upgrade_score = _wk_cand_score

            if a_unusable or a_quarantined or a_below or a_stair_upgrade or a_weekly_reset_upgrade:
                is_zero_depleted = bool(
                    active_score["known"]
                    and (
                        (a_eff is not None and a_eff <= 0.0)
                        or (a_models_min is not None and a_models_min <= 0.0)
                    )
                )
                if cb_status["l1_open"] and not (a_unusable or is_zero_depleted):
                    decision = "circuit_breaker_l1_hold"
                    target_acct = active_acct
                    note = "L1 熔断生效中 (剩余 %ds)，暂停非 0%% 阶梯切号（仅保留 8045 实测 0%% 兜底）" % (
                        cb_status["l1_remaining_seconds"],
                    )
                    if not dry_run:
                        save_state(work_state)
                        saved_in_eval = True
                else:
                    _picked_tier_floor = None
                    if a_weekly_reset_upgrade:
                        urgent = False
                        is_stair_step = True
                        picked = wk_upgrade_candidate
                        picked_score = wk_upgrade_score
                    elif stair_enabled:
                        urgent = a_unusable or a_quarantined or is_zero_depleted
                        is_stair_step = bool(
                            (not a_unusable)
                            and (not a_quarantined)
                            and (not is_zero_depleted)
                            and (a_below or a_stair_upgrade)
                        )
                        active_band, active_prio_left = _weekly_priority_key(active_score)
                        picked, picked_score, _, _, _picked_tier_floor = pick_healthy_stair(
                            stairs,
                            exclude_email=active_email,
                            now=now,
                            group=args.group,
                            cooldowns=cds,
                            active_eff=a_eff,
                            require_upgrade=is_stair_step,
                            min_delta=STAIR_MIN_DELTA,
                            active_reset_left_s=active_prio_left if active_band < 2 else 0,
                            active_priority_band=active_band,
                            state=work_state,
                        )
                        if (
                            picked is None
                            and stairs[-1] <= 0.0
                            and pool_tier_floor is None
                            and (a_unusable or a_quarantined or is_zero_depleted)
                        ):
                            picked, picked_score, _ = pick_healthy(
                                0.0,
                                exclude_email=active_email,
                                now=now,
                                group=args.group,
                                cooldowns=cds,
                                allow_fallback=False,
                                state=work_state,
                            )
                            if picked is not None:
                                _picked_tier_floor = 0.0
                        if a_stair_upgrade:
                            picked_band, picked_prio_left = _weekly_priority_key(picked_score)
                            slower_reset_upgrade = bool(
                                a_eff is not None
                                and a_eff > float(SAFE_TARGET_FLOOR) + 1e-12
                                and active_band < 2
                                and (
                                    picked_band > active_band
                                    or (
                                        picked_band == active_band
                                        and picked_prio_left > (active_prio_left + 600)
                                    )
                                )
                            )
                            if (
                                picked is None
                                or _picked_tier_floor is None
                                or active_tier_floor is None
                                or float(_picked_tier_floor) <= active_tier_floor + 1e-12
                                or slower_reset_upgrade
                            ):
                                _fb_wru_ok, _fb_wru_reason = (
                                    evaluate_weekly_reset_upgrade(
                                        active_score,
                                        picked_score,
                                        group=args.group,
                                        min_advantage_s=WEEKLY_RESET_SWITCH_MIN_ADVANTAGE_SECONDS,
                                        burn_through_seconds=burn_through_s,
                                        min_target_eff=SAFE_TARGET_FLOOR,
                                        recent_auto_switches=cb_status.get("weekly_upgrade_recent_auto_switches", cb_status.get("recent_auto_switches", 0)),
                                        l1_open=cb_status.get("l1_open", False),
                                        l2_frozen=cb_status.get("l2_frozen", False),
                                        active_burn_through=active_bt,
                                    )
                                    if (weekly_reset_upgrade_enabled and picked is not None and (not slower_reset_upgrade))
                                    else (False, "disabled")
                                )
                                if _fb_wru_ok:
                                    a_weekly_reset_upgrade = True
                                    is_stair_step = True
                                    urgent = False
                                else:
                                    picked = None
                    else:
                        non_stair_urgent_floor = 0.0 if float(args.threshold) <= 0.0 else float(args.urgent_threshold)
                        urgent = (
                            a_unusable
                            or a_quarantined
                            or bool(
                                active_score["known"]
                                and (
                                    (a_eff is not None and a_eff <= non_stair_urgent_floor)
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
                            state=work_state,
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

                    debounce_secs = MIN_SWITCH_INTERVAL_ERROR if is_zero_depleted else MIN_SWITCH_INTERVAL_THRESHOLD
                    if picked is None:
                        if a_stair_upgrade and not (a_unusable or a_quarantined or a_below):
                            decision = "pool_keep"
                            target_acct = active_acct
                            if not dry_run:
                                work_state.pop("pending_switch", None)
                                save_state(work_state)
                        else:
                            decision = "dual_model_no_healthy_candidate" if a_gate_invalid else "pool_exhausted"
                            if a_gate_invalid:
                                note = active_reason or "当前账号双模型权限失效，且池中无已验证 Hydrogen+Neon 健康候选"
                                if not dry_run:
                                    emit_gate_no_candidate_alert(
                                        work_state,
                                        active_email,
                                        a_gate_reason,
                                        now=now,
                                        no_notify=bool(getattr(args, "no_notify", False)),
                                    )
                            elif stair_enabled:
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
                        and (now - last_ts) < debounce_secs
                    ):
                        decision = "threshold_cooldown"
                        note = "触发阈值但处于 %ds 防抖冷却期" % debounce_secs
                        if not dry_run:
                            save_state(work_state)
                    else:
                        deferred = False
                        if urgent:
                            trigger = "threshold_urgent"
                        elif a_weekly_reset_upgrade:
                            trigger = "weekly_reset_upgrade"
                        elif a_stair_upgrade:
                            trigger = "stair_upgrade"
                        else:
                            trigger = "threshold_cli" if cli_only else "threshold_idle"
                        if (not urgent) and a_weekly_reset_upgrade and cli_only:
                            acp_idle_s = float((get_effective_policy().get("acp_reload") or {}).get("idle_seconds", 45) or 45)
                            req_idle_s = float(getattr(args, "idle_seconds", 0) or 0)
                            cli_idle_s = max(acp_idle_s, req_idle_s)
                            cli_busy, cli_busy_reason = is_cli_busy(
                                idle_seconds=cli_idle_s,
                                now=now,
                                extra_logs=extra_logs,
                            )
                            if cli_busy:
                                deferred = True
                                decision = "deferred_busy"
                                note = "CLI 活动或无法确认空闲(%s)，非紧急周升级持续延后（禁止超时强切）" % cli_busy_reason
                                if not dry_run:
                                    log(
                                        "WEEKLY_RESET_UPGRADE_DEFERRED reason=%s from=%s to=%s work_lease_enabled=%s idle_s=%.0f"
                                        % (
                                            cli_busy_reason,
                                            active_email,
                                            picked.get("email"),
                                            is_work_lease_enabled(),
                                            cli_idle_s,
                                        )
                                    )
                                    save_state(work_state)
                        elif (not urgent) and (not cli_only):
                            busy, busy_reason = is_desktop_busy(idle_seconds=args.idle_seconds, now=now)
                            if busy:
                                pend = work_state.get("pending_switch") or {}
                                first_ts = int(pend.get("first_seen_ts") or now)
                                if a_weekly_reset_upgrade or (now - first_ts) < args.idle_max_wait:
                                    deferred = True
                                    decision = "deferred_busy"
                                    if a_weekly_reset_upgrade:
                                        note = "客户端正在生成中(%s)，非紧急周升级持续延后(已等 %ds，禁止超时强切)" % (
                                            busy_reason,
                                            int(now - first_ts),
                                        )
                                    else:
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
                                        meta=(None if is_stair_step else cooldown_meta_from_score(active_score)),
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
                                else:
                                    if a_weekly_reset_upgrade and (not a_unusable) and (not a_quarantined):
                                        log(
                                            "WEEKLY_RESET_UPGRADE from=%s to=%s from_wk_left_s=%d to_wk_left_s=%d debounce=%ds"
                                            % (
                                                active_email,
                                                picked.get("email"),
                                                int(active_score.get("weekly_reset_left_s") or 0),
                                                int((picked_score or {}).get("weekly_reset_left_s") or 0),
                                                q_s if active_email else 0,
                                            )
                                        )
                                    if stair_enabled:
                                        if a_below and (not a_unusable) and (not a_quarantined):
                                            new_stage = advance_gemini_stage(
                                                work_state,
                                                active_email,
                                                active_score,
                                                stairs,
                                                now=now,
                                            )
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
                                        elif a_stair_upgrade and (not a_weekly_reset_upgrade) and (not a_unusable) and (not a_quarantined):
                                            log(
                                                "STAIR_UPGRADE from=%s to=%s from_eff=%s to_eff=%s active_tier=%s pool_tier=%s debounce=%ds"
                                                % (
                                                    active_email,
                                                    picked.get("email"),
                                                    a_eff,
                                                    picked_score.get("effective_frac"),
                                                    format_tier_label(active_tier_floor),
                                                    format_tier_label(_picked_tier_floor),
                                                    q_s if active_email else 0,
                                                )
                                            )
                                        align_gemini_stage_on_enter(
                                            work_state,
                                            picked.get("email"),
                                            picked_score,
                                            stairs,
                                            now=now,
                                        )
                                    if _should_count_auto_switch_cb(
                                        work_state, active_email, picked.get("email"), trigger, now
                                    ):
                                        record_auto_switch(
                                            work_state,
                                            now=now,
                                            no_notify=bool(getattr(args, "no_notify", False)),
                                        )
                                    acp_reload_requested = True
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
                    if error_hits and cb_status["l1_open"]:
                        decision = "circuit_breaker_l1_hold"
                        note = "L1 熔断生效中 (剩余 %ds)，暂停日志 429 快通道切号" % cb_status["l1_remaining_seconds"]
                    elif stale_ineligible_hits:
                        decision = "stale_account_ineligible_isolated"
                        note = "旧账号日志检测到账号不可用/地区受限，已隔离旧号，不切当前号"
                    elif unattributed_ineligible_hits:
                        decision = "acp_ineligible_unattributed"
                        note = "ACP 不可用日志缺少 applyAuthResult 身份证明，拒绝隔离或切号"
                    elif stale_acp_hits:
                        decision = "stale_acp_429_isolated"
                        if any(sh.get("source") == "acp" for sh in stale_acp_hits):
                            note = "旧账号 ACP 会话 429，已刷新旧号冷却并标记旧 PID 立即回收，不切当前号"
                        else:
                            note = "旧账号日志检测到 429，已刷新旧号冷却，不切当前号"
                    elif unattributed_acp_hits:
                        decision = "acp_429_unattributed"
                        note = "ACP 429 缺少 applyAuthResult 身份证明，拒绝隔离或切号"
                    else:
                        decision = "pool_keep"
                    target_acct = active_acct
                    if cli_only and sync_cursor_flag and active_acct is not None and dry_run:
                        rb_block, rb_to_acct, rb_detail = _check_cursor_rollback_guard(
                            work_state,
                            active_acct,
                            active_score,
                            by_email,
                            cds,
                            args.group,
                            score_threshold,
                            now,
                        )
                        if rb_block and rb_to_acct is not None:
                            decision = "cursor_rollback_blocked"
                            target_acct = rb_to_acct
                            note = "刚切换健康账号处于保护窗内，阻止游标回跳 (%s)" % rb_detail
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
                            rb_block, rb_to_acct, rb_detail = _check_cursor_rollback_guard(
                                work_state,
                                active_acct,
                                active_score,
                                by_email,
                                cds,
                                args.group,
                                score_threshold,
                                now,
                            )
                            if rb_block and rb_to_acct is not None:
                                decision = "cursor_rollback_blocked"
                                target_acct = rb_to_acct
                                note = "刚切换健康账号处于保护窗内，阻止游标回跳 (%s)" % rb_detail
                                log("CURSOR_ROLLBACK_BLOCKED %s" % rb_detail)
                                try:
                                    ok_rb, res_rb = _safe_sync_cli_only(
                                        rb_to_acct,
                                        active_email,
                                        no_reload=args.no_reload,
                                        sync_cursor_flag=True,
                                        force=True,
                                    )
                                except Exception as exc:
                                    ok_rb = False
                                    res_rb = {"error": redact_text(exc)}
                                if ok_rb:
                                    action = "cli_restored"
                                    work_state["last_observed_cli_email"] = rb_to_acct.get("email")
                                    state_dirty = True
                                else:
                                    rollback_restore_failed = True
                                    err_msg = redact_text((res_rb or {}).get("error") or "restore_failed")
                                    action = "error"
                                    note = "刚切换健康账号处于保护窗内，阻止游标回跳但恢复失败 (%s, error=%s)" % (rb_detail, err_msg)
                                    log("CURSOR_ROLLBACK_RESTORE_FAILED %s error=%s" % (rb_detail, err_msg))
                            else:
                                sync_cursor(active_acct)
                        save_state(work_state)

        if not dry_run:
            if ext_cli_changed:
                rb_act = action if decision == "cursor_rollback_blocked" else None
                _audit_external_cred_change(
                    ext_expected_cli,
                    cli_email,
                    work_state,
                    now=now,
                    in_guard_window=ext_in_guard,
                    guard_age_s=ext_guard_age_s,
                    is_manual_pin=ext_is_pin,
                    is_explicit_intent=ext_is_explicit,
                    guard_blocked=(decision == "cursor_rollback_blocked"),
                    rollback_action=rb_act,
                )
            if cli_only and (not rollback_restore_failed):
                obs_target = None
                if action in ("switched", "cli_restored") and target_acct is not None:
                    obs_target = target_acct.get("email")
                elif cli_email:
                    obs_target = cli_email
                if obs_target and (work_state.get("last_observed_cli_email") or "").strip().lower() != obs_target.strip().lower():
                    work_state["last_observed_cli_email"] = obs_target
                    state_dirty = True
                    saved_in_eval = False

        if state_dirty and not dry_run and not saved_in_eval:
            save_state(work_state)

        if not dry_run:
            if action in ("switched", "cli_restored") and target_acct is not None:
                snap_acct = target_acct
                snap_score = quota_score(target_acct, now=now, group=args.group, threshold=score_threshold)
            else:
                snap_acct = active_acct
                snap_score = active_score
            if snap_acct is not None and snap_score.get("effective_frac") is not None:
                if normalize_group(args.group) == "gemini":
                    snap_g5h = snap_score.get("w5h_frac")
                else:
                    snap_g5h = quota_score(snap_acct, now=now, group="gemini", threshold=score_threshold).get("w5h_frac")
                write_active_quota_snapshot(
                    snap_acct.get("email"),
                    snap_score,
                    work_state=work_state,
                    now=now,
                    source="pool_eval",
                    gemini_5h_frac=snap_g5h,
                )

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
        "circuit_breaker": get_circuit_breaker_status(work_state, now=now),
        "dual_model_gate": summarize_pool_entitlements(work_state, pool, now=now),
        "acp_reload_requested": bool(acp_reload_requested),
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
    if not dry_run:
        with acquire_lock(nonblocking=False):
            gate = gate_switch_locked("legacy:%s" % (getattr(args, "mode", "hybrid") or "hybrid"), trigger_reason="legacy")
        if not gate.get("allowed"):
            have_email, have_src = cli_identity()
            return {
                "ok": False,
                "mode": args.mode,
                "decision": "work_lease_hold",
                "action": "none",
                "cli_account": have_email,
                "cli_source": have_src,
                "acp_reload_requested": False,
                "work_lease_blocked": True,
                "reason": gate.get("reason"),
                "work_lease": gate,
            }, 5
    source = args.source or "auto"
    follow_acct, reason, meta = tools_active_account(source)
    have_email, have_src = cli_identity()
    pool = list_accounts()
    by_email = {(a.get("email") or "").lower(): a for a in pool}
    gate_enabled = is_dual_model_gate_enabled()
    if gate_enabled and not dry_run:
        if sync_pool_entitlements(state, pool, now=now).get("changed"):
            save_state(state)
    cur_acct = by_email.get((have_email or "").lower())
    cur_score = quota_score(cur_acct, now, args.group) if cur_acct else {"known": False, "effective_frac": None, "weekly_5h": None, "models_min_frac": None, "stale": True}
    tgt_score = quota_score(follow_acct, now, args.group) if follow_acct else {"known": False, "effective_frac": None, "weekly_5h": None, "models_min_frac": None, "stale": True}
    schema_drift = (meta.get("reason_code") == "missing_field") and bool(pool)
    cds = prune_cooldowns(state, now=now)
    _p, _ps, table = pick_healthy(args.threshold, exclude_email=None, now=now, group=args.group, cooldowns=cds, state=state)

    def depleted(score, acct, is_target=False):
        if acct is None or not usable(acct):
            return True
        if gate_enabled:
            if is_target and not is_account_entitlement_eligible(state, acct, now=now)[0]:
                return True
            if (not is_target) and is_active_account_confirmed_invalid(state, acct)[0]:
                return True
        if not score["known"]:
            return False
        eff = score.get("effective_frac")
        return eff is not None and eff <= args.threshold

    desired, decision, note = None, None, None
    if args.mode == "follow":
        if gate_enabled and follow_acct is not None and not is_account_entitlement_eligible(state, follow_acct, now=now)[0]:
            desired, decision, note = None, "dual_model_gate_blocked", "Follow 目标账号未通过 Hydrogen+Neon 双模型门禁"
        else:
            desired, decision = follow_acct, "follow_tools"
    elif args.mode == "quota":
        if depleted(cur_score, cur_acct):
            picked, _, _ = pick_healthy(args.threshold, exclude_email=have_email, now=now, group=args.group, cooldowns=cds, state=state)
            if picked is not None:
                desired, decision = picked, "quota_switch"
            else:
                desired, decision = cur_acct or follow_acct, "quota_hold"
                note = "当前账号额度不足，但池子里没有更健康的账号"
        else:
            desired, decision = cur_acct, "quota_keep"
    else:  # hybrid
        if follow_acct is not None and not depleted(tgt_score, follow_acct, is_target=True):
            desired, decision = follow_acct, "follow_tools"
        elif cur_acct is not None and not depleted(cur_score, cur_acct):
            desired, decision = cur_acct, "keep_healthy_cli"
            note = "Tools 目标账号不可用或额度耗尽，保持 CLI 现有健康账号"
        else:
            picked, _, _ = pick_healthy(args.threshold, exclude_email=have_email, now=now, group=args.group, cooldowns=cds, state=state)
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
        gate = gate_switch_locked(
            "manual:switch_to",
            force_preempt=bool(getattr(args, "force_preempt", False)),
            trigger_reason="manual_switch_to",
        )
        if not gate.get("allowed"):
            payload = {
                "ok": False,
                "action": "none",
                "error": gate.get("reason"),
                "reason": gate.get("reason"),
                "work_lease_blocked": True,
                "acp_reload_requested": False,
                "work_lease": gate,
            }
            if args.json:
                print(json.dumps(payload, ensure_ascii=False))
            else:
                print("ERROR work_lease 阻塞切号: %s" % gate.get("reason"), file=sys.stderr)
            return 5
        now = time.time()
        state = load_state()
        if is_dual_model_gate_enabled():
            if sync_pool_entitlements(state, [acct], now=now, only_emails=[email], include_external_disabled=True).get("changed"):
                save_state(state)
            elig, gate_reason, _ = is_account_entitlement_eligible(state, acct, now=now)
            if not elig:
                msg = "账号未通过 Hydrogen+Neon 双模型门禁 (%s): %s" % (gate_reason, email)
                if args.json:
                    print(json.dumps({"ok": False, "action": "error", "reason": gate_reason, "error": msg}, ensure_ascii=False))
                else:
                    print("ERROR %s" % msg, file=sys.stderr)
                return 3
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
    trigger_acp_reload_async()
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
        gate = gate_switch_locked(
            "manual:rotate",
            force_preempt=bool(getattr(args, "force_preempt", False)),
            trigger_reason="manual_rotate",
        )
        if not gate.get("allowed"):
            payload = {
                "ok": False,
                "action": "none",
                "error": gate.get("reason"),
                "reason": gate.get("reason"),
                "work_lease_blocked": True,
                "acp_reload_requested": False,
                "work_lease": gate,
            }
            _emit(payload, "work_lease 阻塞切号: %s" % gate.get("reason"), is_error=True)
            return 5
        now = time.time()
        state = load_state()
        cli_email, _ = cli_identity()
        by_email = {(a.get("email") or "").lower(): a for a in list_accounts()}
        if is_dual_model_gate_enabled():
            if sync_pool_entitlements(state, list(by_email.values()), now=now).get("changed"):
                save_state(state)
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

        # Branch 3: select healthy candidate (stair fast-reset-first for gemini when enabled; else gemini-safe on claude/gpt)
        warn = None
        if rot_stairs and normalize_group(args.group) == "gemini":
            best, _best_score, table, _, _ = pick_healthy_stair(
                rot_stairs,
                exclude_email=cur_email,
                now=now,
                group="gemini",
                cooldowns=cds,
                require_upgrade=False,
                state=state,
            )
        else:
            best, _best_score, table, warn = pick_rotate_candidate(
                args.threshold,
                exclude_email=cur_email,
                now=now,
                group=args.group,
                cooldowns=cds,
                gemini_guard=True,
                state=state,
            )
            if best is None and rot_stairs:
                best, _best_score, table, _, _ = pick_healthy_stair(
                    rot_stairs,
                    exclude_email=cur_email,
                    now=now,
                    group="gemini",
                    cooldowns=cds,
                    require_upgrade=False,
                    state=state,
                )
        if best is None:
            if is_dual_model_gate_enabled():
                emit_gate_no_candidate_alert(
                    state,
                    cur_email,
                    "rotate_no_dual_model_candidate",
                    now=now,
                    no_notify=bool(getattr(args, "no_notify", False)),
                )
                save_state(state)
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
        cur_score_for_meta = None
        if q_arg is not None:
            quarantine_s = max(0, int(q_arg))
        elif rotate_reason == "quota_error":
            cur_score_for_meta = quota_score(cur_acct, now=now, group=args.group, threshold=args.threshold) if cur_acct else _empty_score()
            quarantine_s = max(DEFAULT_QUARANTINE_SECONDS, _quarantine_secs_from_score(cur_score_for_meta, now))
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
                meta=(cooldown_meta_from_score(cur_score_for_meta) if cur_score_for_meta is not None else None),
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
    trigger_acp_reload_async()
    return 0



__all__ = [
    "_evaluate_legacy",
    "_handle_rotate",
    "_handle_switch_to",
    "_handle_unpin",
    "_log_pool_exhausted",
    "evaluate_pool_once",
    "run_jit",
]
