# -*- coding: utf-8 -*-
"""Read-only quota probing, pool mtime fingerprinting, and stable status/quota CLI contracts."""

import copy
import datetime as _dt
import os
import time

from .config import STAIR_BURN_THROUGH_SECONDS, get_effective_policy, load_state
from .cooldown_policy import _format_manual_pin_status, get_circuit_breaker_status
from .model_entitlement import (
    get_account_entitlement_entry,
    is_account_entitlement_eligible,
    is_dual_model_gate_enabled,
    summarize_pool_entitlements,
)
from .quota import (
    describe_table,
    format_duration_short,
    format_tier_label,
    is_burn_through,
    list_accounts,
    normalize_group,
    parse_iso_utc,
    parse_stair_thresholds,
    quarantine_left,
    quota_score,
    reconcile_cooldowns,
    reconcile_gemini_stages,
    sort_pool_table,
    tier_index_for_eff,
    tools_active_account,
    usable,
)
from .switcher import cli_identity
from .work_lease import get_work_lease_status_readonly

STATUS_SCHEMA_VERSION = "pool-status-v1"
QUOTA_SCHEMA_VERSION = "pool-quota-v1"


def _empty_score():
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


def _utc_iso(ts):
    return _dt.datetime.fromtimestamp(float(ts), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _frac_to_pct(val):
    if val is None:
        return None
    return round(float(val) * 100.0, 1)


def resolve_model_group(model_name):
    """Map a model identifier (e.g. gemini-4-hydrogen, claude-sonnet) to its quota group."""
    name = (model_name or "").strip().lower()
    if not name:
        return "gemini"
    if "argon" in name:
        return "argon"
    if "claude" in name or "gpt" in name or "opus" in name or "sonnet" in name or "haiku" in name:
        return "claude"
    if "gemini" in name or "hydrogen" in name or "neon" in name or "flash" in name or "pro" in name:
        return "gemini"
    return normalize_group(name)


def _find_model_entry(acct, model_name, now=None):
    """Return (matched_model_id, remaining_pct, reset_left_s) for an account if matched."""
    if not isinstance(acct, dict):
        return None, None, 0
    quota = acct.get("quota") or {}
    models = quota.get("models") or []
    target = (model_name or "").strip().lower()
    if not target or not models:
        return None, None, 0

    best = None
    for m in models:
        if not isinstance(m, dict):
            continue
        m_name = str(m.get("name") or "").strip()
        m_low = m_name.lower()
        if not m_low:
            continue
        if m_low == target:
            best = m
            break
        if target in m_low or m_low in target:
            if best is None:
                best = m
    if best is None:
        return None, None, 0

    pct = best.get("percentage")
    pct_val = round(max(0.0, min(100.0, float(pct))), 1) if isinstance(pct, (int, float)) else None
    rts = parse_iso_utc(best.get("reset_time"))
    r_left = max(0, int(rts - now)) if (rts is not None and now is not None and rts > now) else 0
    return str(best.get("name") or ""), pct_val, r_left


def _load_readonly_pool_context(group="gemini", threshold=None, cli_only=False, stair_thresholds=None, burn_through_seconds=None, state=None, now=None):
    pol = get_effective_policy()
    if threshold is None:
        threshold = pol["threshold"]
    if stair_thresholds is None:
        stair_thresholds = pol["stair_thresholds"]
    if burn_through_seconds is None:
        burn_through_seconds = pol["burn_through_seconds"]
    now = float(now if now is not None else time.time())
    work_state = copy.deepcopy(state if isinstance(state, dict) else load_state())
    accounts = list_accounts()
    by_email = {(a.get("email") or "").lower(): a for a in accounts}
    stairs = parse_stair_thresholds(stair_thresholds, group=group)
    stair_enabled = bool(stairs)
    score_threshold = stairs[0] if stair_enabled else float(threshold)

    reconcile_cooldowns(work_state, by_email, group, score_threshold, now=now, stairs=stairs, emit_log=False)
    if stair_enabled:
        reconcile_gemini_stages(work_state, by_email, stairs, now=now)
    cds = work_state.get("account_cooldowns") or {}
    stages = work_state.get("gemini_stages") or {}

    cli_email, cli_source = cli_identity()
    if cli_only:
        desktop_email = None
        active_email = cli_email
        active_source = "cli" if cli_email else "none"
    else:
        desktop_acct, _, meta = tools_active_account("classic")
        desktop_email = (desktop_acct or {}).get("email") or meta.get("raw_email")
        active_email = desktop_email or cli_email
        if desktop_email:
            active_source = "desktop"
        elif cli_email:
            active_source = "cli"
        else:
            active_source = "none"

    table = []
    for acct in accounts:
        sc = quota_score(acct, now=now, group=group, threshold=score_threshold)
        table.append((acct, sc))
    table = sort_pool_table(
        table,
        threshold=score_threshold,
        group=group,
        cooldowns=cds,
        now=now,
        stairs=stairs if stair_enabled else None,
        state=work_state,
    )

    rows = describe_table(
        table,
        desktop_email,
        cli_email,
        cooldowns=cds,
        now=now,
        threshold=score_threshold,
        group=group,
        stairs=stairs if stair_enabled else None,
        gemini_stages=stages if stair_enabled else None,
        burn_through_seconds=burn_through_seconds,
    )

    pool_tier_label = None
    if stair_enabled:
        best_t_idx = len(stairs)
        for acct, sc in table:
            if not usable(acct):
                continue
            em_low = (acct.get("email") or "").lower()
            if quarantine_left(cds, em_low, now, group=group) > 0:
                continue
            t_idx = tier_index_for_eff(sc.get("effective_frac"), stairs)
            if t_idx < best_t_idx:
                best_t_idx = t_idx
        pool_tier_label = format_tier_label(stairs[best_t_idx]) if best_t_idx < len(stairs) else "exhausted"

    return {
        "now": now,
        "work_state": work_state,
        "accounts": accounts,
        "by_email": by_email,
        "table": table,
        "rows": rows,
        "cds": cds,
        "stairs": stairs,
        "stair_enabled": stair_enabled,
        "pool_tier": pool_tier_label,
        "score_threshold": score_threshold,
        "desktop_email": desktop_email,
        "cli_email": cli_email,
        "cli_source": cli_source,
        "active_email": active_email,
        "active_source": active_source,
    }


def probe_pool_status(args=None, state=None, now=None):
    """Build a strictly read-only, secret-free pool status snapshot (pool-status-v1)."""
    pol = get_effective_policy()
    group = getattr(args, "group", None) or pol["group"]
    raw_threshold = getattr(args, "threshold", None)
    threshold = float(pol["threshold"] if raw_threshold is None else raw_threshold)
    cli_only = bool(getattr(args, "cli_only", False))
    mode = getattr(args, "mode", "pool") or "pool"
    raw_stairs = getattr(args, "stair_thresholds", None)
    stair_thresholds = pol["stair_thresholds"] if raw_stairs is None else raw_stairs
    raw_burn = getattr(args, "burn_through_seconds", None)
    burn_s = int(pol["burn_through_seconds"] if raw_burn is None else raw_burn)

    ctx = _load_readonly_pool_context(
        group=group,
        threshold=threshold,
        cli_only=cli_only,
        stair_thresholds=stair_thresholds,
        burn_through_seconds=burn_s,
        state=state,
        now=now,
    )
    now_ts = ctx["now"]
    active_low = (ctx["active_email"] or "").strip().lower()
    desktop_low = (ctx["desktop_email"] or "").strip().lower()
    cli_low = (ctx["cli_email"] or "").strip().lower()
    in_sync = bool(cli_low) if cli_only else (bool(desktop_low) and desktop_low == cli_low)

    acct_rows = []
    usable_count = 0
    healthy_count = 0
    quarantined_count = 0
    exhausted_count = 0
    active_score = _empty_score()

    for switch_order, ((acct, sc), row) in enumerate(zip(ctx["table"], ctx["rows"]), start=1):
        em = acct.get("email") or ""
        em_low = em.lower()
        is_usable = bool(usable(acct))
        if is_usable:
            usable_count += 1
        q_left = int(row.get("quarantine_left_s") or 0)
        eff_frac = sc.get("effective_frac")
        is_active = bool(active_low) and em_low == active_low
        if is_active:
            active_score = sc

        if q_left > 0:
            quarantined_count += 1
        elif is_usable and sc.get("known") and eff_frac is not None and eff_frac <= 0.0:
            exhausted_count += 1
        elif is_usable and sc.get("known") and not row.get("below_threshold"):
            healthy_count += 1

        wk_left_s = int(sc.get("weekly_reset_left_s") or 0)
        w5h_left_s = int(sc.get("w5h_reset_left_s") or 0)
        gate_elig, gate_reason, gate_entry = is_account_entitlement_eligible(ctx["work_state"], acct, now=now_ts)
        gate_entry = gate_entry or get_account_entitlement_entry(ctx["work_state"], acct) or {}
        acct_rows.append(
            {
                "switch_order": switch_order,
                "email": em,
                "is_active": is_active,
                "is_desktop": bool(row.get("is_desktop_account")),
                "is_cli": bool(row.get("is_cli_account")),
                "usable": is_usable,
                "dual_model_eligible": bool(gate_elig),
                "dual_model_status": gate_entry.get("status") or ("gate_disabled" if not is_dual_model_gate_enabled() else "unknown"),
                "dual_model_policy_disabled": bool(gate_entry.get("policy_disabled")),
                "dual_model_reason": gate_reason,
                "effective_pct": _frac_to_pct(eff_frac),
                "five_h_pct": _frac_to_pct(sc.get("w5h_frac") if sc.get("w5h_frac") is not None else sc.get("weekly_5h")),
                "weekly_pct": _frac_to_pct(sc.get("weekly_frac")),
                "models_min_pct": _frac_to_pct(sc.get("models_min_frac")),
                "reset_left_s": int(sc.get("bottleneck_reset_left_s") or sc.get("reset_left_s") or 0),
                "reset_in": format_duration_short(sc.get("bottleneck_reset_left_s") or sc.get("reset_left_s") or 0),
                "weekly_reset_left_s": wk_left_s,
                "weekly_reset_in": format_duration_short(wk_left_s) if wk_left_s > 0 else "",
                "five_h_reset_left_s": w5h_left_s,
                "five_h_reset_in": format_duration_short(w5h_left_s) if w5h_left_s > 0 else "",
                "quarantine_left_s": q_left,
                "tier_label": row.get("tier_label"),
                "stage_label": row.get("stage_label"),
                "burn_through": bool(row.get("burn_through", False)),
                "below_threshold": bool(row.get("below_threshold", False)),
                "stale": bool(sc.get("stale", True)),
            }
        )

    active_reset_s = int(active_score.get("bottleneck_reset_left_s") or active_score.get("reset_left_s") or 0)
    active_wk_left_s = int(active_score.get("weekly_reset_left_s") or 0)
    active_w5h_left_s = int(active_score.get("w5h_reset_left_s") or 0)
    return {
        "schema_version": STATUS_SCHEMA_VERSION,
        "generated_at": _utc_iso(now_ts),
        "mode": mode,
        "cli_only": cli_only,
        "group": normalize_group(group),
        "threshold": round(threshold, 4),
        "stair_enabled": ctx["stair_enabled"],
        "pool_tier": ctx["pool_tier"],
        "active_account": ctx["active_email"],
        "active_source": ctx["active_source"],
        "desktop_account": ctx["desktop_email"],
        "cli_account": ctx["cli_email"],
        "in_sync": in_sync,
        "active_quota": {
            "known": bool(active_score.get("known")),
            "stale": bool(active_score.get("stale", True)),
            "effective_pct": _frac_to_pct(active_score.get("effective_frac")),
            "five_h_pct": _frac_to_pct(
                active_score.get("w5h_frac")
                if active_score.get("w5h_frac") is not None
                else active_score.get("weekly_5h")
            ),
            "weekly_pct": _frac_to_pct(active_score.get("weekly_frac")),
            "models_min_pct": _frac_to_pct(active_score.get("models_min_frac")),
            "reset_left_s": active_reset_s,
            "reset_in": format_duration_short(active_reset_s) if active_reset_s > 0 else "",
            "weekly_reset_left_s": active_wk_left_s,
            "weekly_reset_in": format_duration_short(active_wk_left_s) if active_wk_left_s > 0 else "",
            "five_h_reset_left_s": active_w5h_left_s,
            "five_h_reset_in": format_duration_short(active_w5h_left_s) if active_w5h_left_s > 0 else "",
        },
        "manual_pin": _format_manual_pin_status(ctx["work_state"].get("manual_pin"), now=now_ts),
        "circuit_breaker": get_circuit_breaker_status(ctx["work_state"], now=now_ts),
        "work_lease": get_work_lease_status_readonly(),
        "dual_model_gate": summarize_pool_entitlements(ctx["work_state"], ctx["accounts"], now=now_ts),
        "pool_summary": {
            "total": len(acct_rows),
            "usable": usable_count,
            "healthy": healthy_count,
            "quarantined": quarantined_count,
            "exhausted": exhausted_count,
        },
        "accounts": acct_rows,
    }


def format_status_table(payload):
    """Render a pool-status-v1 payload as a concise human-readable table."""
    lines = []
    aq = payload.get("active_quota") or {}
    summary = payload.get("pool_summary") or {}
    eff_str = "-" if aq.get("effective_pct") is None else ("%.1f%%" % aq["effective_pct"])
    lines.append(
        "Active : %s (%s) | eff=%s | sync=%s | pool=%d/%d healthy (tier=%s)"
        % (
            payload.get("active_account") or "-",
            payload.get("active_source") or "none",
            eff_str,
            "ok" if payload.get("in_sync") else "drift",
            summary.get("healthy", 0),
            summary.get("usable", 0),
            payload.get("pool_tier") or "-",
        )
    )
    mp = payload.get("manual_pin") or {}
    if mp.get("active"):
        lines.append(
            "Pin    : %s (remaining=%s, source=%s)"
            % (mp.get("email"), format_duration_short(mp.get("remaining_seconds") or 0), mp.get("source") or "?")
        )
    lines.append("%-28s  %-6s  %-6s  %-6s  %-8s  %-8s  %-9s  %s" % ("ACCOUNT", "EFF", "5H", "WEEK", "WK_RST", "5H_RST", "STAGE", "FLAGS"))
    lines.append("-" * 98)
    for row in payload.get("accounts") or []:
        def _fmt_p(v):
            return "-" if v is None else ("%.0f%%" % float(v))

        def _fmt_rst(v):
            return v if v else "-"

        flags = []
        if row.get("is_active"):
            flags.append("ACTIVE")
        if row.get("quarantine_left_s"):
            flags.append("Q:%s" % format_duration_short(row["quarantine_left_s"]))
        elif row.get("below_threshold"):
            flags.append("LOW")
        if row.get("burn_through"):
            flags.append("BURN")
        if row.get("stale"):
            flags.append("STALE")
        if row.get("dual_model_policy_disabled"):
            flags.append("NO_NEON_BAN")
        elif row.get("dual_model_status") and row.get("dual_model_status") not in ("verified_dual_ok", "gate_disabled"):
            flags.append("GATE:" + str(row.get("dual_model_status")).upper())
        lines.append(
            "%-28s  %-6s  %-6s  %-6s  %-8s  %-8s  %-9s  %s"
            % (
                row.get("email") or "?",
                _fmt_p(row.get("effective_pct")),
                _fmt_p(row.get("five_h_pct")),
                _fmt_p(row.get("weekly_pct")),
                _fmt_rst(row.get("weekly_reset_in")),
                _fmt_rst(row.get("five_h_reset_in")),
                row.get("stage_label") or row.get("tier_label") or "-",
                ",".join(flags) if flags else "OK",
            )
        )
    return "\n".join(lines)


def probe_model_quota(model_name, args=None, state=None, now=None):
    """Build a strictly read-only, secret-free model quota probe (pool-quota-v1)."""
    pol = get_effective_policy()
    resolved_group = resolve_model_group(model_name)
    raw_threshold = getattr(args, "threshold", None) if args is not None else None
    threshold = float(pol["threshold"] if raw_threshold is None else raw_threshold)
    cli_only = bool(getattr(args, "cli_only", False)) if args is not None else False
    raw_stairs = getattr(args, "stair_thresholds", None) if args is not None else None
    stair_thresholds = pol["stair_thresholds"] if raw_stairs is None else raw_stairs
    raw_burn = getattr(args, "burn_through_seconds", None) if args is not None else None
    burn_s = int(pol["burn_through_seconds"] if raw_burn is None else raw_burn)

    ctx = _load_readonly_pool_context(
        group=resolved_group,
        threshold=threshold,
        cli_only=cli_only,
        stair_thresholds=stair_thresholds,
        burn_through_seconds=burn_s,
        state=state,
        now=now,
    )
    now_ts = ctx["now"]
    active_low = (ctx["active_email"] or "").strip().lower()
    active_acct = ctx["by_email"].get(active_low) if active_low else None
    active_score = (
        quota_score(active_acct, now=now_ts, group=resolved_group, threshold=ctx["score_threshold"])
        if active_acct
        else _empty_score()
    )
    matched_id, model_pct, model_reset_s = _find_model_entry(active_acct, model_name, now=now_ts)

    eff_pct = _frac_to_pct(active_score.get("effective_frac"))
    if eff_pct is not None and model_pct is not None:
        active_remaining_pct = round(min(eff_pct, model_pct), 1)
    elif eff_pct is not None:
        active_remaining_pct = eff_pct
    else:
        active_remaining_pct = model_pct

    active_q_left = quarantine_left(ctx["cds"], active_low, now_ts, group=resolved_group) if active_low else 0
    active_quarantined = active_q_left > 0
    active_reset_s = max(
        int(active_score.get("bottleneck_reset_left_s") or active_score.get("reset_left_s") or 0),
        int(model_reset_s or 0),
    )

    pool_max_pct = None
    pool_healthy = 0
    pool_usable = 0
    for acct, sc in ctx["table"]:
        if not usable(acct):
            continue
        pool_usable += 1
        em_low = (acct.get("email") or "").lower()
        if quarantine_left(ctx["cds"], em_low, now_ts, group=resolved_group) > 0:
            continue
        _, m_pct, _ = _find_model_entry(acct, model_name, now=now_ts)
        cand_eff = _frac_to_pct(sc.get("effective_frac"))
        cand_rem = round(min(cand_eff, m_pct), 1) if (cand_eff is not None and m_pct is not None) else (cand_eff if cand_eff is not None else m_pct)
        if cand_rem is not None:
            if pool_max_pct is None or cand_rem > pool_max_pct:
                pool_max_pct = cand_rem
            if cand_rem > threshold * 100.0:
                pool_healthy += 1

    warning = None
    if not ctx["active_email"] or active_remaining_pct is None:
        status = "unknown"
        warning = "无法获取当前账号 %s 配额快照" % model_name
    elif active_quarantined or active_remaining_pct <= 0.0:
        status = "exhausted"
        warning = "当前账号 %s 配额已耗尽或处于冷却隔离（池内可用健康账号 %d 个）" % (model_name, pool_healthy)
    elif active_remaining_pct <= 5.0:
        status = "critical"
        warning = "当前账号 %s 余量危急（%.1f%%，建议切号或等待重置）" % (model_name, active_remaining_pct)
    elif active_remaining_pct < max(20.0, threshold * 100.0):
        status = "low"
        warning = "当前账号 %s 余量偏低（%.1f%%，池内最高 %.1f%%）" % (
            model_name,
            active_remaining_pct,
            pool_max_pct if pool_max_pct is not None else active_remaining_pct,
        )
    else:
        status = "ok"

    return {
        "schema_version": QUOTA_SCHEMA_VERSION,
        "generated_at": _utc_iso(now_ts),
        "model": model_name,
        "resolved_group": resolved_group,
        "matched_model_id": matched_id,
        "active_account": ctx["active_email"],
        "active_source": ctx["active_source"],
        "active_remaining_pct": active_remaining_pct,
        "active_five_h_pct": _frac_to_pct(
            active_score.get("w5h_frac")
            if active_score.get("w5h_frac") is not None
            else active_score.get("weekly_5h")
        ),
        "active_weekly_pct": _frac_to_pct(active_score.get("weekly_frac")),
        "active_model_pct": model_pct,
        "active_reset_left_s": active_reset_s,
        "active_reset_in": format_duration_short(active_reset_s) if active_reset_s > 0 else "",
        "active_quarantined": active_quarantined,
        "active_stale": bool(active_score.get("stale", True)),
        "pool_max_remaining_pct": pool_max_pct,
        "pool_healthy_accounts": pool_healthy,
        "pool_usable_accounts": pool_usable,
        "status": status,
        "warning": warning,
    }


def format_quota_table(payload):
    """Render a pool-quota-v1 payload as a concise human-readable summary."""
    rem = payload.get("active_remaining_pct")
    rem_str = "-" if rem is None else ("%.1f%%" % float(rem))
    pmax = payload.get("pool_max_remaining_pct")
    pmax_str = "-" if pmax is None else ("%.1f%%" % float(pmax))
    lines = [
        "Model  : %s (group=%s, matched=%s)"
        % (payload.get("model"), payload.get("resolved_group"), payload.get("matched_model_id") or "-"),
        "Active : %s | remaining=%s | status=%s | reset=%s"
        % (
            payload.get("active_account") or "-",
            rem_str,
            payload.get("status"),
            payload.get("active_reset_in") or "-",
        ),
        "Pool   : healthy=%d/%d | max_remaining=%s"
        % (payload.get("pool_healthy_accounts", 0), payload.get("pool_usable_accounts", 0), pmax_str),
    ]
    if payload.get("warning"):
        lines.append("Warn   : %s" % payload["warning"])
    return "\n".join(lines)


def _print_check(status):
    if status.get("cli_only"):
        print("模式           : %s (cli-only)" % status.get("mode"))
        print(
            "CLI   当前账号 : %s  (来源 %s)%s"
            % (
                status.get("cli_account"),
                status.get("cli_source"),
                ("  (%s)" % status["cli_reason"]) if status.get("cli_reason") else "",
            )
        )
        aq = status.get("active_quota") or status.get("desktop_quota")
        if aq:
            print(
                "CLI   额度     : weekly_5h=%s models_min=%s effective=%s zero=%s"
                % (
                    aq.get("weekly_5h"),
                    aq.get("models_min_frac"),
                    aq.get("effective_frac"),
                    aq.get("zero_models"),
                )
            )
    else:
        print("模式           : %s" % status.get("mode"))
        print(
            "桌面端当前账号 : %s%s"
            % (
                status.get("desktop_account"),
                ("  (%s)" % status["desktop_reason"]) if status.get("desktop_reason") else "",
            )
        )
        print("CLI   当前账号 : %s  (来源 %s)" % (status.get("cli_account"), status.get("cli_source")))
        dq = status.get("desktop_quota")
        if dq:
            print(
                "桌面端额度     : weekly_5h=%s models_min=%s effective=%s zero=%s"
                % (
                    dq.get("weekly_5h"),
                    dq.get("models_min_frac"),
                    dq.get("effective_frac"),
                    dq.get("zero_models"),
                )
            )
    stair_enabled = bool(status.get("stair_enabled"))
    if stair_enabled:
        ast = status.get("active_stage") or {}
        print(
            "阶梯水位       : pool_tier=%s  stage=%s  floor=%.0f%%  burn_through=%s"
            % (
                status.get("pool_tier") or "exhausted",
                ast.get("stage_label") or "-",
                float(ast.get("floor") or 0.0) * 100,
                "是" if ast.get("burn_through") else "否",
            )
        )
    pool_rows = status.get("pool") or []
    if pool_rows:
        if stair_enabled:
            stairs_desc = "/".join("%.0f%%" % (float(x) * 100) for x in (status.get("stair_thresholds") or []))
            print(
                "额度池 (%s)    : 阶梯=[%s]  pool_tier=%s"
                % (
                    status.get("quota_group"),
                    stairs_desc,
                    status.get("pool_tier") or "exhausted",
                )
            )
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
            elif row.get("below_threshold"):
                if row.get("reset_left_s"):
                    marks.append("待重置%s(%ds)" % (row.get("reset_left_human"), row["reset_left_s"]))
                else:
                    marks.append("低于阈值(待刷新)")
            wk_h = row.get("weekly_reset_left_human") or ""
            w5h_h = row.get("w5h_reset_left_human") or ""
            if wk_h:
                marks.append("wk剩%s" % wk_h)
            if w5h_h:
                marks.append("5h剩%s" % w5h_h)
            elif stair_enabled and not row.get("quarantine_left_s") and row.get("bottleneck_reset_left_human") and row.get("bottleneck_window") in ("5h", "model"):
                marks.append("%s剩%s" % (row["bottleneck_window"], row["bottleneck_reset_left_human"]))
            elif not wk_h and stair_enabled and not row.get("quarantine_left_s") and row.get("bottleneck_reset_left_human"):
                win_tag = row.get("bottleneck_window") or ""
                win_prefix = "wk" if win_tag == "weekly" else (win_tag or "rst")
                marks.append("%s剩%s" % (win_prefix, row["bottleneck_reset_left_human"]))
            tag = ("  ← " + "/".join(marks)) if marks else ""
            print(
                "  %-28s w5h=%-7s mod=%-7s eff=%-7s%s"
                % (
                    row.get("email"),
                    row.get("weekly_5h"),
                    row.get("models_min_frac"),
                    row.get("effective_frac"),
                    tag,
                )
            )
    mp = status.get("manual_pin") or {}
    if mp.get("active"):
        rem_s = mp.get("remaining_seconds") or 0
        print(
            "Manual Pin     : 锁定中 (%s, 来源=%s, 剩余=%s)"
            % (
                mp.get("email"),
                mp.get("source") or "?",
                format_duration_short(rem_s) or ("%ds" % rem_s),
            )
        )
    if status.get("warning") == "schema_drift":
        print("⚠ 读不到 accounts.json 当前账号字段，保持凭据不动")
    print("决策           : %s -> %s" % (status.get("decision"), status.get("target_account")))
    print("状态           : %s" % ("一致 ✅" if status.get("in_sync") else "不一致 ❌ 需要同步"))
    if status.get("note"):
        print("备注           : %s" % status["note"])


__all__ = [
    "QUOTA_SCHEMA_VERSION",
    "STATUS_SCHEMA_VERSION",
    "_empty_score",
    "_pool_mtime_signature",
    "_print_check",
    "format_quota_table",
    "format_status_table",
    "probe_model_quota",
    "probe_pool_status",
    "resolve_model_group",
]
