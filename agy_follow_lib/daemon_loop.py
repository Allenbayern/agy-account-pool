# -*- coding: utf-8 -*-
"""Watch daemon state machine, self-healing, failure alerting, and CLI entrypoint."""

import argparse
import copy
import errno
import fcntl
import hashlib
import json
import os
import pathlib
import signal
import sys
import time
import traceback

from .auth_guard import handle_auth_recover
from .config import (
    DEFAULT_MANUAL_PIN_TTL_SECONDS,
    DEFAULT_QUARANTINE_SECONDS,
    STAIR_BURN_THROUGH_SECONDS,
    acquire_lock,
    emit_failure_alert,
    get_effective_policy,
    get_paths,
    get_work_lease_toggle_info,
    is_work_lease_enabled,
    load_state,
    log,
    redact_text,
    save_state,
)
from .action_audit import DEFAULT_INTERVAL as AUDIT_DEFAULT_INTERVAL
from .action_audit import ActionAuditor
from .cooldown_policy import _is_pin_expired, clear_circuit_breaker
from .low_quota_refresh import ActiveLowQuotaRefresher
from .model_entitlement import (
    is_account_entitlement_eligible,
    summarize_pool_entitlements,
    sync_pool_entitlements,
)
from .monitor import scan_logs_for_events, scan_logs_for_quota_errors
from .quota import list_accounts, parse_stair_thresholds, tools_active_account
from .quota_probe import (
    _pool_mtime_signature,
    _print_check,
    format_quota_table,
    format_status_table,
    probe_model_quota,
    probe_pool_status,
)
from .switch_decision import (
    _evaluate_legacy,
    _handle_rotate,
    _handle_switch_to,
    _handle_unpin,
    evaluate_pool_once,
    run_jit,
)
from .switcher import cli_identity, reap_orphan_sidecars, trigger_acp_reload_async
from .work_lease import (
    check_argv_for_forbidden_secrets,
    get_work_lease_manager,
    get_work_lease_status_readonly,
    reconcile_work_lease_locked,
)

CONSECUTIVE_ERROR_ALERT_THRESHOLD = 3
WORK_LEASE_CAPABILITIES = [
    "work_lease_v1",
    "dual_model_gate_v1",
    "deploy_preflight_v1",
    "verify_models_lockfree_probe_v1",
]


def _self_start_ticks():
    try:
        raw = pathlib.Path("/proc/self/stat").read_text(encoding="utf-8", errors="replace")
        rparen = raw.rfind(")")
        if rparen >= 0:
            fields = raw[rparen + 2 :].split()
            if len(fields) > 19:
                return int(fields[19])
    except Exception:
        pass
    return 0


def compute_code_fingerprint():
    lib_dir = pathlib.Path(__file__).resolve().parent
    h = hashlib.sha256()
    files = sorted(lib_dir.glob("*.py"))
    entry = lib_dir.parent / "agy-account-follow"
    if entry.is_file():
        files.append(entry)
    for fp in files:
        h.update(fp.name.encode("utf-8"))
        h.update(b"\x00")
        h.update(fp.read_bytes())
        h.update(b"\n")
    return h.hexdigest()


def _build_daemon_runtime(daemon_start_ts, daemon_start_ticks, code_fingerprint, cli_only):
    enabled, source = get_work_lease_toggle_info()
    return {
        "watch_pid": os.getpid(),
        "watch_started_at": float(daemon_start_ts),
        "watch_start_ticks": int(daemon_start_ticks),
        "code_capabilities": list(WORK_LEASE_CAPABILITIES),
        "code_fingerprint": str(code_fingerprint),
        "work_lease_enabled": bool(enabled),
        "work_lease_toggle_source": str(source),
        "cli_only": bool(cli_only),
    }


def run_watch(args):
    paths = get_paths()
    cli_only = bool(getattr(args, "cli_only", False))
    no_notify = bool(getattr(args, "no_notify", False))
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
    lr_cfg = get_effective_policy().get("low_quota_refresh") or {}
    low_refresher = ActiveLowQuotaRefresher(lr_cfg)
    lr_label = "%s@<=%.2f/%ds,post_5h=%s" % (
        "on" if low_refresher._is_enabled() else "off",
        low_refresher.threshold,
        low_refresher.interval_seconds,
        "on" if low_refresher._is_post_5h_enabled() else "off",
    )
    log(
        "WATCH 启动 (mode=%s, cli_only=%s, threshold=%.2f, stairs=%s, poll=%.1fs, quota_poll=%.1fs, extra_logs=%d, low_refresh=%s)"
        % (
            args.mode,
            cli_only,
            args.threshold,
            stairs_str,
            args.poll_seconds,
            args.quota_poll_seconds,
            len(extra_logs),
            lr_label,
        )
    )

    daemon_start_ts = time.time()
    daemon_start_ticks = _self_start_ticks()
    daemon_code_fp = compute_code_fingerprint()
    init_trigger_reload = False
    with acquire_lock(nonblocking=False):
        st = load_state()
        st["daemon_start_ts"] = int(daemon_start_ts)
        st["daemon_runtime"] = _build_daemon_runtime(daemon_start_ts, daemon_start_ticks, daemon_code_fp, cli_only)
        scan_logs_for_events(
            st,
            now=daemon_start_ts,
            init_to_eof=True,
            cli_only=cli_only,
            extra_logs=extra_logs,
            daemon_start_ts=daemon_start_ts,
        )
        save_state(st)
    init_res = evaluate_pool_once(
        args,
        st,
        now=time.time(),
        dry_run=False,
        init_log_eof=True,
        pre_hits=[],
        pre_fatal_hits=[],
    )
    init_trigger_reload = bool(init_res.get("action") == "switched" or init_res.get("acp_reload_requested"))
    if init_trigger_reload:
        trigger_acp_reload_async()
    low_refresher.maybe_trigger_for_daemon(args, eval_result=init_res)

    last_full_ts = time.time()
    last_sig = _pool_mtime_signature(paths)

    audit_interval = int(getattr(args, "audit_actions_seconds", AUDIT_DEFAULT_INTERVAL) or 0)
    auditor = ActionAuditor(interval=audit_interval) if audit_interval > 0 else None
    last_audit_ts = 0.0
    if auditor is not None:
        log("WATCH 动号审计已挂载 (unit=%s, interval=%ds)" % (auditor.unit, audit_interval))
    consecutive_errors = 0
    alert_sent = False
    wl_prev_held = False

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

                trigger_reload = False
                with acquire_lock(nonblocking=False):
                    wl_st = reconcile_work_lease_locked()
                    wl_now_held = bool(wl_st and wl_st.get("work_lease") is not None)
                    wl_reclaimed = wl_prev_held and (not wl_now_held)
                    wl_prev_held = wl_now_held
                    state = load_state()
                    prev_runtime = copy.deepcopy(state.get("daemon_runtime"))
                    new_runtime = _build_daemon_runtime(daemon_start_ts, daemon_start_ticks, daemon_code_fp, cli_only)
                    state["daemon_start_ts"] = int(daemon_start_ts)
                    state["daemon_runtime"] = new_runtime
                    runtime_changed = (prev_runtime != new_runtime)
                    hits, fatal_hits = scan_logs_for_events(
                        state,
                        now=now,
                        init_to_eof=True,
                        cli_only=cli_only,
                        extra_logs=extra_logs,
                        daemon_start_ts=daemon_start_ts,
                    )
                    due_full = (now - last_full_ts) >= args.quota_poll_seconds
                    pin_info = state.get("manual_pin")
                    pin_expired = _is_pin_expired(pin_info, now)
                    need_eval = (
                        bool(hits)
                        or bool(fatal_hits)
                        or flags["wake"]
                        or mtime_changed
                        or bool(state.get("pending_switch"))
                        or pin_expired
                        or due_full
                        or wl_reclaimed
                    )
                    if runtime_changed or not need_eval:
                        save_state(state)
                if need_eval:
                    res = evaluate_pool_once(
                        args,
                        state,
                        now=now,
                        dry_run=False,
                        init_log_eof=True,
                        pre_hits=hits,
                        pre_fatal_hits=fatal_hits,
                    )
                    trigger_reload = bool(res.get("action") == "switched" or res.get("acp_reload_requested"))
                    last_full_ts = now
                    flags["wake"] = False
                    low_refresher.maybe_trigger_for_daemon(args, eval_result=res)
                else:
                    low_refresher.maybe_trigger_post_5h_reset(args)
                if trigger_reload:
                    trigger_acp_reload_async()
                if auditor is not None and (now - last_audit_ts) >= audit_interval:
                    auditor.poll(now)
                    last_audit_ts = now
                if consecutive_errors > 0:
                    log("WATCH 自愈恢复 (cleared consecutive_errors=%d)" % consecutive_errors)
                    consecutive_errors = 0
                    alert_sent = False
            except Exception as exc:
                consecutive_errors += 1
                err_msg = "%s | %s" % (redact_text(exc), redact_text(traceback.format_exc(limit=2)))
                log("ERROR watch 循环异常 (#%d): %s" % (consecutive_errors, err_msg))
                if consecutive_errors >= CONSECUTIVE_ERROR_ALERT_THRESHOLD and not alert_sent:
                    emit_failure_alert(
                        "agy-account-follow watch failure",
                        "连续 %d 轮守护循环失败: %s" % (consecutive_errors, redact_text(exc)),
                        no_notify=no_notify,
                    )
                    alert_sent = True
    finally:
        try:
            fcntl.flock(wfd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(wfd)
        log("WATCH 退出")
    return 0


def _build_status_parser():
    pol = get_effective_policy()
    ap = argparse.ArgumentParser(
        prog="agy-account-follow status",
        description="只读查看账号池与当前激活账号状态（绝不修改状态或凭据）",
    )
    fmt = ap.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="输出稳定 JSON 契约 (pool-status-v1)")
    fmt.add_argument("--table", action="store_true", help="以人类可读表格输出（默认）")
    ap.add_argument("--group", default=pol["group"], help="监控额度分组（默认 gemini）")
    ap.add_argument("--threshold", type=float, default=pol["threshold"], help="百分比阈值（默认 0.15）")
    ap.add_argument("--stair-thresholds", default=pol["stair_thresholds"], help="阶梯水位（传 off 关闭）")
    ap.add_argument("--burn-through-seconds", type=int, default=pol["burn_through_seconds"])
    ap.add_argument("--mode", choices=["pool", "follow", "quota", "hybrid"], default="pool")
    ap.add_argument("--cli-only", action="store_true", help="纯 CLI 主锚点模式")
    return ap


def _build_verify_models_parser():
    ap = argparse.ArgumentParser(
        prog="agy-account-follow verify-models",
        description="使用本机已有授权调用账号级只读模型配置接口，核验全池 Hydrogen+Neon 双模型权限",
    )
    ap.add_argument("--json", action="store_true", help="以 JSON 输出核验结果")
    ap.add_argument("--redact", action="store_true", help="脱敏输出账号标识（acct-<sha8>）")
    ap.add_argument("--cli-only", action="store_true", help="纯 CLI 主锚点模式")
    ap.add_argument("--force", action="store_true", help="忽略缓存 TTL，强制实时逐号重验")
    return ap


def _handle_verify_models(v_args):
    from .quota import usable

    now = time.time()
    # Read snapshot under short lock, run network probes OUTSIDE lock, then merge under short lock.
    with acquire_lock(nonblocking=False):
        state_snap = copy.deepcopy(load_state())
        pool = list_accounts()

    sync_res = sync_pool_entitlements(
        state_snap,
        pool,
        now=now,
        force=bool(v_args.force),
        include_external_disabled=True,
    )

    probed_emails = set((sync_res.get("reasons") or {}).keys())
    snap_accts = ((state_snap.get("entitlement_gate") or {}).get("accounts") or {})

    with acquire_lock(nonblocking=False):
        state = load_state()
        if sync_res.get("changed") and probed_emails:
            eg = state.setdefault("entitlement_gate", {})
            if not isinstance(eg, dict):
                eg = {}
                state["entitlement_gate"] = eg
            eg_accts = eg.setdefault("accounts", {})
            if not isinstance(eg_accts, dict):
                eg_accts = {}
                eg["accounts"] = eg_accts
            for em in probed_emails:
                if em in snap_accts:
                    eg_accts[em] = snap_accts[em]
            save_state(state)

        cli_email, _ = cli_identity()
        if v_args.cli_only:
            active_email = cli_email
        else:
            desktop_acct, _, meta = tools_active_account("classic")
            active_email = (desktop_acct or {}).get("email") or meta.get("raw_email") or cli_email
        by_email = {(a.get("email") or "").strip().lower(): a for a in pool}
        active_acct = by_email.get((active_email or "").strip().lower())
        active_elig, active_gate_reason, _ = (
            is_account_entitlement_eligible(state, active_acct, now=now)
            if active_acct is not None
            else (False, "no_active_account", None)
        )
        usable_accts = [a for a in pool if usable(a)]
        usable_ok = [a for a in usable_accts if is_account_entitlement_eligible(state, a, now=now)[0]]
        all_usable_ok = bool(usable_accts) and len(usable_ok) == len(usable_accts)
        summary = summarize_pool_entitlements(state, pool, now=now, redact=bool(v_args.redact))

    if not summary["enabled"]:
        rc = 0
    elif active_elig and all_usable_ok:
        rc = 0
    elif active_elig and len(usable_ok) > 0:
        rc = 2
    else:
        rc = 3

    from .config import account_alias
    active_out = account_alias(active_email) if (v_args.redact and active_email) else active_email
    payload = {
        "schema_version": "pool-dual-model-verify-v1",
        "exit_code": rc,
        "active_account": active_out,
        "active_eligible": bool(active_elig),
        "active_gate_reason": active_gate_reason,
        "probed": sync_res.get("probed", 0),
        "recovered": [account_alias(x) for x in sync_res.get("recovered", [])] if v_args.redact else sync_res.get("recovered", []),
        "newly_disabled": [account_alias(x) for x in sync_res.get("newly_disabled", [])] if v_args.redact else sync_res.get("newly_disabled", []),
        "unknown_probed": [account_alias(x) for x in sync_res.get("unknown", [])] if v_args.redact else sync_res.get("unknown", []),
        "dual_model_gate": summary,
    }
    if v_args.json:
        print(json.dumps(payload, ensure_ascii=False))
    else:
        s = summary["summary"]
        print(
            "Dual-Model Gate (%s): verified=%d/%d policy_disabled=%d missing=%d unknown=%d probed=%d exit=%d"
            % (
                summary["policy"],
                s["verified_dual_ok"],
                s["total"],
                s["policy_disabled"],
                s["confirmed_missing_required"],
                s["unknown"],
                sync_res.get("probed", 0),
                rc,
            )
        )
        for row in summary["accounts"]:
            print(
                "  %-16s status=%-24s H=%-5s N=%-5s policy_disabled=%-5s models=%d (%s)"
                % (
                    row["account"],
                    row["status"],
                    row["has_hydrogen"],
                    row["has_neon"],
                    row["policy_disabled"],
                    row["total_models"],
                    row["reason"],
                )
            )
    return rc


def _build_auth_recover_parser():
    pol = get_effective_policy()
    ap = argparse.ArgumentParser(
        prog="agy-account-follow auth-recover",
        description="本体 401/UNAUTHENTICATED/invalid_grant/Authentication expired 安全自动切号（不重放任务、不换模型、不落敏感信息）",
    )
    ap.add_argument("--print-alias", action="store_true", help="仅打印当前 CLI 账号脱敏别名（acct-<sha8>）")
    ap.add_argument("--cli-only", action="store_true", default=True, help="纯 CLI 模式（默认开启）")
    ap.add_argument("--exit-code", type=int, default=0, help="本体 CLI 退出码（0 不触发）")
    ap.add_argument("--expected-current", default="", help="防双跳：当前账号邮箱不匹配则返回 already_rotated")
    ap.add_argument("--expected-alias", default="", help="防双跳：当前账号脱敏别名不匹配则返回 already_rotated")
    ap.add_argument("--since", type=float, default=None, help="本次 CLI 启动时间戳（扫描此后的本体 cli-*.log）")
    ap.add_argument("--stderr-file", default="", help="临时 stderr 文件路径（仅读前 256KiB，绝不落盘原文）")
    ap.add_argument("--stderr-stdin", action="store_true", help="从 stdin 读取 stderr（仅读前 256KiB）")
    ap.add_argument("--verify-mode", choices=["auto", "never"], default="auto", help="切号前只读核验本体登录状态（默认 auto）")
    ap.add_argument("--cooldown-seconds", type=int, default=DEFAULT_QUARANTINE_SECONDS, help="原号冷却秒数")
    ap.add_argument("--group", default=pol["group"], help="额度分组（默认 gemini）")
    ap.add_argument("--threshold", type=float, default=pol["threshold"], help="健康门槛阈值")
    ap.add_argument("--stair-thresholds", default=pol["stair_thresholds"], help="Gemini 阶梯水位（传 off 关闭）")
    ap.add_argument("--no-reload", action="store_true", help="不触发 hub/ACP 重载")
    ap.add_argument("--no-notify", action="store_true", default=True, help="关闭桌面系统通知（默认开启）")
    ap.add_argument("--dry-run", action="store_true", help="仅判定不执行切号")
    ap.add_argument("--json", action="store_true", help="输出脱敏 JSON 结果")
    return ap


def _build_quota_parser():
    pol = get_effective_policy()
    ap = argparse.ArgumentParser(
        prog="agy-account-follow quota",
        description="只读查询指定模型或分组的当前余量与预警状态（绝不修改状态或凭据）",
    )
    ap.add_argument("--model", required=True, help="模型名，如 gemini-4-hydrogen / gemini-4-neon / claude-sonnet")
    fmt = ap.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="输出稳定 JSON 契约 (pool-quota-v1)")
    fmt.add_argument("--table", action="store_true", help="以人类可读摘要输出")
    ap.add_argument("--threshold", type=float, default=pol["threshold"], help="百分比阈值（默认 0.15）")
    ap.add_argument("--stair-thresholds", default=pol["stair_thresholds"], help="阶梯水位（传 off 关闭）")
    ap.add_argument("--burn-through-seconds", type=int, default=pol["burn_through_seconds"])
    ap.add_argument("--cli-only", action="store_true", help="纯 CLI 主锚点模式")
    return ap


def build_parser():
    pol = get_effective_policy()
    ap = argparse.ArgumentParser(
        description="Antigravity 客户端 + CLI 统一账号池自动切换守护（只读子命令: status / quota）",
    )
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="只读检查当前双端状态与额度池")
    g.add_argument("--apply", action="store_true", help="执行一次检查并在需要时切换/同步")
    g.add_argument("--force", action="store_true", help="强制重写 CLI 凭据文件")
    g.add_argument("--watch", action="store_true", help="常驻守护监听 429 日志与额度变化")
    g.add_argument("--switch-to", metavar="EMAIL", help="手动双端切换到指定邮箱账号")
    g.add_argument("--rotate", action="store_true", help="切离当前账号并切换至下一个健康账号")
    g.add_argument("--unpin", action="store_true", help="解除当前 Manual Pin 手动切号锁定并交回守护")
    g.add_argument("--clear-cooldowns", action="store_true", help="清空单账号隔离冷却记录与熔断状态")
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
    ap.add_argument("--force-preempt", action="store_true", help="--rotate/--switch-to 抢占在途租约：仅转 DRAINING 拒新工并等待排空，绝不立即切号")
    ap.add_argument("--mode", choices=["pool", "follow", "quota", "hybrid"], default="pool")
    ap.add_argument("--source", choices=["classic", "auto", "agy-binding", "target"], default=None)
    ap.add_argument("--group", default=pol["group"], help="监控额度分组（默认 gemini）")
    ap.add_argument("--threshold", type=float, default=pol["threshold"], help="百分比切换阈值（默认 0.15）")
    ap.add_argument("--stair-thresholds", default=pol["stair_thresholds"], help="Gemini 阶梯递减水位（逗号分隔降序，传 off 关闭）")
    ap.add_argument("--burn-through-seconds", type=int, default=pol["burn_through_seconds"], help="瓶颈重置临期直烧窗口秒数（默认 7200）")
    ap.add_argument("--urgent-threshold", type=float, default=0.05, help="紧急无视忙碌阈值（默认 0.05）")
    ap.add_argument("--poll-seconds", type=float, default=3.0, help="watch 模式日志轮询周期（秒）")
    ap.add_argument("--quota-poll-seconds", type=float, default=30.0, help="watch 模式全量额度巡检周期（秒）")
    ap.add_argument("--audit-actions-seconds", type=int, default=AUDIT_DEFAULT_INTERVAL, metavar="SECONDS",
                    help="动号动作审计周期秒数（warmup / clear-forbidden 等留痕，0 关闭，默认 %d）" % AUDIT_DEFAULT_INTERVAL)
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


def _read_lease_stdin_json():
    if sys.stdin is None:
        return {}
    try:
        if sys.stdin.isatty():
            return {}
        raw = sys.stdin.read()
    except Exception:
        return {}
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {"__invalid_json__": True}


def _emit_lease_result(payload, as_json):
    if as_json:
        print(json.dumps(payload, ensure_ascii=False))
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return int(payload.get("rc", 0 if payload.get("ok") else 1))


def _handle_lease_cli(sub_argv):
    ap = argparse.ArgumentParser(
        prog="agy-account-follow lease",
        description="CLI work_lease 租约管理（acquire/renew/release/status/recover；token 仅走 stdin JSON）",
    )
    sub = ap.add_subparsers(dest="lease_cmd", required=True)

    p_acq = sub.add_parser("acquire", help="申请独占 CLI 凭据租约")
    p_acq.add_argument("--ticket-id", required=True)
    p_acq.add_argument("--holder-pid", type=int, required=True)
    p_acq.add_argument("--holder-pgid", type=int, required=True)
    p_acq.add_argument("--ttl", type=float, default=None)
    p_acq.add_argument("--max-total-ttl", type=float, default=None)
    p_acq.add_argument("--stop-reserve", type=float, default=None)
    p_acq.add_argument("--expected-scope", default=None)
    p_acq.add_argument("--expected-account", default=None)
    p_acq.add_argument("--no-require-cgroup-v2", action="store_true")
    p_acq.add_argument("--json", action="store_true")

    p_ren = sub.add_parser("renew", help="续期活跃租约（通过 stdin JSON 传入 lease_id + lease_token）")
    p_ren.add_argument("--lease-id", default=None)
    p_ren.add_argument("--generation", type=int, default=None)
    p_ren.add_argument("--extend-sec", type=float, default=None)
    p_ren.add_argument("--json", action="store_true")

    p_rel = sub.add_parser("release", help="释放租约（通过 stdin JSON 传入 lease_id + lease_token）")
    p_rel.add_argument("--lease-id", default=None)
    p_rel.add_argument("--generation", type=int, default=None)
    p_rel.add_argument("--json", action="store_true")

    p_st = sub.add_parser("status", help="查看当前租约与 cgroup 存活状态")
    p_st.add_argument("--readonly", action="store_true")
    p_st.add_argument("--json", action="store_true")

    p_rec = sub.add_parser("recover", help="受控人工解封 QUARANTINED 隔离态")
    p_rec.add_argument("--confirm-operator", action="store_true")
    p_rec.add_argument("--reason", default="")
    p_rec.add_argument("--json", action="store_true")

    p_rb = sub.add_parser("rollback-check", help="回滚前只读门禁检查（拒绝 ACTIVE/DRAINING/QUARANTINED/UNKNOWN）")
    p_rb.add_argument("--json", action="store_true")

    p_rba = sub.add_parser("rollback-apply", help="受控回滚执行：先 rollback-check 再反向 --fuzz=0 补丁并核对基线哈希")
    p_rba.add_argument("--repo-dir", required=True)
    p_rba.add_argument("--repo-key", required=True, choices=["agy-account-pool", "ruoyu-film-daily", "host-wrappers"])
    p_rba.add_argument("--manifest", required=True)
    p_rba.add_argument("--patch", required=True)
    p_rba.add_argument("--dry-run", action="store_true")
    p_rba.add_argument("--json", action="store_true")

    try:
        l_args = ap.parse_args(sub_argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    mgr = get_work_lease_manager()
    cmd = l_args.lease_cmd
    if cmd == "status":
        payload = get_work_lease_status_readonly() if l_args.readonly else mgr.status()
        return _emit_lease_result(payload, l_args.json)

    if cmd == "acquire":
        payload = mgr.acquire(
            ticket_id=l_args.ticket_id,
            holder_pid=l_args.holder_pid,
            holder_pgid=l_args.holder_pgid,
            ttl_sec=l_args.ttl,
            max_total_ttl_sec=l_args.max_total_ttl,
            stop_reserve_sec=l_args.stop_reserve,
            expected_scope_unit=l_args.expected_scope,
            require_cgroup_v2=not bool(l_args.no_require_cgroup_v2),
            expected_account_alias=l_args.expected_account,
        )
        return _emit_lease_result(payload, l_args.json)

    if cmd in ("renew", "release"):
        stdin_obj = _read_lease_stdin_json()
        if stdin_obj.get("__invalid_json__"):
            return _emit_lease_result({"ok": False, "rc": 2, "reason": "invalid_stdin_json"}, l_args.json)
        lease_id = l_args.lease_id or stdin_obj.get("lease_id") or ""
        lease_token = stdin_obj.get("lease_token") or ""
        generation = l_args.generation if l_args.generation is not None else stdin_obj.get("generation")
        if not lease_id or not lease_token:
            return _emit_lease_result({"ok": False, "rc": 2, "reason": "stdin_lease_credentials_required"}, l_args.json)
        if cmd == "renew":
            extend_sec = l_args.extend_sec if l_args.extend_sec is not None else stdin_obj.get("extend_sec")
            payload = mgr.renew(
                lease_id=str(lease_id),
                lease_token=str(lease_token),
                extend_sec=float(extend_sec) if extend_sec is not None else None,
                generation=int(generation) if generation is not None else None,
            )
        else:
            payload = mgr.release(
                lease_id=str(lease_id),
                lease_token=str(lease_token),
                generation=int(generation) if generation is not None else None,
            )
        return _emit_lease_result(payload, l_args.json)

    if cmd == "recover":
        payload = mgr.operator_recover(
            confirm_operator=bool(l_args.confirm_operator),
            reason=l_args.reason,
        )
        return _emit_lease_result(payload, l_args.json)

    if cmd == "rollback-check":
        from .deploy_gate import check_rollback_gate
        payload = check_rollback_gate(mgr=mgr)
        return _emit_lease_result(payload, l_args.json)

    if cmd == "rollback-apply":
        from .deploy_gate import strict_rollback_with_manifest
        manifest = json.loads(pathlib.Path(l_args.manifest).read_text(encoding="utf-8"))
        payload = strict_rollback_with_manifest(
            pathlib.Path(l_args.repo_dir),
            l_args.repo_key,
            manifest,
            pathlib.Path(l_args.patch),
            dry_run=bool(l_args.dry_run),
            mgr=mgr,
        )
        return _emit_lease_result(payload, l_args.json)

    return 2


def main(argv=None):
    argv_list = list(sys.argv[1:] if argv is None else argv)
    bad_secret_reason = check_argv_for_forbidden_secrets(argv_list)
    if bad_secret_reason:
        err_payload = {"ok": False, "rc": 2, "reason": bad_secret_reason}
        if "--json" in argv_list:
            print(json.dumps(err_payload, ensure_ascii=False))
        else:
            print("ERROR %s: lease token must be passed via stdin JSON, never in argv" % bad_secret_reason, file=sys.stderr)
        return 2

    if argv_list and argv_list[0] == "lease":
        return _handle_lease_cli(argv_list[1:])

    if argv_list and argv_list[0] == "preflight":
        from .deploy_gate import handle_preflight_cli
        return handle_preflight_cli(argv_list[1:])

    if argv_list and argv_list[0] == "apply-manifest":
        from .deploy_gate import handle_apply_manifest_cli
        return handle_apply_manifest_cli(argv_list[1:])

    if argv_list and argv_list[0] == "rollback-manifest":
        from .deploy_gate import handle_rollback_manifest_cli
        return handle_rollback_manifest_cli(argv_list[1:])

    if argv_list and argv_list[0] == "status":
        s_args = _build_status_parser().parse_args(argv_list[1:])
        payload = probe_pool_status(s_args)
        if s_args.json:
            print(json.dumps(payload, ensure_ascii=False))
        else:
            print(format_status_table(payload))
        return 0

    if argv_list and argv_list[0] == "quota":
        q_args = _build_quota_parser().parse_args(argv_list[1:])
        payload = probe_model_quota(q_args.model, q_args)
        if q_args.json:
            print(json.dumps(payload, ensure_ascii=False))
        else:
            print(format_quota_table(payload))
        return 0

    if argv_list and argv_list[0] == "verify-models":
        v_args = _build_verify_models_parser().parse_args(argv_list[1:])
        return _handle_verify_models(v_args)

    if argv_list and argv_list[0] == "auth-recover":
        ar_args = _build_auth_recover_parser().parse_args(argv_list[1:])
        return handle_auth_recover(ar_args)

    ap = build_parser()
    args = ap.parse_args(argv_list)

    if args.jit:
        return run_jit(args)

    if args.clear_cooldowns:
        with acquire_lock(nonblocking=False):
            state = load_state()
            state["account_cooldowns"] = {}
            state.pop("pending_switch", None)
            clear_circuit_breaker(state)
            save_state(state)
        print("已清空所有账号隔离冷却记录及熔断状态")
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
    if status.get("action") == "switched" or status.get("acp_reload_requested"):
        trigger_acp_reload_async()
    if args.json:
        print(json.dumps(status, ensure_ascii=False))
    return 0 if status.get("action") != "error" else 4


__all__ = [
    "CONSECUTIVE_ERROR_ALERT_THRESHOLD",
    "build_parser",
    "main",
    "run_watch",
]
