# -*- coding: utf-8 -*-
"""Core CLI auth-failure classifier (401/UNAUTHENTICATED/invalid_grant/Authentication expired),
read-only core login verifier, and safe expected-current auto-recovery."""

import datetime as _dt
import glob
import json
import os
import re
import sys
import time

from .config import (
    DEFAULT_QUARANTINE_SECONDS,
    MIN_SWITCH_INTERVAL_ERROR,
    account_alias,
    acquire_lock,
    get_paths,
    load_state,
    log,
    save_state,
)
from .cooldown_policy import (
    get_circuit_breaker_status,
    record_auto_switch,
    record_fatal_risk_hits,
)
from .model_entitlement import (
    emit_gate_no_candidate_alert,
    fetch_account_models_readonly,
    is_dual_model_gate_enabled,
)
from .quota import (
    align_gemini_stage_on_enter,
    list_accounts,
    parse_stair_thresholds,
    pick_healthy,
    pick_healthy_stair,
    reconcile_cooldowns,
    set_account_cooldown,
)
from .switcher import cli_identity, switch_desktop_and_cli, trigger_acp_reload_async
from .work_lease import gate_switch_locked

_MAX_STDERR_BYTES = 256 * 1024
_MAX_LOG_TAIL_BYTES = 256 * 1024
_GLOG_TS_RE = re.compile(r"[IWEF](\d{2})(\d{2})\s+(\d{2}):(\d{2}):(\d{2})")
_GLOG_ERR_RE = re.compile(r"(?:^|\s)E\d{4}\s+\d{2}:\d{2}:\d{2}")

# Non-core / false-positive markers (plugins, MCP servers, hooks, prompts, third-party APIs, fixtures).
_NON_CORE_SUBSTRINGS = (
    "rpcs_plugin_auth.go",
    "reconcile_summaries.go",
    "updates.go:",
    "writetrajectoryacls",
    "runner.go:",
    "llm_monitor.go:",
    "monitor sir_flash_lite",
    "mcp_server",
    "mcp-server",
    "mcp server",
    "mcp client",
    "mcp error",
    "call_mcp_tool",
    "list_resources",
    "chrome-devtools",
    "fastmcp",
    "stdio server",
    "pre-tool",
    "pretooluse",
    "sessionstart",
    "user_request",
    "tool_result",
    "api.openai.com",
    "api.anthropic.com",
    "api.github.com",
    "slack.com",
    "notion.so",
    "linear.app",
    "gitlab.com",
    "huggingface.co",
    "stripe.com",
    "discord.com",
)

_NON_CORE_RE = re.compile(
    r"(?:\bplugins?[/:\s_=-]|\bextensions?[/:\s_=-]|\bhook[/:\s_=-]|"
    r"\bmcp\b.*(?:server|tool|client|error|auth|401|unauthenticated|expired|invalid_grant)|"
    r"(?:server|tool|client|error)\b.*\bmcp\b|"
    r"^\s*(?:>\s*|[-*]\s*)?(?:user|assistant|prompt|message|content|text|code|diff)\s*[:=]|"
    r"\"(?:prompt|user_request|content|text|message|tool_result|tool_output)\"\s*:|"
    r"^(?:\+\+\+|---|@@|\+)\s|^\s*diff\s+--git)",
    re.I,
)

# High-confidence core CLI / Google OAuth error contexts.
_CORE_CTX_RE = re.compile(
    r"(errorreport\.go:|error_parsing\.go:|server_oauth\.go:|oauth(?:2)?\.go:|"
    r"http_helpers\.go:|agent executor error|modelapi stream error|"
    r"cloudcode-pa\.googleapis\.com|oauth2\.googleapis\.com|accounts\.google\.com|"
    r"\brpc error:\s*code\s*=\s*unauthenticated\b|"
    r"^\s*(?:error|fatal|panic|auth error|authentication error)\s*[:\-]|"
    r"^\s*api error\s*[:(]|"
    r"^\s*googleapi:\s*error\s*401\b)",
    re.I,
)

# The four core auth-failure signatures.
_AUTH_INVALID_GRANT_RE = re.compile(r"\binvalid_grant\b", re.I)
_AUTH_EXPIRED_RE = re.compile(r"\bauthentication\s+expired\b", re.I)
_AUTH_UNAUTH_RE = re.compile(r"\bUNAUTHENTICATED\b", re.I)
_AUTH_401_RE = re.compile(
    r"(?:\bhttp[/\d.\s:_-]*401\b|"
    r"\bstatus(?:\s+code)?[\s:=]+401\b|"
    r"\bcode[\s:=]+401\b|"
    r"\berror[\s:=]+401\b|"
    r"\b401\s+unauthorized\b|"
    r"\bunauthorized\s*\(\s*(?:code\s*)?401\s*\)|"
    r"\b401\b.*\b(?:unauthenticated|authentication\s+expired|invalid_grant)\b|"
    r"\b(?:unauthenticated|authentication\s+expired|invalid_grant)\b.*\b401\b)",
    re.I,
)

_CONFIRMED_INVALID_REASONS = ("http_401_unauthorized", "token_expired")


def is_non_core_auth_line(line):
    """Return True if a line originates from plugins, MCP, hooks, prompts, or third-party APIs."""
    if not line:
        return True
    low = line.lower()
    for marker in _NON_CORE_SUBSTRINGS:
        if marker in low:
            return True
    return bool(_NON_CORE_RE.search(line))


def classify_core_auth_line(line, source="stderr"):
    """Classify a single line for core auth failure without returning raw content.

    Returns dict or None: {"kind", "confidence", "source"}.
    """
    if not line:
        return None
    if is_non_core_auth_line(line):
        return None

    kind = None
    if _AUTH_INVALID_GRANT_RE.search(line):
        kind = "invalid_grant"
    elif _AUTH_EXPIRED_RE.search(line):
        kind = "auth_expired"
    elif _AUTH_UNAUTH_RE.search(line):
        kind = "unauthenticated"
    elif _AUTH_401_RE.search(line):
        kind = "http_401"
    if kind is None:
        return None

    is_glog_err = bool(_GLOG_ERR_RE.search(line))
    has_core_ctx = bool(_CORE_CTX_RE.search(line))
    if source == "cli_log":
        if not (is_glog_err or has_core_ctx):
            return None
        confidence = "high" if (is_glog_err and (has_core_ctx or kind in ("invalid_grant", "auth_expired", "unauthenticated"))) else "medium"
    else:
        if has_core_ctx or is_glog_err:
            confidence = "high"
        elif kind in ("invalid_grant", "auth_expired") and len(line.strip()) <= 240:
            confidence = "high"
        else:
            confidence = "medium"

    return {
        "kind": kind,
        "confidence": confidence,
        "source": source,
    }


def classify_core_auth_failure(text, source="stderr"):
    """Scan bounded text and return the strongest core auth-failure match (no raw text)."""
    if not text:
        return {"matched": False, "kind": None, "confidence": None, "source": None}
    best = None
    rank_kind = {"invalid_grant": 4, "auth_expired": 3, "unauthenticated": 2, "http_401": 1}
    rank_conf = {"high": 2, "medium": 1}
    for line in text.splitlines():
        hit = classify_core_auth_line(line, source=source)
        if not hit:
            continue
        score = (rank_conf.get(hit["confidence"], 0), rank_kind.get(hit["kind"], 0))
        if best is None or score > best[0]:
            best = (score, hit)
    if best is None:
        return {"matched": False, "kind": None, "confidence": None, "source": None}
    hit = best[1]
    return {
        "matched": True,
        "kind": hit["kind"],
        "confidence": hit["confidence"],
        "source": hit["source"],
    }


def _parse_glog_local_ts(line, ref_now):
    m = _GLOG_TS_RE.search(line)
    if not m:
        return None
    mm, dd, hh, mi, ss = (int(x) for x in m.groups())
    ref_dt = _dt.datetime.fromtimestamp(ref_now)
    try:
        ts = _dt.datetime(ref_dt.year, mm, dd, hh, mi, ss).timestamp()
    except ValueError:
        return None
    if (ts - ref_now) > 180 * 86400:
        try:
            ts = _dt.datetime(ref_dt.year - 1, mm, dd, hh, mi, ss).timestamp()
        except ValueError:
            return None
    return ts


def scan_recent_cli_log_auth_failures(since_ts, now=None):
    """Scan core cli-*.log entries written on or after since_ts for auth failures."""
    now_ts = float(time.time() if now is None else now)
    cutoff = float(since_ts) - 2.0
    cli_dir = get_paths().get("CLI_LOG_DIR")
    if not cli_dir or not os.path.isdir(cli_dir):
        return {"matched": False, "kind": None, "confidence": None, "source": None}

    candidates = []
    for p in glob.glob(os.path.join(cli_dir, "cli-*.log")):
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_mtime >= cutoff:
            candidates.append((st.st_mtime, st.st_ctime, p))
    candidates.sort(key=lambda item: item[0], reverse=True)

    recent_lines = []
    for _mt, ctime, p in candidates[:3]:
        try:
            with open(p, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                start = max(0, size - _MAX_LOG_TAIL_BYTES)
                fh.seek(start)
                chunk = fh.read(size - start).decode("utf-8", errors="replace")
        except OSError:
            continue
        file_is_fresh = ctime >= cutoff
        for line in chunk.splitlines():
            ts = _parse_glog_local_ts(line, now_ts)
            if ts is not None:
                if ts >= cutoff:
                    recent_lines.append(line)
            elif file_is_fresh:
                recent_lines.append(line)
    return classify_core_auth_failure("\n".join(recent_lines), source="cli_log")


def verify_core_auth_invalid(acct, probe_fn=None, now=None):
    """Read-only verification of core account login state (never logs/echoes secrets).

    Returns (verdict, reason) where verdict in ("invalid", "healthy", "unknown").
    """
    if not acct:
        return "unknown", "account_not_in_pool"
    fn = probe_fn or (lambda a: fetch_account_models_readonly(a, now=now))
    try:
        res = fn(acct)
    except Exception:
        return "unknown", "probe_exception"
    if not isinstance(res, dict):
        return "unknown", "probe_invalid_response"
    reason = str(res.get("reason") or "")
    status = str(res.get("status") or "")
    if reason in _CONFIRMED_INVALID_REASONS:
        return "invalid", reason
    if status in ("verified_dual_ok", "confirmed_missing_required") or reason == "ok":
        return "healthy", reason or status
    if int(res.get("total_models") or 0) > 0:
        return "healthy", "http_200_models_present"
    return "unknown", reason or "probe_unknown"


def _is_explicitly_disabled():
    if os.environ.get("AGY_FOLLOW_SKIP", "0") == "1":
        return True
    if os.environ.get("AGY_POOL_AUTO_SWITCH", "1") == "0":
        return True
    return False


def _matches_expected(cur_email, expected_current="", expected_alias=""):
    cur_low = (cur_email or "").strip().lower()
    exp_em = (expected_current or "").strip().lower()
    exp_al = (expected_alias or "").strip().lower()
    if exp_em and cur_low and cur_low != exp_em:
        return False
    if exp_al and cur_low and account_alias(cur_low).lower() != exp_al:
        return False
    return True


def _read_bounded_stderr(args):
    err_file = (getattr(args, "stderr_file", None) or "").strip()
    if err_file:
        try:
            with open(err_file, "rb") as fh:
                return fh.read(_MAX_STDERR_BYTES).decode("utf-8", errors="replace")
        except OSError:
            return ""
    if getattr(args, "stderr_stdin", False) and sys.stdin is not None:
        try:
            raw = sys.stdin.buffer.read(_MAX_STDERR_BYTES)
            return raw.decode("utf-8", errors="replace")
        except Exception:
            return ""
    return ""


def _pick_match(stderr_res, log_res):
    if stderr_res.get("matched") and log_res.get("matched"):
        if log_res.get("confidence") == "high" and stderr_res.get("confidence") != "high":
            return log_res
        return stderr_res
    if log_res.get("matched"):
        return log_res
    if stderr_res.get("matched"):
        return stderr_res
    return {"matched": False, "kind": None, "confidence": None, "source": None}


def handle_auth_recover(args, verify_fn=None, now=None):
    """Safely evaluate a core auth failure and rotate once via existing pool locks/guards.

    Never replays the task, never changes model, never logs secrets/raw stderr/emails.
    """
    def _emit(payload):
        if getattr(args, "json", False):
            print(json.dumps(payload, ensure_ascii=False))

    if getattr(args, "print_alias", False):
        cur_email, _ = cli_identity()
        print(account_alias(cur_email) if cur_email else "")
        return 0

    if _is_explicitly_disabled():
        payload = {"ok": True, "action": "none", "decision": "skipped_disabled", "replayed": False}
        _emit(payload)
        return 0

    exit_code = int(getattr(args, "exit_code", 0) or 0)
    if exit_code == 0:
        payload = {"ok": True, "action": "none", "decision": "exit_ok_no_recover", "replayed": False}
        _emit(payload)
        return 0

    now_ts = float(time.time() if now is None else now)
    stderr_text = _read_bounded_stderr(args)
    stderr_res = classify_core_auth_failure(stderr_text, source="stderr") if stderr_text else {"matched": False}
    since_ts = getattr(args, "since", None)
    log_res = scan_recent_cli_log_auth_failures(since_ts, now=now_ts) if since_ts is not None else {"matched": False}
    match = _pick_match(stderr_res, log_res)

    if not match.get("matched"):
        payload = {"ok": True, "action": "none", "decision": "no_core_auth_error", "replayed": False}
        _emit(payload)
        return 0

    expected_current = (getattr(args, "expected_current", None) or "").strip()
    expected_alias = (getattr(args, "expected_alias", None) or "").strip()
    cli_only = bool(getattr(args, "cli_only", True))
    no_reload = bool(getattr(args, "no_reload", False))
    no_notify = bool(getattr(args, "no_notify", True))
    dry_run = bool(getattr(args, "dry_run", False))
    verify_mode = getattr(args, "verify_mode", "auto") or "auto"
    group = getattr(args, "group", "gemini") or "gemini"
    threshold = float(getattr(args, "threshold", 0.15))
    stairs_raw = getattr(args, "stair_thresholds", None)
    stairs = parse_stair_thresholds(stairs_raw, group=group)
    cooldown_s = max(0, int(getattr(args, "cooldown_seconds", DEFAULT_QUARANTINE_SECONDS)))

    pre_email, _ = cli_identity()
    pre_alias = account_alias(pre_email)
    if not _matches_expected(pre_email, expected_current, expected_alias):
        payload = {
            "ok": True,
            "action": "already_rotated",
            "decision": "already_rotated",
            "from_alias": expected_alias or account_alias(expected_current),
            "to_alias": pre_alias,
            "replayed": False,
        }
        _emit(payload)
        return 0

    # Verify core login state OUTSIDE the lock before switching.
    pre_by_email = {(a.get("email") or "").lower(): a for a in list_accounts()}
    pre_acct = pre_by_email.get((pre_email or "").lower())
    verified_tag = "skipped"
    if verify_mode != "never":
        verdict, v_reason = verify_core_auth_invalid(pre_acct, probe_fn=verify_fn, now=now_ts)
        if verdict == "healthy":
            log("AUTH_RECOVER_VETO acct=%s kind=%s source=%s verify=%s" % (pre_alias or "?", match["kind"], match["source"], v_reason))
            payload = {
                "ok": True,
                "action": "none",
                "decision": "core_auth_healthy_veto",
                "kind": match["kind"],
                "source": match["source"],
                "verify_reason": v_reason,
                "account_alias": pre_alias,
                "replayed": False,
            }
            _emit(payload)
            return 0
        if verdict == "invalid":
            verified_tag = "probe_confirmed:%s" % v_reason
        elif match["confidence"] == "high":
            verified_tag = "high_confidence_unverified:%s" % v_reason
        else:
            log("AUTH_RECOVER_HOLD acct=%s kind=%s source=%s verify=%s" % (pre_alias or "?", match["kind"], match["source"], v_reason))
            payload = {
                "ok": True,
                "action": "none",
                "decision": "auth_unverified_hold",
                "kind": match["kind"],
                "source": match["source"],
                "verify_reason": v_reason,
                "account_alias": pre_alias,
                "replayed": False,
            }
            _emit(payload)
            return 0
    elif match["confidence"] != "high":
        payload = {
            "ok": True,
            "action": "none",
            "decision": "auth_unverified_hold",
            "kind": match["kind"],
            "source": match["source"],
            "verify_reason": "verify_disabled_low_confidence",
            "account_alias": pre_alias,
            "replayed": False,
        }
        _emit(payload)
        return 0
    else:
        verified_tag = "high_confidence_no_probe"

    switched = False
    payload = {}
    with acquire_lock(nonblocking=False):
        cur_email, _ = cli_identity()
        cur_alias = account_alias(cur_email)
        if not _matches_expected(cur_email, expected_current, expected_alias):
            payload = {
                "ok": True,
                "action": "already_rotated",
                "decision": "already_rotated",
                "from_alias": expected_alias or account_alias(expected_current),
                "to_alias": cur_alias,
                "replayed": False,
            }
            _emit(payload)
            return 0

        gate = gate_switch_locked("auth_recover:401", trigger_reason="auth_error_401")
        if not gate.get("allowed"):
            payload = {
                "ok": False,
                "action": "none",
                "decision": "work_lease_blocked",
                "reason": gate.get("reason"),
                "work_lease_blocked": True,
                "replayed": False,
            }
            _emit(payload)
            return 5

        state = load_state()
        last_sw = state.get("last_switch") if isinstance(state.get("last_switch"), dict) else {}
        last_ts = float(last_sw.get("ts") or 0)
        if (
            cur_email
            and (last_sw.get("to") or "").strip().lower() == cur_email.strip().lower()
            and (now_ts - last_ts) < MIN_SWITCH_INTERVAL_ERROR
            and last_sw.get("trigger") in ("auth_error_401", "quota_error_429", "rotate_quota_error")
        ):
            payload = {
                "ok": True,
                "action": "none",
                "decision": "auth_recover_debounce",
                "account_alias": cur_alias,
                "replayed": False,
            }
            _emit(payload)
            return 0

        cb_status = get_circuit_breaker_status(state, now=now_ts)
        if cb_status["l2_frozen"]:
            payload = {
                "ok": True,
                "action": "none",
                "decision": "circuit_breaker_l2_frozen",
                "reason": cb_status.get("l2_reason"),
                "account_alias": cur_alias,
                "replayed": False,
            }
            _emit(payload)
            return 0
        if cb_status["l1_open"]:
            payload = {
                "ok": True,
                "action": "none",
                "decision": "circuit_breaker_l1_open",
                "reason": cb_status.get("l1_reason"),
                "account_alias": cur_alias,
                "replayed": False,
            }
            _emit(payload)
            return 0

        by_email = {(a.get("email") or "").lower(): a for a in list_accounts()}
        rot_threshold = stairs[0] if stairs else threshold
        reconcile_cooldowns(state, by_email, group, rot_threshold, now=now_ts, stairs=stairs)
        cds = state.get("account_cooldowns") or {}

        if cur_email and not dry_run:
            if cooldown_s > 0:
                set_account_cooldown(state, cur_email, now_ts + cooldown_s, "auth_error_401", now=now_ts, group=None)
            if match["kind"] == "invalid_grant":
                record_fatal_risk_hits(
                    state,
                    [{"kind": "invalid_grant", "log_email": cur_email}],
                    active_email=cur_email,
                    now=now_ts,
                    no_notify=no_notify,
                )
                cb_after = get_circuit_breaker_status(state, now=now_ts)
                if cb_after["l2_frozen"]:
                    save_state(state)
                    log("AUTH_RECOVER_L2_FREEZE acct=%s kind=invalid_grant" % (cur_alias or "?"))
                    payload = {
                        "ok": True,
                        "action": "none",
                        "decision": "circuit_breaker_l2_frozen",
                        "reason": cb_after.get("l2_reason"),
                        "account_alias": cur_alias,
                        "replayed": False,
                    }
                    _emit(payload)
                    return 0
            pin_info = state.get("manual_pin")
            if isinstance(pin_info, dict) and (pin_info.get("email") or "").strip().lower() == cur_email.strip().lower():
                state.pop("manual_pin", None)

        if stairs:
            picked, picked_score, _tbl, _, _ = pick_healthy_stair(
                stairs,
                exclude_email=cur_email,
                now=now_ts,
                group=group,
                cooldowns=cds,
                require_upgrade=False,
                state=state,
            )
        else:
            picked, picked_score, _tbl = pick_healthy(
                threshold,
                exclude_email=cur_email,
                now=now_ts,
                group=group,
                cooldowns=cds,
                allow_fallback=False,
                state=state,
            )

        if picked is None:
            if not dry_run:
                if is_dual_model_gate_enabled():
                    emit_gate_no_candidate_alert(
                        state, cur_email, "auth_recover_no_candidate", now=now_ts, no_notify=no_notify
                    )
                save_state(state)
            log("AUTH_RECOVER_EXHAUSTED acct=%s kind=%s verify=%s" % (cur_alias or "?", match["kind"], verified_tag))
            payload = {
                "ok": False,
                "action": "no_healthy_candidate",
                "decision": "no_healthy_candidate",
                "kind": match["kind"],
                "from_alias": cur_alias,
                "verify": verified_tag,
                "replayed": False,
            }
            _emit(payload)
            return 2

        to_email = picked.get("email") or ""
        to_alias = account_alias(to_email)
        if dry_run:
            payload = {
                "ok": True,
                "action": "would_switch",
                "decision": "auth_error_401_switch",
                "kind": match["kind"],
                "source": match["source"],
                "verify": verified_tag,
                "from_alias": cur_alias,
                "to_alias": to_alias,
                "replayed": False,
            }
            _emit(payload)
            return 0

        ok, res = switch_desktop_and_cli(
            picked,
            state,
            "auth_error_401",
            cur_email,
            now=now_ts,
            cli_only=cli_only,
            no_reload=no_reload,
            sync_cursor_flag=True,
            notify=not no_notify,
            force=True,
        )
        if not ok:
            save_state(state)
            log("AUTH_RECOVER_FAIL acct=%s to=%s err=%s" % (cur_alias or "?", to_alias or "?", str(res.get("error") or "error")[:80]))
            payload = {
                "ok": False,
                "action": "error",
                "decision": "switch_failed",
                "from_alias": cur_alias,
                "to_alias": to_alias,
                "replayed": False,
            }
            _emit(payload)
            return 4

        if stairs:
            align_gemini_stage_on_enter(state, to_email, picked_score, stairs, now=now_ts)
        record_auto_switch(state, now=now_ts, no_notify=no_notify)
        save_state(state)
        switched = True
        log(
            "AUTH_RECOVER_SWITCH %s -> %s (kind=%s, source=%s, verify=%s, cooldown=%ds, no_replay=1)"
            % (cur_alias or "?", to_alias or "?", match["kind"], match["source"], verified_tag, cooldown_s)
        )
        payload = {
            "ok": True,
            "action": "switched",
            "decision": "auth_error_401_switch",
            "kind": match["kind"],
            "source": match["source"],
            "verify": verified_tag,
            "from_alias": cur_alias,
            "to_alias": to_alias,
            "cooldown_seconds": cooldown_s,
            "replayed": False,
        }

    if switched and not no_reload:
        trigger_acp_reload_async()
    _emit(payload)
    return 0


__all__ = [
    "classify_core_auth_failure",
    "classify_core_auth_line",
    "handle_auth_recover",
    "is_non_core_auth_line",
    "scan_recent_cli_log_auth_failures",
    "verify_core_auth_invalid",
]
