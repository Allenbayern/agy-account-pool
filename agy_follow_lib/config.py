# -*- coding: utf-8 -*-
"""Configuration, path resolution, user policy filtering, redaction, state I/O, and locking."""

from contextlib import contextmanager
import datetime as _dt
import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time

SCOPE = (
    "https://www.googleapis.com/auth/userinfo.email openid "
    "https://www.googleapis.com/auth/cloud-platform "
    "https://www.googleapis.com/auth/userinfo.profile"
)

STALE_SECONDS = 12 * 3600
MIN_SWITCH_INTERVAL_THRESHOLD = 60
MIN_SWITCH_INTERVAL_ERROR = 15
DEFAULT_QUARANTINE_SECONDS = 1800
DEFAULT_INELIGIBLE_QUARANTINE_SECONDS = int(
    os.environ.get("AGY_INELIGIBLE_QUARANTINE_SECONDS", str(24 * 3600))
)
INELIGIBLE_CB_DEDUPE_SECONDS = int(
    os.environ.get("AGY_INELIGIBLE_CB_DEDUPE_SECONDS", "120")
)
MIN_QUARANTINE_SECONDS = 300
MAX_QUARANTINE_SECONDS = 8 * 86400
LOG_MAX_BYTES = 2 * 1024 * 1024
LOG_MAX_BACKUPS = 3
DEFAULT_MANUAL_PIN_TTL_SECONDS = 7200

WORK_LEASE_ENABLED_DEFAULT = False
WORK_LEASE_DEFAULT_TTL_SECONDS = 900
WORK_LEASE_MIN_TTL_SECONDS = 30
WORK_LEASE_MAX_TTL_SECONDS = 1800
WORK_LEASE_MAX_TOTAL_TTL_SECONDS = 3600
WORK_LEASE_STOP_RESERVE_SECONDS = 60
WORK_LEASE_RENEW_STEP_SECONDS = 600

DEFAULT_GEMINI_STAIR_THRESHOLDS = (0.20, 0.10, 0.05, 0.00)
# Matches agy-acp-reload's freshness tolerance (60s). A snapshot epoch further
# in the future than this is a fake-clock artifact (e.g. smoke test writing to
# the real state path) and is reset/overwritten instead of trusted.
SNAPSHOT_MAX_EPOCH_SKEW_SECONDS = 60.0
DEFAULT_THRESHOLD = 0.0
DEFAULT_URGENT_THRESHOLD = 0.0
DEFAULT_STAIR_THRESHOLDS = "off"
DEFAULT_WEEKLY_RESET_UPGRADE = False
DEFAULT_FALSE_429_FAST_HEAL_ENABLED = False
FALSE_429_MIN_OBSERVE_SECONDS = 180
FALSE_429_MIN_OBS_GAP_SECONDS = 60
FALSE_429_MIN_BLOCK_SECONDS = 1800
FALSE_429_HEALTHY_FLOOR = 0.20
STAIR_BURN_THROUGH_SECONDS = 7200
STAIR_MIN_DELTA = 0.03
STAIR_DEBOUNCE_SECONDS = MIN_QUARANTINE_SECONDS
STAIR_RECOVERY_RESET_ADVANCE_SECONDS = 600
STAIR_RECOVERY_EFF_JUMP = 0.15
# 主动周配额重置优先切换的最小领先防抖（6 小时）：仅当池内健康候选的周重置时间
# 比当前健康账号至少短 6 小时（或当前号无未来周重置而候选有）时，才触发非紧急切换，避免震荡。
WEEKLY_RESET_SWITCH_MIN_ADVANTAGE_SECONDS = int(
    os.environ.get("AGY_WEEKLY_RESET_SWITCH_MIN_ADVANTAGE_SECONDS", str(6 * 3600))
)
# 目标号安全下限（2026-12-11 事故修复）：T0% 阶梯允许 eff 仅 0.001 的号成为切换目标，
# 结果切进一个“即将枯死”的号后额度立刻归零，守护只能干等重置（实测干等 61 分钟）。
# 任何切换目标都必须严格高于 max(阶梯下限, 本安全下限)，否则宁可 HOLD 并记 pool_exhausted。
# 2026-12-11 用户裁决：下限取 5%（2% 只够跑一轮，5% 才留得住一次完整改稿）。
SAFE_TARGET_FLOOR = float(os.environ.get("AGY_SAFE_TARGET_FLOOR", "0.05"))
CURSOR_ROLLBACK_GUARD_SECONDS = int(os.environ.get("AGY_CURSOR_ROLLBACK_GUARD_SECONDS", "180"))

_REDACT_RE = re.compile(
    r"(ya29\.[A-Za-z0-9._-]+|1//[A-Za-z0-9._-]+|eyJ[A-Za-z0-9._-]+|"
    r"wl_tok_[A-Za-z0-9._-]+|SYNTH_SECRET_[A-Za-z0-9._-]+|"
    r"Bearer\s+\S+|#t=\S+|token[\"=: ]+\S+|secret[\"=: ]+\S+|password[\"=: ]+\S+)",
    re.I,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

DEFAULT_CIRCUIT_BREAKER = {
    "l1_window_seconds": 600,
    "l1_max_switches": 3,
    "l1_cooldown_seconds": 1800,
    "l2_window_seconds": 600,
    "l2_invalid_grant_accounts": 2,
    "l2_freeze_seconds": 7200,
}

DEFAULT_ACP_RELOAD = {
    "enabled": True,
    "command": "",
    "idle_seconds": 45,
    "max_idle_kills_per_run": 2,
}

DEFAULT_LOW_QUOTA_REFRESH = {
    "enabled": True,
    "threshold": 0.30,
    "interval_seconds": 60,
    "backoff_max_seconds": 900,
    "timeout_seconds": 20.0,
    "api_base": "http://127.0.0.1:8045",
    "post_5h_reset_refresh_enabled": True,
    "post_5h_reset_initial_delay_seconds": 90,
    "post_5h_reset_retry_interval_seconds": 120,
    "post_5h_reset_max_attempts": 3,
    "post_5h_reset_window_seconds": 900,
    "post_5h_reset_global_min_interval_seconds": 60,
    "post_5h_reset_429_backoff_seconds": 300,
    "post_5h_reset_weekly_advantage_seconds": WEEKLY_RESET_SWITCH_MIN_ADVANTAGE_SECONDS,
    "post_5h_reset_weekly_imminent_seconds": 4 * 3600,
}

DEFAULT_DUAL_MODEL_GATE = {
    "enabled": True,
    "required_models": ["hydrogen", "neon"],
    "verify_ttl_seconds": 6 * 3600,
    "disabled_recheck_seconds": 6 * 3600,
    "unknown_retry_seconds": 300,
    "max_retries": 2,
    "retry_backoff_seconds": 0.5,
    "request_timeout_seconds": 10.0,
    "min_reliable_models": 15,
    "user_agent": "antigravity/hub/2.34.0 (aidev_client; os_type=windows; arch=amd64; cl=1026637980)",
    "endpoint": "https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels",
}


def account_alias(email):
    if not email or not isinstance(email, str):
        return ""
    clean = email.strip().lower()
    if not clean:
        return ""
    return "acct-" + hashlib.sha256(clean.encode("utf-8")).hexdigest()[:8]


def _env_path(primary, secondary, default):
    raw = os.environ.get(primary) or os.environ.get(secondary) or default
    return os.path.expanduser(raw) if raw else ""


def get_paths():
    home = os.path.expanduser("~")
    is_darwin = sys.platform == "darwin"
    tools_dir = _env_path("AGY_FOLLOW_TOOLS_DIR", "TOOLS_DIR", os.path.join(home, ".antigravity_tools"))
    gemini_dir = _env_path("AGY_FOLLOW_GEMINI_DIR", "GEMINI_DIR", os.path.join(home, ".gemini"))
    cli_dir = os.path.join(gemini_dir, "antigravity-cli")
    cache_dir = os.path.join(cli_dir, "cache")
    config_default = os.path.join(home, ".config", "agy-account-follow", "config.json")
    default_ls_log = (
        os.path.join(home, "Library", "Logs", "Antigravity", "language_server.log")
        if is_darwin
        else ""
    )
    if is_darwin:
        default_log_path = os.path.join(home, "Library", "Logs", "agy-account-follow.log")
    else:
        state_home = os.path.expanduser(os.environ.get("XDG_STATE_HOME") or os.path.join(home, ".local", "state"))
        default_log_path = os.path.join(state_home, "agy-account-follow", "agy-account-follow.log")
    return {
        "HOME": home,
        "TOOLS_DIR": tools_dir,
        "ACCOUNTS_INDEX": os.path.join(tools_dir, "accounts.json"),
        "ACCOUNTS_DIR": os.path.join(tools_dir, "accounts"),
        "GEMINI_DIR": gemini_dir,
        "CLI_DIR": cli_dir,
        "OAUTH_CREDS": os.path.join(gemini_dir, "oauth_creds.json"),
        "GOOGLE_ACCOUNTS": os.path.join(gemini_dir, "google_accounts.json"),
        "CLI_TOKEN": os.path.join(cli_dir, "antigravity-oauth-token"),
        "ANTIGRAVITY_TOKEN": os.path.join(gemini_dir, "antigravity", "antigravity-oauth-token"),
        "JETSKI_TOKEN": os.path.join(gemini_dir, "jetski-standalone-oauth-token"),
        "HUB_RELOAD": os.path.join(cache_dir, "agy-swap-hub-reload"),
        "DESKTOP_LS_LOG": _env_path("AGY_DESKTOP_LS_LOG", "DESKTOP_LS_LOG", default_ls_log),
        "CLI_LOG_DIR": _env_path("AGY_CLI_LOG_DIR", "CLI_LOG_DIR", os.path.join(cli_dir, "log")),
        "LOG_PATH": _env_path("AGY_FOLLOW_LOG_PATH", "LOG_PATH", default_log_path),
        "ACTIVE_QUOTA_SNAPSHOT_PATH": _env_path(
            "AGY_ACTIVE_QUOTA_SNAPSHOT_PATH",
            "ACTIVE_QUOTA_SNAPSHOT_PATH",
            os.path.join(os.path.dirname(default_log_path), "active-quota-snapshot.json"),
        ),
        "AT_BIN": _env_path("AGY_AT_BIN", "AT_BIN", os.path.join(home, ".local", "bin", "antigravity-tools")),
        "LOCK_PATH": _env_path("AGY_LOCK_PATH", "LOCK_PATH", os.path.join(cache_dir, "agy-follow.lock")),
        "STATE_PATH": (state_path := _env_path("AGY_STATE_PATH", "STATE_PATH", os.path.join(cache_dir, "agy-follow-state.json"))),
        "REFRESH_STATE_PATH": _env_path(
            "AGY_REFRESH_STATE_PATH",
            "REFRESH_STATE_PATH",
            os.path.join(os.path.dirname(state_path) or cache_dir, "agy-follow-refresh-state.json"),
        ),
        "WORK_LEASE_PATH": _env_path("AGY_WORK_LEASE_PATH", "WORK_LEASE_PATH", os.path.join(cache_dir, "work_lease.json")),
        "CONFIG_PATH": _env_path("AGY_FOLLOW_CONFIG", "AGY_CONFIG_PATH", config_default),
    }


def get_work_lease_toggle_info(user_cfg=None):
    raw_env = os.environ.get("AGY_WORK_LEASE_ENABLED")
    if raw_env is not None and str(raw_env).strip() != "":
        val = str(raw_env).strip().lower()
        if val in ("1", "true", "yes", "on"):
            return True, "env:AGY_WORK_LEASE_ENABLED"
        if val in ("0", "false", "no", "off"):
            return False, "env:AGY_WORK_LEASE_ENABLED"
    cfg = user_cfg if isinstance(user_cfg, dict) else load_user_config()
    if "work_lease_enabled" in cfg and cfg["work_lease_enabled"] is not None:
        raw_cfg = cfg["work_lease_enabled"]
        if isinstance(raw_cfg, bool):
            return raw_cfg, "config:work_lease_enabled"
        if isinstance(raw_cfg, (int, float)):
            return bool(raw_cfg), "config:work_lease_enabled"
        if isinstance(raw_cfg, str):
            return raw_cfg.strip().lower() in ("1", "true", "yes", "on"), "config:work_lease_enabled"
    return WORK_LEASE_ENABLED_DEFAULT, "default"


def is_work_lease_enabled(user_cfg=None):
    enabled, _ = get_work_lease_toggle_info(user_cfg=user_cfg)
    return enabled


def load_user_config():
    cfg_path = get_paths()["CONFIG_PATH"]
    primary = read_json(cfg_path)
    primary = primary if isinstance(primary, dict) else {}
    # Companion settings.json in the same directory acts as a lower-precedence base layer
    # when primary config.json is not explicitly overridden by env or lacks runtime keys.
    base_path = os.path.join(os.path.dirname(cfg_path), "settings.json")
    base = read_json(base_path) if os.path.basename(cfg_path) == "config.json" else None
    if not isinstance(base, dict) or not base:
        return primary
    merged = dict(base)
    merged.update(primary)
    if base.get("extra_logs") and primary.get("extra_logs"):
        combined = []
        seen = set()
        for item in _split_extra_raw(primary.get("extra_logs")) + _split_extra_raw(base.get("extra_logs")):
            if item not in seen:
                seen.add(item)
                combined.append(item)
        merged["extra_logs"] = combined
    return merged


def get_effective_policy(user_cfg=None):
    cfg = user_cfg if isinstance(user_cfg, dict) else load_user_config()
    paths = get_paths()

    raw_group = cfg.get("group")
    group = raw_group.strip() if isinstance(raw_group, str) and raw_group.strip() else "gemini"

    try:
        threshold = float(cfg["threshold"]) if cfg.get("threshold") is not None else DEFAULT_THRESHOLD
    except (TypeError, ValueError):
        threshold = DEFAULT_THRESHOLD

    try:
        urgent_threshold = (
            float(cfg["urgent_threshold"])
            if cfg.get("urgent_threshold") is not None
            else DEFAULT_URGENT_THRESHOLD
        )
    except (TypeError, ValueError):
        urgent_threshold = DEFAULT_URGENT_THRESHOLD

    raw_stairs = cfg.get("stair_thresholds")
    if isinstance(raw_stairs, (list, tuple)):
        stair_thresholds = ",".join(str(x) for x in raw_stairs)
    elif isinstance(raw_stairs, str) and raw_stairs.strip():
        stair_thresholds = raw_stairs.strip()
    else:
        stair_thresholds = DEFAULT_STAIR_THRESHOLDS

    raw_wru = cfg.get("weekly_reset_upgrade")
    if raw_wru is None:
        weekly_reset_upgrade = DEFAULT_WEEKLY_RESET_UPGRADE
    elif isinstance(raw_wru, str):
        weekly_reset_upgrade = raw_wru.strip().lower() in ("1", "true", "yes", "on")
    else:
        weekly_reset_upgrade = bool(raw_wru)

    raw_f429 = cfg.get("false_429_fast_heal_enabled")
    if raw_f429 is None:
        false_429_fast_heal_enabled = DEFAULT_FALSE_429_FAST_HEAL_ENABLED
    elif isinstance(raw_f429, str):
        false_429_fast_heal_enabled = raw_f429.strip().lower() in ("1", "true", "yes", "on")
    else:
        false_429_fast_heal_enabled = bool(raw_f429)

    try:
        burn_through_seconds = (
            int(cfg["burn_through_seconds"])
            if cfg.get("burn_through_seconds") is not None
            else STAIR_BURN_THROUGH_SECONDS
        )
    except (TypeError, ValueError):
        burn_through_seconds = STAIR_BURN_THROUGH_SECONDS

    cb = dict(DEFAULT_CIRCUIT_BREAKER)
    raw_cb = cfg.get("circuit_breaker")
    if isinstance(raw_cb, dict):
        for k in cb:
            if raw_cb.get(k) is not None:
                try:
                    cb[k] = int(raw_cb[k])
                except (TypeError, ValueError):
                    pass

    acp_reload = dict(DEFAULT_ACP_RELOAD)
    acp_reload["command"] = os.path.join(paths["HOME"], ".local", "bin", "agy-acp-reload")
    raw_reload = cfg.get("acp_reload")
    if isinstance(raw_reload, dict):
        if "enabled" in raw_reload:
            acp_reload["enabled"] = bool(raw_reload["enabled"])
        if isinstance(raw_reload.get("command"), str) and raw_reload["command"].strip():
            acp_reload["command"] = os.path.expanduser(raw_reload["command"].strip())
        for k in ("idle_seconds", "max_idle_kills_per_run"):
            if raw_reload.get(k) is not None:
                try:
                    acp_reload[k] = int(raw_reload[k])
                except (TypeError, ValueError):
                    pass

    alert_command = os.environ.get("AGY_FOLLOW_ALERT_CMD") or ""
    if not alert_command and isinstance(cfg.get("alert_command"), str):
        alert_command = cfg["alert_command"].strip()

    dual_gate = dict(DEFAULT_DUAL_MODEL_GATE)
    raw_dg = cfg.get("dual_model_gate")
    if isinstance(raw_dg, dict):
        for k, dv in DEFAULT_DUAL_MODEL_GATE.items():
            if k not in raw_dg or raw_dg[k] is None:
                continue
            if isinstance(dv, bool):
                dual_gate[k] = bool(raw_dg[k])
            elif isinstance(dv, int):
                try:
                    dual_gate[k] = int(raw_dg[k])
                except (TypeError, ValueError):
                    pass
            elif isinstance(dv, float):
                try:
                    dual_gate[k] = float(raw_dg[k])
                except (TypeError, ValueError):
                    pass
            elif isinstance(dv, list) and isinstance(raw_dg[k], (list, tuple)):
                dual_gate[k] = [str(x).strip().lower() for x in raw_dg[k] if str(x).strip()]
            elif isinstance(dv, str) and str(raw_dg[k]).strip():
                dual_gate[k] = str(raw_dg[k]).strip()
    env_dg = os.environ.get("AGY_DUAL_MODEL_GATE")
    if env_dg is not None and env_dg.strip() != "":
        dual_gate["enabled"] = env_dg.strip().lower() not in ("0", "false", "off", "no")

    low_refresh = dict(DEFAULT_LOW_QUOTA_REFRESH)
    raw_lr = cfg.get("low_quota_refresh")
    if isinstance(raw_lr, dict):
        if "enabled" in raw_lr and raw_lr["enabled"] is not None:
            low_refresh["enabled"] = bool(raw_lr["enabled"])
        if raw_lr.get("threshold") is not None:
            try:
                low_refresh["threshold"] = max(0.0, min(1.0, float(raw_lr["threshold"])))
            except (TypeError, ValueError):
                pass
        for k in ("interval_seconds", "backoff_max_seconds"):
            if raw_lr.get(k) is not None:
                try:
                    low_refresh[k] = max(30, int(raw_lr[k]))
                except (TypeError, ValueError):
                    pass
        if raw_lr.get("timeout_seconds") is not None:
            try:
                low_refresh["timeout_seconds"] = max(1.0, float(raw_lr["timeout_seconds"]))
            except (TypeError, ValueError):
                pass
        if isinstance(raw_lr.get("api_base"), str) and raw_lr["api_base"].strip():
            low_refresh["api_base"] = raw_lr["api_base"].strip().rstrip("/")
        if "post_5h_reset_refresh_enabled" in raw_lr and raw_lr["post_5h_reset_refresh_enabled"] is not None:
            raw_p5 = raw_lr["post_5h_reset_refresh_enabled"]
            if isinstance(raw_p5, str):
                low_refresh["post_5h_reset_refresh_enabled"] = raw_p5.strip().lower() in ("1", "true", "yes", "on")
            else:
                low_refresh["post_5h_reset_refresh_enabled"] = bool(raw_p5)
        for k, min_v, max_v in (
            ("post_5h_reset_initial_delay_seconds", 0, None),
            ("post_5h_reset_retry_interval_seconds", 120, None),
            ("post_5h_reset_max_attempts", 1, 3),
            ("post_5h_reset_window_seconds", 90, None),
            ("post_5h_reset_global_min_interval_seconds", 60, None),
            ("post_5h_reset_429_backoff_seconds", 300, None),
            ("post_5h_reset_weekly_advantage_seconds", 0, None),
            ("post_5h_reset_weekly_imminent_seconds", 0, None),
        ):
            if raw_lr.get(k) is not None:
                try:
                    val = max(min_v, int(raw_lr[k]))
                    if max_v is not None:
                        val = min(max_v, val)
                    low_refresh[k] = val
                except (TypeError, ValueError):
                    pass
    if "post_5h_reset_refresh_enabled" in cfg and cfg["post_5h_reset_refresh_enabled"] is not None:
        raw_top_p5 = cfg["post_5h_reset_refresh_enabled"]
        if isinstance(raw_top_p5, str):
            low_refresh["post_5h_reset_refresh_enabled"] = raw_top_p5.strip().lower() in ("1", "true", "yes", "on")
        else:
            low_refresh["post_5h_reset_refresh_enabled"] = bool(raw_top_p5)
    if os.environ.get("AGY_NO_LOW_QUOTA_REFRESH") == "1":
        low_refresh["enabled"] = False
    if os.environ.get("AGY_NO_POST_5H_RESET_REFRESH") == "1":
        low_refresh["post_5h_reset_refresh_enabled"] = False
    if os.environ.get("AGY_LOW_QUOTA_REFRESH_API_BASE"):
        low_refresh["api_base"] = os.environ["AGY_LOW_QUOTA_REFRESH_API_BASE"].strip().rstrip("/")

    return {
        "group": group,
        "threshold": threshold,
        "urgent_threshold": urgent_threshold,
        "stair_thresholds": stair_thresholds,
        "weekly_reset_upgrade": weekly_reset_upgrade,
        "false_429_fast_heal_enabled": false_429_fast_heal_enabled,
        "burn_through_seconds": burn_through_seconds,
        "extra_logs": get_extra_log_patterns(),
        "circuit_breaker": cb,
        "acp_reload": acp_reload,
        "alert_command": alert_command,
        "dual_model_gate": dual_gate,
        "low_quota_refresh": low_refresh,
    }


def _split_extra_raw(raw):
    if not raw:
        return []
    if isinstance(raw, str):
        return [p for p in re.split(r"[,%s]+" % re.escape(os.pathsep), raw) if p and p.strip()]
    if isinstance(raw, (list, tuple, set)):
        return [p for p in raw if isinstance(p, str) and p.strip()]
    return []


def get_extra_log_patterns(cli_extra_logs=None):
    raw_items = []
    if cli_extra_logs:
        for item in cli_extra_logs:
            if isinstance(item, str) and item.strip():
                raw_items.append(item)
    raw_items.extend(_split_extra_raw(os.environ.get("AGY_EXTRA_LOGS")))
    raw_items.extend(_split_extra_raw(load_user_config().get("extra_logs")))

    out = []
    seen = set()
    for item in raw_items:
        expanded = os.path.expanduser(item.strip())
        if not expanded or expanded in seen:
            continue
        seen.add(expanded)
        out.append(expanded)
    return out


def _norm_email_set(items):
    out = set()
    if isinstance(items, str):
        items = items.split(",")
    if isinstance(items, (list, tuple, set)):
        for x in items:
            if isinstance(x, str) and x.strip():
                out.add(x.strip().lower())
    return out


def is_account_allowed(email):
    if not email:
        return False
    e = email.strip().lower()
    user_cfg = load_user_config()

    excluded = _norm_email_set(user_cfg.get("excluded_accounts"))
    excluded |= _norm_email_set(os.environ.get("AGY_EXCLUDED_ACCOUNTS"))
    if e in excluded:
        return False

    env_allowed = _norm_email_set(os.environ.get("AGY_ALLOWED_ACCOUNTS"))
    if env_allowed:
        return e in env_allowed

    cfg_allowed = _norm_email_set(user_cfg.get("allowed_accounts"))
    if cfg_allowed:
        return e in cfg_allowed

    return True


def redact_text(text):
    if not text:
        return ""
    out = _REDACT_RE.sub("<REDACTED>", str(text))
    out = _EMAIL_RE.sub(lambda m: account_alias(m.group(0)), out)
    return out


def _rotate_log_if_needed(log_path):
    raw_max = os.environ.get("AGY_FOLLOW_LOG_MAX_BYTES") or os.environ.get("AGY_LOG_MAX_BYTES")
    try:
        max_bytes = int(raw_max) if raw_max else LOG_MAX_BYTES
    except ValueError:
        max_bytes = LOG_MAX_BYTES
    if max_bytes <= 0:
        return
    raw_backups = os.environ.get("AGY_FOLLOW_LOG_BACKUPS") or os.environ.get("AGY_LOG_BACKUPS")
    try:
        backups = max(1, min(10, int(raw_backups))) if raw_backups else LOG_MAX_BACKUPS
    except ValueError:
        backups = LOG_MAX_BACKUPS
    try:
        if os.path.exists(log_path) and os.path.getsize(log_path) >= max_bytes:
            for idx in range(backups - 1, 0, -1):
                src = "%s.%d" % (log_path, idx)
                dst = "%s.%d" % (log_path, idx + 1)
                if os.path.exists(src):
                    os.replace(src, dst)
            os.replace(log_path, log_path + ".1")
    except OSError:
        pass


def emit_failure_alert(title, message, no_notify=False):
    """Emit a cross-platform failure alert (redacted log + optional alert command / macOS notify)."""
    safe_title = redact_text(title)
    safe_msg = redact_text(message)
    log("ALERT [%s] %s" % (safe_title, safe_msg))

    raw_cmd = os.environ.get("AGY_FOLLOW_ALERT_CMD")
    if not raw_cmd:
        cfg_cmd = load_user_config().get("alert_command")
        raw_cmd = cfg_cmd if isinstance(cfg_cmd, str) else ""
    alert_cmd = raw_cmd.strip() if isinstance(raw_cmd, str) else ""
    if alert_cmd:
        import subprocess
        env = dict(os.environ)
        env["AGY_ALERT_TITLE"] = safe_title
        env["AGY_ALERT_MESSAGE"] = safe_msg
        try:
            subprocess.run(
                ["/bin/sh", "-c", alert_cmd],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        except Exception:
            pass

    if not no_notify and sys.platform == "darwin" and os.environ.get("AGY_NO_NOTIFY") != "1":
        try:
            from .switcher import notify_macos
            notify_macos(safe_title, safe_msg)
        except Exception:
            pass


def log(msg):
    paths = get_paths()
    stamp = _dt.datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")
    line = "%s %s" % (stamp, redact_text(msg))
    try:
        os.makedirs(os.path.dirname(paths["LOG_PATH"]), exist_ok=True)
        _rotate_log_if_needed(paths["LOG_PATH"])
        with open(paths["LOG_PATH"], "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
    if os.environ.get("AGY_FOLLOW_QUIET") != "1":
        print(line, file=sys.stderr)


def read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def atomic_write_json(path, payload, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.tmp-agyfollow-%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def backup_file(path, keep=5):
    if not os.path.exists(path):
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dst = "%s.bak-agyfollow-%s" % (path, stamp)
    try:
        shutil.copy2(path, dst)
        os.chmod(dst, 0o600)
    except OSError:
        return None
    base = os.path.basename(path)
    cands = sorted(
        (n for n in os.listdir(os.path.dirname(path)) if n.startswith(base + ".bak-agyfollow-")),
        reverse=True,
    )
    for old in cands[keep:]:
        try:
            os.remove(os.path.join(os.path.dirname(path), old))
        except OSError:
            pass
    return dst


def load_state():
    data = read_json(get_paths()["STATE_PATH"])
    return data if isinstance(data, dict) else {}


def save_state(state):
    try:
        atomic_write_json(get_paths()["STATE_PATH"], state)
    except OSError:
        pass


def _clamp_unit_float(val):
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if f != f or f == float("inf") or f == float("-inf"):
        return None
    return round(max(0.0, min(1.0, f)), 4)


def _format_iso_utc(epoch):
    return _dt.datetime.fromtimestamp(float(epoch), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_SNAPSHOT_WRITE_LOCK = threading.Lock()


def _normalize_acct_alias(val):
    raw_id = str(val or "").strip().lower()
    if not raw_id:
        return ""
    if "@" not in raw_id and raw_id.startswith("acct-") and len(raw_id) >= 9:
        return raw_id
    return account_alias(raw_id)


def _parse_nonneg_epoch(val):
    if val is None or isinstance(val, bool):
        return 0.0
    try:
        f = float(val)
    except (TypeError, ValueError):
        return 0.0
    if f <= 0.0 or f != f or f == float("inf"):
        return 0.0
    return round(f, 3)


def extract_switch_epoch(work_state):
    """Extract normalized (switch_epoch, switch_ts) from a follow-state dict."""
    if not isinstance(work_state, dict):
        return None, None
    last_sw = work_state.get("last_switch") if isinstance(work_state.get("last_switch"), dict) else {}
    sw_a = _parse_nonneg_epoch(work_state.get("last_switch_ts"))
    sw_b = _parse_nonneg_epoch(last_sw.get("ts"))
    sw_f = max(sw_a, sw_b)
    if sw_f > 0.0:
        return sw_f, _format_iso_utc(sw_f)
    return None, None


@contextmanager
def _snapshot_file_lock(target_path):
    lock_path = "%s.lock" % os.path.abspath(str(target_path))
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    with _SNAPSHOT_WRITE_LOCK:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)


def write_active_quota_snapshot(
    active_email,
    score,
    work_state=None,
    *,
    now=None,
    source="pool_eval",
    path=None,
    gemini_5h_frac=None,
    expected_active_acct=None,
    expected_switch_epoch=None,
    active_acct_checker=None,
    current_state_loader=None,
):
    """Atomically write redacted active account quota snapshot (mode 0600) with generation guard."""
    active_acct = _normalize_acct_alias(active_email)
    if not active_acct or "@" in active_acct:
        return None

    score_dict = score if isinstance(score, dict) else {}
    eff_val = _clamp_unit_float(score_dict.get("effective_frac"))
    if eff_val is None:
        return None

    if gemini_5h_frac is not None:
        g5h_val = _clamp_unit_float(gemini_5h_frac)
    else:
        gname = str(score_dict.get("group_name") or "").strip().lower()
        g5h_val = _clamp_unit_float(score_dict.get("w5h_frac")) if gname.startswith("gemini") else None

    now_ts = float(time.time() if now is None else now)
    sampled_epoch = round(now_ts, 3)
    sampled_at = _format_iso_utc(now_ts)
    src_label = str(source or "pool_eval")
    target = path or get_paths()["ACTIVE_QUOTA_SNAPSHOT_PATH"]
    if now_ts > time.time() + SNAPSHOT_MAX_EPOCH_SKEW_SECONDS:
        # Never let a fake/future clock poison the real snapshot file.
        log(
            "SNAPSHOT_WRITE_REJECTED reason=now_in_future acct=%s now=%.3f wall=%.3f source=%s"
            % (active_acct, now_ts, time.time(), src_label)
        )
        return None
    guarded = (
        expected_active_acct is not None
        or expected_switch_epoch is not None
        or active_acct_checker is not None
        or current_state_loader is not None
    )

    try:
        lock_ctx = _snapshot_file_lock(target)
        with lock_ctx:
            existing = read_json(target)
            existing_sw_epoch = 0.0
            existing_active_acct = ""
            existing_sampled_epoch = 0.0
            if isinstance(existing, dict) and existing.get("schema_version") == 1:
                existing_sw_epoch = _parse_nonneg_epoch(existing.get("switch_epoch"))
                existing_active_acct = _normalize_acct_alias(existing.get("active_acct"))
                existing_sampled_epoch = _parse_nonneg_epoch(existing.get("sampled_epoch"))
                if (
                    existing_sw_epoch > now_ts + SNAPSHOT_MAX_EPOCH_SKEW_SECONDS
                    or existing_sampled_epoch > now_ts + SNAPSHOT_MAX_EPOCH_SKEW_SECONDS
                ):
                    # Corrupted/future snapshot (e.g. fake-clock smoke write): drop its
                    # anti-rollback guards so real refreshes can self-heal.
                    log(
                        "SNAPSHOT_CORRUPT_EPOCH_RESET acct=%s snap_sw=%.3f snap_sampled=%.3f now=%.3f source=%s"
                        % (
                            active_acct,
                            existing_sw_epoch,
                            existing_sampled_epoch,
                            now_ts,
                            src_label,
                        )
                    )
                    existing_sw_epoch = 0.0
                    existing_active_acct = ""
                    existing_sampled_epoch = 0.0

            if guarded:
                if expected_active_acct is not None:
                    exp_alias = _normalize_acct_alias(expected_active_acct)
                    if not exp_alias or active_acct != exp_alias:
                        log(
                            "SNAPSHOT_STALE_REFRESH_DROPPED reason=active_acct_mismatch "
                            "acct=%s expected=%s source=%s" % (active_acct, exp_alias or "none", src_label)
                        )
                        return None

                if active_acct_checker is not None:
                    try:
                        live_raw = active_acct_checker()
                    except Exception:
                        live_raw = None
                    live_alias = _normalize_acct_alias(live_raw)
                    if not live_alias:
                        log(
                            "SNAPSHOT_STALE_REFRESH_DROPPED reason=active_acct_unknown "
                            "acct=%s source=%s" % (active_acct, src_label)
                        )
                        return None
                    if live_alias != active_acct:
                        log(
                            "SNAPSHOT_STALE_REFRESH_DROPPED reason=active_acct_changed "
                            "acct=%s current=%s source=%s" % (active_acct, live_alias, src_label)
                        )
                        return None

                loader = current_state_loader if current_state_loader is not None else load_state
                try:
                    cur_state = loader()
                except Exception:
                    cur_state = None
                cur_sw_epoch, cur_sw_ts = extract_switch_epoch(cur_state)
                cur_sw_val = float(cur_sw_epoch or 0.0)
                if expected_switch_epoch is not None:
                    exp_sw_val = _parse_nonneg_epoch(expected_switch_epoch)
                    if cur_sw_val > exp_sw_val + 1e-6:
                        log(
                            "SNAPSHOT_STALE_REFRESH_DROPPED reason=switch_epoch_advanced "
                            "acct=%s exp_sw=%.3f cur_sw=%.3f source=%s"
                            % (active_acct, exp_sw_val, cur_sw_val, src_label)
                        )
                        return None
                    if cur_sw_val + 1e-6 < exp_sw_val:
                        log(
                            "SNAPSHOT_STALE_REFRESH_DROPPED reason=switch_epoch_regressed "
                            "acct=%s exp_sw=%.3f cur_sw=%.3f source=%s"
                            % (active_acct, exp_sw_val, cur_sw_val, src_label)
                        )
                        return None
                    if existing_sw_epoch > exp_sw_val + 1e-6:
                        log(
                            "SNAPSHOT_STALE_REFRESH_DROPPED reason=snapshot_epoch_newer "
                            "acct=%s exp_sw=%.3f snap_sw=%.3f source=%s"
                            % (active_acct, exp_sw_val, existing_sw_epoch, src_label)
                        )
                        return None
                sw_epoch, sw_ts = cur_sw_epoch, cur_sw_ts
            else:
                sw_epoch, sw_ts = extract_switch_epoch(work_state)

            cand_sw_val = float(sw_epoch or 0.0)
            if existing_sw_epoch > 0.0 and cand_sw_val + 1e-6 < existing_sw_epoch:
                log(
                    "SNAPSHOT_STALE_REFRESH_DROPPED reason=snapshot_epoch_newer "
                    "acct=%s cand_sw=%.3f snap_sw=%.3f source=%s"
                    % (active_acct, cand_sw_val, existing_sw_epoch, src_label)
                )
                return None
            if existing_sw_epoch > 0.0 and abs(cand_sw_val - existing_sw_epoch) <= 1e-6:
                if src_label == "quota_refresh" and existing_active_acct and active_acct != existing_active_acct:
                    log(
                        "SNAPSHOT_STALE_REFRESH_DROPPED reason=snapshot_acct_changed "
                        "acct=%s snap_acct=%s sw=%.3f source=%s"
                        % (active_acct, existing_active_acct, existing_sw_epoch, src_label)
                    )
                    return None
                if (
                    (guarded or src_label == "quota_refresh")
                    and existing_sampled_epoch > 0.0
                    and sampled_epoch + 1e-6 < existing_sampled_epoch
                ):
                    log(
                        "SNAPSHOT_STALE_REFRESH_DROPPED reason=sampled_epoch_older "
                        "acct=%s sampled=%.3f snap_sampled=%.3f source=%s"
                        % (active_acct, sampled_epoch, existing_sampled_epoch, src_label)
                    )
                    return None

            payload = {
                "schema_version": 1,
                "active_acct": active_acct,
                "effective_frac": eff_val,
                "gemini_5h_frac": g5h_val,
                "sampled_at": sampled_at,
                "sampled_epoch": sampled_epoch,
                "switch_ts": sw_ts,
                "switch_epoch": sw_epoch,
                "source": src_label,
            }
            encoded = json.dumps(payload, ensure_ascii=False)
            if "@" in encoded:
                raise ValueError("Refusing to write active quota snapshot containing '@'")

            atomic_write_json(target, payload, mode=0o600)
    except OSError as exc:
        log("WARN ACTIVE_QUOTA_SNAPSHOT_WRITE_FAILED err=%s" % redact_text(exc))
        return None
    return payload


_LOCK_TLS = threading.local()


def is_lock_held():
    lock_path = os.path.abspath(get_paths()["LOCK_PATH"])
    held = getattr(_LOCK_TLS, "held_paths", None) or {}
    if held.get(lock_path, 0) > 0:
        return True
    if not os.path.exists(lock_path):
        return False
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                return True
            raise
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        os.close(fd)


@contextmanager
def acquire_lock(nonblocking=False):
    lock_path = os.path.abspath(get_paths()["LOCK_PATH"])
    held = getattr(_LOCK_TLS, "held_paths", None)
    if held is None:
        held = {}
        _LOCK_TLS.held_paths = held
    if held.get(lock_path, 0) > 0:
        held[lock_path] += 1
        try:
            yield True
        finally:
            held[lock_path] -= 1
            if held[lock_path] <= 0:
                held.pop(lock_path, None)
        return

    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
    locked = False
    try:
        try:
            fcntl.flock(fd, flags)
            locked = True
            held[lock_path] = 1
        except OSError as exc:
            if nonblocking and exc.errno in (errno.EACCES, errno.EAGAIN):
                yield False
                return
            raise
        yield True
    finally:
        if locked:
            held.pop(lock_path, None)
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)
