# -*- coding: utf-8 -*-
"""Configuration, path resolution, user policy filtering, redaction, state I/O, and locking."""

from contextlib import contextmanager
import datetime as _dt
import errno
import fcntl
import json
import os
import re
import shutil
import sys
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
MIN_QUARANTINE_SECONDS = 300
MAX_QUARANTINE_SECONDS = 8 * 86400
LOG_MAX_BYTES = 2 * 1024 * 1024
LOG_MAX_BACKUPS = 3
DEFAULT_MANUAL_PIN_TTL_SECONDS = 7200

DEFAULT_GEMINI_STAIR_THRESHOLDS = (0.20, 0.10, 0.05, 0.00)
STAIR_BURN_THROUGH_SECONDS = 7200
STAIR_MIN_DELTA = 0.03
STAIR_DEBOUNCE_SECONDS = MIN_QUARANTINE_SECONDS
STAIR_RECOVERY_RESET_ADVANCE_SECONDS = 600
STAIR_RECOVERY_EFF_JUMP = 0.15

_REDACT_RE = re.compile(
    r"(ya29\.[A-Za-z0-9._-]+|1//[A-Za-z0-9._-]+|eyJ[A-Za-z0-9._-]+|"
    r"Bearer\s+\S+|#t=\S+|token[\"=: ]+\S+|secret[\"=: ]+\S+|password[\"=: ]+\S+)",
    re.I,
)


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
        "AT_BIN": _env_path("AGY_AT_BIN", "AT_BIN", os.path.join(home, ".local", "bin", "antigravity-tools")),
        "LOCK_PATH": _env_path("AGY_LOCK_PATH", "LOCK_PATH", os.path.join(cache_dir, "agy-follow.lock")),
        "STATE_PATH": _env_path("AGY_STATE_PATH", "STATE_PATH", os.path.join(cache_dir, "agy-follow-state.json")),
        "CONFIG_PATH": _env_path("AGY_FOLLOW_CONFIG", "AGY_CONFIG_PATH", config_default),
    }


def load_user_config():
    cfg_path = get_paths()["CONFIG_PATH"]
    data = read_json(cfg_path)
    return data if isinstance(data, dict) else {}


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
    return _REDACT_RE.sub("<REDACTED>", str(text))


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


@contextmanager
def acquire_lock(nonblocking=False):
    lock_path = get_paths()["LOCK_PATH"]
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
    locked = False
    try:
        try:
            fcntl.flock(fd, flags)
            locked = True
        except OSError as exc:
            if nonblocking and exc.errno in (errno.EACCES, errno.EAGAIN):
                yield False
                return
            raise
        yield True
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)
