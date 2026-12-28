# -*- coding: utf-8 -*-
"""Live log quota-error watcher (429/RESOURCE_EXHAUSTED) and desktop idle-guard."""

import datetime as _dt
import glob
import os
import re
import subprocess
import time

from .config import account_alias, get_extra_log_patterns, get_paths, redact_text

_RESET_RE = re.compile(
    r"resets?\s+(?:in|after)\s+(?:(\d+)\s*d\s*)?(?:(\d+)\s*h\s*)?(?:(\d+)\s*m\s*)?(?:(\d+)\s*s)?",
    re.I,
)

_IGNORE_MARKERS = (
    "runner.go:",
    "llm_monitor.go:",
    "monitor sir_flash_lite",
    "unavailable (code 503)",
    "no capacity available",
    "dial tcp",
    "no such host",
    "i/o timeout",
    "connection refused",
    "writetrajectoryacls",
    "fetchavailablemodels",
    "loadcodeassist",
    "user_management.go",
    "reconcile_summaries.go",
    "rpcs_plugin_auth.go",
    "updates.go:",
)

_CONTEXT_MARKERS = (
    "errorreport.go:",
    "error_parsing.go:",
    "agent executor error",
    "generating and executing",
    "modelapi stream error",
)

_ACP_CONTEXT_MARKERS = (
    "errorreport.go:",
    "agent executor error",
)

_ACP_AUTH_RE = re.compile(r"applyAuthResult:\s*email=([^\s,]+)")
_ACP_PID_RE = re.compile(r"acp-server-[^-]+-(\d+)\.log$")
_ACP_HEADER_BYTES = 16 * 1024

_FATAL_UBERPROXY_RE = re.compile(
    r"(uberproxy|columbo403-link|<html[^>]*>.*\b403\b|\b403\b.*uberproxy)",
    re.I,
)
_FATAL_INVALID_GRANT_RE = re.compile(r"\binvalid_grant\b", re.I)
_FATAL_BANNED_RE = re.compile(
    r"(account\s+(?:is|has\s+been)\s+(?:disabled|banned|suspended)|"
    r"\"(?:banned|disabled)\"\s*:\s*true|\bACCOUNT_DISABLED\b|\bUSER_BANNED\b|\baccount_banned\b)",
    re.I,
)

_ACCOUNT_INELIGIBLE_RE = re.compile(
    r"(account\s+ineligible|"
    r"not\s+eligible\s+for\s+antigravity|"
    r"not\s+currently\s+available\s+in\s+your\s+location|"
    r"eligibility\s+check\s+failed)",
    re.I,
)
_INELIGIBLE_IGNORE_MARKERS = (
    "runner.go:",
    "llm_monitor.go:",
    "monitor sir_flash_lite",
    "failed transiently",
    "tls handshake timeout",
    "dial tcp",
    "no such host",
    "i/o timeout",
    "connection refused",
    "invalid_grant",
    "unauthenticated",
    "deadline exceeded",
    "context canceled",
    "loadcodeassist",
    "fetchavailablemodels",
    "fetchuserinfo",
    "retrieveuserquota",
    ": eof",
    "unexpected eof",
    "connection reset by peer",
    "broken pipe",
    "server closed idle connection",
    "http2: ",
    "temporary failure",
    "service unavailable",
    "bad gateway",
    "gateway timeout",
    "reconcile_summaries.go",
    "rpcs_plugin_auth.go",
    "updates.go:",
)
_INELIGIBLE_CONTEXT_MARKERS = (
    "server_oauth.go:",
    "printmode.go:",
    "errorreport.go:",
    "error_parsing.go:",
    "agent executor error",
    "account ineligible:",
)

_DIR_CACHE = {}
_DIR_CACHE_TTL = 15.0
_MAX_ACTIVE_DIRS = 40
_MAX_EXTRA_FILES = 32
_MAX_CURSORS = 256
_NEW_FILE_MAX_AGE_SECONDS = 60.0
_NEW_FILE_START_SKEW_SECONDS = 5.0

_GLOG_ERR_RE = re.compile(r"(?:^|\s)E\d{4}\s+\d{2}:\d{2}:\d{2}")
_QUOTA_ERR_RE = re.compile(
    r"(RESOURCE_EXHAUSTED\s*\(code\s*429\)|Individual quota reached|"
    r"QUOTA_EXHAUSTED|quota\s+(?:reached|exceeded|exhausted)|rateLimitExceeded)",
    re.I,
)
_EXTRA_QUOTA_RE = re.compile(
    r"(exhausted your capacity|quota\s+(?:limit\s+)?(?:reached|exceeded|exhausted)|"
    r"\b429\b.*(?:resource_exhausted|too many requests|quota|rateLimitExceeded|exhausted)|"
    r"(?:resource_exhausted|rateLimitExceeded).*\b429\b)",
    re.I,
)

_STREAM_SKIP_MARKERS = (
    "llm_monitor.go",
    "runner.go",
    "sir_flash_lite",
    "extract_searchable_content",
    "autoupdater",
    "reconcile_summaries",
)

_STREAM_ACTIVE_MARKERS = (
    "streamgeneratecontent",
    "http_helpers.go",
    "generatecontent",
    "agent executor",
)

_GLOG_TS_RE = re.compile(r"[IWEF](\d{2})(\d{2})\s+(\d{2}):(\d{2}):(\d{2})")
_MAX_SCAN_BYTES = 512 * 1024
_TAIL_BUSY_BYTES = 64 * 1024


def parse_reset_duration(line):
    if not line:
        return None
    m = _RESET_RE.search(line)
    if not m:
        return None
    d, h, mins, s = m.groups()
    if not any((d, h, mins, s)):
        return None
    total = (
        int(d or 0) * 86400
        + int(h or 0) * 3600
        + int(mins or 0) * 60
        + int(s or 0)
    )
    return total if total > 0 else None


def _is_acp_log_path(path):
    base = os.path.basename(path or "")
    return base.startswith("acp-server-") and base.endswith(".log")


def _is_cli_log_path(path):
    base = os.path.basename(path or "")
    return base.startswith("cli-") and base.endswith(".log")


def _extract_acp_pid(path):
    m = _ACP_PID_RE.search(os.path.basename(path or ""))
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def is_quota_error_line(line, extra_source=False, source=None):
    if not line:
        return False
    low = line.lower()
    for marker in _IGNORE_MARKERS:
        if marker in low:
            return False
    if source == "acp":
        if not _GLOG_ERR_RE.search(line):
            return False
        if not any(m in low for m in _ACP_CONTEXT_MARKERS):
            return False
        return bool(_QUOTA_ERR_RE.search(line))
    if extra_source or source == "extra":
        return bool(_QUOTA_ERR_RE.search(line) or _EXTRA_QUOTA_RE.search(line))
    has_ctx = any(m in low for m in _CONTEXT_MARKERS) or bool(_GLOG_ERR_RE.search(line))
    if not has_ctx:
        return False
    return bool(_QUOTA_ERR_RE.search(line))


def is_account_ineligible_line(line, extra_source=False, source=None):
    if not line:
        return False
    low = line.lower()
    for marker in _INELIGIBLE_IGNORE_MARKERS:
        if marker in low:
            return False
    if not _ACCOUNT_INELIGIBLE_RE.search(line):
        return False
    if extra_source or source == "extra":
        return True
    return any(m in low for m in _INELIGIBLE_CONTEXT_MARKERS) or bool(_GLOG_TS_RE.search(line))


def classify_fatal_risk_line(line):
    if not line:
        return None
    if _FATAL_UBERPROXY_RE.search(line):
        return "uberproxy"
    if _FATAL_INVALID_GRANT_RE.search(line):
        from .auth_guard import is_non_core_auth_line
        if is_non_core_auth_line(line):
            return None
        return "invalid_grant"
    if _FATAL_BANNED_RE.search(line):
        return "account_banned"
    return None


def _safe_mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return -1.0


def _glob_extra_pattern(pat, now=None):
    now_ts = time.time() if now is None else float(now)
    if not any(ch in pat for ch in "*?["):
        return [pat] if os.path.isfile(pat) else []

    dir_pat, file_pat = os.path.split(pat)
    if any(ch in dir_pat for ch in "*?["):
        # Two-level directory mtime pruning: refresh dir list every 15s, keep top 40 active dirs
        cached = _DIR_CACHE.get(dir_pat)
        if (
            cached is not None
            and 0 <= (now_ts - cached["ts"]) < _DIR_CACHE_TTL
        ):
            active_dirs = cached["dirs"]
        else:
            dir_items = []
            for d in glob.glob(dir_pat):
                if os.path.isdir(d):
                    mt = _safe_mtime(d)
                    if mt >= 0:
                        dir_items.append((mt, d))
            dir_items.sort(key=lambda item: item[0], reverse=True)
            active_dirs = [d for _, d in dir_items[:_MAX_ACTIVE_DIRS]]
            _DIR_CACHE[dir_pat] = {"ts": now_ts, "dirs": active_dirs}

        matched_items = []
        for d in active_dirs:
            for p in glob.glob(os.path.join(d, file_pat)):
                mt = _safe_mtime(p)
                if mt >= 0 and os.path.isfile(p):
                    matched_items.append((mt, p))
        matched_items.sort(key=lambda item: item[0], reverse=True)
        return [p for _, p in matched_items[:_MAX_EXTRA_FILES]]

    matched_items = []
    for p in glob.glob(pat):
        mt = _safe_mtime(p)
        if mt >= 0 and os.path.isfile(p):
            matched_items.append((mt, p))
    matched_items.sort(key=lambda item: item[0], reverse=True)
    return [p for _, p in matched_items[:_MAX_EXTRA_FILES]]


def _watched_log_paths(cli_only=False, extra_logs=None, now=None):
    paths = get_paths()
    targets = []
    if not cli_only:
        ls_log = paths["DESKTOP_LS_LOG"]
        if ls_log and os.path.isfile(ls_log):
            targets.append(("desktop", ls_log))
    cli_dir = paths["CLI_LOG_DIR"]
    if cli_dir and os.path.isdir(cli_dir):
        candidates = []
        for p in glob.glob(os.path.join(cli_dir, "cli-*.log")):
            mt = _safe_mtime(p)
            if mt >= 0 and os.path.isfile(p):
                candidates.append((mt, p))
        candidates.sort(key=lambda item: item[0], reverse=True)
        for _, p in candidates[:3]:
            targets.append(("cli", p))

    seen = {os.path.realpath(p) for _, p in targets}
    for pat in get_extra_log_patterns(extra_logs):
        matched = _glob_extra_pattern(pat, now=now)
        for p in matched:
            rp = os.path.realpath(p)
            if rp not in seen:
                seen.add(rp)
                if _is_acp_log_path(p):
                    src = "acp"
                elif _is_cli_log_path(p):
                    src = "cli"
                else:
                    src = "extra"
                targets.append((src, p))
    return targets


def _prune_cursors(cursors, active_paths, max_cursors=_MAX_CURSORS):
    if len(cursors) <= max_cursors:
        return
    keep = set(active_paths)
    for k in list(cursors.keys()):
        if k not in keep and len(cursors) > max_cursors:
            cursors.pop(k, None)


def _prune_acp_identities(identities, active_keys, max_entries=_MAX_CURSORS):
    if len(identities) <= max_entries:
        return
    keep = set(active_keys)
    victims = [
        (int((v or {}).get("updated_at") or 0), k)
        for k, v in identities.items()
        if k not in keep
    ]
    victims.sort(key=lambda item: item[0])
    for _, k in victims:
        if len(identities) <= max_entries:
            break
        identities.pop(k, None)


def _resolve_acp_identity(state, path, st, chunk_text="", now=None):
    now_ts = int(time.time() if now is None else now)
    identities = state.setdefault("acp_identities", {})
    rp = os.path.realpath(path)
    key = "%s:%s" % (rp, st.st_ino)
    entry = identities.get(key)
    if not isinstance(entry, dict) or entry.get("inode") != st.st_ino:
        entry = {
            "inode": st.st_ino,
            "email": None,
            "pid": _extract_acp_pid(path),
            "header_scanned": False,
            "updated_at": now_ts,
        }
        identities[key] = entry

    if not entry.get("header_scanned"):
        try:
            with open(path, "rb") as fh:
                head = fh.read(_ACP_HEADER_BYTES).decode("utf-8", errors="replace")
            matches = _ACP_AUTH_RE.findall(head)
            if matches:
                entry["email"] = matches[-1].strip().lower()
            entry["header_scanned"] = True
        except OSError:
            pass

    if chunk_text:
        matches = _ACP_AUTH_RE.findall(chunk_text)
        if matches:
            entry["email"] = matches[-1].strip().lower()

    if entry.get("pid") is None:
        entry["pid"] = _extract_acp_pid(path)
    entry["updated_at"] = now_ts
    return key, entry.get("email"), entry.get("pid")


def scan_logs_for_events(
    state,
    now=None,
    init_to_eof=True,
    cli_only=False,
    extra_logs=None,
    daemon_start_ts=None,
):
    now = now if now is not None else time.time()
    eff_start_ts = daemon_start_ts if daemon_start_ts is not None else state.get("daemon_start_ts")
    cursors = state.setdefault("log_cursors", {})
    targets = _watched_log_paths(cli_only=cli_only, extra_logs=extra_logs, now=now)
    hits = []
    fatal_hits = []
    active_acp_keys = []
    for source, path in targets:
        try:
            st = os.stat(path)
        except OSError:
            continue

        acp_email = None
        acp_pid = None
        if source in ("acp", "cli"):
            acp_key, acp_email, resolved_pid = _resolve_acp_identity(state, path, st, now=now)
            active_acp_keys.append(acp_key)
            acp_pid = resolved_pid if source == "acp" else None

        cur = cursors.get(path)
        if cur is None:
            if init_to_eof:
                is_fresh_new = (
                    eff_start_ts is not None
                    and st.st_mtime >= (float(eff_start_ts) - _NEW_FILE_START_SKEW_SECONDS)
                    and (float(now) - st.st_mtime) <= _NEW_FILE_MAX_AGE_SECONDS
                )
                if is_fresh_new:
                    offset = 0
                else:
                    cursors[path] = {"inode": st.st_ino, "offset": st.st_size}
                    continue
            else:
                offset = 0
        else:
            if cur.get("inode") != st.st_ino or st.st_size < int(cur.get("offset") or 0):
                offset = 0
            else:
                offset = int(cur.get("offset") or 0)

        if st.st_size <= offset:
            cursors[path] = {"inode": st.st_ino, "offset": st.st_size}
            continue

        read_from = offset
        if (st.st_size - read_from) > _MAX_SCAN_BYTES:
            read_from = st.st_size - _MAX_SCAN_BYTES

        try:
            with open(path, "rb") as fh:
                fh.seek(read_from)
                chunk = fh.read(st.st_size - read_from)
        except OSError:
            continue

        cursors[path] = {"inode": st.st_ino, "offset": st.st_size}
        text = chunk.decode("utf-8", errors="replace")

        if source in ("acp", "cli"):
            _, acp_email, resolved_pid = _resolve_acp_identity(state, path, st, chunk_text=text, now=now)
            if source == "acp":
                acp_pid = resolved_pid

        for line in text.splitlines():
            if source in ("acp", "cli"):
                m_auth = _ACP_AUTH_RE.search(line)
                if m_auth:
                    acp_email = m_auth.group(1).strip().lower()
            fatal_kind = classify_fatal_risk_line(line)
            if fatal_kind is not None:
                fatal_hits.append({
                    "kind": fatal_kind,
                    "source": source,
                    "path": path,
                    "log_email": acp_email if source in ("acp", "cli") else None,
                    "log_acct": account_alias(acp_email) if (source in ("acp", "cli") and acp_email) else None,
                    "acp_pid": acp_pid if source == "acp" else None,
                    "line_summary": redact_text(line.strip())[:240],
                    "detected_at": int(now),
                })
                continue
            if is_account_ineligible_line(line, extra_source=(source == "extra"), source=source):
                inelig_hit = {
                    "kind": "account_ineligible",
                    "source": source,
                    "path": path,
                    "line_summary": redact_text(line.strip())[:240],
                    "reset_secs": None,
                    "detected_at": int(now),
                }
                if source == "acp":
                    inelig_hit["log_email"] = acp_email
                    inelig_hit["log_acct"] = account_alias(acp_email) if acp_email else None
                    inelig_hit["acp_pid"] = acp_pid
                elif source == "cli" and acp_email:
                    inelig_hit["log_email"] = acp_email
                    inelig_hit["log_acct"] = account_alias(acp_email)
                hits.append(inelig_hit)
                continue
            if is_quota_error_line(line, extra_source=(source == "extra"), source=source):
                hit = {
                    "source": source,
                    "path": path,
                    "line_summary": redact_text(line.strip())[:240],
                    "reset_secs": parse_reset_duration(line),
                    "detected_at": int(now),
                }
                if source == "acp":
                    hit["log_email"] = acp_email
                    hit["log_acct"] = account_alias(acp_email) if acp_email else None
                    hit["acp_pid"] = acp_pid
                elif source == "cli" and acp_email:
                    hit["log_email"] = acp_email
                    hit["log_acct"] = account_alias(acp_email)
                hits.append(hit)

    _prune_cursors(cursors, [p for _, p in targets])
    if "acp_identities" in state:
        _prune_acp_identities(state["acp_identities"], active_acp_keys)
    return hits, fatal_hits


def scan_logs_for_quota_errors(
    state,
    now=None,
    init_to_eof=True,
    cli_only=False,
    extra_logs=None,
    daemon_start_ts=None,
    fatal_hits_out=None,
):
    hits, fatal_hits = scan_logs_for_events(
        state,
        now=now,
        init_to_eof=init_to_eof,
        cli_only=cli_only,
        extra_logs=extra_logs,
        daemon_start_ts=daemon_start_ts,
    )
    if isinstance(fatal_hits_out, list):
        fatal_hits_out.extend(fatal_hits)
    return hits


def advance_log_cursors_to_eof(state, cli_only=False, extra_logs=None):
    cursors = state.setdefault("log_cursors", {})
    for _, path in _watched_log_paths(cli_only=cli_only, extra_logs=extra_logs):
        try:
            st = os.stat(path)
            cursors[path] = {"inode": st.st_ino, "offset": st.st_size}
        except OSError:
            pass


def _desktop_process_running():
    if os.environ.get("AGY_ASSUME_DESKTOP_RUNNING") == "1":
        return True
    try:
        res = subprocess.run(
            ["/usr/bin/pgrep", "-x", "Antigravity"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        return res.returncode == 0
    except Exception:
        return False


def _parse_glog_local_ts(line, ref_now):
    m = _GLOG_TS_RE.search(line)
    if not m:
        return None
    mm, dd, hh, mi, ss = (int(x) for x in m.groups())
    ref_dt = _dt.datetime.fromtimestamp(ref_now)
    year = ref_dt.year
    try:
        cand = _dt.datetime(year, mm, dd, hh, mi, ss)
    except ValueError:
        return None
    ts = cand.timestamp()
    # Handle Dec 31 -> Jan 1 year rollover
    if (ts - ref_now) > 180 * 86400:
        try:
            ts = _dt.datetime(year - 1, mm, dd, hh, mi, ss).timestamp()
        except ValueError:
            return None
    return ts


def is_desktop_busy(idle_seconds=15, now=None):
    now = now if now is not None else time.time()
    log_path = get_paths()["DESKTOP_LS_LOG"]
    try:
        st = os.stat(log_path)
    except OSError:
        return False, "no_desktop_log"
    if (now - st.st_mtime) >= idle_seconds:
        return False, "log_quiet"
    if not _desktop_process_running():
        return False, "desktop_not_running"

    try:
        with open(log_path, "rb") as fh:
            size = st.st_size
            fh.seek(max(0, size - _TAIL_BUSY_BYTES))
            tail = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return False, "log_unreadable"

    for line in reversed(tail.splitlines()):
        low = line.lower()
        if any(s in low for s in _STREAM_SKIP_MARKERS):
            continue
        if not any(a in low for a in _STREAM_ACTIVE_MARKERS):
            continue
        lts = _parse_glog_local_ts(line, now)
        if lts is not None and (now - lts) < idle_seconds and lts <= (now + 5):
            return True, "active_stream"
    return False, "no_recent_stream"


def is_cli_busy(idle_seconds=45, now=None, extra_logs=None):
    """Fail-closed CLI activity guard inspecting CLI_LOG_DIR and extra_logs mtimes.

    Returns (busy: bool, reason: str). Any recent log activity within idle_seconds,
    unreadable log directory/file, or complete absence of CLI/extra logs is treated as busy.
    """
    now_ts = float(time.time() if now is None else now)
    try:
        idle_s = max(0.0, float(idle_seconds))
    except (TypeError, ValueError):
        idle_s = 45.0

    paths = get_paths()
    cli_dir = paths.get("CLI_LOG_DIR") or ""
    seen = set()
    log_files = []

    if cli_dir and os.path.isdir(cli_dir):
        try:
            entries = os.listdir(cli_dir)
        except OSError:
            return True, "cli_log_dir_unreadable"
        for name in entries:
            if not name.endswith(".log"):
                continue
            p = os.path.join(cli_dir, name)
            rp = os.path.realpath(p)
            if rp not in seen:
                seen.add(rp)
                log_files.append(p)
    elif cli_dir and os.path.exists(cli_dir):
        return True, "cli_log_dir_invalid"

    for pat in get_extra_log_patterns(extra_logs):
        for p in _glob_extra_pattern(pat, now=now_ts):
            rp = os.path.realpath(p)
            if rp not in seen:
                seen.add(rp)
                log_files.append(p)

    if not log_files:
        return True, "no_cli_logs"

    for p in log_files:
        try:
            st = os.stat(p)
        except OSError:
            return True, "cli_log_unreadable"
        if not os.path.isfile(p):
            continue
        if (now_ts - float(st.st_mtime)) < idle_s:
            return True, "cli_log_active"
    return False, "cli_idle"
