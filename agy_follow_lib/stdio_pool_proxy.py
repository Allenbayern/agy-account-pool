#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Optional stdio JSON-RPC proxy for dual-pool (Astra / Neon) concurrency guarding.

Designed as an independent, opt-in launcher wrapper for long-lived stdio backends:
- `codex` protocol (`codex app-server`): guards explicit Astra `turn/start` ->
  `turn/completed` (or terminal turn notification / `turn/start` error response).
- `acp` protocol (`agy acp`): guards explicit Neon `session/prompt` ->
  matching JSON-RPC response (`result` or `error`).

Design guarantees:
- Idle long-lived connections hold 0 slots.
- Explicit other models (e.g. Claude/DeepSeek/Qwen/etc.), ambiguous, or unknown
  models pass through unthrottled without acquiring a pool slot.
- Never logs protocol payloads, prompts, responses, stderr, emails, or tokens.
- Never performs real account switches, unlocks manual_cap=6, modifies PATH,
  or takes over non-stdio connections or existing services.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, List, Optional, Tuple

from agy_follow_lib.dual_pool_guard import DEFAULT_STATE_ROOT, POOLS, DualPoolGuard, PoolPolicy

PROTOCOL_POOL: Dict[str, str] = {
    "codex": "astra",
    "acp": "neon",
}

CODEX_TERMINAL_TURN_METHODS = frozenset(
    {
        "turn/completed",
        "turn/failed",
        "turn/aborted",
        "turn/cancelled",
        "turn/interrupted",
    }
)

_ALLOWED_EVENT_KEYS = frozenset(
    {
        "ts",
        "event",
        "protocol",
        "pool",
        "method",
        "decision",
        "reason",
        "lease_id",
        "request_id",
        "generation",
        "waited_ms",
        "outcome",
        "status",
        "exit_code",
        "count",
        "guarded",
        "released",
        "stale_generation",
        "model_class",
        "framing",
        "error_class",
        "backoff_sec",
        "accepted",
    }
)

_OTHER_MODEL_MARKERS = (
    "claude",
    "sonnet",
    "opus",
    "haiku",
    "deepseek",
    "kimi",
    "glm",
    "qwen",
    "llama",
    "mistral",
    "mixtral",
    "grok",
    "command-r",
    "yi-",
    "ernie",
    "hunyuan",
    "doubao",
    "minimax",
    "moonshot",
)

_ASTRA_MODEL_PREFIXES = (
    "gpt",
    "codex",
    "o1",
    "o3",
    "o4",
    "astra",
)

_NEON_MODEL_PREFIXES = (
    "gemini",
    "neon",
    "hydrogen",
    "helium",
    "carbon",
    "argon",
    "orchestrator",
)

_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9_.:/\-]")


def _safe_str(val: Any, max_len: int = 96) -> str:
    s = str(val or "")
    if "@" in s:
        s = "redacted"
    s = _SAFE_TOKEN_RE.sub("_", s)
    return s[:max_len]

_CODEX_ERROR_INFO_MAP: Dict[str, Tuple[str, int]] = {
    "rateLimitExceeded": ("rate_limit", 429),
    "usageLimitExceeded": ("quota_exhausted", 429),
    "sessionBudgetExceeded": ("quota_exhausted", 429),
    "apiKeySpendLimitExceeded": ("quota_exhausted", 429),
    "projectSpendLimitExceeded": ("quota_exhausted", 429),
    "organizationSpendLimitExceeded": ("quota_exhausted", 429),
    "gatewaySpendLimitExceeded": ("quota_exhausted", 429),
    "serverOverloaded": ("overload", 503),
    "policyCapacityUnavailable": ("capacity", 503),
    "flexUnavailable": ("temporarily unavailable", 503),
    "unauthorized": ("unauthorized", 401),
}

_CODEX_HTTP_ERROR_VARIANTS = frozenset(
    {
        "httpConnectionFailed",
        "responseStreamConnectionFailed",
        "responseStreamDisconnected",
        "responseTooManyFailedAttempts",
    }
)

_STRUCTURED_STATUS_MAP: Dict[str, Tuple[str, int]] = {
    "resource_exhausted": ("resource_exhausted", 429),
    "quota_exhausted": ("quota_exhausted", 429),
    "insufficient_quota": ("insufficient_quota", 429),
    "usage_limit_exceeded": ("quota_exhausted", 429),
    "usagelimitexceeded": ("quota_exhausted", 429),
    "session_budget_exceeded": ("quota_exhausted", 429),
    "sessionbudgetexceeded": ("quota_exhausted", 429),
    "too_many_requests": ("rate_limit", 429),
    "rate_limit_exceeded": ("rate_limit", 429),
    "ratelimitexceeded": ("rate_limit", 429),
    "rate_limit": ("rate_limit", 429),
    "throttled": ("throttl", 429),
    "unauthenticated": ("unauthenticated", 401),
    "unauthorized": ("unauthorized", 401),
    "invalid_grant": ("invalid_grant", 401),
    "permission_denied": ("forbidden", 403),
    "forbidden": ("forbidden", 403),
    "unavailable": ("temporarily unavailable", 503),
    "server_overloaded": ("overload", 503),
    "serveroverloaded": ("overload", 503),
    "overloaded": ("overload", 503),
    "capacity_unavailable": ("capacity", 503),
    "policycapacityunavailable": ("capacity", 503),
}

_RETRY_DELAY_RE = re.compile(r"^(\d+(?:\.\d+)?)s$")
_RETRY_AFTER_KEYS = ("retryAfter", "retry_after", "retryAfterSec", "retry_after_sec", "retry_after_seconds")
_RETRY_AFTER_MS_KEYS = ("retryAfterMs", "retry_after_ms")
_HTTP_STATUS_KEYS = ("httpStatusCode", "http_status", "statusCode", "status_code")
_STRUCTURED_CODE_KEYS = ("status", "code", "error_kind", "errorKind", "error_class", "reason")
_HTTP_RATE_STATUSES = frozenset({429, 503, 401, 403})


def _parse_positive_float(val: Any) -> Optional[float]:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if (f > 0.0 and f == f and f != float("inf")) else None
    if isinstance(val, str):
        s = val.strip()
        if re.fullmatch(r"\d+(?:\.\d+)?", s):
            f = float(s)
            return f if f > 0.0 else None
    return None


def _parse_http_status_code(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val in _HTTP_RATE_STATUSES else None
    if isinstance(val, str) and val.strip().isdigit():
        iv = int(val.strip())
        return iv if iv in _HTTP_RATE_STATUSES else None
    return None


def _extract_retry_after_sec(error_obj: Dict[str, Any]) -> Optional[float]:
    candidates: List[Dict[str, Any]] = [error_obj]
    data_obj = error_obj.get("data")
    if isinstance(data_obj, dict):
        candidates.append(data_obj)
        nested = data_obj.get("error")
        if isinstance(nested, dict):
            candidates.append(nested)
    for d in candidates:
        for k in _RETRY_AFTER_KEYS:
            if k in d:
                val = _parse_positive_float(d.get(k))
                if val is not None:
                    return val
        for k in _RETRY_AFTER_MS_KEYS:
            if k in d:
                val = _parse_positive_float(d.get(k))
                if val is not None:
                    return val / 1000.0
        details = d.get("details")
        if isinstance(details, list):
            for item in details:
                if not isinstance(item, dict):
                    continue
                delay = item.get("retryDelay")
                if isinstance(delay, str):
                    m = _RETRY_DELAY_RE.match(delay.strip())
                    if m:
                        f = float(m.group(1))
                        if f > 0.0:
                            return f
    return None


def _http_status_to_kind(code: int) -> str:
    if code == 429:
        return "rate_limit"
    if code == 503:
        return "overload"
    if code == 401:
        return "unauthorized"
    if code == 403:
        return "forbidden"
    return "unknown_429"


def extract_structured_rate_limit(error_obj: Any) -> Optional[Tuple[str, int, Optional[float]]]:
    """Extract structured `(error_kind, http_status, retry_after_sec)` from a protocol error object.

    Strictly inspects structured enum/code fields only. Never inspects free-form
    `message`, `additionalDetails`, assistant text, or string `data` payloads.
    """
    if not isinstance(error_obj, dict):
        return None

    retry_after = _extract_retry_after_sec(error_obj)

    # 1. Codex TurnError.codexErrorInfo (enum string or dict variant carrying httpStatusCode)
    cei = error_obj.get("codexErrorInfo")
    if isinstance(cei, str) and cei in _CODEX_ERROR_INFO_MAP:
        kind, status = _CODEX_ERROR_INFO_MAP[cei]
        return (kind, status, retry_after)
    if isinstance(cei, dict):
        for variant_key in _CODEX_HTTP_ERROR_VARIANTS:
            variant_val = cei.get(variant_key)
            if isinstance(variant_val, dict):
                code = _parse_http_status_code(variant_val.get("httpStatusCode"))
                if code is not None:
                    return (_http_status_to_kind(code), code, retry_after)

    # 2. Structured dict containers (error itself, error.data, error.data.error)
    containers: List[Dict[str, Any]] = [error_obj]
    data_obj = error_obj.get("data")
    if isinstance(data_obj, dict):
        containers.append(data_obj)
        nested = data_obj.get("error")
        if isinstance(nested, dict):
            containers.append(nested)

    # Check exact enum string fields first (preserves quota_exhausted vs rate_limit distinction)
    for d in containers:
        for k in _STRUCTURED_CODE_KEYS:
            val = d.get(k)
            if isinstance(val, str):
                norm = re.sub(r"[^a-z0-9]+", "_", val.strip().lower()).strip("_")
                if norm in _STRUCTURED_STATUS_MAP:
                    kind, status = _STRUCTURED_STATUS_MAP[norm]
                    return (kind, status, retry_after)

    # Check explicit numeric HTTP status codes (never generic JSON-RPC -32000..-32099)
    for d in containers:
        for k in _HTTP_STATUS_KEYS:
            if k in d:
                code = _parse_http_status_code(d.get(k))
                if code is not None:
                    return (_http_status_to_kind(code), code, retry_after)
        if "code" in d:
            code = _parse_http_status_code(d.get("code"))
            if code is not None:
                return (_http_status_to_kind(code), code, retry_after)

    return None


def _extract_model_str(value: Any) -> Optional[str]:
    if isinstance(value, str):
        s = value.strip()
        return s if s else None
    if isinstance(value, dict):
        for k in ("id", "modelId", "model_id", "currentModelId", "name", "model"):
            v = value.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
    return None


def _extract_model_from_config_options(options: Any) -> Optional[str]:
    if not isinstance(options, list):
        return None
    for item in options:
        if not isinstance(item, dict):
            continue
        ident = str(item.get("id") or item.get("category") or item.get("name") or "").strip().lower()
        if ident == "model":
            for k in ("currentValue", "value", "selected", "current"):
                m = _extract_model_str(item.get(k))
                if m:
                    return m
    return None


def extract_model_from_mapping(obj: Any) -> Optional[str]:
    """Extract an explicit model identifier from a JSON-RPC params/result object."""
    if not isinstance(obj, dict):
        return None
    for key in ("model", "modelId", "model_id", "currentModelId", "current_model_id"):
        if key in obj:
            m = _extract_model_str(obj.get(key))
            if m:
                return m
    models_obj = obj.get("models")
    if isinstance(models_obj, dict):
        for key in ("currentModelId", "current_model_id", "current", "selected", "default"):
            m = _extract_model_str(models_obj.get(key))
            if m:
                return m
    cfg_m = _extract_model_from_config_options(obj.get("configOptions") or obj.get("config_options"))
    if cfg_m:
        return cfg_m
    cfg_id = str(obj.get("configId") or obj.get("optionId") or obj.get("id") or "").strip().lower()
    if cfg_id == "model" and "value" in obj:
        m = _extract_model_str(obj.get("value"))
        if m:
            return m
    for nested_key in ("turn", "thread", "session", "update", "settings", "config"):
        nested = obj.get(nested_key)
        if isinstance(nested, dict):
            m = extract_model_from_mapping(nested)
            if m:
                return m
    return None


def extract_scope_id(protocol: str, obj: Any) -> Optional[str]:
    """Extract threadId (codex) or sessionId (acp) from a mapping."""
    if not isinstance(obj, dict):
        return None
    keys = ("threadId", "thread_id") if protocol == "codex" else ("sessionId", "session_id")
    for k in keys:
        v = obj.get(k)
        if isinstance(v, (str, int)) and str(v):
            return str(v)
    nested_keys = ("thread", "turn") if protocol == "codex" else ("session", "update")
    for nk in nested_keys:
        nested = obj.get(nk)
        if isinstance(nested, dict):
            v = nested.get("id")
            if isinstance(v, (str, int)) and str(v):
                return str(v)
            for k in keys:
                v2 = nested.get(k)
                if isinstance(v2, (str, int)) and str(v2):
                    return str(v2)
    return None


def extract_turn_id(obj: Any) -> Optional[str]:
    """Extract Codex turn.id from a turn/start response or turn/* notification."""
    if not isinstance(obj, dict):
        return None
    for k in ("turnId", "turn_id"):
        v = obj.get(k)
        if isinstance(v, (str, int)) and str(v):
            return str(v)
    turn_obj = obj.get("turn")
    if isinstance(turn_obj, dict):
        v = turn_obj.get("id")
        if isinstance(v, (str, int)) and str(v):
            return str(v)
    v = obj.get("id")
    if isinstance(v, (str, int)) and str(v):
        return str(v)
    return None


def classify_model_detail(
    model: Optional[str],
    protocol: str,
    force_pool: Optional[str] = None,
) -> Tuple[Optional[str], str]:
    """Classify a model into `(pool_or_none, model_class)`.

    Explicit non-target models (Claude/DeepSeek/etc.) ALWAYS pass through even
    when `force_pool` is specified. Ambiguous or missing models pass through
    unless `force_pool` matches the protocol's pool.
    """
    target_pool = PROTOCOL_POOL.get(protocol)
    if target_pool is None:
        return None, "unknown"

    raw = (model or "").strip().lower()
    if not raw:
        if force_pool == target_pool:
            return target_pool, "forced"
        return None, "unknown"

    provider_prefix = ""
    short = raw
    if "/" in raw:
        provider_prefix, short = raw.split("/", 1)
    short = short.strip()

    for marker in _OTHER_MODEL_MARKERS:
        if marker in raw or marker in short:
            return None, "other"
    if provider_prefix in ("anthropic", "deepseek", "moonshot", "zhipu", "alibaba", "meta", "mistralai", "xai"):
        return None, "other"

    is_astra = (
        short.startswith(("gpt", "codex", "astra"))
        or re.match(r"^o[134](?:$|[._\-])", short) is not None
        or "astra" in raw
        or "codex" in raw
        or "gpt-" in raw
        or provider_prefix == "openai"
    )
    is_neon = any(short.startswith(p) for p in _NEON_MODEL_PREFIXES) or (
        "neon" in raw
        or "hydrogen" in raw
        or "helium" in raw
        or "carbon" in raw
        or "argon" in raw
        or "gemini" in raw
        or provider_prefix in ("google", "google-gemini")
    )

    # Ambiguous or conflicting markers -> passthrough.
    if is_astra and is_neon:
        return None, "ambiguous"

    if protocol == "codex":
        if is_astra:
            return "astra", "astra"
        if is_neon:
            return None, "other_pool"
    elif protocol == "acp":
        if is_neon:
            return "neon", "neon"
        if is_astra:
            return None, "other_pool"

    if force_pool == target_pool:
        return target_pool, "forced"
    return None, "unknown"


def classify_model_pool(
    model: Optional[str],
    protocol: str,
    force_pool: Optional[str] = None,
) -> Optional[str]:
    pool, _ = classify_model_detail(model, protocol, force_pool=force_pool)
    return pool


def _req_key(msg_id: Any) -> Optional[str]:
    if isinstance(msg_id, bool) or msg_id is None:
        return None
    if isinstance(msg_id, (int, float, str)):
        return f"{type(msg_id).__name__}:{msg_id}"
    return None


def _read_exact(stream: BinaryIO, n: int) -> Optional[bytes]:
    chunks: List[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_jsonrpc_frame(stream: BinaryIO, framing: str = "auto") -> Tuple[Optional[Dict[str, Any]], Optional[bytes], str]:
    """Read one JSON-RPC message (LSP Content-Length or NDJSON).

    Returns `(parsed_dict_or_none, raw_payload_bytes, detected_framing)`.
    On EOF returns `(None, None, framing)`.
    """
    while True:
        line = stream.readline()
        if not line:
            return None, None, framing

        stripped = line.strip()
        if not stripped:
            continue

        use_lsp = framing == "lsp" or (
            framing == "auto" and stripped.lower().startswith(b"content-length:")
        )
        if use_lsp:
            headers: Dict[str, str] = {}
            cur = line
            while True:
                s = cur.strip()
                if not s:
                    break
                if b":" in cur:
                    k, v = cur.split(b":", 1)
                    headers[k.decode("ascii", errors="ignore").strip().lower()] = (
                        v.decode("ascii", errors="ignore").strip()
                    )
                cur = stream.readline()
                if not cur:
                    return None, None, "lsp"
            cl_raw = headers.get("content-length")
            if cl_raw is None:
                continue
            try:
                length = int(cl_raw)
            except ValueError:
                continue
            if length < 0:
                continue
            body = _read_exact(stream, length)
            if body is None:
                return None, None, "lsp"
            try:
                obj = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None, body, "lsp"
            return (obj if isinstance(obj, dict) else None), body, "lsp"

        # NDJSON line
        raw = line.rstrip(b"\r\n")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, raw, "ndjson"
        return (obj if isinstance(obj, dict) else None), raw, "ndjson"


def encode_jsonrpc_frame(payload: bytes, framing: str) -> bytes:
    if framing == "lsp":
        header = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
        return header + payload
    return payload.rstrip(b"\r\n") + b"\n"


class StructuralEventLogger:
    """Append-only structural JSONL logger (strict key allowlist, zero payloads)."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = Path(path) if path is not None else None
        self._lock = threading.Lock()
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, event: str, **fields: Any) -> None:
        if self._path is None:
            return
        record: Dict[str, Any] = {
            "ts": round(time.time(), 3),
            "event": _safe_str(event, 48),
        }
        for k, v in fields.items():
            if k not in _ALLOWED_EVENT_KEYS:
                continue
            if isinstance(v, (bool, int, float)) or v is None:
                record[k] = v
            else:
                record[k] = _safe_str(v)
        line = json.dumps(record, ensure_ascii=True, sort_keys=True) + "\n"
        with self._lock:
            try:
                fd = os.open(str(self._path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                try:
                    os.write(fd, line.encode("utf-8"))
                finally:
                    os.close(fd)
            except OSError:
                pass


@dataclasses.dataclass
class ProxyConfig:
    protocol: str
    command: List[str]
    state_root: Path = DEFAULT_STATE_ROOT
    framing: str = "auto"
    default_model: Optional[str] = None
    force_pool: Optional[str] = None
    ttl_sec: Optional[float] = None
    queue_ttl_sec: Optional[float] = None
    wait_timeout_sec: float = 300.0
    poll_interval_sec: float = 0.05
    heartbeat_interval_sec: Optional[float] = None
    sync_interval_sec: float = 5.0
    sync_live: bool = True
    stale_quota_sec: Optional[float] = None
    unknown_cap: Optional[int] = None
    drain_grace_sec: float = 2.0
    event_log_path: Optional[Path] = None
    owner_id: Optional[str] = None

    def validate(self) -> None:
        if self.protocol not in PROTOCOL_POOL:
            raise ValueError(f"unsupported protocol: {self.protocol!r}")
        if not self.command:
            raise ValueError("backend command is required")
        if self.framing not in ("auto", "ndjson", "lsp"):
            raise ValueError(f"unsupported framing: {self.framing!r}")
        if self.force_pool is not None and self.force_pool not in POOLS:
            raise ValueError(f"unsupported force_pool: {self.force_pool!r}")
        if self.stale_quota_sec is not None and float(self.stale_quota_sec) <= 0:
            raise ValueError(f"stale_quota_sec must be > 0: {self.stale_quota_sec!r}")
        if self.unknown_cap is not None and int(self.unknown_cap) not in (0, 1):
            raise ValueError(f"unknown_cap must be 0 or 1: {self.unknown_cap!r}")


@dataclasses.dataclass
class _WaiterEntry:
    req_key: str
    orig_id: Any
    raw_payload: bytes
    method: str
    pool: str
    request_id: str
    scope_id: Optional[str]
    model_class: str
    enqueued_mono: float
    stop_event: threading.Event = dataclasses.field(default_factory=threading.Event)
    cancelled: bool = False
    forwarded: bool = False
    client_replied: bool = False


@dataclasses.dataclass
class _ActiveTurn:
    key: str
    req_key: str
    pool: str
    request_id: str
    lease_id: str
    generation: int
    scope_id: Optional[str]
    method: str
    account_alias: str = ""
    turn_id: Optional[str] = None
    released: bool = False
    backoff_recorded: bool = False
    retry_warning_logged: bool = False


class StdioPoolProxy:
    """Bidirectional stdio JSON-RPC proxy wrapping a single backend subprocess."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        guard: Optional[DualPoolGuard] = None,
        client_in: Optional[BinaryIO] = None,
        client_out: Optional[BinaryIO] = None,
    ) -> None:
        config.validate()
        self.config = config
        self.pool_name = PROTOCOL_POOL[config.protocol]
        if guard is not None:
            self.guard = guard
        else:
            policies: Optional[Dict[str, PoolPolicy]] = None
            if config.stale_quota_sec is not None or config.unknown_cap is not None:
                base_pol = PoolPolicy()
                overrides: Dict[str, Any] = {}
                if config.stale_quota_sec is not None:
                    overrides["stale_quota_sec"] = float(config.stale_quota_sec)
                if config.unknown_cap is not None:
                    overrides["cold_start_unknown_cap"] = int(config.unknown_cap)
                policies = {self.pool_name: dataclasses.replace(base_pol, **overrides)}
            self.guard = DualPoolGuard(state_root=config.state_root, policies=policies)
        self.pool_guard = self.guard.pool(self.pool_name)
        self.proxy_id = uuid.uuid4().hex[:10]
        self.owner_id = config.owner_id or f"stdio-proxy-{config.protocol}-{os.getpid()}-{self.proxy_id}"
        self.logger = StructuralEventLogger(config.event_log_path)

        self._client_in: BinaryIO = client_in if client_in is not None else sys.stdin.buffer
        self._client_out: BinaryIO = client_out if client_out is not None else sys.stdout.buffer

        self._framing_lock = threading.Lock()
        self._client_framing: str = config.framing if config.framing != "auto" else "ndjson"
        self._backend_framing: str = config.framing if config.framing != "auto" else "ndjson"
        self._client_framing_locked: bool = config.framing != "auto"
        self._backend_framing_locked: bool = config.framing != "auto"

        self._client_write_lock = threading.Lock()
        self._backend_write_lock = threading.Lock()
        self._client_out_open = True
        self._backend_in_open = True

        self._state_lock = threading.Lock()
        self._seq = 0
        self._default_model: Optional[str] = config.default_model
        self._scope_models: Dict[str, str] = {}
        self._pending_ctx_reqs: Dict[str, Tuple[str, Optional[str], Optional[str], Optional[str]]] = {}
        # req_key -> (method, scope_hint, previous_model, attempted_model)
        self._waiters: Dict[str, _WaiterEntry] = {}
        self._active_turns: Dict[str, _ActiveTurn] = {}
        self._turn_id_to_active_key: Dict[str, str] = {}
        self._req_key_to_active_key: Dict[str, str] = {}
        self._early_completed_turns: "OrderedDict[str, Tuple[float, Optional[Tuple[str, int, Optional[float]]]]]" = OrderedDict()

        self._exit_event = threading.Event()
        self._backend_done = threading.Event()
        self._client_eof = threading.Event()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._threads: List[threading.Thread] = []

    def _next_request_id(self, req_key: str) -> str:
        digest = hashlib.sha1(req_key.encode("utf-8", errors="replace")).hexdigest()[:8]
        with self._state_lock:
            self._seq += 1
            seq = self._seq
        return f"{self.config.protocol}:{self.proxy_id}:{seq}:{digest}"

    def _effective_heartbeat_interval(self) -> float:
        if self.config.heartbeat_interval_sec is not None:
            return max(0.2, float(self.config.heartbeat_interval_sec))
        ttl = self.config.ttl_sec or self.pool_guard.policy.default_lease_ttl_sec
        return max(0.5, min(float(ttl) / 3.0, 15.0))

    def _write_backend(self, payload: bytes) -> bool:
        proc = self._proc
        if proc is None or proc.stdin is None:
            return False
        with self._framing_lock:
            framing = self._backend_framing
        frame = encode_jsonrpc_frame(payload, framing)
        with self._backend_write_lock:
            if not self._backend_in_open:
                return False
            try:
                proc.stdin.write(frame)
                proc.stdin.flush()
                return True
            except (BrokenPipeError, OSError, ValueError):
                self._backend_in_open = False
                return False

    def _close_backend_stdin(self) -> None:
        proc = self._proc
        with self._backend_write_lock:
            if not self._backend_in_open:
                return
            self._backend_in_open = False
            if proc is not None and proc.stdin is not None:
                try:
                    proc.stdin.flush()
                except (BrokenPipeError, OSError, ValueError):
                    pass
                try:
                    proc.stdin.close()
                except (OSError, ValueError):
                    pass

    def _write_client(self, payload: bytes) -> bool:
        with self._framing_lock:
            framing = self._client_framing
        frame = encode_jsonrpc_frame(payload, framing)
        with self._client_write_lock:
            if not self._client_out_open:
                return False
            try:
                self._client_out.write(frame)
                self._client_out.flush()
                return True
            except (BrokenPipeError, OSError, ValueError):
                self._client_out_open = False
                return False

    def _send_client_json(self, obj: Dict[str, Any]) -> bool:
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return self._write_client(data)

    def _send_client_error(self, orig_id: Any, code: int, message: str, reason: str = "") -> None:
        err: Dict[str, Any] = {"code": code, "message": message}
        if reason:
            err["data"] = {"reason": _safe_str(reason, 64)}
        self._send_client_json({"jsonrpc": "2.0", "id": orig_id, "error": err})

    def _resolve_model_for_scope(self, scope_id: Optional[str], params: Any) -> Optional[str]:
        explicit = extract_model_from_mapping(params)
        if explicit:
            return explicit
        with self._state_lock:
            if scope_id and scope_id in self._scope_models:
                return self._scope_models[scope_id]
            return self._default_model

    def _remember_scope_model(self, scope_id: Optional[str], model: Optional[str]) -> None:
        if not model:
            return
        with self._state_lock:
            if scope_id:
                self._scope_models[scope_id] = model
            else:
                self._default_model = model

    def _record_context_request(self, method: str, rk: Optional[str], params: Any) -> None:
        if rk is None or not isinstance(params, dict):
            return
        scope_id = extract_scope_id(self.config.protocol, params)
        model = extract_model_from_mapping(params)
        is_setter = method in ("session/set_model", "session/set_config_option", "model/set")
        if method == "initialize":
            if model:
                self._remember_scope_model(None, model)
            with self._state_lock:
                self._pending_ctx_reqs[rk] = (method, None, None, model)
            return
        if is_setter:
            with self._state_lock:
                prev = self._scope_models.get(scope_id) if scope_id else self._default_model
                if model:
                    if scope_id:
                        self._scope_models[scope_id] = model
                    else:
                        self._default_model = model
                self._pending_ctx_reqs[rk] = (method, scope_id, prev, model)
            return
        if method in ("thread/start", "thread/resume", "thread/fork", "session/new", "session/load"):
            if scope_id and model:
                self._remember_scope_model(scope_id, model)
            with self._state_lock:
                self._pending_ctx_reqs[rk] = (method, scope_id, None, model)

    def _handle_context_response(self, rk: str, msg: Dict[str, Any]) -> None:
        with self._state_lock:
            info = self._pending_ctx_reqs.pop(rk, None)
        if info is None:
            return
        method, scope_hint, prev_model, attempted_model = info
        if "error" in msg:
            if method in ("session/set_model", "session/set_config_option", "model/set") and attempted_model:
                with self._state_lock:
                    if scope_hint:
                        if prev_model is None:
                            self._scope_models.pop(scope_hint, None)
                        else:
                            self._scope_models[scope_hint] = prev_model
                    else:
                        self._default_model = prev_model
            return
        result = msg.get("result")
        if not isinstance(result, dict):
            return
        scope_id = extract_scope_id(self.config.protocol, result) or scope_hint
        res_model = extract_model_from_mapping(result) or attempted_model
        if method == "initialize":
            if res_model:
                self._remember_scope_model(None, res_model)
        elif scope_id and res_model:
            self._remember_scope_model(scope_id, res_model)
        elif res_model:
            self._remember_scope_model(None, res_model)

    def _handle_context_notification(self, method: str, params: Any) -> None:
        if not isinstance(params, dict):
            return
        if method in (
            "thread/started",
            "model/changed",
            "model/updated",
            "session/model_changed",
            "session/update",
        ):
            scope_id = extract_scope_id(self.config.protocol, params)
            model = extract_model_from_mapping(params)
            if model:
                self._remember_scope_model(scope_id, model)

    def _record_429_for_turn(
        self,
        turn: _ActiveTurn,
        structured_429: Tuple[str, int, Optional[float]],
    ) -> Optional[Dict[str, Any]]:
        with self._state_lock:
            if turn.backoff_recorded:
                return None
            turn.backoff_recorded = True
        error_kind, http_status, retry_after_sec = structured_429
        res = self.guard.pool(turn.pool).record_429(
            request_generation=turn.generation,
            account_alias=turn.account_alias,
            error_kind=error_kind,
            message_hint="",
            http_status=http_status,
            retry_after_sec=retry_after_sec,
        )
        accepted = bool(res.get("accepted"))
        cls_info = res.get("classification") if isinstance(res.get("classification"), dict) else {}
        self.logger.emit(
            "backoff_recorded" if accepted else "stale_429_ignored",
            protocol=self.config.protocol,
            pool=turn.pool,
            method=turn.method,
            lease_id=turn.lease_id,
            request_id=turn.request_id,
            generation=turn.generation,
            accepted=accepted,
            error_class=str(cls_info.get("error_class") or error_kind),
            backoff_sec=float(cls_info.get("backoff_sec") or 0.0),
            reason=str(res.get("reason") or ""),
        )
        return res

    def _release_active_by_key(
        self,
        active_key: str,
        outcome: str,
        structured_429: Optional[Tuple[str, int, Optional[float]]] = None,
    ) -> bool:
        with self._state_lock:
            turn = self._active_turns.get(active_key)
            if turn is None or turn.released:
                return False
            turn.released = True
            self._active_turns.pop(active_key, None)
            if turn.turn_id:
                self._turn_id_to_active_key.pop(turn.turn_id, None)
            self._req_key_to_active_key.pop(turn.req_key, None)
        # Apply backoff BEFORE releasing lease so queued waiters cannot race ahead.
        if structured_429 is not None:
            self._record_429_for_turn(turn, structured_429)
        res = self.guard.pool(turn.pool).release(
            lease_id=turn.lease_id,
            owner_id=self.owner_id,
            outcome=outcome,
        )
        self.logger.emit(
            "lease_released",
            protocol=self.config.protocol,
            pool=turn.pool,
            method=turn.method,
            lease_id=turn.lease_id,
            request_id=turn.request_id,
            outcome=outcome,
            released=bool(res.get("ok")),
            reason=str(res.get("reason") or ""),
        )
        self._maybe_close_backend_stdin_on_eof()
        return bool(res.get("ok"))

    def _maybe_close_backend_stdin_on_eof(self) -> None:
        if not self._client_eof.is_set():
            return
        with self._state_lock:
            busy = bool(self._waiters or self._active_turns)
        if not busy:
            self._close_backend_stdin()

    def _mark_early_completed(
        self,
        turn_id: str,
        structured_429: Optional[Tuple[str, int, Optional[float]]] = None,
    ) -> None:
        with self._state_lock:
            self._early_completed_turns[turn_id] = (time.monotonic(), structured_429)
            self._early_completed_turns.move_to_end(turn_id)
            while len(self._early_completed_turns) > 512:
                self._early_completed_turns.popitem(last=False)

    def _pop_early_completed(
        self, turn_id: str
    ) -> Tuple[bool, Optional[Tuple[str, int, Optional[float]]]]:
        with self._state_lock:
            val = self._early_completed_turns.pop(turn_id, None)
        if val is None:
            return (False, None)
        return (True, val[1])

    def _extract_codex_terminal_429(
        self, method: str, params: Any
    ) -> Optional[Tuple[str, int, Optional[float]]]:
        if not isinstance(params, dict):
            return None
        turn_obj = params.get("turn")
        is_failed = method == "turn/failed" or (
            isinstance(turn_obj, dict) and turn_obj.get("status") == "failed"
        )
        if not is_failed:
            return None
        err_obj = turn_obj.get("error") if isinstance(turn_obj, dict) else None
        if not isinstance(err_obj, dict):
            err_obj = params.get("error")
        return extract_structured_rate_limit(err_obj)

    def _handle_codex_error_notification(self, params: Any) -> None:
        if not isinstance(params, dict):
            return
        turn_id = extract_turn_id(params)
        if not turn_id:
            return
        will_retry = params.get("willRetry")
        with self._state_lock:
            active_key = self._turn_id_to_active_key.get(turn_id)
            turn = self._active_turns.get(active_key) if active_key is not None else None
            if turn is None or turn.released:
                return
            if will_retry is True:
                if turn.retry_warning_logged:
                    return
                turn.retry_warning_logged = True
                log_retry = True
            else:
                log_retry = False
        if log_retry:
            self.logger.emit(
                "retry_warning",
                protocol=self.config.protocol,
                pool=turn.pool,
                method="error",
                lease_id=turn.lease_id,
                request_id=turn.request_id,
                generation=turn.generation,
                reason="will_retry",
            )
            return
        if will_retry is False:
            structured = extract_structured_rate_limit(params.get("error"))
            if structured is not None:
                # Apply backoff while keeping the lease held until terminal turn notification.
                self._record_429_for_turn(turn, structured)

    def _release_codex_turn_notification(self, method: str, params: Any) -> None:
        turn_id = extract_turn_id(params)
        if not turn_id:
            return
        structured_429 = self._extract_codex_terminal_429(method, params)
        active_key: Optional[str] = None
        with self._state_lock:
            active_key = self._turn_id_to_active_key.get(turn_id)
        if active_key is not None:
            self._release_active_by_key(
                active_key,
                outcome=method.replace("/", "_"),
                structured_429=structured_429,
            )
        else:
            # Handle race where notification arrives before turn/start response.
            self._mark_early_completed(turn_id, structured_429=structured_429)

    def _cancel_waiters(
        self,
        *,
        req_key: Optional[str] = None,
        scope_id: Optional[str] = None,
        reason: str = "cancelled",
        acp_cancel_result: bool = False,
        all_waiters: bool = False,
    ) -> int:
        matched: List[_WaiterEntry] = []
        with self._state_lock:
            for rk, entry in list(self._waiters.items()):
                if entry.cancelled or entry.forwarded:
                    continue
                hit = all_waiters or (req_key is not None and rk == req_key) or (
                    scope_id is not None and entry.scope_id == scope_id
                )
                if hit:
                    entry.cancelled = True
                    entry.stop_event.set()
                    entry.client_replied = True
                    self._waiters.pop(rk, None)
                    matched.append(entry)

        for entry in matched:
            self.pool_guard.cancel_or_release_wait(
                request_id=entry.request_id,
                owner_id=self.owner_id,
                outcome=reason,
            )
            if acp_cancel_result:
                self._send_client_json(
                    {
                        "jsonrpc": "2.0",
                        "id": entry.orig_id,
                        "result": {"stopReason": "cancelled"},
                    }
                )
            else:
                self._send_client_error(entry.orig_id, -32800, "request cancelled while queued", reason=reason)
            self.logger.emit(
                "wait_cancelled",
                protocol=self.config.protocol,
                pool=entry.pool,
                method=entry.method,
                request_id=entry.request_id,
                reason=reason,
                waited_ms=round((time.monotonic() - entry.enqueued_mono) * 1000.0, 2),
            )
        return len(matched)

    def _wait_and_forward(self, entry: _WaiterEntry) -> None:
        sync_fn: Optional[Callable[[], Any]] = None
        if self.config.sync_live:
            sync_fn = lambda: self.guard.sync_pool_live_readonly(entry.pool)

        res = self.guard.pool(entry.pool).acquire_wait(
            request_id=entry.request_id,
            owner_id=self.owner_id,
            ttl_sec=self.config.ttl_sec,
            queue_ttl_sec=self.config.queue_ttl_sec,
            wait_timeout_sec=self.config.wait_timeout_sec,
            poll_interval_sec=self.config.poll_interval_sec,
            sync_fn=sync_fn,
            sync_interval_sec=self.config.sync_interval_sec,
            stop_event=entry.stop_event,
            metadata={"protocol": self.config.protocol, "method": entry.method},
        )

        if not res.get("granted"):
            with self._state_lock:
                self._waiters.pop(entry.req_key, None)
                already_replied = entry.client_replied
                entry.client_replied = True
            if not already_replied:
                status = str(res.get("status") or "wait_failed")
                code = -32001 if status == "wait_timeout" else -32800
                self._send_client_error(entry.orig_id, code, f"pool guard {status}", reason=status)
            self.logger.emit(
                "acquire_denied",
                protocol=self.config.protocol,
                pool=entry.pool,
                method=entry.method,
                request_id=entry.request_id,
                status=str(res.get("status") or ""),
                waited_ms=round((time.monotonic() - entry.enqueued_mono) * 1000.0, 2),
            )
            return

        lease = res.get("lease") or {}
        lease_id = str(lease.get("lease_id") or "")
        generation = int(lease.get("generation") or 0)
        account_alias = str(lease.get("account_alias") or (res.get("cap") or {}).get("account_alias") or "")
        active_key = f"req:{entry.req_key}"

        with self._state_lock:
            if entry.cancelled or self._exit_event.is_set():
                self._waiters.pop(entry.req_key, None)
                should_abort = True
            else:
                should_abort = False
                entry.forwarded = True
                self._waiters.pop(entry.req_key, None)
                self._active_turns[active_key] = _ActiveTurn(
                    key=active_key,
                    req_key=entry.req_key,
                    pool=entry.pool,
                    request_id=entry.request_id,
                    lease_id=lease_id,
                    generation=generation,
                    scope_id=entry.scope_id,
                    method=entry.method,
                    account_alias=account_alias,
                )
                self._req_key_to_active_key[entry.req_key] = active_key

        if should_abort:
            self.guard.pool(entry.pool).release(
                lease_id=lease_id,
                owner_id=self.owner_id,
                outcome="cancelled_before_forward",
            )
            with self._state_lock:
                already_replied = entry.client_replied
                entry.client_replied = True
            if not already_replied:
                self._send_client_error(entry.orig_id, -32800, "cancelled before forwarding", reason="cancelled")
            return

        self.logger.emit(
            "lease_granted",
            protocol=self.config.protocol,
            pool=entry.pool,
            method=entry.method,
            lease_id=lease_id,
            request_id=entry.request_id,
            generation=generation,
            decision="guarded_forward",
            waited_ms=round((time.monotonic() - entry.enqueued_mono) * 1000.0, 2),
            model_class=entry.model_class,
        )

        if not self._write_backend(entry.raw_payload):
            self._release_active_by_key(active_key, outcome="backend_write_failed")
            self._send_client_error(entry.orig_id, -32000, "backend stdin closed", reason="backend_closed")

    def _is_guarded_turn_method(self, method: str) -> bool:
        if self.config.protocol == "codex":
            return method == "turn/start"
        if self.config.protocol == "acp":
            return method == "session/prompt"
        return False

    def _handle_client_message(self, msg: Optional[Dict[str, Any]], raw_payload: bytes) -> None:
        if msg is None:
            self._write_backend(raw_payload)
            return

        method = msg.get("method")
        if not isinstance(method, str):
            self._write_backend(raw_payload)
            return

        params = msg.get("params")
        rk = _req_key(msg.get("id"))

        # Track context changes even when not guarding.
        self._record_context_request(method, rk, params)

        # Cancellation handling.
        if method == "$/cancelRequest" and isinstance(params, dict):
            cancel_rk = _req_key(params.get("id"))
            cancelled = self._cancel_waiters(req_key=cancel_rk, reason="client_cancel_request") if cancel_rk else 0
            if cancelled > 0:
                return
            self._write_backend(raw_payload)
            return

        if self.config.protocol == "acp" and method == "session/cancel" and isinstance(params, dict):
            scope_id = extract_scope_id("acp", params)
            if scope_id:
                cancelled = self._cancel_waiters(
                    scope_id=scope_id,
                    reason="client_session_cancel",
                    acp_cancel_result=True,
                )
                with self._state_lock:
                    has_active = any(t.scope_id == scope_id for t in self._active_turns.values())
                if cancelled > 0 and not has_active:
                    return
            self._write_backend(raw_payload)
            return

        if not self._is_guarded_turn_method(method) or rk is None:
            self._write_backend(raw_payload)
            return

        scope_id = extract_scope_id(self.config.protocol, params)
        model = self._resolve_model_for_scope(scope_id, params)
        pool, model_class = classify_model_detail(
            model,
            self.config.protocol,
            force_pool=self.config.force_pool,
        )
        if pool is None:
            self.logger.emit(
                "passthrough",
                protocol=self.config.protocol,
                method=method,
                decision="passthrough",
                guarded=False,
                model_class=model_class,
            )
            self._write_backend(raw_payload)
            return

        entry = _WaiterEntry(
            req_key=rk,
            orig_id=msg.get("id"),
            raw_payload=raw_payload,
            method=method,
            pool=pool,
            request_id=self._next_request_id(rk),
            scope_id=scope_id,
            model_class=model_class,
            enqueued_mono=time.monotonic(),
        )
        with self._state_lock:
            self._waiters[rk] = entry

        t = threading.Thread(target=self._wait_and_forward, args=(entry,), daemon=True)
        t.start()
        with self._state_lock:
            self._threads = [th for th in self._threads if th.is_alive()]
            self._threads.append(t)

    def _handle_backend_message(self, msg: Optional[Dict[str, Any]], raw_payload: bytes) -> None:
        if msg is None:
            self._write_client(raw_payload)
            return

        method = msg.get("method")
        if isinstance(method, str):
            params = msg.get("params")
            self._handle_context_notification(method, params)
            if self.config.protocol == "codex" and method == "error":
                self._handle_codex_error_notification(params)
            elif self.config.protocol == "codex" and method in CODEX_TERMINAL_TURN_METHODS:
                # Record backoff (if structured 429) and release BEFORE forwarding so client sees final state.
                self._release_codex_turn_notification(method, params)
            self._write_client(raw_payload)
            return

        # JSON-RPC response (result or error)
        rk = _req_key(msg.get("id"))
        if rk is not None:
            self._handle_context_response(rk, msg)
            with self._state_lock:
                active_key = self._req_key_to_active_key.get(rk)
            if active_key is not None:
                if self.config.protocol == "acp":
                    if "error" in msg:
                        structured = extract_structured_rate_limit(msg.get("error"))
                        self._release_active_by_key(
                            active_key,
                            outcome="response_error",
                            structured_429=structured,
                        )
                    else:
                        self._release_active_by_key(active_key, outcome="response_ok")
                elif self.config.protocol == "codex":
                    if "error" in msg:
                        structured = extract_structured_rate_limit(msg.get("error"))
                        self._release_active_by_key(
                            active_key,
                            outcome="turn_start_error",
                            structured_429=structured,
                        )
                    else:
                        turn_id = extract_turn_id(msg.get("result"))
                        if turn_id:
                            early_hit, early_429 = self._pop_early_completed(turn_id)
                            if early_hit:
                                self._release_active_by_key(
                                    active_key,
                                    outcome="early_turn_completed",
                                    structured_429=early_429,
                                )
                            else:
                                with self._state_lock:
                                    turn = self._active_turns.get(active_key)
                                    if turn is not None and not turn.released:
                                        turn.turn_id = turn_id
                                        self._turn_id_to_active_key[turn_id] = active_key
        self._write_client(raw_payload)

    def _client_loop(self) -> None:
        try:
            while not self._exit_event.is_set():
                msg, raw, detected = read_jsonrpc_frame(self._client_in, framing=self.config.framing)
                if raw is None:
                    break
                with self._framing_lock:
                    if not self._client_framing_locked and detected in ("ndjson", "lsp"):
                        self._client_framing = detected
                        self._client_framing_locked = True
                        if not self._backend_framing_locked:
                            self._backend_framing = detected
                            self._backend_framing_locked = True
                self._handle_client_message(msg, raw)
        finally:
            self._client_eof.set()
            self._maybe_close_backend_stdin_on_eof()

    def _backend_loop(self) -> None:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        try:
            while True:
                msg, raw, detected = read_jsonrpc_frame(proc.stdout, framing=self.config.framing)
                if raw is None:
                    break
                with self._framing_lock:
                    if not self._backend_framing_locked and detected in ("ndjson", "lsp"):
                        self._backend_framing = detected
                        self._backend_framing_locked = True
                self._handle_backend_message(msg, raw)
        finally:
            self._backend_done.set()
            self._exit_event.set()

    def _heartbeat_loop(self) -> None:
        interval = self._effective_heartbeat_interval()
        while not self._exit_event.wait(interval):
            with self._state_lock:
                turns = list(self._active_turns.values())
            for turn in turns:
                if turn.released:
                    continue
                res = self.guard.pool(turn.pool).heartbeat(
                    lease_id=turn.lease_id,
                    owner_id=self.owner_id,
                    ttl_sec=self.config.ttl_sec,
                )
                if not res.get("ok") or res.get("stale_generation"):
                    self.logger.emit(
                        "heartbeat",
                        protocol=self.config.protocol,
                        pool=turn.pool,
                        lease_id=turn.lease_id,
                        request_id=turn.request_id,
                        status="ok" if res.get("ok") else "failed",
                        reason=str(res.get("reason") or ""),
                        stale_generation=bool(res.get("stale_generation")),
                    )

    def _release_all_active(self, outcome: str) -> int:
        with self._state_lock:
            keys = list(self._active_turns.keys())
        count = 0
        for k in keys:
            if self._release_active_by_key(k, outcome=outcome):
                count += 1
        return count

    def _request_stop(self, signum: int) -> None:
        self._exit_event.set()
        proc = self._proc
        if proc is not None and proc.poll() is None:
            try:
                proc.send_signal(signum)
            except OSError:
                pass

    def run(self, install_signal_handlers: bool = False) -> int:
        prev_sigterm = None
        prev_sigint = None
        if install_signal_handlers and threading.current_thread() is threading.main_thread():
            prev_sigterm = signal.getsignal(signal.SIGTERM)
            prev_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGTERM, lambda s, _f: self._request_stop(s))
            signal.signal(signal.SIGINT, lambda s, _f: self._request_stop(s))

        self.logger.emit(
            "proxy_started",
            protocol=self.config.protocol,
            pool=self.pool_name,
            framing=self.config.framing,
        )

        exit_code = 0
        try:
            self._proc = subprocess.Popen(
                self.config.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,  # Inherit stderr directly; proxy never reads or logs it.
                bufsize=0,
            )

            t_backend = threading.Thread(target=self._backend_loop, name="proxy-backend-reader", daemon=True)
            t_client = threading.Thread(target=self._client_loop, name="proxy-client-reader", daemon=True)
            t_hb = threading.Thread(target=self._heartbeat_loop, name="proxy-heartbeat", daemon=True)
            t_backend.start()
            t_client.start()
            t_hb.start()

            while not self._backend_done.is_set():
                if self._exit_event.is_set():
                    break
                if self._client_eof.is_set():
                    # Wait briefly for backend drain after client EOF.
                    self._backend_done.wait(timeout=max(0.1, self.config.drain_grace_sec))
                    break
                self._backend_done.wait(timeout=0.05)

            # Cancel queued waiters before waiting for process exit.
            self._exit_event.set()
            self._cancel_waiters(reason="proxy_exit", all_waiters=True)

            proc = self._proc
            if proc is not None:
                if proc.poll() is None:
                    self._close_backend_stdin()
                    try:
                        proc.wait(timeout=max(0.1, self.config.drain_grace_sec))
                    except subprocess.TimeoutExpired:
                        try:
                            proc.terminate()
                            proc.wait(timeout=1.5)
                        except (OSError, subprocess.TimeoutExpired):
                            try:
                                proc.kill()
                                proc.wait(timeout=1.0)
                            except (OSError, subprocess.TimeoutExpired):
                                pass
                exit_code = int(proc.returncode if proc.returncode is not None else 1)

            # Wait briefly for backend reader thread to finish releasing any final frames.
            t_backend.join(timeout=0.5)
            # Join waiter threads briefly so raced acquisitions release cleanly.
            for t in list(self._threads):
                t.join(timeout=0.2)
            self._release_all_active(outcome="backend_exit")
        finally:
            self._exit_event.set()
            self._cancel_waiters(reason="proxy_cleanup", all_waiters=True)
            self._release_all_active(outcome="proxy_cleanup")
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
            self.logger.emit(
                "proxy_stopped",
                protocol=self.config.protocol,
                pool=self.pool_name,
                exit_code=exit_code,
            )
        return exit_code
