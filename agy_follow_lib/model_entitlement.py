# -*- coding: utf-8 -*-
"""Hydrogen + Neon dual-model entitlement hard gate using read-only per-account model config API."""

import hashlib
import json
import os
import re
import socket
import time
import urllib.error
import urllib.request

from .config import (
    account_alias,
    emit_failure_alert,
    get_effective_policy,
    get_paths,
    is_account_allowed,
    load_user_config,
    log,
    redact_text,
)
from .switcher import extract_id_token_email

ENTITLEMENT_POLICY_ID = "hydrogen+neon"
POLICY_DISABLE_REASON_MISSING_NEON = "missing_neon_only_hydrogen"
NATIVE_MODEL_SOURCE = "native_fetch_available_models"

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

_HYDROGEN_ID_RE = re.compile(
    r"^gemini-4-hydrogen(?:-(?:high|medium|low|xhigh|tiered-high|tiered-xhigh))?$",
    re.I,
)
_HYDROGEN_SONAR_RE = re.compile(r"^gemini-4-hydrogen-sonar$", re.I)
_HYDROGEN_DISPLAY_RE = re.compile(r"^gemini\s+4\s+hydrogen(?:\s*\(.*\))?$", re.I)
_HYDROGEN_PLACEHOLDERS = frozenset({
    "MODEL_PLACEHOLDER_M525",
    "MODEL_PLACEHOLDER_M526",
    "MODEL_PLACEHOLDER_M527",
    "MODEL_PLACEHOLDER_M528",
    "MODEL_PLACEHOLDER_M530",
    "MODEL_PLACEHOLDER_M531",
})

_NEON_ID_RE = re.compile(
    r"^gemini-4-neon(?:-(?:high|medium|low|xhigh))?$",
    re.I,
)
_NEON_ORCHESTRATOR_RE = re.compile(r"^gemini-pro-orchestrator-neon$", re.I)
_NEON_DISPLAY_RE = re.compile(r"^gemini\s+4\s+neon(?:\s*\(.*\))?$", re.I)
_NEON_PLACEHOLDERS = frozenset({
    "MODEL_PLACEHOLDER_M532",
    "MODEL_PLACEHOLDER_M533",
    "MODEL_PLACEHOLDER_M534",
    "MODEL_PLACEHOLDER_M535",
})

_TRANSIENT_HTTP_CODES = frozenset({429, 500, 502, 503, 504})


def is_dual_model_gate_enabled(user_cfg=None):
    env_val = os.environ.get("AGY_DUAL_MODEL_GATE")
    if env_val is not None and env_val.strip() != "":
        return env_val.strip().lower() not in ("0", "false", "off", "no")
    cfg = user_cfg if isinstance(user_cfg, dict) else load_user_config()
    raw = cfg.get("dual_model_gate")
    if isinstance(raw, dict) and "enabled" in raw:
        return bool(raw["enabled"])
    return bool(DEFAULT_DUAL_MODEL_GATE["enabled"])


def get_entitlement_policy(user_cfg=None):
    cfg = user_cfg if isinstance(user_cfg, dict) else load_user_config()
    pol = dict(DEFAULT_DUAL_MODEL_GATE)
    raw = cfg.get("dual_model_gate")
    if isinstance(raw, dict):
        for k, default_val in DEFAULT_DUAL_MODEL_GATE.items():
            if k not in raw or raw[k] is None:
                continue
            if isinstance(default_val, bool):
                pol[k] = bool(raw[k])
            elif isinstance(default_val, int):
                try:
                    pol[k] = int(raw[k])
                except (TypeError, ValueError):
                    pass
            elif isinstance(default_val, float):
                try:
                    pol[k] = float(raw[k])
                except (TypeError, ValueError):
                    pass
            elif isinstance(default_val, list):
                if isinstance(raw[k], (list, tuple)):
                    pol[k] = [str(x).strip().lower() for x in raw[k] if str(x).strip()]
            elif isinstance(default_val, str) and str(raw[k]).strip():
                pol[k] = str(raw[k]).strip()
    pol["enabled"] = is_dual_model_gate_enabled(cfg)
    if os.environ.get("AGY_MODEL_CONFIG_ENDPOINT"):
        pol["endpoint"] = os.environ["AGY_MODEL_CONFIG_ENDPOINT"].strip()
    if os.environ.get("AGY_MODEL_CONFIG_UA"):
        pol["user_agent"] = os.environ["AGY_MODEL_CONFIG_UA"].strip()
    return pol


def token_fingerprint(acct):
    """Non-secret fingerprint of stable identity/re-import material (refresh_token + id_token + project_id)."""
    if not isinstance(acct, dict):
        return ""
    tok = acct.get("token") or {}
    parts = [
        str(acct.get("id") or ""),
        str(tok.get("refresh_token") or ""),
        str(tok.get("id_token") or ""),
        str(tok.get("project_id") or ""),
    ]
    if not any(parts):
        return ""
    return hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:16]


def account_file_signature(acct):
    if not isinstance(acct, dict) or not acct.get("id"):
        return None
    path = os.path.join(get_paths()["ACCOUNTS_DIR"], "%s.json" % acct["id"])
    try:
        st = os.stat(path)
        return [round(float(st.st_mtime), 3), int(st.st_size)]
    except OSError:
        return None


def _match_model_flags(model_key, meta):
    key = str(model_key or "").strip()
    display = str(meta.get("displayName") or "").strip() if isinstance(meta, dict) else ""
    placeholder = str(meta.get("model") or "").strip().upper() if isinstance(meta, dict) else ""

    is_h_interactive = bool(
        _HYDROGEN_ID_RE.match(key)
        or _HYDROGEN_DISPLAY_RE.match(display)
        or placeholder in _HYDROGEN_PLACEHOLDERS
    )
    is_h_sonar = bool(_HYDROGEN_SONAR_RE.match(key) or placeholder == "MODEL_PLACEHOLDER_M578")
    is_n_interactive = bool(
        _NEON_ID_RE.match(key)
        or _NEON_DISPLAY_RE.match(display)
        or placeholder in _NEON_PLACEHOLDERS
    )
    is_n_orch = bool(_NEON_ORCHESTRATOR_RE.match(key) or placeholder == "MODEL_PLACEHOLDER_M537")
    return is_h_interactive, is_h_sonar, is_n_interactive, is_n_orch


def classify_available_models(payload, min_reliable_models=15):
    """Classify a native fetchAvailableModels JSON payload into verified/missing/unknown."""
    if not isinstance(payload, dict):
        return {
            "status": "unknown",
            "reason": "invalid_json_response",
            "has_hydrogen": None,
            "has_neon": None,
            "hydrogen_models": [],
            "neon_models": [],
            "total_models": 0,
        }
    models = payload.get("models")
    if not isinstance(models, dict) or not models:
        return {
            "status": "unknown",
            "reason": "empty_or_invalid_models",
            "has_hydrogen": None,
            "has_neon": None,
            "hydrogen_models": [],
            "neon_models": [],
            "total_models": 0,
        }

    valid_items = [(k, v) for k, v in models.items() if isinstance(k, str) and k.strip() and isinstance(v, dict)]
    total_models = len(valid_items)
    if total_models == 0:
        return {
            "status": "unknown",
            "reason": "invalid_model_entries",
            "has_hydrogen": None,
            "has_neon": None,
            "hydrogen_models": [],
            "neon_models": [],
            "total_models": 0,
        }

    has_markers = bool(
        payload.get("defaultAgentModelId")
        or payload.get("agentModelSorts")
        or payload.get("tieredModelIds")
        or payload.get("groupedModels")
    )
    if total_models < int(min_reliable_models) and not has_markers:
        return {
            "status": "unknown",
            "reason": "incomplete_model_list",
            "has_hydrogen": None,
            "has_neon": None,
            "hydrogen_models": [],
            "neon_models": [],
            "total_models": total_models,
        }
    if total_models < 10:
        return {
            "status": "unknown",
            "reason": "incomplete_model_list",
            "has_hydrogen": None,
            "has_neon": None,
            "hydrogen_models": [],
            "neon_models": [],
            "total_models": total_models,
        }

    h_interactive = []
    h_sonar = []
    n_interactive = []
    n_orch = []
    for k, meta in valid_items:
        is_hi, is_hs, is_ni, is_no = _match_model_flags(k, meta)
        if is_hi:
            h_interactive.append(k)
        elif is_hs:
            h_sonar.append(k)
        if is_ni:
            n_interactive.append(k)
        elif is_no:
            n_orch.append(k)

    # Guard against degraded/stale-UA responses that only expose hydrogen-sonar and omit defaultAgentModelId/agentModelSorts.
    if (
        not h_interactive
        and h_sonar
        and not n_interactive
        and (not payload.get("defaultAgentModelId") or not payload.get("agentModelSorts"))
    ):
        return {
            "status": "unknown",
            "reason": "incomplete_model_list_degraded_client",
            "has_hydrogen": None,
            "has_neon": None,
            "hydrogen_models": sorted(h_sonar),
            "neon_models": [],
            "total_models": total_models,
        }

    has_hydrogen = bool(h_interactive)
    has_neon = bool(n_interactive)
    h_list = sorted(h_interactive + h_sonar)
    n_list = sorted(n_interactive + n_orch)

    if has_hydrogen and has_neon:
        status = "verified_dual_ok"
        reason = "dual_model_ok"
    elif has_hydrogen and not has_neon:
        status = "confirmed_missing_neon"
        reason = POLICY_DISABLE_REASON_MISSING_NEON
    else:
        status = "confirmed_missing_required"
        reason = "missing_hydrogen_and_neon" if not has_neon else "missing_hydrogen"

    return {
        "status": status,
        "reason": reason,
        "has_hydrogen": has_hydrogen,
        "has_neon": has_neon,
        "hydrogen_models": h_list,
        "neon_models": n_list,
        "total_models": total_models,
    }


def _verify_account_token_identity(acct, now_ts):
    email = (acct.get("email") or "").strip().lower()
    if not email:
        return False, "missing_account_email", False
    tok = acct.get("token")
    if not isinstance(tok, dict):
        return False, "missing_token_block", False

    tok_email = (tok.get("email") or "").strip().lower()
    if tok_email and tok_email != email:
        return False, "identity_mismatch", False

    id_token = tok.get("id_token") or ""
    if id_token:
        jwt_email = extract_id_token_email(id_token)
        if not jwt_email:
            return False, "invalid_id_token", False
        if jwt_email != email:
            return False, "identity_mismatch", False

    access_token = tok.get("access_token") or ""
    if not access_token:
        return False, "missing_access_token", True

    exp = tok.get("expiry_timestamp")
    if exp is not None:
        try:
            if float(exp) <= float(now_ts) + 15.0:
                return False, "token_expired", True
        except (TypeError, ValueError):
            pass

    return True, "ok", True


def fetch_account_models_readonly(acct, policy=None, opener=None, sleep_fn=None, now=None):
    """Query native per-account read-only model config endpoint without switching active accounts."""
    now_ts = float(time.time() if now is None else now)
    pol = policy if isinstance(policy, dict) else get_entitlement_policy()
    ok_id, id_err, id_verified = _verify_account_token_identity(acct, now_ts)
    if not ok_id:
        return {
            "status": "unknown",
            "reason": id_err,
            "identity_verified": id_verified,
            "has_hydrogen": None,
            "has_neon": None,
            "hydrogen_models": [],
            "neon_models": [],
            "total_models": 0,
            "source": NATIVE_MODEL_SOURCE,
            "probed_at": int(now_ts),
        }

    tok = acct.get("token") or {}
    access_token = tok["access_token"]
    project_id = (tok.get("project_id") or "").strip()
    body = json.dumps({"project": project_id} if project_id else {}).encode("utf-8")
    headers = {
        "Authorization": "Bearer " + access_token,
        "Content-Type": "application/json",
        "User-Agent": pol["user_agent"],
    }
    endpoint = pol["endpoint"]
    max_retries = max(0, int(pol.get("max_retries", 2)))
    backoff = max(0.0, float(pol.get("retry_backoff_seconds", 0.5)))
    timeout = max(1.0, float(pol.get("request_timeout_seconds", 10.0)))
    do_open = opener or urllib.request.urlopen
    do_sleep = sleep_fn or time.sleep

    last_err = "unknown_error"
    for attempt in range(max_retries + 1):
        req = urllib.request.Request(endpoint, data=body, method="POST", headers=headers)
        try:
            with do_open(req, timeout=timeout) as resp:
                raw = resp.read()
            text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
            if "<html" in text[:256].lower() or "<!doctype" in text[:256].lower():
                last_err = "non_json_upstream_response"
                break
            parsed = json.loads(text)
            classified = classify_available_models(
                parsed,
                min_reliable_models=int(pol.get("min_reliable_models", 15)),
            )
            classified["identity_verified"] = True
            classified["source"] = NATIVE_MODEL_SOURCE
            classified["probed_at"] = int(now_ts)
            return classified
        except urllib.error.HTTPError as exc:
            code = int(getattr(exc, "code", 0) or 0)
            if code in _TRANSIENT_HTTP_CODES:
                last_err = "http_%d_transient" % code
            elif code == 400:
                last_err = "http_400_param_error"
                break
            elif code == 401:
                last_err = "http_401_unauthorized"
                break
            elif code == 403:
                last_err = "http_403_forbidden"
                break
            elif code == 404:
                last_err = "http_404_not_found"
                break
            else:
                last_err = "http_%d_error" % code
                break
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            msg = str(getattr(exc, "reason", exc) or "").lower()
            last_err = "network_timeout" if "timed out" in msg or isinstance(exc, (TimeoutError, socket.timeout)) else "network_error"
        except (ValueError, TypeError):
            last_err = "invalid_json_response"
            break

        if attempt < max_retries and backoff > 0:
            do_sleep(backoff * (2 ** attempt))

    return {
        "status": "unknown",
        "reason": last_err,
        "identity_verified": True,
        "has_hydrogen": None,
        "has_neon": None,
        "hydrogen_models": [],
        "neon_models": [],
        "total_models": 0,
        "source": NATIVE_MODEL_SOURCE,
        "probed_at": int(now_ts),
    }


def ensure_entitlement_state(state):
    gate = state.get("entitlement_gate")
    if not isinstance(gate, dict):
        gate = {}
        state["entitlement_gate"] = gate
    gate.setdefault("policy", ENTITLEMENT_POLICY_ID)
    accts = gate.get("accounts")
    if not isinstance(accts, dict):
        accts = {}
        gate["accounts"] = accts
    return gate


def record_entitlement_result(state, acct, probe_res, now=None, file_sig=None):
    """Apply probe verdict to persistent entitlement_gate state; returns transition tag or None."""
    now_ts = int(time.time() if now is None else now)
    email = (acct.get("email") or "").strip().lower()
    if not email:
        return None
    gate = ensure_entitlement_state(state)
    accts = gate["accounts"]
    prev = accts.get(email) if isinstance(accts.get(email), dict) else {}
    prev_disabled = bool(prev.get("policy_disabled"))
    prev_reason = prev.get("policy_disabled_reason")
    prev_status = prev.get("status")

    status = probe_res.get("status") or "unknown"
    reason = probe_res.get("reason") or "unknown"
    fp = token_fingerprint(acct)
    aid = acct.get("id") or prev.get("account_id")
    sig = file_sig if file_sig is not None else account_file_signature(acct)
    ext_unusable = bool(acct.get("disabled") or acct.get("banned") or acct.get("validation_blocked") or (acct.get("quota") or {}).get("is_forbidden"))

    entry = {
        "email_alias": account_alias(email),
        "account_id": aid,
        "token_fp": fp,
        "file_sig": sig,
        "last_external_unusable": ext_unusable,
        "source": probe_res.get("source") or NATIVE_MODEL_SOURCE,
        "last_attempt_at": now_ts,
        "identity_verified": bool(probe_res.get("identity_verified")),
    }

    transition = None
    if status == "verified_dual_ok":
        entry.update({
            "status": "verified_dual_ok",
            "policy_disabled": False,
            "policy_disabled_reason": None,
            "disabled_at": None,
            "has_hydrogen": True,
            "has_neon": True,
            "hydrogen_models": list(probe_res.get("hydrogen_models") or []),
            "neon_models": list(probe_res.get("neon_models") or []),
            "total_models": int(probe_res.get("total_models") or 0),
            "verified_at": now_ts,
            "last_error": None,
            "consecutive_unknown": 0,
        })
        if prev_disabled:
            transition = "recovered"
            log("DUAL_MODEL_RECOVERED account=%s prev_reason=%s (cleared policy disable only)" % (email, prev_reason or "?"))
        elif prev_status != "verified_dual_ok":
            transition = "verified"
    elif status == "confirmed_missing_neon":
        disabled_at = prev.get("disabled_at") or now_ts
        entry.update({
            "status": "confirmed_missing_neon",
            "policy_disabled": True,
            "policy_disabled_reason": POLICY_DISABLE_REASON_MISSING_NEON,
            "disabled_at": disabled_at,
            "has_hydrogen": True,
            "has_neon": False,
            "hydrogen_models": list(probe_res.get("hydrogen_models") or []),
            "neon_models": list(probe_res.get("neon_models") or []),
            "total_models": int(probe_res.get("total_models") or 0),
            "verified_at": now_ts,
            "last_error": None,
            "consecutive_unknown": 0,
        })
        if not prev_disabled:
            transition = "newly_disabled"
            log(
                "DUAL_MODEL_POLICY_DISABLED account=%s reason=%s total=%d"
                % (email, POLICY_DISABLE_REASON_MISSING_NEON, entry["total_models"])
            )
    elif status == "confirmed_missing_required":
        entry.update({
            "status": "confirmed_missing_required",
            "policy_disabled": prev_disabled,
            "policy_disabled_reason": prev_reason if prev_disabled else None,
            "disabled_at": prev.get("disabled_at") if prev_disabled else None,
            "has_hydrogen": bool(probe_res.get("has_hydrogen")),
            "has_neon": bool(probe_res.get("has_neon")),
            "hydrogen_models": list(probe_res.get("hydrogen_models") or []),
            "neon_models": list(probe_res.get("neon_models") or []),
            "total_models": int(probe_res.get("total_models") or 0),
            "verified_at": now_ts,
            "last_error": reason,
            "consecutive_unknown": 0,
        })
        if prev_status != "confirmed_missing_required":
            transition = "missing_required"
            log("DUAL_MODEL_MISSING_REQUIRED account=%s reason=%s" % (email, reason))
    else:
        # Unknown/transient/incomplete/cache/param errors NEVER disable an account and NEVER clear an existing disable.
        entry.update({
            "status": "unknown",
            "policy_disabled": prev_disabled,
            "policy_disabled_reason": prev_reason if prev_disabled else None,
            "disabled_at": prev.get("disabled_at") if prev_disabled else None,
            "has_hydrogen": prev.get("has_hydrogen"),
            "has_neon": prev.get("has_neon"),
            "hydrogen_models": list(prev.get("hydrogen_models") or []),
            "neon_models": list(prev.get("neon_models") or []),
            "total_models": int(prev.get("total_models") or 0),
            "verified_at": prev.get("verified_at"),
            "last_error": reason,
            "consecutive_unknown": int(prev.get("consecutive_unknown") or 0) + 1,
        })
        if prev_status != "unknown" or entry["consecutive_unknown"] == 1:
            log("DUAL_MODEL_UNKNOWN account=%s reason=%s policy_disabled=%s" % (email, reason, prev_disabled))
        transition = "unknown"

    accts[email] = entry
    return transition


def get_account_entitlement_entry(state, acct):
    if not isinstance(state, dict) or not isinstance(acct, dict):
        return None
    email = (acct.get("email") or "").strip().lower()
    if not email:
        return None
    gate = state.get("entitlement_gate")
    if not isinstance(gate, dict):
        return None
    accts = gate.get("accounts")
    if not isinstance(accts, dict):
        return None
    entry = accts.get(email)
    return entry if isinstance(entry, dict) else None


def is_account_entitlement_eligible(state, acct, now=None):
    """True iff dual-model gate allows newly selecting this account as a candidate."""
    if not is_dual_model_gate_enabled():
        return True, "gate_disabled", None
    entry = get_account_entitlement_entry(state, acct)
    if entry is None:
        return False, "unverified_unknown", None
    if entry.get("policy_disabled"):
        return False, entry.get("policy_disabled_reason") or POLICY_DISABLE_REASON_MISSING_NEON, entry
    status = entry.get("status")
    if status != "verified_dual_ok":
        return False, entry.get("last_error") or status or "unverified_unknown", entry
    if entry.get("token_fp") and token_fingerprint(acct) != entry.get("token_fp"):
        return False, "reimported_needs_reverify", entry
    if entry.get("account_id") and acct.get("id") and entry.get("account_id") != acct.get("id"):
        return False, "reimported_needs_reverify", entry
    return True, "verified_dual_ok", entry


def is_active_account_confirmed_invalid(state, acct):
    """True ONLY when the active account is confirmed missing required models (never on unknown)."""
    if not is_dual_model_gate_enabled() or not isinstance(acct, dict):
        return False, "ok"
    entry = get_account_entitlement_entry(state, acct)
    if entry is None:
        return False, "unknown"
    if entry.get("policy_disabled"):
        return True, entry.get("policy_disabled_reason") or POLICY_DISABLE_REASON_MISSING_NEON
    status = entry.get("status")
    if status in ("confirmed_missing_neon", "confirmed_missing_required"):
        return True, entry.get("last_error") or status
    return False, "ok"


def should_probe_account(state, acct, now=None, force=False, policy=None, include_external_disabled=False):
    if not is_dual_model_gate_enabled() or not isinstance(acct, dict):
        return False, "disabled"
    email = (acct.get("email") or "").strip().lower()
    if not email or not is_account_allowed(email):
        return False, "not_allowed"
    ext_unusable = bool(
        acct.get("disabled")
        or acct.get("banned")
        or acct.get("validation_blocked")
        or (acct.get("quota") or {}).get("is_forbidden")
    )
    entry = get_account_entitlement_entry(state, acct)
    if ext_unusable and not include_external_disabled:
        return False, "external_unusable"
    if force:
        return True, "forced"
    if entry is None:
        return True, "new_account"

    now_ts = float(time.time() if now is None else now)
    pol = policy if isinstance(policy, dict) else get_entitlement_policy()

    if entry.get("account_id") and acct.get("id") and entry.get("account_id") != acct.get("id"):
        return True, "account_id_changed"
    cur_fp = token_fingerprint(acct)
    if cur_fp and entry.get("token_fp") != cur_fp:
        return True, "token_reimported"
    if entry.get("last_external_unusable") and not ext_unusable:
        return True, "recovered_from_external_disable"

    status = entry.get("status")
    last_attempt = float(entry.get("last_attempt_at") or 0)
    if status == "verified_dual_ok":
        ttl = max(60, int(pol.get("verify_ttl_seconds", 6 * 3600)))
        if (now_ts - last_attempt) >= ttl:
            return True, "ttl_expired"
        return False, "fresh_verified"
    if status in ("confirmed_missing_neon", "confirmed_missing_required"):
        cur_sig = account_file_signature(acct)
        if cur_sig is not None and entry.get("file_sig") is not None and cur_sig != entry.get("file_sig"):
            if (now_ts - last_attempt) >= 60:
                return True, "reimported_file_changed"
        ttl = max(60, int(pol.get("disabled_recheck_seconds", 6 * 3600)))
        if (now_ts - last_attempt) >= ttl:
            return True, "disabled_recheck"
        return False, "cached_confirmed_invalid"

    retry_s = max(10, int(pol.get("unknown_retry_seconds", 300)))
    consec = max(1, int(entry.get("consecutive_unknown") or 1))
    wait_s = min(1800, retry_s * (2 ** min(consec - 1, 3)))
    if (now_ts - last_attempt) >= wait_s:
        return True, "unknown_retry_due"
    return False, "unknown_backoff"


def sync_pool_entitlements(
    state,
    accounts,
    now=None,
    force=False,
    only_emails=None,
    policy=None,
    opener=None,
    sleep_fn=None,
    dry_run=False,
    include_external_disabled=False,
):
    """Probe accounts needing verification/re-verification and update state.entitlement_gate."""
    if not is_dual_model_gate_enabled():
        return {"enabled": False, "probed": 0, "recovered": [], "newly_disabled": [], "unknown": [], "changed": False}
    now_ts = float(time.time() if now is None else now)
    pol = policy if isinstance(policy, dict) else get_entitlement_policy()
    only_set = {e.strip().lower() for e in only_emails if e and e.strip()} if only_emails else None

    probed = 0
    recovered = []
    newly_disabled = []
    unknown = []
    changed = False
    reasons = {}

    for acct in (accounts or []):
        em = (acct.get("email") or "").strip().lower()
        if not em:
            continue
        if only_set is not None and em not in only_set:
            continue
        need, why = should_probe_account(
            state,
            acct,
            now=now_ts,
            force=force,
            policy=pol,
            include_external_disabled=include_external_disabled,
        )
        if not need:
            continue
        reasons[em] = why
        if dry_run:
            continue
        res = fetch_account_models_readonly(acct, policy=pol, opener=opener, sleep_fn=sleep_fn, now=now_ts)
        probed += 1
        changed = True
        tr = record_entitlement_result(state, acct, res, now=now_ts)
        if tr == "recovered":
            recovered.append(em)
        elif tr == "newly_disabled":
            newly_disabled.append(em)
        elif tr == "unknown":
            unknown.append(em)

    return {
        "enabled": True,
        "probed": probed,
        "recovered": recovered,
        "newly_disabled": newly_disabled,
        "unknown": unknown,
        "changed": changed,
        "reasons": reasons,
    }


def emit_gate_no_candidate_alert(state, active_email, reason, now=None, no_notify=False):
    now_ts = int(time.time() if now is None else now)
    gate = ensure_entitlement_state(state)
    last_alert = int(gate.get("last_alert_ts") or 0)
    if (now_ts - last_alert) < 300:
        return False
    gate["last_alert_ts"] = now_ts
    emit_failure_alert(
        "agy-account-pool dual-model gate",
        "当前号 %s 无可用双模型(Hydrogen+Neon)健康候选，已告警保持不乱切 (%s)"
        % (account_alias(active_email) or "none", redact_text(reason or "no_candidate")),
        no_notify=no_notify,
    )
    return True


def summarize_pool_entitlements(state, accounts, now=None, redact=False):
    enabled = is_dual_model_gate_enabled()
    rows = []
    counts = {
        "total": 0,
        "verified_dual_ok": 0,
        "policy_disabled": 0,
        "confirmed_missing_required": 0,
        "unknown": 0,
    }
    for acct in (accounts or []):
        em = (acct.get("email") or "").strip().lower()
        if not em:
            continue
        counts["total"] += 1
        entry = get_account_entitlement_entry(state, acct) or {}
        elig, reason, _ = is_account_entitlement_eligible(state, acct, now=now)
        status = entry.get("status") or ("gate_disabled" if not enabled else "unknown")
        p_disabled = bool(entry.get("policy_disabled"))
        if enabled:
            if p_disabled:
                counts["policy_disabled"] += 1
            elif status == "verified_dual_ok" and elig:
                counts["verified_dual_ok"] += 1
            elif status == "confirmed_missing_required":
                counts["confirmed_missing_required"] += 1
            else:
                counts["unknown"] += 1
        rows.append({
            "account": account_alias(em) if redact else em,
            "account_alias": account_alias(em),
            "status": status,
            "eligible": bool(elig),
            "policy_disabled": p_disabled,
            "policy_disabled_reason": entry.get("policy_disabled_reason"),
            "has_hydrogen": entry.get("has_hydrogen"),
            "has_neon": entry.get("has_neon"),
            "total_models": entry.get("total_models", 0),
            "source": entry.get("source"),
            "verified_at": entry.get("verified_at"),
            "last_attempt_at": entry.get("last_attempt_at"),
            "reason": reason,
            "last_error": entry.get("last_error"),
            "identity_verified": entry.get("identity_verified"),
        })
    return {
        "enabled": enabled,
        "policy": ENTITLEMENT_POLICY_ID,
        "summary": counts,
        "accounts": rows,
    }


__all__ = [
    "DEFAULT_DUAL_MODEL_GATE",
    "ENTITLEMENT_POLICY_ID",
    "NATIVE_MODEL_SOURCE",
    "POLICY_DISABLE_REASON_MISSING_NEON",
    "account_file_signature",
    "classify_available_models",
    "emit_gate_no_candidate_alert",
    "ensure_entitlement_state",
    "fetch_account_models_readonly",
    "get_account_entitlement_entry",
    "get_entitlement_policy",
    "is_account_entitlement_eligible",
    "is_active_account_confirmed_invalid",
    "is_dual_model_gate_enabled",
    "record_entitlement_result",
    "should_probe_account",
    "summarize_pool_entitlements",
    "sync_pool_entitlements",
    "token_fingerprint",
]
