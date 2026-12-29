# -*- coding: utf-8 -*-
"""Account pool loading, whitelist checks, dual-layer quota scoring, and quarantine."""

import datetime as _dt
import math
import os
import re
import time

from .config import (
    DEFAULT_QUARANTINE_SECONDS,
    FALSE_429_HEALTHY_FLOOR,
    FALSE_429_MIN_BLOCK_SECONDS,
    FALSE_429_MIN_OBSERVE_SECONDS,
    FALSE_429_MIN_OBS_GAP_SECONDS,
    MAX_QUARANTINE_SECONDS,
    MIN_QUARANTINE_SECONDS,
    SAFE_TARGET_FLOOR,
    STAIR_BURN_THROUGH_SECONDS,
    STAIR_DEBOUNCE_SECONDS,
    STAIR_MIN_DELTA,
    STAIR_RECOVERY_EFF_JUMP,
    STAIR_RECOVERY_RESET_ADVANCE_SECONDS,
    STALE_SECONDS,
    account_alias,
    get_paths,
    is_account_allowed,
    load_state,
    log,
    read_json,
)

FALSE_429_REASON_WHITELIST = frozenset({
    "quota_error_429",
    "quota_error_429_stale_acp",
    "quota_error_429_stale_cli",
    "quota_429",
    "log_429",
})
_VALID_RESET_SOURCES = frozenset({"explicit_429", "observed_zero", "inferred"})
from .model_entitlement import (
    is_account_entitlement_eligible,
    is_dual_model_gate_enabled,
)


def parse_iso_utc(ts_str):
    if not ts_str or not isinstance(ts_str, str):
        return None
    s = ts_str.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.timestamp()


def list_accounts():
    accounts_dir = get_paths()["ACCOUNTS_DIR"]
    out = []
    try:
        names = sorted(os.listdir(accounts_dir))
    except OSError:
        return out
    for name in names:
        if not name.endswith(".json"):
            continue
        acct = read_json(os.path.join(accounts_dir, name))
        if isinstance(acct, dict) and acct.get("email"):
            out.append(acct)
    return out


def usable(acct):
    if not isinstance(acct, dict):
        return False
    if not is_account_allowed(acct.get("email")):
        return False
    if acct.get("disabled") or acct.get("banned") or acct.get("validation_blocked"):
        return False
    tok = acct.get("token") or {}
    if not tok.get("access_token") or not tok.get("refresh_token"):
        return False
    quota = acct.get("quota") or {}
    if quota.get("is_forbidden"):
        return False
    return True


def tools_active_account(source="classic"):
    """Resolve active account from ~/.antigravity_tools/accounts.json.

    Returns (acct_dict_or_None, reason, meta) where meta['reason_code'] distinguishes
    schema/index issues from whitelist or disabled account blocks.
    """
    paths = get_paths()
    idx = read_json(paths["ACCOUNTS_INDEX"])
    if not isinstance(idx, dict):
        return None, "accounts.json 不可读", {"source": source, "reason_code": "missing_index", "fields": {}}

    target = idx.get("current_target_ide")
    by_target = {
        "agy": idx.get("current_agy_account_id"),
        "ide": idx.get("current_ide_account_id"),
        "classic": idx.get("current_classic_account_id"),
    }.get(target)
    candidates = {
        "classic": [
            ("current_classic_account_id", idx.get("current_classic_account_id")),
            ("current_account_id", idx.get("current_account_id")),
        ],
        "auto": [
            ("current_account_id", idx.get("current_account_id")),
            ("current_agy_account_id", idx.get("current_agy_account_id")),
        ],
        "agy-binding": [("current_agy_account_id", idx.get("current_agy_account_id"))],
        "target": [
            ("current_target_ide=%s" % target, by_target),
            ("current_account_id", idx.get("current_account_id")),
        ],
    }.get(source, [])

    meta = {
        "source": source,
        "current_target_ide": target,
        "reason_code": "ok",
        "raw_email": None,
        "account_id": None,
        "fields": {
            "current_account_id": idx.get("current_account_id"),
            "current_agy_account_id": idx.get("current_agy_account_id"),
            "current_ide_account_id": idx.get("current_ide_account_id"),
            "current_classic_account_id": idx.get("current_classic_account_id"),
        },
    }

    aid, used = None, None
    for name, value in candidates:
        if value:
            aid, used = value, name
            break
    if not aid:
        meta["reason_code"] = "missing_field"
        return None, "accounts.json 里没有可用的当前账号字段（source=%s）" % source, meta

    meta["used_field"] = used
    meta["account_id"] = aid
    acct = read_json(os.path.join(paths["ACCOUNTS_DIR"], "%s.json" % aid))
    if not isinstance(acct, dict):
        meta["reason_code"] = "missing_account_file"
        return None, "账号文件缺失: %s.json" % aid, meta

    raw_email = acct.get("email")
    meta["raw_email"] = raw_email
    if not is_account_allowed(raw_email):
        meta["reason_code"] = "whitelist_blocked"
        return None, "Account %s is excluded or not allowed by policy" % raw_email, meta
    if acct.get("disabled") or acct.get("banned") or acct.get("validation_blocked"):
        meta["reason_code"] = "account_disabled"
        return None, "当前账号 %s 处于 disabled/banned/blocked 状态" % raw_email, meta
    tok = acct.get("token") or {}
    if not tok.get("access_token") or not tok.get("refresh_token"):
        meta["reason_code"] = "missing_tokens"
        return None, "账号 %s 缺少 access_token/refresh_token" % raw_email, meta
    return acct, "", meta


def normalize_group(group):
    raw = (group or "").strip().lower()
    if not raw:
        return "gemini"
    if raw == "all":
        return "all"
    if "argon" in raw or "orchestrator" in raw:
        return "argon"
    if "gemini" in raw:
        return "gemini"
    if "claude" in raw or "gpt" in raw:
        return "claude"
    return raw


def is_free_tier(acct):
    quota = (acct or {}).get("quota") or {}
    tier = (acct or {}).get("subscription_tier") or (acct or {}).get("tier") or quota.get("subscription_tier") or ""
    return str(tier).strip().lower() in ("free", "free_tier", "free-tier")


def select_group(quota, prefer="gemini"):
    groups = [g for g in (quota.get("quota_groups") or []) if isinstance(g, dict)]
    if not groups:
        return None
    key = normalize_group(prefer) if prefer is not None else ""
    if not key or key == "all":
        return None
    for g in groups:
        name = str(g.get("display_name") or g.get("name") or g.get("group") or "")
        if normalize_group(name) == key:
            return g
    return None


PROJECTED_RESET_GRACE_SECONDS = 180


def _model_matches_group(model_name, group):
    name = (model_name or "").strip().lower()
    if not name:
        return False
    key = (group or "gemini").strip().lower()
    if key == "all":
        return True
    if key == "gemini":
        return name.startswith("gemini-") and ("argon" not in name)
    if key == "argon":
        return "argon" in name
    if key == "claude":
        return ("claude" in name) or ("gpt" in name)
    return key in name


def models_min_score(quota, group="gemini", threshold=0.15, now=None, observed_ts=0):
    models = quota.get("models") or []
    fracs = []
    zero_models = []
    low_resets = []
    projected = False
    thresh_val = 0.15 if threshold is None else max(0.0, float(threshold))
    low_pct_cutoff = thresh_val * 100.0
    obs_ts = float(observed_ts or 0)
    for m in models:
        if not isinstance(m, dict):
            continue
        name = str(m.get("name") or "")
        if not _model_matches_group(name, group):
            continue
        pct = m.get("percentage")
        if not isinstance(pct, (int, float)):
            continue
        frac = max(0.0, min(1.0, float(pct) / 100.0))
        rts = parse_iso_utc(m.get("reset_time"))
        if (
            now is not None
            and frac < 1.0
            and rts is not None
            and obs_ts > 0
            and obs_ts < rts
            and (rts + PROJECTED_RESET_GRACE_SECONDS) <= now
        ):
            frac = 1.0
            projected = True
        else:
            if pct <= 0:
                zero_models.append(name)
            if rts is not None and pct <= low_pct_cutoff:
                low_resets.append(rts)
        fracs.append(frac)
    if not fracs:
        return None, [], None, False
    bottleneck_reset = max(low_resets) if low_resets else None
    return min(fracs), zero_models, bottleneck_reset, projected


def format_duration_short(seconds):
    if seconds is None:
        return ""
    secs = max(0, int(seconds))
    if secs <= 0:
        return "0s"
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, s = divmod(rem, 60)
    if days > 0:
        return "%dd%dh" % (days, hours) if hours > 0 else "%dd" % days
    if hours > 0:
        return "%dh%dm" % (hours, mins) if mins > 0 else "%dh" % hours
    if mins > 0:
        return "%dm%ds" % (mins, s) if s > 0 else "%dm" % mins
    return "%ds" % s


def _models_limiting_reset(quota, group="gemini", now=None, observed_ts=0):
    models = quota.get("models") or []
    obs_ts = float(observed_ts or 0)
    limiting_frac = None
    limiting_resets = []
    for m in models:
        if not isinstance(m, dict):
            continue
        name = str(m.get("name") or "")
        if not _model_matches_group(name, group):
            continue
        pct = m.get("percentage")
        if not isinstance(pct, (int, float)):
            continue
        frac = max(0.0, min(1.0, float(pct) / 100.0))
        rts = parse_iso_utc(m.get("reset_time"))
        if (
            now is not None
            and frac < 1.0
            and rts is not None
            and obs_ts > 0
            and obs_ts < rts
            and (rts + PROJECTED_RESET_GRACE_SECONDS) <= now
        ):
            frac = 1.0
            rts = None
        if limiting_frac is None or frac < limiting_frac - 1e-9:
            limiting_frac = frac
            limiting_resets = [rts] if rts is not None else []
        elif abs(frac - limiting_frac) <= 1e-9 and rts is not None:
            limiting_resets.append(rts)
    if not limiting_resets:
        return None
    if now is not None:
        future = [r for r in limiting_resets if r > now]
        if future:
            return min(future)
    return max(limiting_resets)


def extract_raw_5h_reset_snapshot(acct, group="gemini"):
    """Extract raw, UNPROJECTED same-bucket 5h and weekly snapshots for group.

    Strictly uses each bucket's own valid positive finite observed_at (ms).
    Never falls back to quota.last_updated so unrelated bucket updates cannot
    masquerade as fresh evidence for a missing/stale bucket.
    """
    quota = (acct or {}).get("quota") or {}
    chosen = select_group(quota, group)
    h5_buckets = []
    wk_buckets = []
    if isinstance(chosen, dict):
        for b in (chosen.get("buckets") or []):
            if not isinstance(b, dict):
                continue
            win = b.get("window")
            if win not in ("5h", "weekly"):
                continue
            frac = b.get("remaining_fraction")
            if not isinstance(frac, (int, float)) or isinstance(frac, bool) or not math.isfinite(frac):
                continue
            obs = b.get("observed_at")
            if (
                isinstance(obs, (int, float))
                and not isinstance(obs, bool)
                and math.isfinite(obs)
                and float(obs) > 0.0
            ):
                obs_ts = float(obs) / 1000.0
            else:
                obs_ts = 0.0
            rts = parse_iso_utc(b.get("reset_time"))
            entry = (float(frac), float(obs_ts), rts)
            if win == "5h":
                h5_buckets.append(entry)
            else:
                wk_buckets.append(entry)
    # Pick the worst (lowest frac, tie-break earliest reset_time) single bucket so
    # frac, observed_at, and reset_time strictly come from the SAME bucket.
    best_h5 = min(
        h5_buckets,
        key=lambda x: (x[0], x[2] if x[2] is not None else float("inf")),
    ) if h5_buckets else None
    best_wk = min(
        wk_buckets,
        key=lambda x: (x[0], x[2] if x[2] is not None else float("inf")),
    ) if wk_buckets else None
    return {
        "has_5h": best_h5 is not None,
        "h5_frac": best_h5[0] if best_h5 is not None else None,
        "h5_observed_ts": best_h5[1] if best_h5 is not None else 0.0,
        "h5_reset_ts": best_h5[2] if best_h5 is not None else None,
        "has_weekly": best_wk is not None,
        "weekly_frac": best_wk[0] if best_wk is not None else None,
        "weekly_observed_ts": best_wk[1] if best_wk is not None else 0.0,
        "weekly_reset_ts": best_wk[2] if best_wk is not None else None,
    }


def is_raw_5h_bucket_recovered(acct, reset_ts, group="gemini", now=None, min_frac=0.05):
    """True only when a post-reset measured snapshot proves quota genuinely recovered."""
    if not isinstance(acct, dict) or reset_ts is None:
        return False
    try:
        rts_val = float(reset_ts)
    except (TypeError, ValueError):
        return False
    if not math.isfinite(rts_val) or rts_val <= 0.0:
        return False
    now_ts = float(time.time() if now is None else now)
    raw = extract_raw_5h_reset_snapshot(acct, group=group)
    if not raw.get("has_5h"):
        return False
    obs_ts = float(raw.get("h5_observed_ts") or 0.0)
    if not math.isfinite(obs_ts) or obs_ts <= 0.0 or obs_ts <= rts_val:
        return False
    score = quota_score(acct, now=now_ts, group=group, threshold=min_frac)
    if not score.get("known") or score.get("stale") or score.get("projected_reset"):
        return False
    eff = score.get("effective_frac")
    mod_min = score.get("models_min_frac")
    if eff is None or float(eff) <= float(min_frac) + 1e-12:
        return False
    if mod_min is None or float(mod_min) <= 0.0:
        return False
    return True


def _unknown_score(tier_incompatible=False):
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
        "active_weekly_ready": False,
        "projected_reset": False,
        "tier_incompatible": bool(tier_incompatible),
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


def quota_score(acct, now=None, group="gemini", threshold=0.15):
    now = now if now is not None else time.time()
    quota = (acct or {}).get("quota") or {}
    norm_group = normalize_group(group) if group is not None else ""
    if norm_group == "argon" and is_free_tier(acct):
        return _unknown_score(tier_incompatible=True)

    chosen = select_group(quota, group)
    if norm_group in ("", "all"):
        groups = [g for g in (quota.get("quota_groups") or []) if isinstance(g, dict)]
    else:
        groups = [chosen] if chosen else []

    fracs, windowed, observed, low_resets, future_low_resets = [], [], [], [], []
    w5h_vals, weekly_vals, weekly_resets = [], [], []
    w5h_resets_future, w5h_resets_all, weekly_resets_future = [], [], []
    has_weekly = False
    bucket_projected = False
    low_cutoff = 0.15 if threshold is None else max(0.0, float(threshold))
    fallback_obs_ts = float(quota.get("last_updated") or 0)
    for g in groups:
        for b in (g.get("buckets") or []):
            if not isinstance(b, dict):
                continue
            win = b.get("window")
            if win == "weekly":
                has_weekly = True
            frac = b.get("remaining_fraction")
            if not isinstance(frac, (int, float)):
                continue
            fval = float(frac)
            obs = b.get("observed_at")
            if isinstance(obs, (int, float)):
                obs_ts = obs / 1000.0
                observed.append(obs_ts)
            else:
                obs_ts = fallback_obs_ts
            rts = parse_iso_utc(b.get("reset_time"))
            expired_proj = False
            if (
                fval < 1.0
                and rts is not None
                and obs_ts > 0
                and obs_ts < rts
                and (rts + PROJECTED_RESET_GRACE_SECONDS) <= now
            ):
                fval = 1.0
                bucket_projected = True
                expired_proj = True
            elif rts is not None and fval <= low_cutoff:
                low_resets.append(rts)
                if rts > now:
                    future_low_resets.append(rts)
            fracs.append(fval)
            if win in ("5h", "weekly"):
                windowed.append(fval)
            if win == "5h":
                w5h_vals.append(fval)
                if rts is not None and not expired_proj:
                    w5h_resets_all.append(rts)
                    if rts > now:
                        w5h_resets_future.append(rts)
            elif win == "weekly":
                weekly_vals.append(fval)
                if rts is not None:
                    weekly_resets.append(rts)
                    if (not expired_proj) and rts > now:
                        weekly_resets_future.append(rts)

    newest = max(observed) if observed else fallback_obs_ts
    models_min, zero_models, model_reset, model_projected = models_min_score(
        quota,
        group=group,
        threshold=low_cutoff,
        now=now,
        observed_ts=newest,
    )
    if not fracs and models_min is None:
        return _unknown_score()

    weekly_5h = (min(windowed) if windowed else min(fracs)) if fracs else None
    min_frac = min(fracs) if fracs else models_min
    eff_candidates = [v for v in (weekly_5h, models_min) if v is not None]
    effective_frac = min(eff_candidates) if eff_candidates else None
    projected_reset = bool(bucket_projected or model_projected)

    w5h_frac = min(w5h_vals) if w5h_vals else None
    w5h_future_reset_ts = min(w5h_resets_future) if w5h_resets_future else None
    w5h_reset_ts = w5h_future_reset_ts if w5h_future_reset_ts is not None else (max(w5h_resets_all) if w5h_resets_all else None)
    w5h_reset_left_s = (
        max(0, int(w5h_future_reset_ts - now))
        if (w5h_future_reset_ts is not None and w5h_future_reset_ts > now)
        else 0
    )
    weekly_frac = min(weekly_vals) if weekly_vals else None
    weekly_reset_ts = max(weekly_resets) if weekly_resets else None
    weekly_future_reset_ts = max(weekly_resets_future) if weekly_resets_future else None
    weekly_reset_left_s = (
        max(0, int(weekly_future_reset_ts - now))
        if (weekly_future_reset_ts is not None and weekly_future_reset_ts > now)
        else 0
    )
    min_ready = max(low_cutoff, 0.15)
    active_weekly_ready = bool(
        has_weekly
        and (not projected_reset)
        and weekly_frac is not None
        and (min_ready <= weekly_frac < 1.0)
        and (weekly_reset_ts is not None and weekly_reset_ts > now)
        and (w5h_frac is None or w5h_frac >= min_ready)
        and (effective_frac is not None and effective_frac >= min_ready)
    )

    stale = (not newest) or ((now - newest) > STALE_SECONDS)

    # Pick the bottleneck reset time ONLY from depleted/low windows (fval <= low_cutoff).
    # If all windows are healthy above cutoff, do not report a multi-day weekly reset as a bottleneck lock.
    future_candidates = list(future_low_resets)
    if model_reset is not None and model_reset > now and (models_min is not None and models_min <= low_cutoff):
        future_candidates.append(model_reset)

    if future_candidates:
        chosen_reset = max(future_candidates)
    else:
        fallback_candidates = list(low_resets)
        if model_reset is not None and (models_min is not None and models_min <= low_cutoff):
            fallback_candidates.append(model_reset)
        chosen_reset = max(fallback_candidates) if fallback_candidates else None

    reset_left_s = max(0, int(chosen_reset - now)) if (chosen_reset is not None and chosen_reset > now) else 0

    bottleneck_window = None
    bn_ts = None
    if w5h_frac is None and weekly_frac is None:
        bottleneck_window = None
        bn_ts = None
    elif weekly_frac is None:
        bottleneck_window = "5h"
        bn_ts = w5h_reset_ts
    elif w5h_frac is None:
        bottleneck_window = "weekly"
        bn_ts = weekly_future_reset_ts or weekly_reset_ts
    elif weekly_frac < w5h_frac - 1e-9:
        bottleneck_window = "weekly"
        bn_ts = weekly_future_reset_ts or weekly_reset_ts
    elif w5h_frac < weekly_frac - 1e-9:
        bottleneck_window = "5h"
        bn_ts = w5h_reset_ts
    else:
        w5h_f = w5h_reset_ts if (w5h_reset_ts is not None and w5h_reset_ts > now) else None
        wk_f = weekly_future_reset_ts
        if w5h_frac >= 1.0 - 1e-9:
            if w5h_f is not None and (wk_f is None or w5h_f <= wk_f):
                bottleneck_window, bn_ts = "5h", w5h_f
            elif wk_f is not None:
                bottleneck_window, bn_ts = "weekly", wk_f
        elif w5h_frac <= 0.0 + 1e-9:
            if wk_f is not None and (w5h_f is None or wk_f >= w5h_f):
                bottleneck_window, bn_ts = "weekly", wk_f
            elif w5h_f is not None:
                bottleneck_window, bn_ts = "5h", w5h_f
            else:
                bottleneck_window, bn_ts = "weekly", (weekly_reset_ts or w5h_reset_ts)
        else:
            if wk_f is not None:
                bottleneck_window, bn_ts = "weekly", wk_f
            elif w5h_f is not None:
                bottleneck_window, bn_ts = "5h", w5h_f
            else:
                bottleneck_window, bn_ts = "weekly", (weekly_reset_ts or w5h_reset_ts)

    if models_min is not None and (weekly_5h is None or models_min < weekly_5h - 1e-9):
        lm_ts = _models_limiting_reset(quota, group=group, now=now, observed_ts=newest)
        if lm_ts is not None and lm_ts > now:
            bottleneck_window = "model"
            bn_ts = lm_ts

    bottleneck_reset_left_s = max(0, int(bn_ts - now)) if (bn_ts is not None and bn_ts > now) else 0

    group_name = (
        str((chosen or {}).get("display_name") or (chosen or {}).get("name") or "")
        or (norm_group if norm_group not in ("", "all") else "all")
    )

    return {
        "known": True,
        "min_frac": min_frac,
        "weekly_5h": weekly_5h,
        "w5h_frac": w5h_frac,
        "w5h_reset_ts": w5h_reset_ts,
        "w5h_reset_left_s": w5h_reset_left_s,
        "weekly_frac": weekly_frac,
        "weekly_reset_ts": weekly_reset_ts,
        "weekly_reset_left_s": weekly_reset_left_s,
        "active_weekly_ready": active_weekly_ready,
        "projected_reset": projected_reset,
        "tier_incompatible": False,
        "models_min_frac": models_min,
        "effective_frac": effective_frac,
        "zero_models": zero_models,
        "reset_ts": chosen_reset,
        "reset_left_s": reset_left_s,
        "bottleneck_window": bottleneck_window,
        "bottleneck_reset_ts": bn_ts,
        "bottleneck_reset_left_s": bottleneck_reset_left_s,
        "stale": stale,
        "group_name": group_name,
        "has_weekly_bucket": has_weekly,
        "newest_observed_ts": newest,
    }


_RESET_SOURCE_RANK = {
    "explicit_429": 3,
    "observed_zero": 2,
    "conflict": 2,
    "inferred": 1,
}


def _valid_positive_int(val):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0
    if not math.isfinite(val) or float(val) <= 0.0:
        return 0
    return int(val)


def _entry_explicit_until(entry):
    if not isinstance(entry, dict):
        return 0
    exp = _valid_positive_int(entry.get("explicit_until"))
    if exp > 0:
        return exp
    if entry.get("reset_source") == "explicit_429":
        return _valid_positive_int(entry.get("until"))
    return 0


def prune_cooldowns(state, now=None):
    now = now if now is not None else time.time()
    cds = state.get("account_cooldowns")
    if not isinstance(cds, dict):
        state["account_cooldowns"] = {}
        return state["account_cooldowns"]
    alive = {}
    for email, info in cds.items():
        if not isinstance(info, dict):
            continue
        em_low = email.strip().lower()
        if not em_low:
            continue
        top_until = max(int(info.get("until") or 0), _entry_explicit_until(info))
        raw_groups = info.get("groups")
        live_groups = {}
        if isinstance(raw_groups, dict):
            for g_key, g_info in raw_groups.items():
                if not isinstance(g_info, dict):
                    continue
                g_until = max(int(g_info.get("until") or 0), _entry_explicit_until(g_info))
                if g_until > now:
                    if int(g_info.get("until") or 0) < g_until:
                        g_copy = dict(g_info)
                        g_copy["until"] = g_until
                        live_groups[normalize_group(g_key)] = g_copy
                    else:
                        live_groups[normalize_group(g_key)] = g_info
        if top_until > now and live_groups:
            entry = dict(info)
            entry["until"] = top_until
            entry["groups"] = live_groups
            alive[em_low] = entry
        elif top_until > now:
            entry = dict(info)
            entry["until"] = top_until
            entry.pop("groups", None)
            alive[em_low] = entry
        elif live_groups:
            alive[em_low] = {"groups": live_groups}
    state["account_cooldowns"] = alive
    return alive


def _false_429_heal_record(state, em_low, norm_group, now):
    if not isinstance(state, dict) or not em_low:
        return None
    heals = state.get("false_429_heals")
    if not isinstance(heals, dict):
        return None
    acct_heals = heals.get(em_low)
    if not isinstance(acct_heals, dict):
        return None
    rec = acct_heals.get(norm_group)
    if not isinstance(rec, dict):
        return None
    if float(rec.get("blocked_until") or 0.0) <= float(now):
        return None
    return rec


def _record_false_429_heal_block(state, em_low, norm_group, orig_until, now):
    heals = state.get("false_429_heals")
    if not isinstance(heals, dict):
        heals = {}
        state["false_429_heals"] = heals
    acct_heals = heals.get(em_low)
    if not isinstance(acct_heals, dict):
        acct_heals = {}
        heals[em_low] = acct_heals
    blocked_until = int(max(float(orig_until or 0), float(now) + float(FALSE_429_MIN_BLOCK_SECONDS)))
    acct_heals[norm_group] = {
        "healed_at": int(now),
        "blocked_until": blocked_until,
    }
    return blocked_until


def cooldown_meta_from_score(score, is_429=False, reset_source=None, explicit_until=None):
    """Extract optional lock-time snapshot context to prevent stale/lagging unlocks."""
    exp_until = _valid_positive_int(explicit_until)
    if not isinstance(score, dict) or not score.get("known"):
        if is_429:
            out = {"pending_window_confirm": True}
            if reset_source in _VALID_RESET_SOURCES:
                out["reset_source"] = str(reset_source)
            if exp_until > 0:
                out["explicit_until"] = exp_until
            return out
        return {"explicit_until": exp_until} if exp_until > 0 else None
    wk_frac = score.get("weekly_frac")
    w5h_frac = score.get("w5h_frac")
    mod_frac = score.get("models_min_frac")
    if wk_frac is not None and wk_frac <= 0.0:
        bottleneck = "weekly"
    elif w5h_frac is not None and w5h_frac <= 0.0:
        bottleneck = "5h"
    elif mod_frac is not None and mod_frac <= 0.0:
        bottleneck = "model"
    else:
        bn = score.get("bottleneck_window")
        if bn == "weekly" and wk_frac is not None and wk_frac > 0.05:
            bottleneck = None
        else:
            bottleneck = bn
    meta = {}
    if score.get("effective_frac") is not None:
        meta["locked_eff"] = round(float(score["effective_frac"]), 4)
    if wk_frac is not None:
        meta["locked_weekly_frac"] = round(float(wk_frac), 4)
    if w5h_frac is not None:
        meta["locked_w5h_frac"] = round(float(w5h_frac), 4)
    if score.get("weekly_reset_ts") is not None:
        meta["locked_weekly_reset_ts"] = int(score["weekly_reset_ts"])
    if score.get("w5h_reset_ts") is not None:
        meta["locked_w5h_reset_ts"] = int(score["w5h_reset_ts"])
    if bottleneck:
        meta["locked_bottleneck"] = str(bottleneck)
    if exp_until > 0:
        meta["explicit_until"] = exp_until
    if is_429:
        if reset_source in _VALID_RESET_SOURCES:
            meta["reset_source"] = str(reset_source)
        locked_obs = float(score.get("newest_observed_ts") or 0.0)
        if locked_obs > 0.0:
            meta["locked_observed_ts"] = locked_obs
        snapshot_not_zero = bool(
            (wk_frac is None or float(wk_frac) > 0.0)
            and (w5h_frac is None or float(w5h_frac) > 0.0)
            and (mod_frac is None or float(mod_frac) > 0.0)
        )
        if snapshot_not_zero:
            meta["pending_window_confirm"] = True
    return meta or None


def _check_and_log_false_429_relapse(state, em_low, norm_group, reason, now):
    if str(reason or "") not in FALSE_429_REASON_WHITELIST:
        return
    rec = _false_429_heal_record(state, em_low, norm_group, now)
    if rec is not None:
        rec["relapsed"] = True
        rec["relapsed_at"] = int(now)
        log(
            "FALSE_429_HEAL_RELAPSE acct=%s group=%s reason=%s blocked_until=%d"
            % (account_alias(em_low), norm_group, str(reason), int(rec.get("blocked_until") or 0))
        )


_SAMPLE_RESET_KEYS = frozenset({
    "false_429_obs_samples",
    "false_429_h5_obs_samples",
    "false_429_wk_obs_samples",
    "_last_f429_reject_reason",
    "_last_f429_reject_ts",
})


def _merge_cooldown_entry(prev_entry, until_ts, reason, now, clean_meta):
    """Merge a new cooldown event into prev_entry without losing explicit deadlines or strong provenance.

    Always resets old false_429 observation samples so distinct events never mix evidence.
    """
    prev_e = prev_entry if isinstance(prev_entry, dict) else {}
    prev_until = int(prev_e.get("until") or 0)
    new_until = int(until_ts)
    prev_active = prev_until > now

    prev_exp = _entry_explicit_until(prev_e) if prev_active else 0
    new_exp = _valid_positive_int(clean_meta.get("explicit_until"))
    if clean_meta.get("reset_source") == "explicit_429" and new_exp <= 0:
        new_exp = new_until
    merged_exp = max(prev_exp, new_exp)
    until = max(new_until, prev_until if prev_active else 0, merged_exp)

    prev_src_raw = prev_e.get("reset_source") if prev_active else None
    prev_src = (
        prev_src_raw
        if (prev_src_raw in _VALID_RESET_SOURCES or prev_src_raw == "conflict")
        else None
    )
    new_src_raw = clean_meta.get("reset_source")
    new_src = new_src_raw if new_src_raw in _VALID_RESET_SOURCES else None

    prev_rank = _RESET_SOURCE_RANK.get(prev_src, 0)
    new_rank = _RESET_SOURCE_RANK.get(new_src, 0)
    prev_strong = bool(prev_active and (prev_exp > now or prev_src in ("explicit_429", "observed_zero", "conflict")))
    new_strong = bool(new_exp > now or new_src in ("explicit_429", "observed_zero"))
    conflict = bool(prev_active and prev_e.get("source_conflict"))

    def _copy_prev_evidence(dst):
        for k, v in prev_e.items():
            if k in ("until", "reason", "set_at", "groups") or k in _SAMPLE_RESET_KEYS:
                continue
            dst[k] = v

    if prev_strong and not new_strong:
        # Never let a weaker inferred or metadata-less event overwrite strong lock evidence.
        entry = {"until": until, "reason": str(prev_e.get("reason") or reason), "set_at": int(prev_e.get("set_at") or now)}
        _copy_prev_evidence(entry)
        if new_src == "inferred" or (new_src is None and prev_src in ("explicit_429", "observed_zero", "conflict")):
            conflict = True
    elif prev_strong and new_strong and prev_src and new_src and prev_src != new_src:
        conflict = True
        if prev_rank >= new_rank or (prev_exp > now and new_exp <= 0):
            entry = {"until": until, "reason": str(prev_e.get("reason") or reason), "set_at": int(prev_e.get("set_at") or now)}
            _copy_prev_evidence(entry)
        else:
            entry = {"until": until, "reason": str(reason), "set_at": int(now)}
            for k, v in clean_meta.items():
                if k not in _SAMPLE_RESET_KEYS:
                    entry[k] = v
    elif prev_active and not prev_strong and new_strong:
        # Stronger new event upgrades a weaker inferred/untyped active lock.
        entry = {"until": until, "reason": str(reason), "set_at": int(now)}
        for k, v in clean_meta.items():
            if k not in _SAMPLE_RESET_KEYS:
                entry[k] = v
    elif prev_active and not prev_strong and not new_strong:
        if prev_src == "inferred" and new_src is None:
            # Missing-metadata event merging onto inferred lock marks conflict to disable fast heal.
            conflict = True
        if new_until >= prev_until and clean_meta:
            entry = {"until": until, "reason": str(reason), "set_at": int(now)}
            for k, v in clean_meta.items():
                if k not in _SAMPLE_RESET_KEYS:
                    entry[k] = v
            if prev_src == "inferred" and new_src is None:
                entry["reset_source"] = "inferred"
        else:
            entry = {"until": until, "reason": str(prev_e.get("reason") or reason), "set_at": int(prev_e.get("set_at") or now)}
            _copy_prev_evidence(entry)
            if new_src == "inferred" and prev_src is None:
                conflict = True
                entry["reset_source"] = "inferred"
    else:
        entry = {"until": until, "reason": str(reason), "set_at": int(now)}
        for k, v in clean_meta.items():
            if k not in _SAMPLE_RESET_KEYS:
                entry[k] = v

    # Ensure no stale observation samples survive any event write/merge.
    for sk in _SAMPLE_RESET_KEYS:
        entry.pop(sk, None)

    if merged_exp > 0:
        entry["explicit_until"] = merged_exp
    if conflict:
        entry["source_conflict"] = True
    return entry


def set_account_cooldown(state, email, until_ts, reason, now=None, group=None, meta=None):
    if not email:
        return
    now = now if now is not None else time.time()
    cds = prune_cooldowns(state, now=now)
    key = email.strip().lower()
    prev = cds.get(key) or {}
    norm_g = normalize_group(group) if group is not None else None
    clean_meta = {k: v for k, v in meta.items() if v is not None} if isinstance(meta, dict) else {}
    if norm_g and norm_g != "all":
        _check_and_log_false_429_relapse(state, key, norm_g, reason, now)
        groups = dict(prev.get("groups") or {})
        prev_g = groups.get(norm_g) or {}
        groups[norm_g] = _merge_cooldown_entry(prev_g, until_ts, reason, now, clean_meta)
        entry = dict(prev)
        entry["groups"] = groups
        cds[key] = entry
        return
    entry = _merge_cooldown_entry(prev, until_ts, reason, now, clean_meta)
    if isinstance(prev.get("groups"), dict) and prev["groups"]:
        entry["groups"] = dict(prev["groups"])
    cds[key] = entry


def quarantine_left(state_or_cds, email, now=None, group=None):
    if not email:
        return 0
    now = now if now is not None else time.time()
    cds = state_or_cds.get("account_cooldowns", state_or_cds) if isinstance(state_or_cds, dict) else {}
    if not isinstance(cds, dict):
        return 0
    info = cds.get(email.strip().lower())
    if not isinstance(info, dict):
        return 0
    norm_g = normalize_group(group) if group is not None else None
    if norm_g and norm_g != "all":
        groups = info.get("groups")
        if isinstance(groups, dict):
            g_info = groups.get(norm_g)
            g_until = (g_info.get("until") or 0) if isinstance(g_info, dict) else 0
            top_until = info.get("until") or 0
            return max(0, int(max(g_until, top_until) - now))
        return max(0, int((info.get("until") or 0) - now))
    max_until = info.get("until") or 0
    groups = info.get("groups")
    if isinstance(groups, dict):
        for g_info in groups.values():
            if isinstance(g_info, dict):
                max_until = max(max_until, g_info.get("until") or 0)
    return max(0, int(max_until - now))


def account_cooldown_until_set(state_or_cds, email, now=None):
    if not email:
        return []
    now = now if now is not None else time.time()
    cds = state_or_cds.get("account_cooldowns", state_or_cds) if isinstance(state_or_cds, dict) else {}
    if not isinstance(cds, dict):
        return []
    info = cds.get(email.strip().lower())
    if not isinstance(info, dict):
        return []
    untils = []
    top_until = info.get("until") or 0
    if top_until > now:
        untils.append(int(top_until))
    groups = info.get("groups")
    if isinstance(groups, dict):
        for g_info in groups.values():
            if isinstance(g_info, dict):
                g_until = g_info.get("until") or 0
                if g_until > now:
                    untils.append(int(g_until))
    return untils


def _above_threshold(eff, threshold):
    if eff is None:
        return False
    thresh_val = 0.15 if threshold is None else max(0.0, float(threshold))
    return eff > thresh_val


def _group_low_reset_times(acct, group, now, threshold=0.15):
    """Collect reset timestamps from low buckets and score reset_ts for a given group."""
    score = quota_score(acct, now=now, group=group, threshold=threshold)
    if not score["known"] or _above_threshold(score.get("effective_frac"), threshold):
        return score, []
    resets = []
    if score.get("reset_ts"):
        resets.append(score["reset_ts"])
    quota = (acct or {}).get("quota") or {}
    low_cutoff = 0.15 if threshold is None else max(0.0, float(threshold))
    chosen = select_group(quota, group)
    if chosen and normalize_group(chosen.get("display_name") or chosen.get("name") or chosen.get("group")) == normalize_group(group):
        for b in (chosen.get("buckets") or []):
            if not isinstance(b, dict):
                continue
            frac = b.get("remaining_fraction")
            if isinstance(frac, (int, float)) and float(frac) <= low_cutoff:
                rts = parse_iso_utc(b.get("reset_time"))
                if rts is not None:
                    resets.append(rts)
    return score, resets


_CLAUDE_LINE_RE = re.compile(r"(?i)(?:\bclaude\b|claude[-_/\s]|sonnet|opus|haiku)")
_GEMINI_LINE_RE = re.compile(r"(?i)(?:(?<!\.)\bgemini\b(?!\s*/)|(?<!\.)gemini[-_\s]|hydrogen|neon|carbon)")


def infer_429_group(acct, target_group, hit_reset_secs, now, threshold=0.15, tolerance_s=300, line_summary=""):
    """Infer which quota group a generic 429 error belongs to using line keywords or reset-time matching."""
    norm_target = normalize_group(target_group)
    if norm_target != "all" and line_summary:
        has_claude = bool(_CLAUDE_LINE_RE.search(line_summary))
        has_gemini = bool(_GEMINI_LINE_RE.search(line_summary))
        if has_claude and not has_gemini:
            return "claude", "line_keyword_claude"
        if has_gemini and not has_claude:
            return "gemini", "line_keyword_gemini"
    if not acct or not hit_reset_secs or hit_reset_secs <= 0 or norm_target == "all":
        return norm_target, "default"
    hit_reset_ts = float(now) + float(hit_reset_secs)
    target_score, target_resets = _group_low_reset_times(acct, norm_target, now, threshold=threshold)
    if any(abs(rts - hit_reset_ts) <= tolerance_s for rts in target_resets):
        return norm_target, "target_group_reset_match"
    target_alive = bool(
        target_score["known"]
        and (
            _above_threshold(target_score.get("effective_frac"), threshold)
            or ((target_score.get("effective_frac") or 0.0) > 0.0 and not target_score.get("zero_models"))
        )
    )
    if target_alive:
        quota = acct.get("quota") or {}
        other_cutoff = max(0.05, 0.15 if threshold is None else float(threshold))
        other_groups = []
        seen = set()
        for g in (quota.get("quota_groups") or []):
            if not isinstance(g, dict):
                continue
            other_g = normalize_group(g.get("display_name") or g.get("name") or g.get("group"))
            if other_g not in ("gemini", "claude") or other_g == norm_target or other_g in seen:
                continue
            seen.add(other_g)
            other_groups.append(other_g)
            _other_score, other_resets = _group_low_reset_times(acct, other_g, now, threshold=other_cutoff)
            if any(abs(rts - hit_reset_ts) <= tolerance_s for rts in other_resets):
                return other_g, "other_group_reset_match"
        # Snapshot lags up to ~5m behind a live 429: if target_group has no bucket
        # matching hit_reset_ts at any fraction, check other groups' future reset_time.
        _, target_any_resets = _group_low_reset_times(acct, norm_target, now, threshold=1.0)
        if not any(abs(rts - hit_reset_ts) <= tolerance_s for rts in target_any_resets):
            for other_g in other_groups:
                _, other_any_resets = _group_low_reset_times(acct, other_g, now, threshold=1.0)
                if any(rts > now and abs(rts - hit_reset_ts) <= tolerance_s for rts in other_any_resets):
                    return other_g, "other_group_any_reset_match"
    return norm_target, "default"


def _evaluate_false_429_fast_heal(state, em_low, norm_group, entry, acct, target_score, now):
    """Strict gate for inferred high-balance pending_window_confirm 429 cooldowns.

    Returns (eligible: bool, reason: str, obs_count: int, span_s: float).
    Updates distinct post-lock observation samples inside entry when fresh bucket data exists.
    """
    reason = str(entry.get("reason") or "")
    if reason not in FALSE_429_REASON_WHITELIST:
        return False, "reason_not_whitelisted", 0, 0.0
    if entry.get("source_conflict"):
        return False, "source_conflict", 0, 0.0
    if _entry_explicit_until(entry) > float(now):
        return False, "explicit_until_active", 0, 0.0
    if entry.get("reset_source") != "inferred":
        return False, "reset_source_%s" % str(entry.get("reset_source") or "missing"), 0, 0.0
    if entry.get("pending_window_confirm") is not True:
        return False, "not_pending_window_confirm", 0, 0.0
    if _false_429_heal_record(state, em_low, norm_group, now) is not None:
        return False, "heal_blocked_cooldown", 0, 0.0
    locked_eff = entry.get("locked_eff")
    locked_w5h = entry.get("locked_w5h_frac")
    if locked_eff is None or float(locked_eff) <= float(FALSE_429_HEALTHY_FLOOR) + 1e-12:
        return False, "locked_eff_not_healthy", 0, 0.0
    if locked_w5h is None or float(locked_w5h) <= float(FALSE_429_HEALTHY_FLOOR) + 1e-12:
        return False, "locked_w5h_not_healthy", 0, 0.0
    set_at = float(entry.get("set_at") or 0.0)
    if set_at <= 0.0:
        return False, "missing_set_at", 0, 0.0
    raw_locked_obs = entry.get("locked_observed_ts")
    if (
        isinstance(raw_locked_obs, bool)
        or not isinstance(raw_locked_obs, (int, float))
        or not math.isfinite(raw_locked_obs)
        or float(raw_locked_obs) <= 0.0
    ):
        return False, "missing_locked_observed_ts", 0, 0.0
    locked_obs = float(raw_locked_obs)
    if not target_score.get("known") or target_score.get("stale") or target_score.get("projected_reset"):
        return False, "untrusted_current_score", 0, 0.0
    cur_eff = target_score.get("effective_frac")
    cur_wk = target_score.get("weekly_frac")
    cur_w5h = target_score.get("w5h_frac")
    cur_mod = target_score.get("models_min_frac")
    if (
        cur_eff is None or float(cur_eff) <= float(FALSE_429_HEALTHY_FLOOR) + 1e-12
        or cur_wk is None or float(cur_wk) <= float(FALSE_429_HEALTHY_FLOOR) + 1e-12
        or cur_w5h is None or float(cur_w5h) <= float(FALSE_429_HEALTHY_FLOOR) + 1e-12
    ):
        return False, "current_quota_not_healthy", 0, 0.0
    if cur_mod is None or float(cur_mod) <= 0.0:
        return False, "models_missing_or_zero", 0, 0.0

    raw = extract_raw_5h_reset_snapshot(acct, group=norm_group)
    if not (raw.get("has_5h") and raw.get("has_weekly")):
        return False, "missing_required_buckets", 0, 0.0
    min_fresh_ts = max(set_at, locked_obs)
    h5_obs = float(raw.get("h5_observed_ts") or 0.0)
    wk_obs = float(raw.get("weekly_observed_ts") or 0.0)
    if h5_obs <= min_fresh_ts or wk_obs <= min_fresh_ts:
        return False, "buckets_not_fresh_after_lock", 0, 0.0

    h5_samples = [
        float(x)
        for x in (entry.get("false_429_h5_obs_samples") or [])
        if not isinstance(x, bool) and isinstance(x, (int, float)) and math.isfinite(x)
    ]
    wk_samples = [
        float(x)
        for x in (entry.get("false_429_wk_obs_samples") or [])
        if not isinstance(x, bool) and isinstance(x, (int, float)) and math.isfinite(x)
    ]
    if not any(abs(h5_obs - s) < 1e-6 for s in h5_samples):
        h5_samples.append(h5_obs)
        h5_samples.sort()
        entry["false_429_h5_obs_samples"] = h5_samples[-8:]
    if not any(abs(wk_obs - s) < 1e-6 for s in wk_samples):
        wk_samples.append(wk_obs)
        wk_samples.sort()
        entry["false_429_wk_obs_samples"] = wk_samples[-8:]

    obs_count = min(len(h5_samples), len(wk_samples))
    h5_span_s = (h5_samples[-1] - h5_samples[0]) if len(h5_samples) >= 2 else 0.0
    wk_span_s = (wk_samples[-1] - wk_samples[0]) if len(wk_samples) >= 2 else 0.0
    span_s = min(h5_span_s, wk_span_s)

    if (float(now) - set_at) < float(FALSE_429_MIN_OBSERVE_SECONDS):
        return False, "observe_window_too_short", obs_count, span_s
    if len(h5_samples) < 2 or len(wk_samples) < 2:
        return False, "insufficient_distinct_observations", obs_count, span_s
    if h5_span_s < float(FALSE_429_MIN_OBS_GAP_SECONDS) or wk_span_s < float(FALSE_429_MIN_OBS_GAP_SECONDS):
        return False, "observation_span_too_short", obs_count, span_s
    return True, "ok", obs_count, span_s


def reconcile_cooldowns(
    state,
    accounts_by_email,
    group,
    threshold,
    now=None,
    tolerance_s=300,
    stairs=None,
    allow_false_429_heal=False,
    emit_log=True,
):
    """Migrate legacy cross-group cooldowns and heal stale long locks contradicted by fresh snapshots."""
    now = now if now is not None else time.time()
    norm_group = normalize_group(group)
    cds = prune_cooldowns(state, now=now)
    if norm_group == "all" or not isinstance(accounts_by_email, dict):
        return []
    stair_active = bool(stairs) and norm_group == "gemini"
    heal_threshold = float(stairs[-1]) if stair_active else threshold
    healed = []
    for em_low, info in list(cds.items()):
        acct = accounts_by_email.get(em_low)
        if not acct:
            continue
        target_score = quota_score(acct, now=now, group=norm_group, threshold=heal_threshold)
        target_alive = bool(
            target_score["known"]
            and _above_threshold(target_score.get("effective_frac"), heal_threshold)
            and (not stair_active or not target_score.get("zero_models"))
        )
        has_groups = isinstance(info.get("groups"), dict) and bool(info["groups"])
        is_legacy = ("until" in info) and (not has_groups)

        # Case A: migrate legacy unscoped cooldown matching another depleted group's reset time.
        if (
            is_legacy
            and norm_group in ("gemini", "claude")
            and str(info.get("reason") or "") not in ("manual_rotate", "rotate_manual", "account_ineligible")
            and target_alive
            and (not target_score.get("stale"))
            and (not target_score.get("projected_reset"))
        ):
            other_g = "claude" if norm_group == "gemini" else "gemini"
            _other_score, other_resets = _group_low_reset_times(acct, other_g, now, threshold=threshold)
            legacy_until = int(info.get("until") or 0)
            if any(abs(rts - legacy_until) <= tolerance_s for rts in other_resets):
                migrated_entry = {
                    "until": legacy_until,
                    "reason": str(info.get("reason") or "migrated"),
                    "set_at": int(info.get("set_at") or 0),
                }
                legacy_exp = _entry_explicit_until(info)
                if legacy_exp > 0:
                    migrated_entry["explicit_until"] = legacy_exp
                    migrated_entry["until"] = max(legacy_until, legacy_exp)
                if info.get("reset_source") in _VALID_RESET_SOURCES:
                    migrated_entry["reset_source"] = str(info["reset_source"])
                cds[em_low] = {"groups": {other_g: migrated_entry}}
                healed.append((em_low, "migrated_to_%s" % other_g))
                continue

        # Case B: calibrate pending/under-locked 429 windows OR heal stale/misattributed long locks.
        entry = info if is_legacy else (info.get("groups") or {}).get(norm_group)
        if isinstance(entry, dict) and max(int(entry.get("until") or 0), _entry_explicit_until(entry)) > now:
            reason = str(entry.get("reason") or "")
            set_at = int(entry.get("set_at") or 0)
            explicit_until = _entry_explicit_until(entry)
            until = max(int(entry.get("until") or 0), explicit_until)
            if explicit_until > 0 and int(entry.get("until") or 0) < explicit_until:
                entry["until"] = explicit_until
            is_429_reason = (
                ("429" in reason)
                or reason in ("quota_error_429", "quota_error_429_stale_acp", "quota_429", "log_429")
            )
            # Phase 2: follow-up fresh snapshot confirms exact depleted window for active 429 locks.
            if (
                is_429_reason
                and target_score.get("known")
                and (not target_score.get("stale"))
                and (not target_score.get("projected_reset"))
                and float(target_score.get("newest_observed_ts") or 0) > set_at
            ):
                cal_wk_frac = target_score.get("weekly_frac")
                cal_wk_rts = target_score.get("weekly_reset_ts")
                cal_w5h_frac = target_score.get("w5h_frac")
                cal_w5h_rts = target_score.get("w5h_reset_ts")
                cal_mod_min = target_score.get("models_min_frac")
                cal_bn_rts = target_score.get("bottleneck_reset_ts") or target_score.get("reset_ts")
                pending = bool(entry.get("pending_window_confirm"))
                min_until = int(now + MIN_QUARANTINE_SECONDS)
                max_until = int(now + MAX_QUARANTINE_SECONDS)

                if cal_wk_frac is not None and float(cal_wk_frac) <= 0.0 and cal_wk_rts and cal_wk_rts > now:
                    target_until = max(min(max_until, max(min_until, int(cal_wk_rts))), explicit_until)
                    if pending or target_until > (until + 5):
                        entry["until"] = max(until, target_until, explicit_until)
                        if explicit_until > 0:
                            entry["explicit_until"] = explicit_until
                        entry["locked_weekly_frac"] = 0.0
                        entry["locked_eff"] = 0.0
                        entry["locked_bottleneck"] = "weekly"
                        entry["locked_weekly_reset_ts"] = int(cal_wk_rts)
                        entry["pending_window_confirm"] = False
                        healed.append((em_low, "calibrated_weekly_%s" % norm_group))
                        continue
                elif (
                    pending
                    and cal_w5h_frac is not None
                    and float(cal_w5h_frac) <= 0.0
                    and (cal_wk_frac is None or float(cal_wk_frac) > 0.0)
                    and cal_w5h_rts
                    and cal_w5h_rts > now
                ):
                    target_until = max(min(max_until, max(min_until, int(cal_w5h_rts))), explicit_until)
                    entry["until"] = target_until
                    if explicit_until > 0:
                        entry["explicit_until"] = explicit_until
                    entry["locked_eff"] = 0.0
                    entry["locked_bottleneck"] = "5h"
                    entry["locked_w5h_reset_ts"] = int(cal_w5h_rts)
                    if cal_wk_frac is not None:
                        entry["locked_weekly_frac"] = round(float(cal_wk_frac), 4)
                    entry["pending_window_confirm"] = False
                    healed.append((em_low, "calibrated_5h_%s" % norm_group))
                    continue
                elif (
                    pending
                    and cal_mod_min is not None
                    and float(cal_mod_min) <= 0.0
                    and cal_bn_rts
                    and cal_bn_rts > now
                ):
                    target_until = max(min(max_until, max(min_until, int(cal_bn_rts))), explicit_until)
                    entry["until"] = target_until
                    if explicit_until > 0:
                        entry["explicit_until"] = explicit_until
                    entry["locked_eff"] = 0.0
                    entry["locked_bottleneck"] = "model"
                    entry["pending_window_confirm"] = False
                    healed.append((em_low, "calibrated_model_%s" % norm_group))
                    continue

            # Phase 1/2: strict observation & optional one-shot fast heal for inferred high-balance 429 locks.
            # Runs strictly AFTER explicit zero-quota calibration so real depleted windows always win.
            if (
                reason in FALSE_429_REASON_WHITELIST
                and (entry.get("pending_window_confirm") is True or entry.get("reset_source") == "inferred")
            ):
                f429_ok, f429_reason, f429_obs_n, f429_span = _evaluate_false_429_fast_heal(
                    state, em_low, norm_group, entry, acct, target_score, now
                )
                alias = account_alias(em_low)
                if f429_ok:
                    if emit_log:
                        log(
                            "FALSE_429_HEAL_ELIGIBLE acct=%s group=%s obs_count=%d span_s=%.0f fast_heal_enabled=%s"
                            % (alias, norm_group, f429_obs_n, f429_span, bool(allow_false_429_heal))
                        )
                    if allow_false_429_heal:
                        if explicit_until > now:
                            entry["explicit_until"] = explicit_until
                            if until > explicit_until:
                                entry["until"] = explicit_until
                            continue
                        _record_false_429_heal_block(state, em_low, norm_group, until, now)
                        if is_legacy:
                            cds.pop(em_low, None)
                        else:
                            info["groups"].pop(norm_group, None)
                            if (not info["groups"]) and ((info.get("until") or 0) <= now):
                                cds.pop(em_low, None)
                        healed.append((em_low, "healed_false_429_%s" % norm_group))
                        continue
                else:
                    last_rej_r = entry.get("_last_f429_reject_reason")
                    last_rej_t = float(entry.get("_last_f429_reject_ts") or 0.0)
                    _perm_rej = f429_reason in (
                        "source_conflict",
                        "explicit_until_active",
                        "reason_not_whitelisted",
                        "missing_set_at",
                        "missing_locked_observed_ts",
                        "locked_eff_not_healthy",
                        "locked_w5h_not_healthy",
                    )
                    should_log_rej = emit_log and (
                        last_rej_r != f429_reason
                        or ((not _perm_rej) and (float(now) - last_rej_t) >= 300.0)
                    )
                    if should_log_rej:
                        entry["_last_f429_reject_reason"] = f429_reason
                        entry["_last_f429_reject_ts"] = float(now)
                        log(
                            "FALSE_429_HEAL_REJECTED acct=%s group=%s reason=%s obs_count=%d span_s=%.0f"
                            % (alias, norm_group, f429_reason, f429_obs_n, f429_span)
                        )

            is_legacy_threshold_stair_heal = bool(
                stair_active
                and reason in ("threshold_idle", "threshold_max_wait", "threshold_urgent", "threshold_cli")
                and set_at > 0
                and (until - set_at) > max(DEFAULT_QUARANTINE_SECONDS, STAIR_DEBOUNCE_SECONDS)
                and target_alive
                and (not target_score.get("projected_reset"))
            )
            is_stale_long_lock_heal = bool(
                reason not in ("manual_rotate", "rotate_manual", "account_ineligible")
                and set_at > 0
                and (until - set_at) > DEFAULT_QUARANTINE_SECONDS
                and target_alive
                and (not target_score.get("stale"))
                and (not target_score.get("projected_reset"))
                and target_score.get("has_weekly_bucket")
                and float(target_score.get("newest_observed_ts") or 0) > (set_at + 60)
            )
            if is_legacy_threshold_stair_heal or is_stale_long_lock_heal:
                locked_eff = entry.get("locked_eff")
                locked_wk_frac = entry.get("locked_weekly_frac")
                locked_wk_rts = entry.get("locked_weekly_reset_ts")
                locked_w5h_rts = entry.get("locked_w5h_reset_ts")
                locked_bn = entry.get("locked_bottleneck")
                cur_eff = target_score.get("effective_frac")
                cur_wk_frac = target_score.get("weekly_frac")
                cur_wk_rts = target_score.get("weekly_reset_ts")
                cur_w5h_rts = target_score.get("w5h_reset_ts")
                cur_models_min = target_score.get("models_min_frac")
                models_ok = (cur_models_min is None) or (cur_models_min > 0.0)

                wk_reset_advanced = bool(
                    locked_wk_rts is not None
                    and cur_wk_rts is not None
                    and (float(cur_wk_rts) - float(locked_wk_rts)) > STAIR_RECOVERY_RESET_ADVANCE_SECONDS
                )
                w5h_reset_advanced = bool(
                    locked_w5h_rts is not None
                    and cur_w5h_rts is not None
                    and (float(cur_w5h_rts) - float(locked_w5h_rts)) > STAIR_RECOVERY_RESET_ADVANCE_SECONDS
                )
                any_reset_advanced = wk_reset_advanced or w5h_reset_advanced
                low_to_healthy_rebound = bool(
                    locked_eff is not None
                    and float(locked_eff) <= 0.05
                    and cur_eff is not None
                    and float(cur_eff) > 0.20
                    and models_ok
                )

                is_weekly_lock = bool(
                    (locked_wk_frac is not None and float(locked_wk_frac) <= 0.0)
                    or (locked_bn == "weekly" and (locked_wk_frac is None or float(locked_wk_frac) <= 0.05))
                )
                if is_weekly_lock:
                    weekly_still_locked = bool(
                        (cur_wk_frac is not None and float(cur_wk_frac) <= 0.0)
                        or (
                            not wk_reset_advanced
                            and (locked_wk_rts is None or float(locked_wk_rts) > now)
                        )
                    )
                    if weekly_still_locked:
                        is_legacy_threshold_stair_heal = False
                        is_stale_long_lock_heal = False

                if is_429_reason and is_stale_long_lock_heal:
                    has_429_meta = any(
                        v is not None for v in (locked_eff, locked_wk_rts, locked_w5h_rts)
                    )
                    if has_429_meta and (not any_reset_advanced) and (not low_to_healthy_rebound):
                        is_stale_long_lock_heal = False

            if is_legacy_threshold_stair_heal or is_stale_long_lock_heal:
                if explicit_until > now:
                    entry["explicit_until"] = explicit_until
                    if until > explicit_until:
                        entry["until"] = explicit_until
                        healed.append((em_low, "clamped_to_explicit_%s" % norm_group))
                    continue
                if is_legacy:
                    cds.pop(em_low, None)
                else:
                    info["groups"].pop(norm_group, None)
                    if (not info["groups"]) and ((info.get("until") or 0) <= now):
                        cds.pop(em_low, None)
                healed.append((em_low, "healed_%s" % norm_group))
    return healed


def _is_consuming_quota(score):
    """True when non-projected quota is already partially consumed (< 100%) so reset will expire unused balance."""
    if not score or not score.get("known") or score.get("projected_reset"):
        return False
    for key in ("effective_frac", "w5h_frac", "weekly_frac"):
        val = score.get(key)
        if val is not None and val < 1.0 - 1e-9:
            return True
    return False


def _w5h_priority_key(score):
    """Return (w5h_band, w5h_reset_left_s) prioritizing fastest-resetting 5h quota.

    band 0: known, non-projected, future 5h reset > 0 (or model/5h bottleneck reset > 0)
            -> sort by w5h_reset_left_s ascending.
    band 1: known, non-projected, no future 5h reset -> 10**12.
    band 2: unknown or projected_reset -> 10**12.
    """
    if not score or not score.get("known") or score.get("projected_reset"):
        return (2, 10**12)
    w5_left = int(score.get("w5h_reset_left_s") or 0)
    if w5_left <= 0 and score.get("bottleneck_window") in ("5h", "model"):
        w5_left = int(score.get("bottleneck_reset_left_s") or 0)
    if w5_left > 0:
        return (0, w5_left)
    return (1, 10**12)


def _weekly_priority_key(score):
    """Return (band, reset_left_s) prioritizing fastest-resetting Gemini weekly quota.

    band 0: has weekly bucket (non-projected, whether 100% or < 100%) with a future
            weekly_reset_left_s > 0 -> sort by weekly_reset_left_s ascending so
            soon-to-reset weekly quota is used before it expires.
    band 1: no future weekly reset (no weekly bucket or weekly reset already expired),
            fallback to consuming 5h/model window -> prefer w5h_reset_left_s, else
            bottleneck_reset_left_s / reset_left_s ascending.
    band 2: unknown, projected_reset, or no future weekly/consuming reset -> 10**12.
    """
    if not score or not score.get("known") or score.get("projected_reset"):
        return (2, 10**12)
    wk_frac = score.get("weekly_frac")
    wk_left = int(score.get("weekly_reset_left_s") or 0)
    if (
        score.get("has_weekly_bucket")
        and wk_frac is not None
        and wk_left > 0
    ):
        return (0, wk_left)
    if _is_consuming_quota(score):
        w5_left = int(score.get("w5h_reset_left_s") or 0)
        fallback_left = w5_left if w5_left > 0 else int(score.get("bottleneck_reset_left_s") or score.get("reset_left_s") or 0)
        if fallback_left > 0:
            return (1, fallback_left)
    return (2, 10**12)


def _is_reset_waiting_score(score, threshold):
    return bool(
        score.get("known")
        and not _above_threshold(score.get("effective_frac"), threshold)
        and (score.get("reset_left_s") or 0) > 0
    )


def _pick_healthy_rank_key(item, threshold, norm_group, cds, now):
    acct, s = item
    q_left = quarantine_left(cds, acct.get("email"), now, group=norm_group)
    quarantined = 1 if (q_left > 0 or _is_reset_waiting_score(s, threshold)) else 0
    if not s["known"]:
        if norm_group == "gemini":
            return (quarantined, 2, 1, 1, 2, 10**12, 2, 10**12, 1, 0.0, 0.0, 0)
        return (quarantined, 2, 1, 1, 1, 0.0, 0.0, 0)
    below = 0 if _above_threshold(s["effective_frac"], threshold) else 1
    fresh = 0 if not s["stale"] else 1
    projected = 1 if s.get("projected_reset") else 0
    active_weekly_rank = 0 if (below == 0 and s.get("active_weekly_ready")) else 1
    eff = s["effective_frac"] if s["effective_frac"] is not None else 0.0
    w5 = s["weekly_5h"] if s["weekly_5h"] is not None else 0.0
    r_left = int(s.get("reset_left_s") or 0)
    if norm_group == "gemini":
        if below == 0:
            prio_band, imminent_key = _weekly_priority_key(s)
            w5h_band, w5h_left = _w5h_priority_key(s)
        else:
            prio_band, imminent_key = 2, 10**12
            w5h_band, w5h_left = 2, 10**12
        return (quarantined, below, fresh, projected, prio_band, imminent_key, w5h_band, w5h_left, active_weekly_rank, -eff, -w5, r_left)
    return (quarantined, below, fresh, projected, active_weekly_rank, -eff, -w5, r_left)


def _stair_rank_key(item):
    _acct, s = item
    fresh = 0 if not s["stale"] else 1
    projected = 1 if s.get("projected_reset") else 0
    prio_band, imminent_key = _weekly_priority_key(s)
    w5h_band, w5h_left = _w5h_priority_key(s)
    active_weekly_rank = 0 if s.get("active_weekly_ready") else 1
    eff = s["effective_frac"] if s["effective_frac"] is not None else 0.0
    w5 = s["weekly_5h"] if s["weekly_5h"] is not None else 0.0
    return (fresh, projected, prio_band, imminent_key, w5h_band, w5h_left, active_weekly_rank, -eff, -w5)


def _is_eligible_for_tier(acct, s, tier_floor, group, cds, now, gate_enabled=False, ent_state=None):
    em = (acct.get("email") or "").lower()
    if gate_enabled and not is_account_entitlement_eligible(ent_state, acct, now=now)[0]:
        return False
    if quarantine_left(cds, em, now, group=group) > 0:
        return False
    if not s.get("known"):
        return False
    eff = s.get("effective_frac")
    mod_min = s.get("models_min_frac")
    # 安全下限：T0% 阶梯允许只比 0% 高一点点的号成为目标，会切进“将死号”后干等重置。
    hard_floor = max(float(tier_floor), float(SAFE_TARGET_FLOOR))
    if eff is None or eff <= hard_floor + 1e-12:
        return False
    if mod_min is not None and mod_min <= 0.0:
        return False
    return True


def sort_pool_table(
    table,
    threshold=0.15,
    group="gemini",
    cooldowns=None,
    now=None,
    stairs=None,
    state=None,
    gate_enabled=None,
):
    """Return a new (acct, score) list sorted in exact switch priority order (read-only, no rows dropped)."""
    now = now if now is not None else time.time()
    cds = cooldowns if isinstance(cooldowns, dict) else {}
    norm_group = normalize_group(group)
    if gate_enabled is None:
        use_gate = bool(is_dual_model_gate_enabled() and isinstance(state, dict))
    else:
        use_gate = bool(gate_enabled)
    ent_state = state if isinstance(state, dict) else None
    if stairs:
        min_floor = float(stairs[-1])

        def _stair_table_key(item):
            acct, s = item
            unusable_rank = 0 if usable(acct) else 1
            em = (acct.get("email") or "").lower()
            q_left = quarantine_left(cds, em, now, group=norm_group)
            quarantined = 1 if q_left > 0 else 0
            if not s.get("known"):
                return (unusable_rank, quarantined, 1, 1, 1, 2, 10**12, 2, 10**12, 1, 0.0, 0.0)
            elig_floor = (
                0
                if _is_eligible_for_tier(acct, s, min_floor, norm_group, cds, now, gate_enabled=use_gate, ent_state=ent_state)
                else 1
            )
            return (unusable_rank, quarantined, elig_floor) + _stair_rank_key(item)

        return sorted(table, key=_stair_table_key)

    def _plain_table_key(item):
        acct, _s = item
        unusable_rank = 0 if usable(acct) else 1
        return (unusable_rank,) + _pick_healthy_rank_key(item, threshold, norm_group, cds, now)

    return sorted(table, key=_plain_table_key)


def pick_healthy(threshold, exclude_email=None, now=None, group="gemini", cooldowns=None, allow_fallback=False, state=None):
    now = now if now is not None else time.time()
    cds = cooldowns if isinstance(cooldowns, dict) else {}
    excl = (exclude_email or "").strip().lower()
    norm_group = normalize_group(group)
    thresh_val = 0.0 if threshold is None else max(0.0, float(threshold))
    safe_floor = 0.0 if thresh_val <= 0.0 else max(thresh_val, float(SAFE_TARGET_FLOOR))
    gate_enabled = is_dual_model_gate_enabled()
    ent_state = state if isinstance(state, dict) else (load_state() if gate_enabled else None)
    table = []
    for acct in list_accounts():
        if not usable(acct):
            continue
        score = quota_score(acct, now, group, threshold=threshold)
        table.append((acct, score))

    def _is_reset_waiting(s):
        return _is_reset_waiting_score(s, threshold)

    table.sort(key=lambda item: _pick_healthy_rank_key(item, threshold, norm_group, cds, now))
    for acct, s in table:
        em = (acct.get("email") or "").lower()
        if excl and em == excl:
            continue
        if gate_enabled and not is_account_entitlement_eligible(ent_state, acct, now=now)[0]:
            continue
        if quarantine_left(cds, em, now, group=group) > 0:
            continue
        mod_min = s.get("models_min_frac")
        if s["known"] and _above_threshold(s["effective_frac"], safe_floor) and (mod_min is None or mod_min > 0.0):
            return acct, s, table

    if allow_fallback:
        for acct, s in table:
            em = (acct.get("email") or "").lower()
            if excl and em == excl:
                continue
            if gate_enabled and not is_account_entitlement_eligible(ent_state, acct, now=now)[0]:
                continue
            if quarantine_left(cds, em, now, group=group) > 0:
                continue
            if s.get("tier_incompatible"):
                continue
            if _is_reset_waiting(s):
                continue
            if s["known"] and not _above_threshold(s["effective_frac"], threshold):
                continue
            return acct, s, table

    return None, None, table


def pick_rotate_candidate(
    threshold,
    exclude_email=None,
    now=None,
    group="gemini",
    cooldowns=None,
    gemini_guard=True,
    state=None,
):
    """Pick the best healthy candidate to rotate to, excluding current account.

    When rotating for a non-gemini group (e.g. claude/gpt) with gemini_guard=True,
    prefer a candidate whose gemini quota is also above threshold so the background
    gemini watch daemon will not immediately bounce it back.
    """
    now = now if now is not None else time.time()
    cds = cooldowns if isinstance(cooldowns, dict) else {}
    excl = (exclude_email or "").strip().lower()
    norm_group = normalize_group(group)
    gate_enabled = is_dual_model_gate_enabled()
    ent_state = state if isinstance(state, dict) else (load_state() if gate_enabled else None)

    fallback_acct, fallback_score, table = pick_healthy(
        threshold,
        exclude_email=exclude_email,
        now=now,
        group=group,
        cooldowns=cds,
        allow_fallback=False,
        state=ent_state,
    )
    if fallback_acct is None or norm_group == "gemini" or not gemini_guard:
        return fallback_acct, fallback_score, table, None

    for acct, s in table:
        em = (acct.get("email") or "").lower()
        if excl and em == excl:
            continue
        if gate_enabled and not is_account_entitlement_eligible(ent_state, acct, now=now)[0]:
            continue
        if quarantine_left(cds, em, now, group=group) > 0:
            continue
        if not (s["known"] and _above_threshold(s["effective_frac"], threshold)):
            continue
        if quarantine_left(cds, em, now, group="gemini") > 0:
            continue
        gem_s = quota_score(acct, now=now, group="gemini", threshold=threshold)
        if gem_s["known"] and _above_threshold(gem_s["effective_frac"], threshold):
            return acct, s, table, None

    return fallback_acct, fallback_score, table, "selected_account_gemini_below_threshold"


def parse_stair_thresholds(raw, group="gemini"):
    if normalize_group(group) != "gemini":
        return None
    if raw is None:
        return None
    if isinstance(raw, str):
        s = raw.strip().lower()
        if s in ("", "off", "none", "false"):
            return None
        parts = [p.strip() for p in s.split(",") if p.strip()]
    elif isinstance(raw, (list, tuple)):
        if not raw:
            return None
        parts = list(raw)
    else:
        return None
    vals = []
    seen = set()
    for p in parts:
        try:
            v = round(float(p), 4)
        except (TypeError, ValueError):
            continue
        if v < 0.0 or v > 1.0 or v in seen:
            continue
        seen.add(v)
        vals.append(v)
    if not vals:
        return None
    vals.sort(reverse=True)
    return tuple(vals)


def format_tier_label(floor):
    if floor is None:
        return "exhausted"
    return "T%.0f%%" % (float(floor) * 100.0)


def tier_index_for_eff(eff, stairs):
    if not stairs:
        return 0
    if eff is None:
        return len(stairs)
    for i, fl in enumerate(stairs):
        if eff > fl + 1e-12:
            return i
    return len(stairs)


def _safe_stage_idx(val, num_stairs):
    try:
        idx = int(val)
    except (TypeError, ValueError):
        idx = 0
    return min(max(0, idx), max(0, int(num_stairs) - 1))


def is_burn_through(score, burn_through_seconds=STAIR_BURN_THROUGH_SECONDS):
    if not _is_consuming_quota(score):
        return False
    eff = score.get("effective_frac")
    if eff is None or float(eff) <= 0.0 or score.get("zero_models"):
        return False
    if score.get("bottleneck_window") not in ("5h", "weekly", "model"):
        return False
    left_s = int(score.get("bottleneck_reset_left_s") or 0)
    return 0 < left_s <= int(burn_through_seconds)


def reconcile_gemini_stages(state, by_email, stairs, now=None):
    """Auto-reset gemini_stages entries back to stage 0 when quota genuinely recovers."""
    if not stairs or not isinstance(state, dict) or not isinstance(by_email, dict):
        return []
    stages = state.get("gemini_stages")
    if not isinstance(stages, dict) or not stages:
        return []
    now = now if now is not None else time.time()
    top_floor = float(stairs[0])
    resets = []
    for em_low, entry in list(stages.items()):
        if not isinstance(entry, dict):
            continue
        if _safe_stage_idx(entry.get("stage_idx", 0), len(stairs)) <= 0:
            continue
        acct = by_email.get((em_low or "").strip().lower())
        if not acct:
            continue
        s = quota_score(acct, now=now, group="gemini", threshold=top_floor)
        if not s.get("known"):
            continue
        cur_eff = s.get("effective_frac")
        cur_reset_ts = s.get("bottleneck_reset_ts") or s.get("reset_ts")
        prev_reset_ts = entry.get("reset_ts")
        prev_eff = entry.get("last_eff")

        reason = None
        if cur_eff is not None and cur_eff > top_floor + 1e-12:
            reason = "eff_above_top"
        elif (
            prev_reset_ts is not None
            and cur_reset_ts is not None
            and (float(cur_reset_ts) - float(prev_reset_ts)) > STAIR_RECOVERY_RESET_ADVANCE_SECONDS
        ):
            reason = "reset_advanced"
        elif (
            prev_eff is not None
            and cur_eff is not None
            and (float(cur_eff) - float(prev_eff)) >= STAIR_RECOVERY_EFF_JUMP - 1e-9
        ):
            reason = "eff_rebound"

        if reason:
            stages[em_low] = {
                "stage_idx": 0,
                "floor": round(top_floor, 4),
                "reset_ts": cur_reset_ts,
                "last_eff": None if cur_eff is None else round(float(cur_eff), 4),
                "updated_at": int(now),
            }
            resets.append((em_low, reason))
    return resets


def advance_gemini_stage(state, email, score, stairs, now=None):
    """Advance gemini_stages[email] ONLY when daemon auto-switches out on Gemini stair floor."""
    now = now if now is not None else time.time()
    em_low = (email or "").strip().lower()
    stages = state.setdefault("gemini_stages", {})
    cur = stages.get(em_low) if isinstance(stages.get(em_low), dict) else {}
    cur_idx = _safe_stage_idx(cur.get("stage_idx", 0), len(stairs))
    eff = score.get("effective_frac") if isinstance(score, dict) else None
    new_idx = len(stairs) - 1
    if eff is not None:
        for i in range(cur_idx + 1, len(stairs)):
            if stairs[i] < eff - 1e-12:
                new_idx = i
                break
    new_idx = max(cur_idx, new_idx)
    entry = {
        "stage_idx": new_idx,
        "floor": round(float(stairs[new_idx]), 4),
        "reset_ts": (score.get("bottleneck_reset_ts") or score.get("reset_ts")) if isinstance(score, dict) else None,
        "last_eff": None if eff is None else round(float(eff), 4),
        "updated_at": int(now),
    }
    stages[em_low] = entry
    return entry


def align_gemini_stage_on_enter(state, email, score, stairs, now=None):
    """Align gemini_stages[email] downward (higher stage_idx) when daemon auto-switches into a lower-tier account."""
    if not stairs or not isinstance(state, dict) or not email or not isinstance(score, dict):
        return None
    eff = score.get("effective_frac")
    if eff is None:
        return None
    now = now if now is not None else time.time()
    em_low = email.strip().lower()
    stages = state.setdefault("gemini_stages", {})
    cur = stages.get(em_low) if isinstance(stages.get(em_low), dict) else {}
    cur_idx = _safe_stage_idx(cur.get("stage_idx", 0), len(stairs)) if cur else 0
    target_idx = min(tier_index_for_eff(eff, stairs), len(stairs) - 1)
    if target_idx <= cur_idx:
        return None
    entry = {
        "stage_idx": target_idx,
        "floor": round(float(stairs[target_idx]), 4),
        "reset_ts": score.get("bottleneck_reset_ts") or score.get("reset_ts"),
        "last_eff": round(float(eff), 4),
        "updated_at": int(now),
    }
    stages[em_low] = entry
    return entry


def get_account_stage_info(state, email, score, stairs, burn_through_seconds=STAIR_BURN_THROUGH_SECONDS):
    em_low = (email or "").strip().lower()
    stages = state.get("gemini_stages") if isinstance(state, dict) else None
    entry = stages.get(em_low) if isinstance(stages, dict) else None
    stage_idx = _safe_stage_idx(entry.get("stage_idx", 0), len(stairs)) if isinstance(entry, dict) else 0
    base_floor = float(stairs[stage_idx])
    bt = is_burn_through(score, burn_through_seconds=burn_through_seconds)
    eff_floor = 0.0 if bt else base_floor
    bn_left = int(score.get("bottleneck_reset_left_s") or 0) if isinstance(score, dict) else 0
    return {
        "stage_idx": stage_idx,
        "stage_label": format_tier_label(base_floor),
        "base_floor": round(base_floor, 4),
        "floor": round(eff_floor, 4),
        "burn_through": bt,
        "bottleneck_window": score.get("bottleneck_window") if isinstance(score, dict) else None,
        "bottleneck_reset_ts": score.get("bottleneck_reset_ts") if isinstance(score, dict) else None,
        "bottleneck_reset_left_s": bn_left,
        "bottleneck_reset_left_human": format_duration_short(bn_left) if bn_left > 0 else "",
    }


def _tier_active_weekly_ready(score, tier_floor, now):
    if not score or not score.get("known") or score.get("projected_reset"):
        return False
    if not score.get("has_weekly_bucket"):
        return False
    wk = score.get("weekly_frac")
    wk_rts = score.get("weekly_reset_ts")
    w5h = score.get("w5h_frac")
    eff = score.get("effective_frac")
    return bool(
        wk is not None
        and (float(tier_floor) < wk < 1.0)
        and (wk_rts is not None and wk_rts > now)
        and (w5h is None or w5h > float(tier_floor))
        and (eff is not None and eff > float(tier_floor))
    )


def pick_healthy_stair(
    stairs,
    exclude_email=None,
    now=None,
    group="gemini",
    cooldowns=None,
    active_eff=None,
    require_upgrade=False,
    min_delta=STAIR_MIN_DELTA,
    active_reset_left_s=None,
    active_priority_band=None,
    state=None,
):
    now = now if now is not None else time.time()
    cds = cooldowns if isinstance(cooldowns, dict) else {}
    excl = (exclude_email or "").strip().lower()
    top_floor = float(stairs[0])
    min_floor = float(stairs[-1])
    gate_enabled = is_dual_model_gate_enabled()
    ent_state = state if isinstance(state, dict) else (load_state() if gate_enabled else None)
    table = []
    for acct in list_accounts():
        if not usable(acct):
            continue
        score = quota_score(acct, now, group, threshold=top_floor)
        table.append((acct, score))

    def _eligible_for_tier(acct, s, tier_floor):
        return _is_eligible_for_tier(acct, s, tier_floor, group, cds, now, gate_enabled=gate_enabled, ent_state=ent_state)

    def _stair_rank(item, _tier_floor=None):
        return _stair_rank_key(item)

    def _table_rank(item):
        acct, s = item
        em = (acct.get("email") or "").lower()
        q_left = quarantine_left(cds, em, now, group=group)
        quarantined = 1 if q_left > 0 else 0
        if not s.get("known"):
            return (quarantined, 1, 1, 1, 2, 10**12, 2, 10**12, 1, 0.0, 0.0)
        elig_floor = 0 if _eligible_for_tier(acct, s, min_floor) else 1
        return (quarantined, elig_floor) + _stair_rank(item)

    table.sort(key=_table_rank)

    pool_tier_floor = None
    for tier_floor in stairs:
        if any(_eligible_for_tier(acct, s, tier_floor) for acct, s in table):
            pool_tier_floor = float(tier_floor)
            break

    active_tier_idx = tier_index_for_eff(active_eff, stairs) if (require_upgrade and active_eff is not None) else None
    active_reset_left = int(active_reset_left_s or 0)
    active_band = (
        int(active_priority_band)
        if active_priority_band is not None
        else (0 if active_reset_left > 0 else 2)
    )
    candidates = []
    for acct, s in table:
        em = (acct.get("email") or "").lower()
        if excl and em == excl:
            continue
        if not _eligible_for_tier(acct, s, min_floor):
            continue
        if require_upgrade and active_eff is not None:
            eff = s.get("effective_frac")
            cand_tier_idx = tier_index_for_eff(eff, stairs)
            cand_band, cand_reset_left = _weekly_priority_key(s)
            faster_reset = bool(
                cand_band < 2
                and (
                    cand_band < active_band
                    or (
                        cand_band == active_band
                        and cand_reset_left > 0
                        and (active_reset_left <= 0 or (cand_reset_left + 600) < active_reset_left)
                    )
                )
            )
            if not (
                (cand_tier_idx < active_tier_idx)
                or ((eff - active_eff) >= float(min_delta) - 1e-9)
                or faster_reset
            ):
                continue
        candidates.append((acct, s))

    if candidates:
        candidates.sort(key=_stair_rank)
        picked_acct, picked_score = candidates[0]
        picked_t_idx = min(tier_index_for_eff(picked_score.get("effective_frac"), stairs), len(stairs) - 1)
        return picked_acct, picked_score, table, pool_tier_floor, float(stairs[picked_t_idx])

    return None, None, table, pool_tier_floor, None


def describe_table(
    table,
    desktop_email,
    cli_email,
    cooldowns=None,
    now=None,
    threshold=0.15,
    group=None,
    stairs=None,
    gemini_stages=None,
    burn_through_seconds=STAIR_BURN_THROUGH_SECONDS,
):
    now = now if now is not None else time.time()
    cds = cooldowns if isinstance(cooldowns, dict) else {}
    d_low = (desktop_email or "").strip().lower()
    c_low = (cli_email or "").strip().lower()
    stages_map = gemini_stages if isinstance(gemini_stages, dict) else {}
    rows = []
    for acct, s in table:
        em = acct.get("email") or ""
        em_low = em.lower()
        q_left = quarantine_left(cds, em_low, now, group=group)
        r_left = int(s.get("reset_left_s") or 0)
        bn_left = int(s.get("bottleneck_reset_left_s") or 0)
        wk_left = int(s.get("weekly_reset_left_s") or 0)
        w5h_left = int(s.get("w5h_reset_left_s") or 0)
        stair_extra = None
        if stairs:
            eff = s.get("effective_frac")
            t_idx = tier_index_for_eff(eff, stairs)
            t_floor = stairs[t_idx] if t_idx < len(stairs) else None
            st_entry = stages_map.get(em_low) if isinstance(stages_map.get(em_low), dict) else {}
            st_idx = _safe_stage_idx(st_entry.get("stage_idx", 0), len(stairs)) if st_entry else 0
            st_floor = float(stairs[st_idx])
            bt = is_burn_through(s, burn_through_seconds=burn_through_seconds)
            eff_floor = 0.0 if bt else round(st_floor, 4)
            stair_extra = {
                "tier_idx": t_idx,
                "tier_floor": None if t_floor is None else round(float(t_floor), 4),
                "tier_label": format_tier_label(t_floor),
                "stage_idx": st_idx,
                "stage_floor": round(st_floor, 4),
                "stage_label": format_tier_label(st_floor),
                "burn_through": bt,
                "effective_floor": eff_floor,
            }
            row_threshold = eff_floor
        else:
            row_threshold = threshold
        below = bool(s.get("known") and not _above_threshold(s.get("effective_frac"), row_threshold))
        lock_left = max(q_left, r_left if below else 0)
        row = {
            "email": em,
            "is_desktop_account": bool(d_low) and em_low == d_low,
            "is_cli_account": bool(c_low) and em_low == c_low,
            "weekly_5h": None if s["weekly_5h"] is None else round(s["weekly_5h"], 4),
            "min_frac": None if s["min_frac"] is None else round(s["min_frac"], 4),
            "models_min_frac": None if s["models_min_frac"] is None else round(s["models_min_frac"], 4),
            "effective_frac": None if s["effective_frac"] is None else round(s["effective_frac"], 4),
            "zero_models": list(s.get("zero_models") or []),
            "quarantine_left_s": q_left,
            "reset_ts": s.get("reset_ts"),
            "reset_left_s": r_left,
            "reset_left_human": format_duration_short(r_left) if r_left > 0 else "",
            "weekly_reset_left_s": wk_left,
            "weekly_reset_left_human": format_duration_short(wk_left) if wk_left > 0 else "",
            "w5h_reset_left_s": w5h_left,
            "w5h_reset_left_human": format_duration_short(w5h_left) if w5h_left > 0 else "",
            "bottleneck_window": s.get("bottleneck_window"),
            "bottleneck_reset_ts": s.get("bottleneck_reset_ts"),
            "bottleneck_reset_left_s": bn_left,
            "bottleneck_reset_left_human": format_duration_short(bn_left) if bn_left > 0 else "",
            "lock_left_s": lock_left,
            "lock_left_human": format_duration_short(lock_left) if lock_left > 0 else "",
            "below_threshold": below,
            "stale": s["stale"],
            "group": s.get("group_name"),
        }
        if stair_extra is not None:
            row.update(stair_extra)
        rows.append(row)
    return rows
