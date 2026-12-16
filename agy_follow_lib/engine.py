# -*- coding: utf-8 -*-
"""Compatibility facade for agy-account-follow v4 modular pool architecture."""

import argparse

from .cooldown_policy import (
    _classify_delayed_prev_hit,
    _format_manual_pin_status,
    _hit_is_claude_for_pin,
    _is_claude_realtime_exhausted,
    _is_pin_expired,
    _quarantine_secs_from_score,
    _resolve_pin_ttl,
    _safe_sync_cli_only,
)
from .model_entitlement import (
    classify_available_models,
    fetch_account_models_readonly,
    is_account_entitlement_eligible,
    is_active_account_confirmed_invalid,
    is_dual_model_gate_enabled,
    summarize_pool_entitlements,
    sync_pool_entitlements,
)
from .daemon_loop import (
    CONSECUTIVE_ERROR_ALERT_THRESHOLD,
    build_parser,
    main,
    run_watch,
)
from .quota_probe import (
    QUOTA_SCHEMA_VERSION,
    STATUS_SCHEMA_VERSION,
    _empty_score,
    _pool_mtime_signature,
    _print_check,
    format_quota_table,
    format_status_table,
    probe_model_quota,
    probe_pool_status,
    resolve_model_group,
)
from .switch_decision import (
    _evaluate_legacy,
    _handle_rotate,
    _handle_switch_to,
    _handle_unpin,
    _log_pool_exhausted,
    evaluate_pool_once,
    run_jit,
)

__all__ = [
    "CONSECUTIVE_ERROR_ALERT_THRESHOLD",
    "QUOTA_SCHEMA_VERSION",
    "STATUS_SCHEMA_VERSION",
    "_classify_delayed_prev_hit",
    "_empty_score",
    "_evaluate_legacy",
    "_format_manual_pin_status",
    "_handle_rotate",
    "_handle_switch_to",
    "_handle_unpin",
    "_hit_is_claude_for_pin",
    "_is_claude_realtime_exhausted",
    "_is_pin_expired",
    "_log_pool_exhausted",
    "_pool_mtime_signature",
    "_print_check",
    "_quarantine_secs_from_score",
    "_resolve_pin_ttl",
    "_safe_sync_cli_only",
    "argparse",
    "build_parser",
    "classify_available_models",
    "evaluate_pool_once",
    "fetch_account_models_readonly",
    "format_quota_table",
    "format_status_table",
    "is_account_entitlement_eligible",
    "is_active_account_confirmed_invalid",
    "is_dual_model_gate_enabled",
    "main",
    "probe_model_quota",
    "probe_pool_status",
    "resolve_model_group",
    "run_jit",
    "run_watch",
    "summarize_pool_entitlements",
    "sync_pool_entitlements",
]
