#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Comprehensive unit tests for Hydrogen+Neon dual-model entitlement hard gate."""

import base64
import contextlib
import datetime as _dt
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agy_follow_lib import (  # noqa: E402
    config,
    daemon_loop,
    engine,
    model_entitlement,
    quota,
    switch_decision,
    switcher,
)


def _make_jwt(email):
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"email": email}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pld}.sig"


def _acct(
    aid,
    email,
    *,
    w5h=0.90,
    weekly=0.90,
    gem_pct=90,
    disabled=False,
    banned=False,
    is_forbidden=False,
    id_token_email=None,
    refresh_token=None,
    now=None,
):
    now_ts = int(now or time.time())
    r_5h = _dt.datetime.fromtimestamp(now_ts + 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    r_wk = _dt.datetime.fromtimestamp(now_ts + 3 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "id": aid,
        "email": email,
        "disabled": disabled,
        "banned": banned,
        "validation_blocked": False,
        "token": {
            "access_token": "ya29.tok_" + aid,
            "refresh_token": refresh_token or ("1//ref_" + aid),
            "id_token": _make_jwt(id_token_email or email),
            "expiry_timestamp": now_ts + 7200,
            "project_id": "proj-" + aid,
        },
        "quota": {
            "is_forbidden": is_forbidden,
            "last_updated": now_ts,
            "models": [
                {"name": "gemini-4-hydrogen-high", "percentage": gem_pct, "reset_time": r_5h},
                {"name": "gemini-4-neon-high", "percentage": gem_pct, "reset_time": r_5h},
            ],
            "quota_groups": [
                {
                    "display_name": "Gemini",
                    "remaining_fraction": min(w5h, weekly),
                    "buckets": [
                        {"window": "5h", "remaining_fraction": w5h, "reset_time": r_5h, "observed_at": now_ts * 1000},
                        {"window": "weekly", "remaining_fraction": weekly, "reset_time": r_wk, "observed_at": now_ts * 1000},
                    ],
                }
            ],
        },
    }


def _native_payload(has_hydrogen=True, has_neon=True, extra_count=24, degraded_sonar=False):
    models = {}
    for i in range(extra_count):
        models[f"gemini-3.{i}-flash"] = {"displayName": f"Flash {i}", "model": f"MODEL_PLACEHOLDER_M{i+10}", "recommended": True}
    if degraded_sonar:
        models["gemini-4-hydrogen-sonar"] = {"model": "MODEL_PLACEHOLDER_M578", "recommended": True}
        return {"models": models, "tieredModelIds": {"flash": ["gemini-3.8-flash-tiered"]}}
    if has_hydrogen:
        models["gemini-4-hydrogen-high"] = {"displayName": "Gemini 4 Hydrogen (High)", "model": "MODEL_PLACEHOLDER_M525", "recommended": True}
        models["gemini-4-hydrogen-medium"] = {"displayName": "Gemini 4 Hydrogen (Medium)", "model": "MODEL_PLACEHOLDER_M526", "recommended": True}
    if has_neon:
        models["gemini-4-neon-high"] = {"displayName": "Gemini 4 Neon (High)", "model": "MODEL_PLACEHOLDER_M532", "recommended": True}
        models["gemini-4-neon-medium"] = {"displayName": "Gemini 4 Neon (Medium)", "model": "MODEL_PLACEHOLDER_M533", "recommended": True}
    return {
        "models": models,
        "defaultAgentModelId": "gemini-4-neon-high" if has_neon else "gemini-4-hydrogen-high",
        "agentModelSorts": [{"displayName": "Recommended", "groups": [{"modelIds": list(models.keys())[:5]}]}],
        "tieredModelIds": {"pro": ["gemini-4-hydrogen-tiered-xhigh"]},
    }


class _FakeResp:
    def __init__(self, body_dict):
        self._raw = json.dumps(body_dict).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class TestDualModelEntitlementGate(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="agy-dual-gate-")
        self.tools = os.path.join(self.root, "tools")
        self.gemini = os.path.join(self.root, "gemini")
        os.makedirs(os.path.join(self.tools, "accounts"), exist_ok=True)
        os.makedirs(os.path.join(self.gemini, "antigravity-cli", "cache"), exist_ok=True)
        self.cfg_path = os.path.join(self.root, "config.json")
        self.state_path = os.path.join(self.root, "state.json")
        self.lock_path = os.path.join(self.root, "follow.lock")
        self.log_path = os.path.join(self.root, "follow.log")
        self.old_env = dict(os.environ)
        os.environ.update({
            "AGY_FOLLOW_TOOLS_DIR": self.tools,
            "AGY_FOLLOW_GEMINI_DIR": self.gemini,
            "AGY_FOLLOW_CONFIG": self.cfg_path,
            "AGY_STATE_PATH": self.state_path,
            "AGY_ACTIVE_QUOTA_SNAPSHOT_PATH": os.path.join(self.root, "active-quota-snapshot.json"),
            "AGY_LOCK_PATH": self.lock_path,
            "AGY_FOLLOW_LOG_PATH": self.log_path,
            "AGY_DESKTOP_LS_LOG": os.path.join(self.root, "ls.log"),
            "AGY_FOLLOW_QUIET": "1",
            "AGY_NO_NOTIFY": "1",
            "AGY_NO_RELOAD_SIGNAL": "1",
            "AGY_NO_ACP_RELOAD": "1",
        })
        os.environ.pop("AGY_DUAL_MODEL_GATE", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        shutil.rmtree(self.root, ignore_errors=True)

    def _seed(self, accounts, cli_email=None):
        idx = {"current_account_id": accounts[0]["id"], "current_agy_account_id": accounts[0]["id"], "accounts": []}
        by_em = {}
        for a in accounts:
            with open(os.path.join(self.tools, "accounts", f"{a['id']}.json"), "w", encoding="utf-8") as fh:
                json.dump(a, fh)
            idx["accounts"].append({"id": a["id"], "email": a["email"]})
            by_em[a["email"]] = a
        with open(os.path.join(self.tools, "accounts.json"), "w", encoding="utf-8") as fh:
            json.dump(idx, fh)
        if cli_email:
            switcher.sync_cli_only(by_em[cli_email], no_reload=True, sync_cursor_flag=False, force=True)
        return by_em

    def _args(self, **kw):
        base = dict(
            mode="pool",
            source=None,
            group="gemini",
            threshold=0.15,
            urgent_threshold=0.05,
            stair_thresholds="0.20,0.10,0.05,0.00",
            burn_through_seconds=7200,
            idle_seconds=60.0,
            idle_max_wait=300.0,
            sync_cursor=True,
            no_reload=True,
            no_notify=True,
            cli_only=True,
            extra_log=[],
            force=False,
            pin_ttl=7200,
            expected_current="",
            rotate_reason="manual",
            quarantine_seconds=None,
            respect_busy=False,
            force_desktop=False,
            switch_to=None,
            json=True,
        )
        base.update(kw)
        return engine.argparse.Namespace(**base)

    def _mock_opener(self, token_map):
        calls = []

        def _open(req, timeout=10.0):
            auth = req.headers.get("Authorization") or req.headers.get("authorization") or ""
            tok = auth.replace("Bearer ", "").strip()
            calls.append((tok, req.headers.get("User-agent") or req.headers.get("User-Agent")))
            val = token_map.get(tok)
            if isinstance(val, Exception):
                raise val
            if callable(val):
                val = val()
            return _FakeResp(val)

        return _open, calls

    def test_01_enabled_by_default_and_classification_aliases_and_incomplete_guards(self):
        self.assertTrue(model_entitlement.is_dual_model_gate_enabled())
        self.assertTrue(config.get_effective_policy()["dual_model_gate"]["enabled"])

        ok_res = model_entitlement.classify_available_models(_native_payload(has_hydrogen=True, has_neon=True))
        self.assertEqual(ok_res["status"], "verified_dual_ok")
        self.assertTrue(ok_res["has_hydrogen"])
        self.assertTrue(ok_res["has_neon"])

        no_neon = model_entitlement.classify_available_models(_native_payload(has_hydrogen=True, has_neon=False))
        self.assertEqual(no_neon["status"], "confirmed_missing_neon")
        self.assertTrue(no_neon["has_hydrogen"])
        self.assertFalse(no_neon["has_neon"])

        # Incomplete list (<10 models) or degraded sonar-only list -> unknown (never ban)
        too_small = model_entitlement.classify_available_models({"models": {"gemini-4-hydrogen-high": {}}})
        self.assertEqual(too_small["status"], "unknown")
        self.assertEqual(too_small["reason"], "incomplete_model_list")

        degraded = model_entitlement.classify_available_models(_native_payload(degraded_sonar=True, extra_count=17))
        self.assertEqual(degraded["status"], "unknown")
        self.assertEqual(degraded["reason"], "incomplete_model_list_degraded_client")

        # Alias / placeholder matching without canonical name
        alias_payload = _native_payload(has_hydrogen=False, has_neon=False)
        alias_payload["models"]["h-alias"] = {"displayName": "Gemini 4 Hydrogen (High)", "model": "MODEL_PLACEHOLDER_M525"}
        alias_payload["models"]["n-alias"] = {"displayName": "Gemini 4 Neon (High)", "model": "MODEL_PLACEHOLDER_M532"}
        alias_res = model_entitlement.classify_available_models(alias_payload)
        self.assertEqual(alias_res["status"], "verified_dual_ok")

    def test_02_transient_errors_param_errors_and_identity_mismatch_never_ban_and_never_select(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", now=now)
        a2 = _acct("id-2", "acct2@example.com", now=now)
        a3 = _acct("id-3", "acct3@example.com", id_token_email="other@example.com", now=now)
        self._seed([a1, a2, a3], cli_email="acct1@example.com")

        # Bounded retry on TimeoutError, no retry on HTTP 400
        opener, calls = self._mock_opener({
            "ya29.tok_id-1": TimeoutError("timed out"),
            "ya29.tok_id-2": urllib.error.HTTPError("https://example.test", 400, "Bad Request", {}, None),
        })
        state = {}
        with mock.patch("urllib.request.urlopen", side_effect=opener), mock.patch("time.sleep"):
            res = model_entitlement.sync_pool_entitlements(state, [a1, a2, a3], now=now)

        # a1 retried max_retries=2 -> 3 attempts; a2 stopped on 400 -> 1 attempt; a3 failed identity pre-check -> 0 HTTP
        tok1_calls = [c for c in calls if c[0] == "ya29.tok_id-1"]
        tok2_calls = [c for c in calls if c[0] == "ya29.tok_id-2"]
        tok3_calls = [c for c in calls if c[0] == "ya29.tok_id-3"]
        self.assertEqual(len(tok1_calls), 3)
        self.assertEqual(len(tok2_calls), 1)
        self.assertEqual(len(tok3_calls), 0)
        self.assertEqual(res["newly_disabled"], [])

        for em in ("acct1@example.com", "acct2@example.com", "acct3@example.com"):
            entry = state["entitlement_gate"]["accounts"][em]
            self.assertEqual(entry["status"], "unknown")
            self.assertFalse(entry["policy_disabled"])

        # Unknown accounts must NEVER be newly selected
        picked, _, _ = quota.pick_healthy(0.15, now=now, state=state)
        self.assertIsNone(picked)

        # Active account being `unknown` must NOT trigger panic switch-out
        eval_res = switch_decision.evaluate_pool_once(self._args(), state, now=now, dry_run=False)
        self.assertEqual(eval_res["decision"], "pool_keep")
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")

    def test_03_persistent_disable_across_restart_clear_cooldowns_and_reimport_then_clean_recovery(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", now=now)
        a2 = _acct("id-2", "acct2@example.com", now=now)
        a3 = _acct("id-3", "acct3@example.com", now=now)
        self._seed([a1, a2, a3], cli_email="acct1@example.com")

        # Mark a2 excluded by user whitelist & a3 banned externally to verify recovery never clears other controls
        config.atomic_write_json(self.cfg_path, {"excluded_accounts": ["acct2@example.com"]})

        opener1, _ = self._mock_opener({
            "ya29.tok_id-1": _native_payload(has_hydrogen=True, has_neon=False),  # Only Hydrogen, missing Neon
            "ya29.tok_id-2": _native_payload(has_hydrogen=True, has_neon=True),
            "ya29.tok_id-3": _native_payload(has_hydrogen=True, has_neon=True),
        })
        with mock.patch("urllib.request.urlopen", side_effect=opener1):
            st = {}
            eval1 = switch_decision.evaluate_pool_once(self._args(), st, now=now, dry_run=False)

        # a1 disabled persistently; a2 blocked by whitelist; a3 switched in
        self.assertEqual(eval1["action"], "switched")
        self.assertEqual(eval1["target_account"], "acct3@example.com")
        self.assertEqual(switcher.cli_identity()[0], "acct3@example.com")
        persisted = config.load_state()
        self.assertTrue(persisted["entitlement_gate"]["accounts"]["acct1@example.com"]["policy_disabled"])
        self.assertEqual(
            persisted["entitlement_gate"]["accounts"]["acct1@example.com"]["policy_disabled_reason"],
            "missing_neon_only_hydrogen",
        )

        # --clear-cooldowns MUST NOT clear dual-model policy disable
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(daemon_loop.main(["--clear-cooldowns"]), 0)
        after_clear = config.load_state()
        self.assertTrue(after_clear["entitlement_gate"]["accounts"]["acct1@example.com"]["policy_disabled"])

        # Simulate external re-import of acct1 with new id/token, while network fails transiently -> ban MUST remain!
        a1_reimported = _acct("id-1-new", "acct1@example.com", refresh_token="1//ref_new_1", now=now + 100)
        os.remove(os.path.join(self.tools, "accounts", "id-1.json"))
        self._seed([a1_reimported, a2, a3])
        opener_fail, _ = self._mock_opener({
            "ya29.tok_id-1-new": TimeoutError("timed out"),
            "ya29.tok_id-2": _native_payload(has_hydrogen=True, has_neon=True),
            "ya29.tok_id-3": _native_payload(has_hydrogen=True, has_neon=True),
        })
        with mock.patch("urllib.request.urlopen", side_effect=opener_fail), mock.patch("time.sleep"):
            switch_decision.evaluate_pool_once(self._args(), config.load_state(), now=now + 100, dry_run=False)
        still_banned = config.load_state()
        self.assertTrue(still_banned["entitlement_gate"]["accounts"]["acct1@example.com"]["policy_disabled"])
        self.assertFalse(model_entitlement.is_account_entitlement_eligible(still_banned, a1_reimported)[0])

        # Now acct1 is re-imported again with Neon restored -> clears ONLY policy_disabled, preserves whitelist on acct2
        a1_restored = _acct("id-1-v3", "acct1@example.com", refresh_token="1//ref_v3", now=now + 200)
        os.remove(os.path.join(self.tools, "accounts", "id-1-new.json"))
        self._seed([a1_restored, a2, a3])
        opener_ok, _ = self._mock_opener({
            "ya29.tok_id-1-v3": _native_payload(has_hydrogen=True, has_neon=True),
            "ya29.tok_id-2": _native_payload(has_hydrogen=True, has_neon=True),
            "ya29.tok_id-3": _native_payload(has_hydrogen=True, has_neon=True),
        })
        with mock.patch("urllib.request.urlopen", side_effect=opener_ok):
            switch_decision.evaluate_pool_once(self._args(), config.load_state(), now=now + 200, dry_run=False)
        recovered_st = config.load_state()
        self.assertFalse(recovered_st["entitlement_gate"]["accounts"]["acct1@example.com"]["policy_disabled"])
        self.assertTrue(model_entitlement.is_account_entitlement_eligible(recovered_st, a1_restored)[0])
        # Whitelist exclusion on acct2 preserved!
        self.assertFalse(quota.usable(a2))

    def test_04_all_entry_paths_enforce_gate_and_no_candidate_alerts_without_switching(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", w5h=0.95, weekly=0.95, gem_pct=95, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, now=now)
        a3 = _acct("id-3", "acct3@example.com", w5h=0.80, weekly=0.80, gem_pct=80, now=now)
        self._seed([a1, a2, a3], cli_email="acct1@example.com")

        # Probe: a1 missing neon, a2 missing neon, a3 verified_dual_ok
        opener, calls = self._mock_opener({
            "ya29.tok_id-1": _native_payload(has_hydrogen=True, has_neon=False),
            "ya29.tok_id-2": _native_payload(has_hydrogen=True, has_neon=False),
            "ya29.tok_id-3": _native_payload(has_hydrogen=True, has_neon=True),
        })
        with mock.patch("urllib.request.urlopen", side_effect=opener):
            # Manual --switch-to missing-neon account must be rejected (rc=3)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_sw = switch_decision._handle_switch_to(self._args(switch_to="acct2@example.com"))
            self.assertEqual(rc_sw, 3)
            self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")

            # Verify TTL cache prevents high-frequency re-probing on unchanged accounts
            calls_before = len(calls)
            st = config.load_state()
            model_entitlement.sync_pool_entitlements(st, [a2], now=now + 5)
            self.assertEqual(len(calls), calls_before)

            # Manual --rotate from acct1 skips acct2 (missing neon) and picks acct3 (verified_dual_ok)
            buf_rot = io.StringIO()
            with contextlib.redirect_stdout(buf_rot):
                rc_rot = switch_decision._handle_rotate(self._args())
            self.assertEqual(rc_rot, 0)
            self.assertEqual(switcher.cli_identity()[0], "acct3@example.com")

        # Now make acct3 also lose Neon and run JIT -> must NOT switch to acct1/acct2, must alert and hold!
        a3_bad = _acct("id-3b", "acct3@example.com", refresh_token="1//ref_3b", now=now + 60)
        os.remove(os.path.join(self.tools, "accounts", "id-3.json"))
        self._seed([a1, a2, a3_bad])
        alerts = []
        opener_all_bad, _ = self._mock_opener({
            "ya29.tok_id-1": _native_payload(has_hydrogen=True, has_neon=False),
            "ya29.tok_id-2": _native_payload(has_hydrogen=True, has_neon=False),
            "ya29.tok_id-3b": _native_payload(has_hydrogen=True, has_neon=False),
        })
        with (
            mock.patch("urllib.request.urlopen", side_effect=opener_all_bad),
            mock.patch.object(model_entitlement, "emit_failure_alert", side_effect=lambda t, m, **kw: alerts.append((t, m))),
        ):
            rc_jit = switch_decision.run_jit(self._args())
        self.assertEqual(rc_jit, 0)
        self.assertEqual(switcher.cli_identity()[0], "acct3@example.com")
        self.assertEqual(len(alerts), 1)
        self.assertIn("dual-model gate", alerts[0][0])

    def test_05_verify_models_cli_exit_codes_and_redaction(self):
        now = int(time.time())
        a1 = _acct("id-1", "secret.one@example.com", now=now)
        a2 = _acct("id-2", "secret.two@example.com", now=now)
        self._seed([a1, a2], cli_email="secret.one@example.com")

        # All OK -> exit 0, zero plaintext emails/tokens in --redact --json output
        opener_ok, _ = self._mock_opener({
            "ya29.tok_id-1": _native_payload(has_hydrogen=True, has_neon=True),
            "ya29.tok_id-2": _native_payload(has_hydrogen=True, has_neon=True),
        })
        buf0 = io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=opener_ok), contextlib.redirect_stdout(buf0):
            rc0 = daemon_loop.main(["verify-models", "--cli-only", "--redact", "--json"])
        self.assertEqual(rc0, 0)
        raw0 = buf0.getvalue()
        self.assertNotIn("secret.one@example.com", raw0)
        self.assertNotIn("ya29.", raw0)
        self.assertEqual(json.loads(raw0)["dual_model_gate"]["summary"]["verified_dual_ok"], 2)

        # Non-active account missing Neon -> exit 2
        opener_partial, _ = self._mock_opener({
            "ya29.tok_id-1": _native_payload(has_hydrogen=True, has_neon=True),
            "ya29.tok_id-2": _native_payload(has_hydrogen=True, has_neon=False),
        })
        buf2 = io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=opener_partial), contextlib.redirect_stdout(buf2):
            rc2 = daemon_loop.main(["verify-models", "--cli-only", "--force", "--redact", "--json"])
        self.assertEqual(rc2, 2)

        # Active account missing Neon -> exit 3
        opener_bad_active, _ = self._mock_opener({
            "ya29.tok_id-1": _native_payload(has_hydrogen=True, has_neon=False),
            "ya29.tok_id-2": _native_payload(has_hydrogen=True, has_neon=True),
        })
        buf3 = io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=opener_bad_active), contextlib.redirect_stdout(buf3):
            rc3 = daemon_loop.main(["verify-models", "--cli-only", "--force", "--redact", "--json"])
        self.assertEqual(rc3, 3)


if __name__ == "__main__":
    unittest.main()
