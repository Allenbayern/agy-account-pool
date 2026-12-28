#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for Account ineligible / location unavailable / eligibility check failed handling."""

import base64
import datetime as _dt
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agy_follow_lib import (  # noqa: E402
    config,
    cooldown_policy,
    engine,
    monitor,
    quota,
    switcher,
)


def _make_jwt(email):
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"email": email}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pld}.sig"


def _acct(aid, email, w5h=1.0, weekly=1.0, gem_pct=100, claude_pct=100, now=None):
    now_ts = int(now or time.time())
    reset_5h = _dt.datetime.fromtimestamp(now_ts + 3 * 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    reset_wk = _dt.datetime.fromtimestamp(now_ts + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "id": aid,
        "email": email,
        "disabled": False,
        "proxy_disabled": True,
        "token": {
            "access_token": "ya29.tok_" + aid,
            "refresh_token": "1//ref_" + aid,
            "id_token": _make_jwt(email),
            "expiry_timestamp": now_ts + 7200,
        },
        "quota": {
            "last_updated": now_ts,
            "models": [
                {"name": "gemini-4-hydrogen", "percentage": gem_pct, "reset_time": reset_5h},
                {"name": "gemini-4-neon", "percentage": gem_pct, "reset_time": reset_5h},
                {"name": "claude-sonnet-4-5", "percentage": claude_pct, "reset_time": reset_5h},
            ],
            "quota_groups": [
                {
                    "display_name": "Gemini",
                    "remaining_fraction": min(w5h, weekly),
                    "buckets": [
                        {"window": "weekly", "remaining_fraction": weekly, "reset_time": reset_wk, "observed_at": now_ts * 1000},
                        {"window": "5h", "remaining_fraction": w5h, "reset_time": reset_5h, "observed_at": now_ts * 1000},
                    ],
                },
                {
                    "display_name": "Claude",
                    "remaining_fraction": claude_pct / 100.0,
                    "buckets": [
                        {"window": "weekly", "remaining_fraction": claude_pct / 100.0, "reset_time": reset_wk, "observed_at": now_ts * 1000},
                    ],
                },
            ],
        },
    }


REAL_INELIGIBLE_WARN = (
    "W1225 14:14:31.073446     121 server_oauth.go:259] Account ineligible: "
    "Your current account is not eligible for Antigravity, because it is not currently available in your location."
)
REAL_INELIGIBLE_ERR = (
    "E1225 14:14:31.090425       1 printmode.go:318] Print mode: eligibility check failed: "
    "Eligibility check failed: Your current account is not eligible for Antigravity, "
    "because it is not currently available in your location."
)


class TestAccountIneligibleHandling(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="agy-inelig-test-")
        self.tools = os.path.join(self.root, "tools")
        self.gemini = os.path.join(self.root, "gemini")
        self.cli_logs = os.path.join(self.gemini, "antigravity-cli", "log")
        self.sessions = os.path.join(self.root, "orca-sessions")
        os.makedirs(os.path.join(self.tools, "accounts"), exist_ok=True)
        os.makedirs(os.path.join(self.gemini, "antigravity-cli", "cache"), exist_ok=True)
        os.makedirs(self.cli_logs, exist_ok=True)
        os.makedirs(self.sessions, exist_ok=True)

        self.cfg_path = os.path.join(self.root, "config.json")
        self.log_path = os.path.join(self.root, "follow.log")
        self.state_path = os.path.join(self.root, "state.json")
        self.lock_path = os.path.join(self.root, "follow.lock")

        self.old_env = dict(os.environ)
        os.environ.update(
            {
                "AGY_FOLLOW_TOOLS_DIR": self.tools,
                "AGY_FOLLOW_GEMINI_DIR": self.gemini,
                "AGY_FOLLOW_CONFIG": self.cfg_path,
                "AGY_FOLLOW_LOG_PATH": self.log_path,
                "AGY_STATE_PATH": self.state_path,
                "AGY_LOCK_PATH": self.lock_path,
                "AGY_DESKTOP_LS_LOG": os.path.join(self.root, "ls.log"),
                "AGY_FOLLOW_QUIET": "1",
                "AGY_NO_NOTIFY": "1",
                "AGY_NO_RELOAD_SIGNAL": "1",
                "AGY_NO_ACP_RELOAD": "1",
                "AGY_DUAL_MODEL_GATE": "0",
                "XDG_STATE_HOME": os.path.join(self.root, "xdg_state"),
            }
        )
        monitor._DIR_CACHE.clear()

    def tearDown(self):
        monitor._DIR_CACHE.clear()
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
            json=True,
        )
        base.update(kw)
        return engine.argparse.Namespace(**base)

    def _mk_cli_log(self, filename, content, mtime=None):
        p = os.path.join(self.cli_logs, filename)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        if mtime is not None:
            os.utime(p, (mtime, mtime))
        return p

    def test_1_line_classifier_matches_real_and_ignores_noise(self):
        self.assertTrue(monitor.is_account_ineligible_line(REAL_INELIGIBLE_WARN, source="cli"))
        self.assertTrue(monitor.is_account_ineligible_line(REAL_INELIGIBLE_ERR, source="cli"))
        self.assertTrue(
            monitor.is_account_ineligible_line(
                "Error: Account ineligible: Your current account is not eligible for Antigravity",
                extra_source=True,
                source="extra",
            )
        )
        # Transient network errors must NOT match
        self.assertFalse(
            monitor.is_account_ineligible_line(
                'W1219 22:16:54.387233 245 server_oauth.go:591] Eligibility check attempt 3 failed transiently, '
                'retrying in 4s: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": '
                "dial tcp: lookup daily-cloudcode-pa.googleapis.com: no such host",
                source="cli",
            )
        )
        self.assertFalse(
            monitor.is_account_ineligible_line(
                "W1223 10:05:36.322706 300 server_oauth.go:621] Eligibility check attempt 1 failed transiently, "
                "retrying in 1s: net/http: TLS handshake timeout",
                source="cli",
            )
        )
        # invalid_grant wrapped in eligibility check belongs to auth/fatal classifier, not ineligible
        ig_line = (
            'E1225 10:21:17.730995 1 printmode.go:318] Print mode: eligibility check failed: '
            'Eligibility check failed: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist": '
            'oauth2: "invalid_grant" "Bad Request"'
        )
        self.assertFalse(monitor.is_account_ineligible_line(ig_line, source="cli"))
        self.assertEqual(monitor.classify_fatal_risk_line(ig_line), "invalid_grant")
        # LLM monitor / runner noise must NOT match
        self.assertFalse(
            monitor.is_account_ineligible_line(
                'I1225 14:15:00.000 1 runner.go:956] Monitor sir_flash_lite: "Account ineligible"',
                source="cli",
            )
        )
        self.assertFalse(monitor.is_account_ineligible_line("I1225 14:15:00.000 1 server.go:1] ok", source="cli"))

    def test_2_historical_cli_logs_ignored_fresh_cli_log_caught_and_switches(self):
        now = int(time.time())
        a1 = _acct("id-1", "bad@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        a2 = _acct("id-2", "good@example.com", w5h=0.9, weekly=0.9, gem_pct=90, now=now)
        self._seed([a1, a2], cli_email="bad@example.com")

        cli_glob = os.path.join(self.cli_logs, "cli-*.log")
        # Historical log written 10 minutes ago must NOT trigger on watcher startup/restart
        self._mk_cli_log(
            "cli-20261225_140000.log",
            (
                "I1225 14:00:00.000 1 server_oauth.go:390] applyAuthResult: email=bad@example.com, authMethod=consumer\n"
                + REAL_INELIGIBLE_WARN
                + "\n"
                + REAL_INELIGIBLE_ERR
                + "\n"
            ),
            mtime=now - 600,
        )
        state = {"daemon_start_ts": now - 10}
        hits_hist, fatals_hist = monitor.scan_logs_for_events(
            state, now=now, init_to_eof=True, cli_only=True, extra_logs=[cli_glob], daemon_start_ts=now - 10
        )
        self.assertEqual(hits_hist, [])
        self.assertEqual(fatals_hist, [])
        self.assertEqual(switcher.cli_identity()[0], "bad@example.com")

        # Fresh CLI log created after daemon_start_ts MUST be scanned from offset 0
        self._mk_cli_log(
            "cli-20261225_141426.log",
            (
                "I1225 14:14:26.762 1 server_oauth.go:390] applyAuthResult: email=bad@example.com, authMethod=consumer\n"
                + REAL_INELIGIBLE_WARN
                + "\n"
                + REAL_INELIGIBLE_ERR
                + "\n"
            ),
            mtime=now,
        )
        hits_new, _ = monitor.scan_logs_for_events(
            state, now=now + 1, init_to_eof=True, cli_only=True, extra_logs=[cli_glob], daemon_start_ts=now - 10
        )
        self.assertEqual(len(hits_new), 2)
        self.assertTrue(all(h.get("kind") == "account_ineligible" for h in hits_new))
        self.assertTrue(all(h.get("source") == "cli" for h in hits_new))
        self.assertTrue(all(h.get("log_email") == "bad@example.com" for h in hits_new))

        res = engine.evaluate_pool_once(
            self._args(extra_log=[cli_glob]),
            state,
            now=now + 1,
            dry_run=False,
            pre_hits=hits_new,
        )
        self.assertEqual(res["decision"], "account_ineligible_switch")
        self.assertEqual(res["action"], "switched")
        self.assertEqual(switcher.cli_identity()[0], "good@example.com")

        # Long cooldown applied top-level across all groups
        q_gem = quota.quarantine_left(state, "bad@example.com", now=now + 1, group="gemini")
        q_cla = quota.quarantine_left(state, "bad@example.com", now=now + 1, group="claude")
        self.assertGreaterEqual(q_gem, config.DEFAULT_INELIGIBLE_QUARANTINE_SECONDS - 5)
        self.assertGreaterEqual(q_cla, config.DEFAULT_INELIGIBLE_QUARANTINE_SECONDS - 5)
        self.assertEqual(state["account_cooldowns"]["bad@example.com"]["reason"], "account_ineligible")

        # Next cycle with fresh 100% snapshot MUST NOT heal the ineligible cooldown or switch back
        a1_fresh = _acct("id-1", "bad@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now + 3600)
        a2_low = _acct("id-2", "good@example.com", w5h=0.18, weekly=0.8, gem_pct=18, now=now + 3600)
        self._seed([a1_fresh, a2_low], cli_email="good@example.com")
        res2 = engine.evaluate_pool_once(
            self._args(extra_log=[cli_glob]),
            state,
            now=now + 3600,
            dry_run=False,
            pre_hits=[],
        )
        self.assertEqual(switcher.cli_identity()[0], "good@example.com")
        self.assertNotEqual(res2["target_account"], "bad@example.com")
        self.assertGreater(quota.quarantine_left(state, "bad@example.com", now=now + 3600, group="gemini"), 3600)

    def test_3_bypasses_l1_but_respects_l2_freeze(self):
        now = int(time.time())
        a1 = _acct("id-1", "bad@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        a2 = _acct("id-2", "good@example.com", w5h=0.9, weekly=0.9, gem_pct=90, now=now)
        self._seed([a1, a2], cli_email="bad@example.com")

        state = {}
        cooldown_policy.record_auto_switch(state, now=now - 120, no_notify=True)
        cooldown_policy.record_auto_switch(state, now=now - 60, no_notify=True)
        cooldown_policy.record_auto_switch(state, now=now - 10, no_notify=True)
        self.assertTrue(cooldown_policy.get_circuit_breaker_status(state, now=now)["l1_open"])

        hit = {
            "kind": "account_ineligible",
            "source": "cli",
            "path": "/x/cli-1.log",
            "log_email": "bad@example.com",
            "line_summary": REAL_INELIGIBLE_WARN,
            "reset_secs": None,
            "detected_at": now,
        }
        res = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False, pre_hits=[hit])
        self.assertEqual(res["decision"], "account_ineligible_switch")
        self.assertEqual(res["action"], "switched")
        self.assertEqual(switcher.cli_identity()[0], "good@example.com")

        # Under L2 RISK_FREEZE, auto-switch stays frozen
        self._seed([a1, a2], cli_email="bad@example.com")
        state2 = {}
        cooldown_policy.record_fatal_risk_hits(
            state2, [{"kind": "uberproxy", "log_email": "bad@example.com"}], now=now, no_notify=True
        )
        res2 = engine.evaluate_pool_once(self._args(), state2, now=now, dry_run=False, pre_hits=[hit])
        self.assertEqual(res2["decision"], "risk_freeze_hold")
        self.assertEqual(switcher.cli_identity()[0], "bad@example.com")

    def test_4_stale_cli_ineligible_and_same_batch_exclusion(self):
        now = int(time.time())
        a1 = _acct("id-1", "active@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        a2 = _acct("id-2", "stale@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        a3 = _acct("id-3", "healthy@example.com", w5h=0.8, weekly=0.8, gem_pct=80, now=now)
        self._seed([a1, a2, a3], cli_email="active@example.com")

        # Stale ineligible log only quarantines old account; active stays untouched
        state = {}
        stale_hit = {
            "kind": "account_ineligible",
            "source": "cli",
            "path": "/x/cli-old.log",
            "log_email": "stale@example.com",
            "line_summary": REAL_INELIGIBLE_ERR,
            "reset_secs": None,
            "detected_at": now,
        }
        res = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False, pre_hits=[stale_hit])
        self.assertEqual(res["decision"], "stale_account_ineligible_isolated")
        self.assertEqual(res["action"], "none")
        self.assertEqual(switcher.cli_identity()[0], "active@example.com")
        self.assertGreater(quota.quarantine_left(state, "stale@example.com", now=now), 3600)

        # Same-batch: stale@ (100% quota) + active@ both ineligible -> MUST skip stale@ and pick healthy@ (80%)
        state2 = {}
        active_hit = {
            "kind": "account_ineligible",
            "source": "cli",
            "path": "/x/cli-act.log",
            "log_email": "active@example.com",
            "line_summary": REAL_INELIGIBLE_WARN,
            "reset_secs": None,
            "detected_at": now,
        }
        res2 = engine.evaluate_pool_once(
            self._args(), state2, now=now, dry_run=False, pre_hits=[stale_hit, active_hit]
        )
        self.assertEqual(res2["decision"], "account_ineligible_switch")
        self.assertEqual(switcher.cli_identity()[0], "healthy@example.com")
        self.assertGreater(quota.quarantine_left(state2, "stale@example.com", now=now), 3600)
        self.assertGreater(quota.quarantine_left(state2, "active@example.com", now=now), 3600)

    def test_5_extra_log_expands_cli_logs_beyond_top_3(self):
        now = int(time.time())
        cli_glob = os.path.join(self.cli_logs, "cli-*.log")
        # 4 newer benign logs + 1 slightly older ineligible log (still after daemon_start_ts)
        self._mk_cli_log(
            "cli-20261225_141000.log",
            (
                "I1225 14:10:00.000 1 server_oauth.go:390] applyAuthResult: email=oldbad@example.com, authMethod=consumer\n"
                + REAL_INELIGIBLE_WARN
                + "\n"
            ),
            mtime=now - 2,
        )
        for i in range(4):
            self._mk_cli_log(
                f"cli-20261225_14110{i}.log",
                f"I1225 14:11:0{i}.000 1 server.go:1] benign line\n",
                mtime=now + i,
            )

        state = {"daemon_start_ts": now - 10}
        hits, _ = monitor.scan_logs_for_events(
            state, now=now + 5, init_to_eof=True, cli_only=True, extra_logs=[cli_glob], daemon_start_ts=now - 10
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["source"], "cli")
        self.assertEqual(hits[0]["kind"], "account_ineligible")
        self.assertEqual(hits[0]["log_email"], "oldbad@example.com")

    def test_6_manual_pin_cleared_and_acp_unattributed_ignored(self):
        now = int(time.time())
        a1 = _acct("id-1", "bad@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        a2 = _acct("id-2", "good@example.com", w5h=0.9, weekly=0.9, gem_pct=90, now=now)
        self._seed([a1, a2], cli_email="bad@example.com")

        # Manual pin active on bad@ must be cleared on post-pin ineligible hit
        state = {
            "manual_pin": {
                "email": "bad@example.com",
                "pinned_at": now - 60,
                "expires_at": now + 3600,
                "ttl_seconds": 3660,
                "source": "cli",
            }
        }
        hit = {
            "kind": "account_ineligible",
            "source": "cli",
            "path": "/x/cli-1.log",
            "log_email": "bad@example.com",
            "line_summary": REAL_INELIGIBLE_WARN,
            "reset_secs": None,
            "detected_at": now,
        }
        res = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False, pre_hits=[hit])
        self.assertEqual(res["decision"], "account_ineligible_switch")
        self.assertNotIn("manual_pin", state)
        self.assertEqual(switcher.cli_identity()[0], "good@example.com")

        # Unattributed ACP ineligible hit must be ignored
        self._seed([a1, a2], cli_email="bad@example.com")
        state2 = {}
        acp_hit = {
            "kind": "account_ineligible",
            "source": "acp",
            "path": "/x/acp-1.log",
            "log_email": None,
            "acp_pid": 12345,
            "line_summary": REAL_INELIGIBLE_WARN,
            "reset_secs": None,
            "detected_at": now,
        }
        res2 = engine.evaluate_pool_once(self._args(), state2, now=now, dry_run=False, pre_hits=[acp_hit])
        self.assertEqual(res2["decision"], "acp_ineligible_unattributed")
        self.assertEqual(switcher.cli_identity()[0], "bad@example.com")

    def test_7_service_and_plist_templates_include_cli_log_glob(self):
        with open(os.path.join(ROOT, "templates", "agy-account-follow.service.tmpl"), "r", encoding="utf-8") as fh:
            sd_tmpl = fh.read()
        self.assertIn('--extra-log "{{HOME}}/.gemini/antigravity-cli/log/cli-*.log"', sd_tmpl)
        with open(os.path.join(ROOT, "templates", "com.agy.account-follow.plist.tmpl"), "r", encoding="utf-8") as fh:
            pl_tmpl = fh.read()
        self.assertIn("{{HOME}}/.gemini/antigravity-cli/log/cli-*.log", pl_tmpl)

    def test_8_transient_fetch_available_models_eof_ignored(self):
        eof_line = (
            'E1226 17:34:28.608116 1 printmode.go:318] Print mode: eligibility check failed: '
            'Eligibility check failed: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels": EOF'
        )
        self.assertFalse(monitor.is_account_ineligible_line(eof_line, source="cli"))
        self.assertFalse(
            monitor.is_account_ineligible_line(
                'E1226 17:34:28.608116 1 printmode.go:318] Print mode: eligibility check failed: connection reset by peer',
                source="cli",
            )
        )
        self.assertFalse(
            monitor.is_account_ineligible_line(
                'E1226 17:34:28.608116 1 printmode.go:318] Print mode: eligibility check failed: unexpected EOF',
                source="cli",
            )
        )

    def test_9_same_ineligible_account_burst_debounced_and_does_not_trip_l1(self):
        now = int(time.time())
        bad = _acct("id-bad", "bad@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        good = _acct("id-good", "good@example.com", w5h=0.9, weekly=0.9, gem_pct=90, now=now)
        state = {}

        def _hit(ts):
            return {
                "kind": "account_ineligible",
                "source": "cli",
                "path": f"/x/cli-{ts}.log",
                "log_email": "bad@example.com",
                "line_summary": REAL_INELIGIBLE_WARN,
                "reset_secs": None,
                "detected_at": ts,
            }

        self._seed([bad, good], cli_email="bad@example.com")
        r0 = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False, pre_hits=[_hit(now)])
        self.assertEqual(r0["decision"], "account_ineligible_switch")
        self.assertEqual(switcher.cli_identity()[0], "good@example.com")

        self._seed([bad, good], cli_email="bad@example.com")
        r1 = engine.evaluate_pool_once(self._args(), state, now=now + 6, dry_run=False, pre_hits=[_hit(now + 6)])
        self.assertEqual(r1["decision"], "error_cooldown")

        # t=25 (25s >= 15s): re-syncs bad -> good without tripping L1
        self._seed([bad, good], cli_email="bad@example.com")
        r25 = engine.evaluate_pool_once(self._args(), state, now=now + 25, dry_run=False, pre_hits=[_hit(now + 25)])
        self.assertEqual(r25["decision"], "account_ineligible_switch")
        self.assertEqual(switcher.cli_identity()[0], "good@example.com")

        # t=37 (12s < 15s since t=25): debounced again
        self._seed([bad, good], cli_email="bad@example.com")
        r37 = engine.evaluate_pool_once(self._args(), state, now=now + 37, dry_run=False, pre_hits=[_hit(now + 37)])
        self.assertEqual(r37["decision"], "error_cooldown")

        # t=45 (20s >= 15s since t=25, still within 120s dedupe window): re-syncs without tripping L1
        self._seed([bad, good], cli_email="bad@example.com")
        r45 = engine.evaluate_pool_once(self._args(), state, now=now + 45, dry_run=False, pre_hits=[_hit(now + 45)])
        self.assertEqual(r45["decision"], "account_ineligible_switch")
        self.assertEqual(switcher.cli_identity()[0], "good@example.com")

        cb = cooldown_policy.get_circuit_breaker_status(state, now=now + 45)
        self.assertFalse(cb["l1_open"])
        self.assertEqual(cb["recent_auto_switches"], 1)

        bad2 = _acct("id-bad2", "bad2@example.com", w5h=0.95, weekly=0.95, gem_pct=95, now=now)
        self._seed([bad, bad2, good], cli_email="bad2@example.com")
        h2 = _hit(now + 65)
        h2["log_email"] = "bad2@example.com"
        r_b2 = engine.evaluate_pool_once(self._args(), state, now=now + 65, dry_run=False, pre_hits=[h2])
        self.assertEqual(r_b2["decision"], "account_ineligible_switch")
        cb2 = cooldown_policy.get_circuit_breaker_status(state, now=now + 65)
        self.assertEqual(cb2["recent_auto_switches"], 2)


if __name__ == "__main__":
    unittest.main()
