#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v2.0 Anti-Ban & Orca ACP Chain Tests (12 core contract suites + config single-source-of-truth)."""

import base64
import contextlib
import datetime as _dt
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agy_follow_lib import (  # noqa: E402
    action_audit,
    config,
    cooldown_policy,
    daemon_loop,
    engine,
    monitor,
    quota,
    quota_probe,
    switch_decision,
    switcher,
)


def _make_jwt(email):
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"email": email}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pld}.sig"


def _alias(email):
    return "acct-" + hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:8]


def _acct(aid, email, w5h=1.0, weekly=1.0, gem_pct=100, claude_pct=100, now=None, extra_models=None):
    now_ts = int(now or time.time())
    reset_5h = _dt.datetime.fromtimestamp(now_ts + 3 * 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    reset_wk = _dt.datetime.fromtimestamp(now_ts + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    models = [
        {"name": "gemini-4-hydrogen", "percentage": gem_pct, "reset_time": reset_5h},
        {"name": "gemini-4-neon", "percentage": gem_pct, "reset_time": reset_5h},
        {"name": "claude-sonnet-4-5", "percentage": claude_pct, "reset_time": reset_5h},
    ]
    if extra_models:
        models.extend(extra_models)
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
            "models": models,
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


class TestV2AntibanAcpChain(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="agy-v2-test-")
        self.tools = os.path.join(self.root, "tools")
        self.gemini = os.path.join(self.root, "gemini")
        self.sessions = os.path.join(self.root, "orca-sessions")
        os.makedirs(os.path.join(self.tools, "accounts"), exist_ok=True)
        os.makedirs(os.path.join(self.gemini, "antigravity-cli", "cache"), exist_ok=True)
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

    def _mk_acp_log(self, sid, filename, content, mtime=None):
        log_dir = os.path.join(self.sessions, sid, "log")
        os.makedirs(log_dir, exist_ok=True)
        p = os.path.join(log_dir, filename)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        if mtime is not None:
            os.utime(p, (mtime, mtime))
            os.utime(log_dir, (mtime, mtime))
        return p

    def test_01_writeTrajectoryAcls_429_never_mis_switches(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", w5h=1.0, gem_pct=100, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=0.9, gem_pct=90, now=now)
        self._seed([a1, a2], cli_email="acct1@example.com")

        pat = os.path.join(self.sessions, "*", "log", "acp-server-*.log")
        p = self._mk_acp_log(
            "sess-1",
            "acp-server-20261211_180000-111111.log",
            "I1211 18:00:01.000 10 server_oauth.go:314] applyAuthResult: email=acct1@example.com, authMethod=consumer\n",
            mtime=now - 5,
        )
        state = {"daemon_start_ts": now - 60}
        hits, fatals = monitor.scan_logs_for_events(state, now=now, init_to_eof=True, cli_only=True, extra_logs=[pat])
        self.assertEqual(hits, [])
        self.assertEqual(fatals, [])

        # Append real-world telemetry 429 noise from writeTrajectoryAcls & pretty JSON & other ignored endpoints
        with open(p, "a", encoding="utf-8") as fh:
            fh.write("E1211 18:00:05.123 10 errorreport.go:100] POST v1internal:writeTrajectoryAcls HTTP 429 RESOURCE_EXHAUSTED (code 429)\n")
            fh.write('    "status": "RESOURCE_EXHAUSTED"\n')
            fh.write("E1211 18:00:05.200 10 errorreport.go:101] fetchAvailableModels RESOURCE_EXHAUSTED (code 429)\n")
            fh.write("E1211 18:00:05.300 10 user_management.go:42] Individual quota reached\n")
            fh.write("I1211 18:00:05.400 10 errorreport.go:282] agent executor error: Individual quota reached\n")  # I-level, not E-level

        hits2, fatals2 = monitor.scan_logs_for_events(state, now=now + 3, init_to_eof=True, cli_only=True, extra_logs=[pat])
        self.assertEqual(hits2, [])
        self.assertEqual(fatals2, [])
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")

    def test_02_acp_429_without_applyAuthResult_never_blames_active_or_switches(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", w5h=1.0, gem_pct=100, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=0.9, gem_pct=90, now=now)
        self._seed([a1, a2], cli_email="acct1@example.com")

        pat = os.path.join(self.sessions, "*", "log", "acp-server-*.log")
        p = self._mk_acp_log(
            "sess-noid",
            "acp-server-20261211_180500-222222.log",
            "I1211 18:05:00.000 10 server.go:100] startup without auth line\n",
            mtime=now,
        )
        state = {"daemon_start_ts": now - 60, "last_switch_ts": now - 10}
        monitor.scan_logs_for_events(state, now=now, init_to_eof=True, cli_only=True, extra_logs=[pat])

        with open(p, "a", encoding="utf-8") as fh:
            fh.write(
                "E1211 18:05:02.000 10 errorreport.go:282] agent executor error: transport error "
                "(ResourceExhausted, HTTP 429): Individual quota reached. Resets in 2h30m\n"
            )
        hits, _ = monitor.scan_logs_for_events(state, now=now + 2, init_to_eof=True, cli_only=True, extra_logs=[pat])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["source"], "acp")
        self.assertIsNone(hits[0]["log_email"])

        res = engine.evaluate_pool_once(self._args(extra_log=[pat]), state, now=now + 2, dry_run=False, pre_hits=hits)
        self.assertEqual(res["decision"], "acp_429_unattributed")
        self.assertEqual(res["action"], "none")
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")
        self.assertEqual(quota.quarantine_left(state, "acct1@example.com", now=now + 2), 0)

    def test_03_stale_old_account_acp_429_kills_old_pid_only_no_switch(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", w5h=0.5, gem_pct=50, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=1.0, gem_pct=100, now=now)
        a3 = _acct("id-3", "acct3@example.com", w5h=0.9, gem_pct=90, now=now)
        self._seed([a1, a2, a3], cli_email="acct2@example.com")

        pat = os.path.join(self.sessions, "*", "log", "acp-server-*.log")
        p = self._mk_acp_log(
            "sess-old",
            "acp-server-20261211_170000-445566.log",
            "I1211 17:00:01.000 10 server_oauth.go:314] applyAuthResult: email=acct1@example.com, authMethod=consumer\n",
            mtime=now - 5,
        )
        state = {"daemon_start_ts": now - 60}
        monitor.scan_logs_for_events(state, now=now, init_to_eof=True, cli_only=True, extra_logs=[pat])

        with open(p, "a", encoding="utf-8") as fh:
            fh.write(
                "E1211 18:05:10.000 10 errorreport.go:282] agent executor error: "
                "Individual quota reached. Resets in 2h0m\n"
            )
        hits, _ = monitor.scan_logs_for_events(state, now=now + 2, init_to_eof=True, cli_only=True, extra_logs=[pat])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["log_email"], "acct1@example.com")
        self.assertEqual(hits[0]["acp_pid"], 445566)

        res = engine.evaluate_pool_once(self._args(extra_log=[pat]), state, now=now + 2, dry_run=False, pre_hits=hits)
        self.assertEqual(res["decision"], "stale_acp_429_isolated")
        self.assertEqual(res["action"], "none")
        self.assertTrue(res["acp_reload_requested"])
        # Active acct2 untouched; old acct1 quarantined; old PID marked IMMEDIATE
        self.assertEqual(switcher.cli_identity()[0], "acct2@example.com")
        self.assertEqual(quota.quarantine_left(state, "acct2@example.com", now=now + 2), 0)
        self.assertGreater(quota.quarantine_left(state, "acct1@example.com", now=now + 2), 7000)
        self.assertIn("445566", state.get("acp_immediate_pids", {}))

    def test_04_active_account_acp_429_switches_and_marks_pid_immediate(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", w5h=1.0, gem_pct=100, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=0.95, gem_pct=95, now=now)
        self._seed([a1, a2], cli_email="acct1@example.com")

        pat = os.path.join(self.sessions, "*", "log", "acp-server-*.log")
        p = self._mk_acp_log(
            "sess-act",
            "acp-server-20261211_180600-778899.log",
            "I1211 18:06:01.000 10 server_oauth.go:314] applyAuthResult: email=acct1@example.com, authMethod=consumer\n",
            mtime=now - 2,
        )
        state = {"daemon_start_ts": now - 60}
        monitor.scan_logs_for_events(state, now=now, init_to_eof=True, cli_only=True, extra_logs=[pat])

        with open(p, "a", encoding="utf-8") as fh:
            fh.write(
                "E1211 18:06:15.000 10 errorreport.go:282] agent executor error: "
                "Individual quota reached. Resets in 2h30m\n"
            )
        hits, _ = monitor.scan_logs_for_events(state, now=now + 2, init_to_eof=True, cli_only=True, extra_logs=[pat])
        res = engine.evaluate_pool_once(self._args(extra_log=[pat]), state, now=now + 2, dry_run=False, pre_hits=hits)
        self.assertEqual(res["decision"], "quota_error_429_switch")
        self.assertEqual(res["action"], "switched")
        self.assertTrue(res["acp_reload_requested"])
        self.assertEqual(switcher.cli_identity()[0], "acct2@example.com")
        self.assertIn("778899", state.get("acp_immediate_pids", {}))
        self.assertGreater(quota.quarantine_left(state, "acct1@example.com", now=now + 2), 8000)

    def test_05_cursor_256_retention_and_no_rescan_of_historical_logs(self):
        now = int(time.time())
        pat = os.path.join(self.sessions, "*", "log", "acp-server-*.log")
        # Create 35 historical logs (old mtime < daemon_start_ts - 5) with historical 429 lines
        for i in range(35):
            self._mk_acp_log(
                f"hist-{i:02d}",
                f"acp-server-20261211_1200{i:02d}-{10000 + i}.log",
                (
                    "I1211 12:00:01.000 10 server_oauth.go:314] applyAuthResult: email=acct1@example.com\n"
                    "E1211 12:00:05.000 10 errorreport.go:282] agent executor error: Individual quota reached\n"
                ),
                mtime=now - 3600 + i,
            )

        state = {"daemon_start_ts": now - 10}
        # Populate >20 cursors across two batches, verify none of the 35 old logs fire hits
        hits, _ = monitor.scan_logs_for_events(
            state, now=now, init_to_eof=True, cli_only=True, extra_logs=[pat], daemon_start_ts=now - 10
        )
        self.assertEqual(hits, [])
        self.assertEqual(len(state["log_cursors"]), 32)  # top 32 files tracked, > old cap 20

        # Add 1 genuinely brand-new file created AFTER daemon_start_ts (age <= 60s) -> MUST read from offset 0!
        monitor._DIR_CACHE.clear()
        self._mk_acp_log(
            "fresh-01",
            "acp-server-20261211_181000-999111.log",
            (
                "I1211 18:10:00.000 10 server_oauth.go:314] applyAuthResult: email=acct1@example.com\n"
                "E1211 18:10:01.000 10 errorreport.go:282] agent executor error: Individual quota reached\n"
            ),
            mtime=now + 1,
        )
        hits2, _ = monitor.scan_logs_for_events(
            state, now=now + 2, init_to_eof=True, cli_only=True, extra_logs=[pat], daemon_start_ts=now - 10
        )
        self.assertEqual(len(hits2), 1)
        self.assertEqual(hits2[0]["acp_pid"], 999111)
        # Old cursors were NOT evicted (cap is 256)
        self.assertEqual(len(state["log_cursors"]), 33)

    def test_06_l1_circuit_breaker_blocks_429_and_stair_allows_zero_and_manual_rotate(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", w5h=0.18, weekly=0.50, gem_pct=18, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, now=now)
        a3 = _acct("id-3", "acct3@example.com", w5h=0.80, weekly=0.80, gem_pct=80, now=now)
        self._seed([a1, a2, a3], cli_email="acct1@example.com")

        state = {}
        # Trigger 3 auto-switches within 600s to open L1
        cooldown_policy.record_auto_switch(state, now=now - 120, no_notify=True)
        cooldown_policy.record_auto_switch(state, now=now - 60, no_notify=True)
        opened = cooldown_policy.record_auto_switch(state, now=now - 10, no_notify=True)
        self.assertTrue(opened)
        cb = cooldown_policy.get_circuit_breaker_status(state, now=now)
        self.assertEqual(cb["mode"], "L1_DEGRADED")
        self.assertTrue(cb["l1_open"])

        # 1) Non-0% stair drop (18% <= 20%) is blocked by L1
        res_stair = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False, pre_hits=[])
        self.assertEqual(res_stair["decision"], "circuit_breaker_l1_hold")
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")

        # 2) Log 429 fast path on healthy account is ALSO paused by L1
        a1_ok = _acct("id-1", "acct1@example.com", w5h=0.85, weekly=0.85, gem_pct=85, now=now)
        self._seed([a1_ok, a2, a3], cli_email="acct1@example.com")
        hit = {"source": "acp", "path": "/tmp/x", "log_email": "acct1@example.com", "acp_pid": 1234, "line_summary": "429", "reset_secs": 3600, "detected_at": now}
        res_429 = engine.evaluate_pool_once(self._args(), state, now=now + 1, dry_run=False, pre_hits=[hit])
        self.assertEqual(res_429["decision"], "circuit_breaker_l1_hold")
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")

        # 3) 8045-measured <= 0% fallback STILL switches even under L1!
        a1_zero = _acct("id-1", "acct1@example.com", w5h=0.0, weekly=0.50, gem_pct=0, now=now)
        self._seed([a1_zero, a2, a3], cli_email="acct1@example.com")
        res_zero = engine.evaluate_pool_once(self._args(), state, now=now + 2, dry_run=False, pre_hits=[])
        self.assertEqual(res_zero["decision"], "threshold_urgent")
        self.assertEqual(res_zero["action"], "switched")
        self.assertEqual(switcher.cli_identity()[0], "acct2@example.com")

        # 4) Manual --rotate is NEVER blocked by L1!
        config.save_state(state)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = switch_decision._handle_rotate(self._args())
        self.assertEqual(rc, 0)
        rot_out = json.loads(buf.getvalue())
        self.assertTrue(rot_out["ok"])
        self.assertEqual(rot_out["action"], "switched")

    def test_07_l2_uberproxy_and_cross_account_invalid_grant_hard_freeze(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", w5h=0.0, weekly=0.50, gem_pct=0, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, now=now)
        self._seed([a1, a2], cli_email="acct1@example.com")

        alert_file = os.path.join(self.root, "alert.txt")
        os.environ["AGY_FOLLOW_ALERT_CMD"] = f'printf "%s|%s" "$AGY_ALERT_TITLE" "$AGY_ALERT_MESSAGE" > "{alert_file}"'

        # Case A: Single uberproxy / columbo403-link triggers immediate L2 RISK_FREEZE
        pat = os.path.join(self.sessions, "*", "log", "acp-server-*.log")
        p = self._mk_acp_log(
            "sess-up",
            "acp-server-20261211_182000-555111.log",
            "I1211 18:20:00.000 10 server_oauth.go:314] applyAuthResult: email=acct1@example.com\n",
            mtime=now,
        )
        state = {"daemon_start_ts": now - 60}
        monitor.scan_logs_for_events(state, now=now, init_to_eof=True, cli_only=True, extra_logs=[pat])
        with open(p, "a", encoding="utf-8") as fh:
            fh.write('E1211 18:20:05.000 10 http.go:99] HTTP 403 <a id="columbo403-link">UberProxy</a>\n')
        hits, fatals = monitor.scan_logs_for_events(state, now=now + 2, init_to_eof=True, cli_only=True, extra_logs=[pat])
        self.assertEqual(hits, [])
        self.assertEqual(len(fatals), 1)
        self.assertEqual(fatals[0]["kind"], "uberproxy")

        res = engine.evaluate_pool_once(
            self._args(extra_log=[pat]), state, now=now + 2, dry_run=False, pre_hits=hits, pre_fatal_hits=fatals
        )
        self.assertEqual(res["decision"], "risk_freeze_hold")
        self.assertEqual(res["action"], "none")
        self.assertEqual(res["circuit_breaker"]["mode"], "RISK_FREEZE")
        # Even at 0%, active account must NOT auto-switch during L2!
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")
        self.assertTrue(os.path.exists(alert_file))

        # Manual --rotate still allowed under L2
        config.save_state(state)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = switch_decision._handle_rotate(self._args())
        self.assertEqual(rc, 0)

        # Case B: Cross-account invalid_grant (>=2 accounts in 600s) triggers L2
        st2 = {}
        self.assertFalse(
            cooldown_policy.record_fatal_risk_hits(
                st2, [{"kind": "invalid_grant", "log_email": "acct1@example.com"}], now=now, no_notify=True
            )
        )
        self.assertFalse(cooldown_policy.get_circuit_breaker_status(st2, now=now)["l2_frozen"])
        self.assertTrue(
            cooldown_policy.record_fatal_risk_hits(
                st2, [{"kind": "invalid_grant", "log_email": "acct2@example.com"}], now=now + 30, no_notify=True
            )
        )
        self.assertTrue(cooldown_policy.get_circuit_breaker_status(st2, now=now + 30)["l2_frozen"])

    def test_08_zero_depleted_debounce_15s_vs_threshold_60s(self):
        now = int(time.time())
        a1_low = _acct("id-1", "acct1@example.com", w5h=0.18, weekly=0.50, gem_pct=18, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, now=now)
        self._seed([a1_low, a2], cli_email="acct1@example.com")

        # 20s since last switch: non-0% stair switch is held by 60s debounce
        state = {"last_switch_ts": now - 20, "last_switch": {"from": "acct0@example.com", "to": "acct1@example.com", "trigger": "threshold_cli"}}
        res_low = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False, pre_hits=[])
        self.assertEqual(res_low["decision"], "threshold_cooldown")

        # Same 20s since last switch, but active is 0% depleted -> 15s debounce passed, switches immediately!
        a1_zero = _acct("id-1", "acct1@example.com", w5h=0.0, weekly=0.50, gem_pct=0, now=now)
        self._seed([a1_zero, a2], cli_email="acct1@example.com")
        res_zero = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False, pre_hits=[])
        self.assertEqual(res_zero["decision"], "threshold_urgent")
        self.assertEqual(res_zero["action"], "switched")
        self.assertEqual(switcher.cli_identity()[0], "acct2@example.com")

    def test_09_run_jit_updates_last_switch_stage_and_triggers_reload_outside_lock(self):
        now = int(time.time())
        a1 = _acct("id-1", "acct1@example.com", w5h=0.18, weekly=0.50, gem_pct=18, now=now)
        a2 = _acct("id-2", "acct2@example.com", w5h=0.95, weekly=0.95, gem_pct=95, now=now)
        self._seed([a1, a2], cli_email="acct1@example.com")

        events = []

        def _fake_reload():
            # Verify lock is NOT held when trigger_acp_reload_async is invoked!
            with config.acquire_lock(nonblocking=True) as got:
                events.append(("reload_called_lock_free", got))
            return True

        with mock.patch.object(switch_decision, "trigger_acp_reload_async", side_effect=_fake_reload):
            rc = switch_decision.run_jit(self._args())
        self.assertEqual(rc, 0)
        self.assertEqual(switcher.cli_identity()[0], "acct2@example.com")
        st = config.load_state()
        self.assertGreater(st.get("last_switch_ts", 0), 0)
        self.assertEqual(st.get("last_switch", {}).get("trigger"), "jit_cli")
        self.assertEqual(st.get("last_switch", {}).get("to"), "acct2@example.com")
        # Outgoing account stage advanced from 0 (0.20) to 1 (0.10)
        self.assertEqual(st.get("gemini_stages", {}).get("acct1@example.com", {}).get("stage_idx"), 1)
        self.assertEqual(events, [("reload_called_lock_free", True)])

    def test_10_orchestrator_included_in_gemini_group(self):
        now = int(time.time())
        self.assertTrue(quota._model_matches_group("gemini-pro-orchestrator", "gemini"))
        self.assertTrue(quota._model_matches_group("gemini-pro-orchestrator-exp", "gemini"))
        self.assertFalse(quota._model_matches_group("gemini-pro-orchestrator", "argon"))
        self.assertFalse(quota._model_matches_group("gemini-4-argon", "gemini"))
        self.assertTrue(quota._model_matches_group("gemini-4-argon", "argon"))
        self.assertEqual(quota_probe.resolve_model_group("gemini-pro-orchestrator"), "gemini")
        self.assertEqual(quota_probe.resolve_model_group("gemini-4-argon"), "argon")

        # If orchestrator hits 0%, gemini group score must see it as 0.0!
        a = _acct(
            "id-1",
            "acct1@example.com",
            w5h=0.90,
            weekly=0.90,
            gem_pct=90,
            now=now,
            extra_models=[
                {"name": "gemini-pro-orchestrator", "percentage": 0, "reset_time": _dt.datetime.fromtimestamp(now + 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
            ],
        )
        sc = quota.quota_score(a, now=now, group="gemini", threshold=0.20)
        self.assertEqual(sc["models_min_frac"], 0.0)
        self.assertEqual(sc["effective_frac"], 0.0)
        self.assertIn("gemini-pro-orchestrator", sc["zero_models"])

    def test_11_projected_reset_180s_grace_period(self):
        now = int(time.time())
        obs_ts = now - 7200
        # 60s past reset (< 180s grace) -> must NOT project reset yet
        recent_iso = _dt.datetime.fromtimestamp(now - 60, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a_recent = _acct("id-1", "acct1@example.com", w5h=0.0, weekly=0.80, gem_pct=0, now=obs_ts)
        a_recent["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = recent_iso
        for m in a_recent["quota"]["models"]:
            if m["name"].startswith("gemini-"):
                m["reset_time"] = recent_iso
        sc_recent = quota.quota_score(a_recent, now=now, group="gemini", threshold=0.20)
        self.assertFalse(sc_recent["projected_reset"])
        self.assertEqual(sc_recent["effective_frac"], 0.0)

        # 200s past reset (>= 180s grace) -> projects recovery cleanly
        past_iso = _dt.datetime.fromtimestamp(now - 200, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a_past = _acct("id-2", "acct2@example.com", w5h=0.0, weekly=0.80, gem_pct=0, now=obs_ts)
        a_past["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = past_iso
        for m in a_past["quota"]["models"]:
            if m["name"].startswith("gemini-"):
                m["reset_time"] = past_iso
        sc_past = quota.quota_score(a_past, now=now, group="gemini", threshold=0.20)
        self.assertTrue(sc_past["projected_reset"])
        self.assertEqual(sc_past["w5h_frac"], 1.0)
        self.assertEqual(sc_past["effective_frac"], 0.80)

    def test_12_action_audit_config_proxy_baseline_drift_and_email_redaction(self):
        now = int(time.time())
        uid = "11111111-2222-3333-4444-555555555555"
        secret_email = "realuser.secret@gmail.com"
        self._seed([_acct(uid, secret_email, now=now)])

        # Write a drifted gui_config.json (startup_refresh=True)
        gui_cfg_path = os.path.join(self.tools, "gui_config.json")
        with open(gui_cfg_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "refresh_interval": 15,
                    "refresh_concurrency": 2,
                    "startup_refresh": True,
                    "proxy": {"enabled": False},
                    "scheduled_warmup": {"enabled": False},
                },
                fh,
            )

        alert_file = os.path.join(self.root, "drift_alert.txt")
        os.environ["AGY_FOLLOW_ALERT_CMD"] = f'printf "%s|%s" "$AGY_ALERT_TITLE" "$AGY_ALERT_MESSAGE" > "{alert_file}"'

        aud = action_audit.ActionAuditor(interval=300)
        aud.log_path = os.path.join(self.root, "action-audit.log")
        fake_rows = [
            (now - 5, "2026-12-11T18:00:00+08:00 host srv: INFO Request: GET /config"),
            (now - 4, "2026-12-11T18:00:01+08:00 host srv: INFO Request: POST /config"),
            (now - 3, f"2026-12-11T18:00:02+08:00 host srv: INFO Request: POST /accounts/{uid}/toggle-proxy"),
            (now - 2, "2026-12-11T18:00:03+08:00 host srv: INFO Request: POST /proxy/start"),
            (now - 1, f"2026-12-11T18:00:04+08:00 host srv: INFO Request: POST /accounts/{uid}/warmup"),
        ]
        with mock.patch.object(aud, "_journal", return_value=fake_rows):
            events = aud.poll(now=now)

        actions = [e["action"] for e in events]
        self.assertEqual(actions, ["config", "toggle-proxy", "proxy", "warmup"])
        self.assertEqual(events[1]["account"], _alias(secret_email))
        self.assertEqual(events[3]["account"], _alias(secret_email))
        self.assertTrue(any("startup_refresh" in d for d in events[0].get("baseline_drifts", [])))

        # Verify ZERO plaintext email leaked into audit log or follow log!
        with open(aud.log_path, "r", encoding="utf-8") as fh:
            audit_text = fh.read()
        self.assertNotIn(secret_email, audit_text)
        self.assertNotIn("@", audit_text)
        self.assertIn(_alias(secret_email), audit_text)
        self.assertTrue(os.path.exists(alert_file))

        # Also verify single-source-of-truth config.json overrides parser defaults
        config.atomic_write_json(
            self.cfg_path,
            {
                "group": "gemini",
                "threshold": 0.12,
                "stair_thresholds": "0.20,0.10,0.05,0.00",
                "burn_through_seconds": 5400,
                "extra_logs": [os.path.join(self.sessions, "*", "log", "acp-server-*.log")],
            },
        )
        p_args = daemon_loop.build_parser().parse_args([])
        s_args = daemon_loop._build_status_parser().parse_args([])
        self.assertEqual(p_args.threshold, 0.12)
        self.assertEqual(p_args.burn_through_seconds, 5400)
        self.assertEqual(s_args.threshold, 0.12)
        self.assertEqual(s_args.stair_thresholds, "0.20,0.10,0.05,0.00")


if __name__ == "__main__":
    unittest.main()
