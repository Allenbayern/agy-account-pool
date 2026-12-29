# -*- coding: utf-8 -*-
"""Sanitized unit tests for agy-account-pool (agy-account-follow)."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import datetime as _dt
import fcntl
import io
import json
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from agy_follow_lib import (  # noqa: E402
    config,
    daemon_loop,
    engine,
    monitor,
    quota,
    switch_decision,
    switcher,
)


def _make_jwt(email):
    hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode("ascii").rstrip("=")
    pay = base64.urlsafe_b64encode(json.dumps({"email": email}).encode("utf-8")).decode("ascii").rstrip("=")
    return "%s.%s.sig" % (hdr, pay)


def _acct_payload(aid, email, w5h=1.0, weekly=1.0, gem_pct=100, claude_pct=100, now=None):
    now = now or int(time.time())
    return {
        "id": aid,
        "email": email,
        "disabled": False,
        "banned": False,
        "validation_blocked": False,
        "token": {
            "access_token": "tok-access-" + aid,
            "refresh_token": "tok-refresh-" + aid,
            "id_token": _make_jwt(email),
            "expiry_timestamp": now + 3600,
        },
        "quota": {
            "is_forbidden": False,
            "last_updated": now,
            "quota_groups": [
                {
                    "display_name": "Gemini Models",
                    "buckets": [
                        {"window": "weekly", "remaining_fraction": weekly, "observed_at": now * 1000, "reset_time": "2026-11-28T10:00:00Z"},
                        {"window": "5h", "remaining_fraction": w5h, "observed_at": now * 1000, "reset_time": "2026-11-22T01:00:00Z"},
                    ],
                },
                {
                    "display_name": "Claude and GPT models",
                    "buckets": [{"window": "weekly", "remaining_fraction": claude_pct / 100.0, "observed_at": now * 1000}],
                },
                {
                    "display_name": "Gemini 4 Argon",
                    "buckets": [{"window": "weekly", "remaining_fraction": 1.0, "observed_at": now * 1000}],
                },
            ],
            "models": [
                {"name": "gemini-4-hydrogen-high", "percentage": gem_pct, "reset_time": "2026-11-22T01:00:00Z"},
                {"name": "gemini-3.8-flash-medium", "percentage": gem_pct, "reset_time": "2026-11-22T01:00:00Z"},
                {"name": "gemini-4-argon-high", "percentage": 100},
                {"name": "claude-sonnet-5-5-high", "percentage": claude_pct},
            ],
        },
    }


class TestAgyAccountPool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.tools = os.path.join(self.root, "tools")
        self.gemini = os.path.join(self.root, "gemini")
        self.cli_logs = os.path.join(self.gemini, "antigravity-cli", "log")
        self.desktop_log = os.path.join(self.root, "language_server.log")
        self.log_path = os.path.join(self.root, "follow.log")
        self.lock_path = os.path.join(self.root, "follow.lock")
        self.state_path = os.path.join(self.root, "state.json")
        self.cfg_path = os.path.join(self.root, "config.json")
        self.at_bin = os.path.join(self.root, "mock-at")
        self.at_calls = os.path.join(self.root, "at_calls.log")
        os.makedirs(os.path.join(self.tools, "accounts"), exist_ok=True)
        os.makedirs(self.cli_logs, exist_ok=True)

        self._write_mock_at()
        self._orig_env = dict(os.environ)
        os.environ.update({
            "AGY_FOLLOW_TOOLS_DIR": self.tools,
            "AGY_FOLLOW_GEMINI_DIR": self.gemini,
            "AGY_DESKTOP_LS_LOG": self.desktop_log,
            "AGY_CLI_LOG_DIR": self.cli_logs,
            "AGY_FOLLOW_LOG_PATH": self.log_path,
            "AGY_AT_BIN": self.at_bin,
            "AGY_LOCK_PATH": self.lock_path,
            "AGY_STATE_PATH": self.state_path,
            "AGY_ACTIVE_QUOTA_SNAPSHOT_PATH": os.path.join(self.root, "active-quota-snapshot.json"),
            "AGY_FOLLOW_CONFIG": self.cfg_path,
            "AGY_NO_NOTIFY": "1",
            "AGY_NO_RELOAD_SIGNAL": "1",
            "AGY_ASSUME_DESKTOP_RUNNING": "1",
            "AGY_FOLLOW_QUIET": "1",
            "AGY_DUAL_MODEL_GATE": "0",
        })
        os.environ.pop("AGY_ALLOWED_ACCOUNTS", None)
        os.environ.pop("AGY_EXCLUDED_ACCOUNTS", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._orig_env)
        self.tmp.cleanup()

    def _write_mock_at(self):
        script = (
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            f"CALLS = {self.at_calls!r}\n"
            f"TOOLS = {self.tools!r}\n"
            "with open(CALLS, 'a', encoding='utf-8') as fh: fh.write(' '.join(sys.argv[1:]) + '\\n')\n"
            "email = sys.argv[2]\n"
            "idx_path = os.path.join(TOOLS, 'accounts.json')\n"
            "idx = json.load(open(idx_path, encoding='utf-8'))\n"
            "for fn in os.listdir(os.path.join(TOOLS, 'accounts')):\n"
            "    d = json.load(open(os.path.join(TOOLS, 'accounts', fn), encoding='utf-8'))\n"
            "    if d.get('email') == email:\n"
            "        idx['current_classic_account_id'] = d['id']\n"
            "        idx['current_account_id'] = d['id']\n"
            "        json.dump(idx, open(idx_path, 'w', encoding='utf-8'))\n"
            "        sys.exit(0)\n"
            "sys.exit(1)\n"
        )
        with open(self.at_bin, "w", encoding="utf-8") as fh:
            fh.write(script)
        os.chmod(self.at_bin, 0o755)

    def _seed_pool(self, desktop_id="id-1", cli_acct=None, extra_accts=None):
        now = int(time.time())
        accts = [
            _acct_payload("id-1", "acct1@example.com", w5h=1.0, gem_pct=100, now=now),
            _acct_payload("id-2", "acct2@example.com", w5h=0.95, gem_pct=95, now=now),
            _acct_payload("id-3", "acct3@example.com", w5h=0.99, gem_pct=99, claude_pct=0, now=now),
            _acct_payload("id-4", "acct4@example.com", w5h=0.0607, weekly=0.7284, gem_pct=0, claude_pct=45, now=now),
        ]
        if extra_accts:
            accts.extend(extra_accts)
        for a in accts:
            config.atomic_write_json(os.path.join(self.tools, "accounts", "%s.json" % a["id"]), a)
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {
                "current_account_id": desktop_id,
                "current_classic_account_id": desktop_id,
                "current_agy_account_id": (cli_acct["id"] if cli_acct else desktop_id),
                "current_target_ide": "classic",
            },
        )
        if cli_acct:
            switcher.sync_cli_only(cli_acct, no_reload=True, sync_cursor_flag=False, force=True)
        return {a["email"]: a for a in accts}

    def _args(self, **overrides):
        base = {
            "mode": "pool", "source": "classic", "group": "gemini", "threshold": 0.15,
            "urgent_threshold": 0.05, "idle_seconds": 15.0, "idle_max_wait": 120.0,
            "sync_cursor": True, "no_reload": False, "no_notify": True,
            "cli_only": False, "force": False,
        }
        base.update(overrides)
        return engine.argparse.Namespace(**base)

    def test_1_policy_filtering_and_no_false_schema_drift(self):
        # Default (no config file): any valid account is allowed
        self.assertTrue(config.is_account_allowed("anyone@example.com"))

        # Blacklist via config.json
        personal = _acct_payload("id-p", "personal@example.com")
        self._seed_pool(desktop_id="id-p", extra_accts=[personal])
        config.atomic_write_json(self.cfg_path, {"allowed_accounts": [], "excluded_accounts": ["personal@example.com"]})
        self.assertFalse(config.is_account_allowed("personal@example.com"))
        self.assertTrue(config.is_account_allowed("acct1@example.com"))

        acct, _, meta = quota.tools_active_account("classic")
        self.assertIsNone(acct)
        self.assertEqual(meta["reason_code"], "whitelist_blocked")
        st = engine.evaluate_pool_once(self._args(), {}, now=time.time(), dry_run=True)
        self.assertNotIn("warning", st)

        # Explicit allowlist via env
        os.environ["AGY_ALLOWED_ACCOUNTS"] = "acct1@example.com,acct2@example.com"
        self.assertTrue(config.is_account_allowed("acct2@example.com"))
        self.assertFalse(config.is_account_allowed("acct3@example.com"))

    def test_2_dual_layer_quota_scoring(self):
        accts = self._seed_pool()
        gs = quota.quota_score(accts["acct4@example.com"], group="gemini")
        self.assertEqual(gs["effective_frac"], 0.0)
        self.assertIn("gemini-4-hydrogen-high", gs["zero_models"])
        ss = quota.quota_score(accts["acct3@example.com"], group="gemini")
        self.assertAlmostEqual(ss["effective_frac"], 0.99, places=2)

    def test_3_quota_error_watcher_and_ignores(self):
        self.assertEqual(monitor.parse_reset_duration("Resets in 1h16m57s."), 4617)
        with open(self.desktop_log, "w", encoding="utf-8") as fh:
            fh.write("E1121 10:00:00 1 errorreport.go:285] agent executor error: RESOURCE_EXHAUSTED (code 429): Resets in 10m\n")
        state = {}
        self.assertEqual(monitor.scan_logs_for_quota_errors(state, init_to_eof=True), [])

        with open(self.desktop_log, "a", encoding="utf-8") as fh:
            fh.write("I1121 10:01:00 1 runner.go:956] Monitor sir_flash_lite FINISHED: reason=\"RESOURCE_EXHAUSTED (code 429)\"\n")
            fh.write("I1121 10:01:01 1 llm_monitor.go:700] UNAVAILABLE (code 503): No capacity available\n")
            fh.write("E1121 10:01:02 1 errorreport.go:285] dial tcp: lookup oauth2.googleapis.com: no such host\n")
            fh.write("E1121 10:01:05 1 errorreport.go:285] agent executor error: generating and executing: RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h16m57s.\n")
        hits = monitor.scan_logs_for_quota_errors(state, init_to_eof=True)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["reset_secs"], 4617)

        with open(self.desktop_log, "w", encoding="utf-8") as fh:
            fh.write("E1121 10:02:00 1 error_parsing.go:87] RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 5m\n")
        hits2 = monitor.scan_logs_for_quota_errors(state, init_to_eof=True)
        self.assertEqual(len(hits2), 1)
        self.assertEqual(hits2[0]["reset_secs"], 300)

    def test_4_idle_guard_defer_max_wait_and_urgent_bypass(self):
        now = time.time()
        low = _acct_payload("id-low", "low@example.com", w5h=0.12, gem_pct=12, now=int(now))
        accts = self._seed_pool(desktop_id="id-low", cli_acct=low, extra_accts=[low])
        ts_str = _dt.datetime.fromtimestamp(now).strftime("%m%d %H:%M:%S")
        with open(self.desktop_log, "w", encoding="utf-8") as fh:
            fh.write("I%s 1 http_helpers.go:709] streamGenerateContent?alt=sse\n" % ts_str)
        os.utime(self.desktop_log, (now, now))

        state = {}
        st1 = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False)
        self.assertEqual(st1["decision"], "deferred_busy")
        self.assertFalse(os.path.exists(self.at_calls))

        ts2 = _dt.datetime.fromtimestamp(now + 125).strftime("%m%d %H:%M:%S")
        with open(self.desktop_log, "a", encoding="utf-8") as fh:
            fh.write("I%s 1 http_helpers.go:709] streamGenerateContent\n" % ts2)
        os.utime(self.desktop_log, (now + 125, now + 125))
        st2 = engine.evaluate_pool_once(self._args(), state, now=now + 125, dry_run=False)
        self.assertEqual(st2["decision"], "threshold_max_wait")
        self.assertEqual(st2["target_account"], "acct1@example.com")

        self._seed_pool(desktop_id="id-4", cli_acct=accts["acct4@example.com"])
        st3 = engine.evaluate_pool_once(self._args(), {}, now=now + 200, dry_run=False)
        self.assertEqual(st3["decision"], "threshold_urgent")
        self.assertEqual(st3["target_account"], "acct1@example.com")

    def test_5_quarantine_and_pool_exhausted_no_thrash(self):
        now = time.time()
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.10, gem_pct=10, now=int(now))
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.12, gem_pct=12, now=int(now))
        for a in (a1, a2):
            config.atomic_write_json(os.path.join(self.tools, "accounts", "%s.json" % a["id"]), a)
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {"current_account_id": "id-1", "current_classic_account_id": "id-1", "current_agy_account_id": "id-1"},
        )
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)
        state = {"account_cooldowns": {"acct2@example.com": {"until": int(now) + 900, "reason": "quota_error_429"}}}
        st = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False)
        self.assertEqual(st["decision"], "pool_exhausted")
        self.assertFalse(os.path.exists(self.at_calls))

    def test_6_authoritative_desktop_drift_syncs_cli_only(self):
        accts = self._seed_pool(desktop_id="id-1", cli_acct=_acct_payload("id-2", "acct2@example.com"))
        self.assertEqual(switcher.cli_identity()[0], "acct2@example.com")
        st = engine.evaluate_pool_once(self._args(), {}, now=time.time(), dry_run=False)
        self.assertEqual(st["decision"], "sync_cli_to_desktop")
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")
        self.assertFalse(os.path.exists(self.at_calls))
        idx = config.read_json(os.path.join(self.tools, "accounts.json"))
        self.assertEqual(idx["current_agy_account_id"], accts["acct1@example.com"]["id"])

    def test_7_dual_target_switch_on_429(self):
        accts = self._seed_pool(desktop_id="id-1")
        switcher.sync_cli_only(accts["acct1@example.com"], no_reload=True, sync_cursor_flag=False, force=True)
        with open(self.desktop_log, "w", encoding="utf-8") as fh:
            fh.write("init\n")
        state = {}
        monitor.scan_logs_for_quota_errors(state, init_to_eof=True)
        with open(self.desktop_log, "a", encoding="utf-8") as fh:
            fh.write("E1121 20:00:00 1 errorreport.go:285] agent executor error: RESOURCE_EXHAUSTED (code 429): Resets in 20m\n")
        st = engine.evaluate_pool_once(self._args(), state, now=time.time(), dry_run=False)
        self.assertEqual(st["decision"], "quota_error_429_switch")
        self.assertEqual(st["target_account"], "acct3@example.com")
        with open(self.at_calls, encoding="utf-8") as fh:
            calls = fh.read().strip().splitlines()
        self.assertEqual(calls, ["switch acct3@example.com --target classic"])
        self.assertEqual(switcher.cli_identity()[0], "acct3@example.com")
        idx = config.read_json(os.path.join(self.tools, "accounts.json"))
        self.assertEqual(idx["current_agy_account_id"], "id-3")
        self.assertTrue(os.path.exists(config.get_paths()["HUB_RELOAD"]))
        for p_key in ("OAUTH_CREDS", "GOOGLE_ACCOUNTS", "CLI_TOKEN", "JETSKI_TOKEN"):
            self.assertTrue(os.path.exists(config.get_paths()[p_key]))

    def test_8_jit_fast_sync_and_lock_skip(self):
        self._seed_pool(desktop_id="id-1", cli_acct=_acct_payload("id-2", "acct2@example.com"))
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            rc = engine.main(["--apply", "--mode", "pool", "--jit"])
            self.assertEqual(rc, 0)
            self.assertEqual(switcher.cli_identity()[0], "acct2@example.com")
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

        rc2 = engine.main(["--apply", "--mode", "pool", "--jit"])
        self.assertEqual(rc2, 0)
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")
        self.assertFalse(os.path.exists(self.at_calls))

    def test_9_log_rotation_and_quiet_stderr(self):
        os.environ["AGY_LOG_MAX_BYTES"] = "200"
        os.environ["AGY_FOLLOW_QUIET"] = "1"
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            for i in range(5):
                config.log("ROTATION_CHECK line=%d payload=%s" % (i, "x" * 60))
        self.assertEqual(err_buf.getvalue(), "")
        rotated = self.log_path + ".1"
        self.assertTrue(os.path.exists(rotated))
        self.assertTrue(os.path.exists(self.log_path))
        self.assertLess(os.path.getsize(self.log_path), 200)
        with open(self.log_path, encoding="utf-8") as fh:
            self.assertIn("ROTATION_CHECK line=4", fh.read())

    def test_10_cli_only_primary_anchor_without_accounts_json(self):
        accts = self._seed_pool(desktop_id="id-1", cli_acct=_acct_payload("id-2", "acct2@example.com"))
        os.remove(os.path.join(self.tools, "accounts.json"))

        st = engine.evaluate_pool_once(
            self._args(cli_only=True, no_notify=True),
            {},
            now=time.time(),
            dry_run=False,
        )
        self.assertTrue(st["cli_only"])
        self.assertEqual(st["decision"], "pool_keep")
        self.assertEqual(st["cli_account"], "acct2@example.com")
        self.assertEqual(st["active_account"], "acct2@example.com")
        self.assertEqual(st["target_account"], "acct2@example.com")
        self.assertTrue(st["in_sync"])
        self.assertNotIn("warning", st)
        self.assertFalse(os.path.exists(self.at_calls))
        self.assertEqual(switcher.cli_identity()[0], accts["acct2@example.com"]["email"])

    def test_11_cli_only_quota_threshold_switch_bypasses_desktop(self):
        now = time.time()
        os.makedirs(os.path.join(self.gemini, "antigravity"), exist_ok=True)
        low = _acct_payload("id-low", "low@example.com", w5h=0.12, gem_pct=12, now=int(now))
        accts = self._seed_pool(desktop_id="id-1", cli_acct=low, extra_accts=[low])
        os.remove(os.path.join(self.tools, "accounts.json"))

        ts_str = _dt.datetime.fromtimestamp(now).strftime("%m%d %H:%M:%S")
        with open(self.desktop_log, "w", encoding="utf-8") as fh:
            fh.write("I%s 1 http_helpers.go:709] streamGenerateContent?alt=sse\n" % ts_str)
        os.utime(self.desktop_log, (now, now))

        state = {}
        st1 = engine.evaluate_pool_once(
            self._args(cli_only=True, no_notify=True),
            state,
            now=now,
            dry_run=False,
        )
        self.assertEqual(st1["decision"], "threshold_cli")
        self.assertEqual(st1["target_account"], "acct1@example.com")
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")
        self.assertGreater(quota.quarantine_left(state, "low@example.com", now=now), 0)
        self.assertFalse(os.path.exists(self.at_calls))

        switcher.sync_cli_only(accts["acct4@example.com"], no_reload=True, sync_cursor_flag=False, force=True)
        state2 = {}
        st2 = engine.evaluate_pool_once(
            self._args(cli_only=True, no_notify=True),
            state2,
            now=now + 200,
            dry_run=False,
        )
        self.assertEqual(st2["decision"], "threshold_urgent")
        self.assertEqual(st2["target_account"], "acct1@example.com")
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")
        self.assertFalse(os.path.exists(self.at_calls))
        for p_key in ("OAUTH_CREDS", "GOOGLE_ACCOUNTS", "CLI_TOKEN", "ANTIGRAVITY_TOKEN", "JETSKI_TOKEN"):
            self.assertTrue(os.path.exists(config.get_paths()[p_key]), p_key)

    def test_12_cli_only_extra_log_429_dsh_and_gemini_cli(self):
        now = int(time.time())
        accts = self._seed_pool(desktop_id="id-1", cli_acct=_acct_payload("id-1", "acct1@example.com", now=now))
        os.remove(os.path.join(self.tools, "accounts.json"))
        switcher.sync_cli_only(accts["acct1@example.com"], no_reload=True, sync_cursor_flag=False, force=True)

        dsh_log = os.path.join(self.root, "dsh.log")
        gem_dir = os.path.join(self.root, "gemini_logs")
        os.makedirs(gem_dir, exist_ok=True)
        gem_log = os.path.join(gem_dir, "run1.log")
        glob_pat = os.path.join(gem_dir, "*.log")
        with open(dsh_log, "w", encoding="utf-8") as fh:
            fh.write("dsh started\n")
        with open(gem_log, "w", encoding="utf-8") as fh:
            fh.write("gemini cli started\n")

        state = {}
        self.assertEqual(
            monitor.scan_logs_for_quota_errors(state, now=now, init_to_eof=True, cli_only=True, extra_logs=[dsh_log, glob_pat]),
            [],
        )

        with open(dsh_log, "a", encoding="utf-8") as fh:
            fh.write("UNAVAILABLE (code 503): No capacity available\n")
            fh.write("dial tcp: lookup oauth2.googleapis.com: no such host\n")
        self.assertEqual(
            monitor.scan_logs_for_quota_errors(state, now=now + 1, init_to_eof=True, cli_only=True, extra_logs=[dsh_log, glob_pat]),
            [],
        )

        with open(dsh_log, "a", encoding="utf-8") as fh:
            fh.write("GaxiosError: 429 RESOURCE_EXHAUSTED on daily-cloudcode-pa\n")
        with open(gem_log, "a", encoding="utf-8") as fh:
            fh.write("You have exhausted your capacity on this model. Your quota will reset after 1h 30m.\n")

        hits = monitor.scan_logs_for_quota_errors(state, now=now + 2, init_to_eof=True, cli_only=True, extra_logs=[dsh_log, glob_pat])
        self.assertEqual(len(hits), 2)
        self.assertTrue(all(h["source"] == "extra" for h in hits))
        self.assertEqual(hits[-1]["reset_secs"], 5400)

        st = engine.evaluate_pool_once(
            self._args(cli_only=True, no_notify=True, extra_log=[dsh_log, glob_pat]),
            state,
            now=now + 2,
            dry_run=False,
            pre_hits=hits,
        )
        self.assertEqual(st["decision"], "quota_error_429_switch")
        self.assertEqual(st["target_account"], "acct3@example.com")
        self.assertEqual(switcher.cli_identity()[0], "acct3@example.com")
        self.assertEqual(quota.quarantine_left(state, "acct1@example.com", now=now + 2), 5400)
        self.assertFalse(os.path.exists(self.at_calls))

    def test_13_cli_only_disallowed_account_jit_and_switch_to(self):
        personal = _acct_payload("id-p", "personal@example.com", w5h=1.0, gem_pct=100)
        self._seed_pool(desktop_id="id-2", cli_acct=personal, extra_accts=[personal])
        config.atomic_write_json(self.cfg_path, {"allowed_accounts": [], "excluded_accounts": ["personal@example.com"]})

        st = engine.evaluate_pool_once(
            self._args(cli_only=True, no_notify=True),
            {},
            now=time.time(),
            dry_run=False,
        )
        self.assertEqual(st["target_account"], "acct1@example.com")
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")
        self.assertFalse(os.path.exists(self.at_calls))

        os.remove(self.cfg_path)
        switcher.sync_cli_only(personal, no_reload=True, sync_cursor_flag=False, force=True)
        config.atomic_write_json(self.cfg_path, {"allowed_accounts": [], "excluded_accounts": ["personal@example.com"]})

        rc = engine.main(["--apply", "--mode", "pool", "--cli-only", "--jit", "--no-notify"])
        self.assertEqual(rc, 0)
        self.assertEqual(switcher.cli_identity()[0], "acct1@example.com")
        self.assertFalse(os.path.exists(self.at_calls))

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc2 = engine.main(["--switch-to", "acct2@example.com", "--cli-only", "--no-notify", "--json"])
        self.assertEqual(rc2, 0)
        self.assertEqual(switcher.cli_identity()[0], "acct2@example.com")
        last_sw = config.load_state().get("last_switch") or {}
        self.assertEqual(last_sw.get("from"), "acct1@example.com")
        self.assertEqual(last_sw.get("to"), "acct2@example.com")
        self.assertTrue(last_sw.get("cli_only"))
        self.assertFalse(os.path.exists(self.at_calls))

    def test_14_linux_default_paths_and_no_notify(self):
        for k in ("AGY_DESKTOP_LS_LOG", "DESKTOP_LS_LOG", "AGY_FOLLOW_LOG_PATH", "LOG_PATH", "AGY_NO_NOTIFY"):
            os.environ.pop(k, None)
        xdg_state = os.path.join(self.root, "xdg_state")
        os.environ["XDG_STATE_HOME"] = xdg_state

        with patch.object(config.sys, "platform", "linux"), patch.object(switcher.sys, "platform", "linux"):
            paths = config.get_paths()
            self.assertEqual(paths["DESKTOP_LS_LOG"], "")
            self.assertEqual(
                paths["LOG_PATH"],
                os.path.join(xdg_state, "agy-account-follow", "agy-account-follow.log"),
            )
            with patch.object(switcher.subprocess, "run") as mock_run:
                switcher.notify_macos("title", "message")
                mock_run.assert_not_called()

    def test_15_bottleneck_weekly_reset_countdown_and_no_fallback_to_empty(self):
        now = 1795410000
        weekly_reset_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        five_h_reset_iso = _dt.datetime.fromtimestamp(now + 1800, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Account 1: weekly exhausted (0.013, resets in 4 days), 5h also low (0.10, resets in 30m)
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.10, weekly=0.013, gem_pct=1, now=now)
        a1["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = weekly_reset_iso
        a1["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = five_h_reset_iso
        for m in a1["quota"]["models"]:
            if "gemini" in m["name"] and "argon" not in m["name"]:
                m["reset_time"] = weekly_reset_iso

        # Account 2: weekly also below threshold (0.06, resets in 4 days), 5h full (1.0), NOT in state cooldowns
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=1.0, weekly=0.06, gem_pct=6, now=now)
        a2["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = weekly_reset_iso
        a2["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = five_h_reset_iso
        for m in a2["quota"]["models"]:
            if "gemini" in m["name"] and "argon" not in m["name"]:
                m["reset_time"] = weekly_reset_iso

        for a in (a1, a2):
            config.atomic_write_json(os.path.join(self.tools, "accounts", "%s.json" % a["id"]), a)
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {"current_account_id": "id-1", "current_classic_account_id": "id-1", "current_agy_account_id": "id-1"},
        )
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        # Bottleneck reset should pick the 4-day weekly reset, not the 30m 5h reset
        s1 = quota.quota_score(a1, now=now, group="gemini", threshold=0.15)
        self.assertEqual(s1["reset_left_s"], 4 * 86400)
        self.assertEqual(engine._quarantine_secs_from_score(s1, now), 4 * 86400)

        # Urgent check or 429 must NOT fallback to a2 (since a2 is also below threshold and waiting for reset)
        state = {}
        st = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False)
        self.assertEqual(st["decision"], "pool_exhausted")
        self.assertFalse(os.path.exists(self.at_calls))

        # Even on 429 error, must not switch to depleted account a2, and must quarantine a1 for 4 days
        hits = [{"source": "desktop", "path": self.desktop_log, "line_summary": "429 quota", "reset_secs": 1800, "detected_at": now}]
        st_429 = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False, pre_hits=hits)
        self.assertEqual(st_429["decision"], "pool_exhausted")
        self.assertEqual(quota.quarantine_left(state, "acct1@example.com", now=now), 4 * 86400)
        self.assertFalse(os.path.exists(self.at_calls))

        # Check describe_table and _print_check countdown fields
        pool_by_email = {r["email"]: r for r in st_429["pool"]}
        self.assertEqual(pool_by_email["acct2@example.com"]["reset_left_s"], 4 * 86400)
        self.assertEqual(pool_by_email["acct2@example.com"]["reset_left_human"], "4d")
        self.assertTrue(pool_by_email["acct2@example.com"]["below_threshold"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            engine._print_check(st_429)
        self.assertIn("待重置4d(345600s)", buf.getvalue())

        # Also verify: if weekly is healthy (0.20 > 0.15) and only 5h is low (0.05, resets in 30m),
        # bottleneck reset is 30m (1800s), NOT the 4-day weekly reset.
        a3 = _acct_payload("id-3", "acct3@example.com", w5h=0.05, weekly=0.20, gem_pct=20, now=now)
        a3["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = weekly_reset_iso
        a3["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = five_h_reset_iso
        s3 = quota.quota_score(a3, now=now, group="gemini", threshold=0.15)
        self.assertEqual(s3["reset_left_s"], 1800)

    def test_16_rotate_manual_already_rotated_busy_claude_and_exhausted(self):
        accts = self._seed_pool(desktop_id="id-1")
        switcher.sync_cli_only(accts["acct1@example.com"], no_reload=True, sync_cursor_flag=False, force=True)

        # Seed a pending_switch and an old 429 line in desktop log to verify rotate clears both
        with open(self.desktop_log, "w", encoding="utf-8") as fh:
            fh.write("E1125 02:00:00.000 123 http_helpers.go:42] HTTP 429 RESOURCE_EXHAUSTED\n")
        config.save_state({"pending_switch": {"first_seen_ts": int(time.time()) - 30, "target": "acct2@example.com"}})

        # 1. Manual rotate from healthy 100% acct1 -> switches to acct3 (99%) and writes 300s cooldown
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = engine.main(["--rotate", "--group", "gemini", "--threshold", "0.20", "--rotate-reason", "manual", "--json"])
        self.assertEqual(rc, 0)
        res = json.loads(buf.getvalue().strip())
        self.assertTrue(res["ok"])
        self.assertEqual(res["action"], "switched")
        self.assertEqual(res["from_account"], "acct1@example.com")
        self.assertEqual(res["to_account"], "acct3@example.com")
        self.assertEqual(res["quarantined_seconds"], config.MIN_QUARANTINE_SECONDS)
        st = config.load_state()
        self.assertNotIn("pending_switch", st)
        self.assertGreater(quota.quarantine_left(st, "acct1@example.com"), 0)
        self.assertEqual(
            (st.get("log_cursors") or {}).get(self.desktop_log, {}).get("offset"),
            os.path.getsize(self.desktop_log),
        )

        # 2. already_rotated: expected-current=acct1 when active is already acct3 -> no double-hop, acct3 not quarantined
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = engine.main([
                "--rotate",
                "--expected-current", "acct1@example.com",
                "--rotate-reason", "quota_error",
                "--json",
            ])
        self.assertEqual(rc2, 0)
        res2 = json.loads(buf2.getvalue().strip())
        self.assertEqual(res2["action"], "already_rotated")
        self.assertEqual(res2["from_account"], "acct1@example.com")
        self.assertEqual(res2["to_account"], "acct3@example.com")
        self.assertEqual(quota.quarantine_left(config.load_state(), "acct3@example.com"), 0)

        # 3. respect-busy blocks when desktop is actively streaming (exit=3), --force-desktop overrides
        now_dt = _dt.datetime.now()
        busy_line = "I%02d%02d %02d:%02d:%02d.000 100 http_helpers.go:1] streamGenerateContent active\n" % (
            now_dt.month, now_dt.day, now_dt.hour, now_dt.minute, now_dt.second
        )
        with open(self.desktop_log, "a", encoding="utf-8") as fh:
            fh.write(busy_line)

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = engine.main(["--rotate", "--respect-busy", "--idle-seconds", "60", "--json"])
        self.assertEqual(rc3, 3)
        res3 = json.loads(buf3.getvalue().strip())
        self.assertFalse(res3["ok"])
        self.assertEqual(res3["action"], "desktop_busy")

        buf3b = io.StringIO()
        with redirect_stdout(buf3b):
            rc3b = engine.main(["--rotate", "--respect-busy", "--force-desktop", "--group", "claude", "--threshold", "0.20", "--json"])
        self.assertEqual(rc3b, 0)
        res3b = json.loads(buf3b.getvalue().strip())
        self.assertEqual(res3b["action"], "switched")
        # acct2 has claude=100 AND gemini=95 (dual healthy); acct4 has claude=45 & gemini=0 -> must pick acct2 with no warning
        self.assertEqual(res3b["to_account"], "acct2@example.com")
        self.assertNotIn("warning", res3b)

        # 4. Non-gemini fallback warning when ONLY gemini-depleted account has claude quota
        buf4 = io.StringIO()
        with redirect_stdout(buf4):
            rc4 = engine.main(["--rotate", "--group", "claude", "--threshold", "0.20", "--json"])
        self.assertEqual(rc4, 0)
        res4 = json.loads(buf4.getvalue().strip())
        self.assertEqual(res4["to_account"], "acct4@example.com")
        self.assertEqual(res4.get("warning"), "selected_account_gemini_below_threshold")

        # 5. All other accounts quarantined/exhausted -> no_healthy_candidate (exit=2) with accounts list
        buf5 = io.StringIO()
        with redirect_stdout(buf5):
            rc5 = engine.main(["--rotate", "--group", "gemini", "--threshold", "0.20", "--json"])
        self.assertEqual(rc5, 2)
        res5 = json.loads(buf5.getvalue().strip())
        self.assertFalse(res5["ok"])
        self.assertEqual(res5["action"], "no_healthy_candidate")
        self.assertIsInstance(res5.get("accounts"), list)
        self.assertGreaterEqual(len(res5["accounts"]), 4)

    def test_17_cross_group_429_does_not_lock_gemini(self):
        now = int(time.time())
        claude_reset_iso = _dt.datetime.fromtimestamp(now + 3 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        a1 = _acct_payload("id-1", "acct1@example.com", w5h=1.0, weekly=0.50, gem_pct=50, claude_pct=0, now=now)
        a1["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=1.0, weekly=0.40, gem_pct=40, claude_pct=0, now=now)
        a2["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso

        for a in (a1, a2):
            config.atomic_write_json(os.path.join(self.tools, "accounts", "%s.json" % a["id"]), a)
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {"current_account_id": "id-1", "current_classic_account_id": "id-1", "current_agy_account_id": "id-1"},
        )
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        state = {}
        hits = [{"source": "desktop", "path": self.desktop_log, "line_summary": "429 quota", "reset_secs": 3 * 86400, "detected_at": now}]
        st = engine.evaluate_pool_once(self._args(threshold=0.20, group="gemini"), state, now=now, dry_run=False, pre_hits=hits)
        self.assertEqual(st["decision"], "cross_group_429_isolated")
        self.assertGreater(quota.quarantine_left(state, "acct1@example.com", now=now, group="claude"), 2 * 86400)
        self.assertEqual(quota.quarantine_left(state, "acct1@example.com", now=now, group="gemini"), 0)
        self.assertFalse(os.path.exists(self.at_calls))

        # Add a3 (dual healthy) and verify --rotate --group claude --rotate-reason quota_error isolates ONLY claude
        a3 = _acct_payload("id-3", "acct3@example.com", w5h=1.0, weekly=0.80, gem_pct=80, claude_pct=80, now=now)
        config.atomic_write_json(os.path.join(self.tools, "accounts", "id-3.json"), a3)
        config.save_state({})
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = engine.main(["--rotate", "--group", "claude", "--threshold", "0.20", "--rotate-reason", "quota_error", "--json"])
        self.assertEqual(rc, 0)
        res = json.loads(buf.getvalue().strip())
        self.assertEqual(res["to_account"], "acct3@example.com")
        st_after = config.load_state()
        self.assertGreater(quota.quarantine_left(st_after, "acct1@example.com", group="claude"), 0)
        self.assertEqual(quota.quarantine_left(st_after, "acct1@example.com", group="gemini"), 0)

    def test_18_delayed_429_after_switch_does_not_cascade_poison(self):
        now = int(time.time())
        reset_secs = 2 * 86400 + 21 * 3600
        reset_iso = _dt.datetime.fromtimestamp(now + reset_secs, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        a1 = _acct_payload("id-1", "acct1@example.com", w5h=1.0, weekly=0.05, gem_pct=5, now=now)
        a1["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = reset_iso
        for m in a1["quota"]["models"]:
            if "gemini" in m["name"] and "argon" not in m["name"]:
                m["reset_time"] = reset_iso
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=1.0, weekly=0.60, gem_pct=60, now=now)

        for a in (a1, a2):
            config.atomic_write_json(os.path.join(self.tools, "accounts", "%s.json" % a["id"]), a)
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {"current_account_id": "id-1", "current_classic_account_id": "id-1", "current_agy_account_id": "id-1"},
        )
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        state = {}
        hits1 = [{"source": "desktop", "path": self.desktop_log, "line_summary": "429 quota", "reset_secs": reset_secs, "detected_at": now}]
        st1 = engine.evaluate_pool_once(self._args(threshold=0.20, group="gemini"), state, now=now, dry_run=False, pre_hits=hits1)
        self.assertEqual(st1["decision"], "quota_error_429_switch")
        self.assertEqual(st1["target_account"], "acct2@example.com")

        # 5 seconds later, delayed desktop 429 line with same 2d21h reset arrives while active is acct2
        hits2 = [{"source": "desktop", "path": self.desktop_log, "line_summary": "429 quota", "reset_secs": reset_secs, "detected_at": now + 5}]
        st2 = engine.evaluate_pool_once(self._args(threshold=0.20, group="gemini"), state, now=now + 5, dry_run=False, pre_hits=hits2)
        self.assertEqual(st2["decision"], "error_cooldown")
        self.assertEqual(quota.quarantine_left(state, "acct2@example.com", now=now + 5, group="gemini"), 0)
        self.assertGreater(quota.quarantine_left(state, "acct1@example.com", now=now + 5, group="gemini"), 2 * 86400)

    def test_19_reconcile_migrates_legacy_claude_lock_and_heals_stale_long_lock(self):
        now = int(time.time())
        claude_reset_iso = _dt.datetime.fromtimestamp(now + 3 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        gem_reset_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.95, weekly=0.40, gem_pct=40, claude_pct=0, now=now - 100)
        a1["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.95, weekly=0.45, gem_pct=45, claude_pct=50, now=now)
        a3 = _acct_payload("id-3", "acct3@example.com", w5h=0.90, weekly=0.0, gem_pct=0, claude_pct=50, now=now)
        a3["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = gem_reset_iso
        for m in a3["quota"]["models"]:
            if "gemini" in m["name"] and "argon" not in m["name"]:
                m["reset_time"] = gem_reset_iso
        a4 = _acct_payload("id-4", "acct4@example.com", w5h=0.90, weekly=0.70, gem_pct=70, claude_pct=50, now=now)

        by_email = {a["email"]: a for a in (a1, a2, a3, a4)}
        state = {
            "account_cooldowns": {
                "acct1@example.com": {"until": now + 3 * 86400, "reason": "quota_error_429", "set_at": now - 100},
                "acct2@example.com": {"until": now + 2 * 86400, "reason": "quota_error_429", "set_at": now - 3600},
                "acct3@example.com": {"until": now + 4 * 86400, "reason": "quota_error_429", "set_at": now - 3600},
                "acct4@example.com": {"until": (now - 100) + config.DEFAULT_QUARANTINE_SECONDS, "reason": "quota_error_429", "set_at": now - 100},
            }
        }
        healed = quota.reconcile_cooldowns(state, by_email, "gemini", 0.20, now=now)
        actions = dict(healed)
        self.assertEqual(actions.get("acct1@example.com"), "migrated_to_claude")
        self.assertEqual(actions.get("acct2@example.com"), "healed_gemini")
        self.assertNotIn("acct3@example.com", actions)
        self.assertNotIn("acct4@example.com", actions)

        self.assertEqual(quota.quarantine_left(state, "acct1@example.com", now=now, group="gemini"), 0)
        self.assertGreater(quota.quarantine_left(state, "acct1@example.com", now=now, group="claude"), 2 * 86400)
        self.assertEqual(quota.quarantine_left(state, "acct2@example.com", now=now, group="gemini"), 0)
        self.assertEqual(quota.quarantine_left(state, "acct3@example.com", now=now, group="gemini"), 4 * 86400)
        self.assertEqual(quota.quarantine_left(state, "acct4@example.com", now=now, group="gemini"), config.DEFAULT_QUARANTINE_SECONDS - 100)

    def test_20_weekly_zero_with_5h_full_stays_locked_and_switches(self):
        now = int(time.time())
        weekly_reset_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        a1 = _acct_payload("id-1", "acct1@example.com", w5h=1.0, weekly=0.0, gem_pct=0, now=now)
        a1["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = weekly_reset_iso
        for m in a1["quota"]["models"]:
            if "gemini" in m["name"] and "argon" not in m["name"]:
                m["reset_time"] = weekly_reset_iso
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=1.0, weekly=0.50, gem_pct=50, now=now)

        for a in (a1, a2):
            config.atomic_write_json(os.path.join(self.tools, "accounts", "%s.json" % a["id"]), a)
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {"current_account_id": "id-1", "current_classic_account_id": "id-1", "current_agy_account_id": "id-1"},
        )
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        s1 = quota.quota_score(a1, now=now, group="gemini", threshold=0.20)
        self.assertEqual(s1["effective_frac"], 0.0)
        self.assertEqual(s1["reset_left_s"], 4 * 86400)

        state = {}
        st = engine.evaluate_pool_once(self._args(threshold=0.20, group="gemini"), state, now=now, dry_run=False)
        self.assertEqual(st["decision"], "threshold_urgent")
        self.assertEqual(st["target_account"], "acct2@example.com")
        self.assertEqual(quota.quarantine_left(state, "acct1@example.com", now=now, group="gemini"), 4 * 86400)

        # Reconcile later with refreshed snapshot still showing weekly=0.0 -> must stay locked
        healed = quota.reconcile_cooldowns(state, {"acct1@example.com": a1, "acct2@example.com": a2}, "gemini", 0.20, now=now + 120)
        self.assertEqual(healed, [])
        self.assertGreater(quota.quarantine_left(state, "acct1@example.com", now=now + 120, group="gemini"), 3 * 86400)

    def _write_custom_pool(self, accts, desktop_id="id-1"):
        acct_dir = os.path.join(self.tools, "accounts")
        for fn in os.listdir(acct_dir):
            if fn.endswith(".json"):
                os.remove(os.path.join(acct_dir, fn))
        for a in accts:
            config.atomic_write_json(os.path.join(acct_dir, "%s.json" % a["id"]), a)
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {
                "current_account_id": desktop_id,
                "current_classic_account_id": desktop_id,
                "current_agy_account_id": desktop_id,
                "current_target_ide": "classic",
            },
        )

    def test_21_active_weekly_preferred_over_untouched_full_weekly(self):
        now = int(time.time())
        future_weekly_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        future_5h_iso = _dt.datetime.fromtimestamp(now + 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Full untouched backup (weekly=1.0)
        a_full = _acct_payload("id-1", "acct1@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        a_full["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = future_weekly_iso
        a_full["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = future_5h_iso

        # Active weekly countdown with plenty of quota (weekly=0.70, 5h=0.90) -> preferred
        a_active = _acct_payload("id-2", "acct2@example.com", w5h=0.90, weekly=0.70, gem_pct=70, now=now)
        a_active["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = future_weekly_iso
        a_active["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = future_5h_iso

        # Low active weekly (< 0.15 even when threshold=0.05) -> must NOT be preferred over full
        a_low = _acct_payload("id-3", "acct3@example.com", w5h=0.90, weekly=0.10, gem_pct=10, now=now)
        a_low["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = future_weekly_iso
        a_low["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = future_5h_iso

        self._write_custom_pool([a_full, a_active])
        picked, score, _ = quota.pick_healthy(0.20, now=now, group="gemini")
        self.assertIsNotNone(picked)
        self.assertEqual(picked["email"], "acct2@example.com")
        self.assertTrue(score["active_weekly_ready"])

        self._write_custom_pool([a_full, a_low])
        picked2, _, _ = quota.pick_healthy(0.05, now=now, group="gemini")
        self.assertIsNotNone(picked2)
        self.assertEqual(picked2["email"], "acct1@example.com")
        self.assertFalse(quota.quota_score(a_low, now=now, group="gemini", threshold=0.05)["active_weekly_ready"])

    def test_22_projected_reset_recovers_expired_5h_and_guards_weekly_and_reconcile(self):
        now = int(time.time())
        obs_ts = now - 7200
        past_5h_iso = _dt.datetime.fromtimestamp(now - 600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        future_weekly_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Snapshot taken before 5h reset_time; now is past reset_time -> projected recovery
        a_proj = _acct_payload("id-1", "acct1@example.com", w5h=0.0, weekly=0.80, gem_pct=0, now=obs_ts)
        a_proj["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = future_weekly_iso
        a_proj["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = past_5h_iso
        for m in a_proj["quota"]["models"]:
            if "gemini" in m["name"] and "argon" not in m["name"]:
                m["reset_time"] = past_5h_iso

        s_proj = quota.quota_score(a_proj, now=now, group="gemini", threshold=0.20)
        self.assertTrue(s_proj["projected_reset"])
        self.assertEqual(s_proj["w5h_frac"], 1.0)
        self.assertEqual(s_proj["effective_frac"], 0.80)
        self.assertEqual(s_proj["zero_models"], [])

        # Measured healthy account still beats projected account even if projected has higher effective_frac
        a_real = _acct_payload("id-2", "acct2@example.com", w5h=0.60, weekly=0.60, gem_pct=60, now=now)
        a_real["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = future_weekly_iso
        self._write_custom_pool([a_proj, a_real])
        picked, _, _ = quota.pick_healthy(0.20, now=now, group="gemini")
        self.assertEqual(picked["email"], "acct2@example.com")

        # If weekly is still 0.0 and future, projected 5h must NOT unblock account
        a_weekly_zero = _acct_payload("id-3", "acct3@example.com", w5h=0.0, weekly=0.0, gem_pct=0, now=obs_ts)
        a_weekly_zero["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = future_weekly_iso
        a_weekly_zero["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = past_5h_iso
        s_wz = quota.quota_score(a_weekly_zero, now=now, group="gemini", threshold=0.20)
        self.assertEqual(s_wz["effective_frac"], 0.0)
        self.assertGreater(s_wz["reset_left_s"], 3 * 86400)

        # reconcile_cooldowns must NOT heal real long lock purely from projected_reset
        state = {
            "account_cooldowns": {
                "acct1@example.com": {
                    "groups": {
                        "gemini": {"until": now + 2 * 86400, "reason": "quota_error_429", "set_at": obs_ts - 120}
                    }
                }
            }
        }
        healed = quota.reconcile_cooldowns(state, {"acct1@example.com": a_proj}, "gemini", 0.20, now=now)
        self.assertEqual(healed, [])
        self.assertGreater(quota.quarantine_left(state, "acct1@example.com", now=now, group="gemini"), 86400)

    def test_23_select_group_no_cross_group_fallback_and_free_tier_argon_block(self):
        now = int(time.time())
        a_gem_only = _acct_payload("id-1", "acct1@example.com", w5h=1.0, weekly=1.0, gem_pct=100, claude_pct=100, now=now)
        a_gem_only["quota"]["quota_groups"] = [a_gem_only["quota"]["quota_groups"][0]]
        a_gem_only["quota"]["models"] = [
            m for m in a_gem_only["quota"]["models"]
            if "gemini" in m["name"] and "argon" not in m["name"]
        ]
        self.assertIsNone(quota.select_group(a_gem_only["quota"], prefer="claude"))
        s_claude = quota.quota_score(a_gem_only, now=now, group="claude", threshold=0.20)
        self.assertFalse(s_claude["known"])

        a_free = _acct_payload("id-2", "acct2@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        a_free["subscription_tier"] = "free"
        s_gem = quota.quota_score(a_free, now=now, group="gemini", threshold=0.20)
        self.assertTrue(s_gem["known"])
        self.assertFalse(s_gem["tier_incompatible"])

        s_argon = quota.quota_score(a_free, now=now, group="argon", threshold=0.20)
        self.assertFalse(s_argon["known"])
        self.assertTrue(s_argon["tier_incompatible"])

        self._write_custom_pool([a_free], desktop_id="id-2")
        picked_fb, _, _ = quota.pick_healthy(0.20, now=now, group="argon", allow_fallback=True)
        self.assertIsNone(picked_fb)

    def test_24_anti_chimera_id_token_mismatch_blocked_before_desktop_switch(self):
        now = int(time.time())
        a1 = _acct_payload("id-1", "acct1@example.com", now=now)
        a2 = _acct_payload("id-2", "acct2@example.com", now=now)
        a2["token"]["id_token"] = _make_jwt("other@example.com")
        self._write_custom_pool([a1, a2])

        with self.assertRaises(RuntimeError):
            switcher.desired_payloads(a2)

        ok, res = switcher.switch_desktop_and_cli(
            a2,
            state={},
            trigger="test",
            from_email=a1["email"],
            now=now,
            cli_only=False,
            no_reload=True,
            notify=False,
        )
        self.assertFalse(ok)
        self.assertIn("Identity mismatch", res.get("error", ""))
        self.assertFalse(os.path.exists(self.at_calls))

    def test_25_post_write_cli_identity_verification(self):
        now = int(time.time())
        a1 = _acct_payload("id-1", "acct1@example.com", now=now)
        a2 = _acct_payload("id-2", "acct2@example.com", now=now)
        self._write_custom_pool([a1, a2])

        res_ok = switcher.sync_cli_only(a2, no_reload=True, sync_cursor_flag=False, force=True)
        self.assertTrue(res_ok["verified"])

        orig_cli_identity = switcher.cli_identity
        try:
            switcher.cli_identity = lambda: ("wrong@example.com", None)
            state = {}
            ok, err_res = switcher.switch_desktop_and_cli(
                a2,
                state=state,
                trigger="test",
                from_email=a1["email"],
                now=now,
                cli_only=True,
                no_reload=True,
                sync_cursor_flag=False,
                notify=False,
                force=True,
            )
            self.assertFalse(ok)
            self.assertIn("校验失败", err_res.get("error", ""))
            self.assertNotIn("last_switch", state)
        finally:
            switcher.cli_identity = orig_cli_identity

    def test_26_claude_429_never_auto_switches_even_with_dual_healthy_pool(self):
        now = int(time.time())
        claude_reset_iso = _dt.datetime.fromtimestamp(now + 3 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        a1 = _acct_payload("id-1", "acct1@example.com", w5h=1.0, weekly=0.50, gem_pct=50, claude_pct=0, now=now)
        a1["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=1.0, weekly=0.40, gem_pct=40, claude_pct=0, now=now)
        a2["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
        a3 = _acct_payload("id-3", "acct3@example.com", w5h=1.0, weekly=0.80, gem_pct=80, claude_pct=80, now=now)

        for a in (a1, a2, a3):
            config.atomic_write_json(os.path.join(self.tools, "accounts", "%s.json" % a["id"]), a)
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {"current_account_id": "id-1", "current_classic_account_id": "id-1", "current_agy_account_id": "id-1"},
        )
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        # Scenario A: reset_secs matches Claude, and acct3 is dual-healthy -> must isolate claude ONLY, never auto-switch
        state_a = {}
        hits_a = [{"source": "desktop", "path": self.desktop_log, "line_summary": "429 quota", "reset_secs": 3 * 86400, "detected_at": now}]
        st_a = engine.evaluate_pool_once(self._args(threshold=0.20, group="gemini"), state_a, now=now, dry_run=False, pre_hits=hits_a)
        self.assertEqual(st_a["decision"], "cross_group_429_isolated")
        self.assertEqual(st_a["action"], "none")
        self.assertFalse(os.path.exists(self.at_calls))
        self.assertGreater(quota.quarantine_left(state_a, "acct1@example.com", now=now, group="claude"), 2 * 86400)
        self.assertEqual(quota.quarantine_left(state_a, "acct1@example.com", now=now, group="gemini"), 0)

        # Scenario B: no reset_secs, but line_summary names Claude -> infer_429_group classifies as claude, no gemini lock, no switch
        line_b = "claude-opus-5-5 RESOURCE_EXHAUSTED (code 429)"
        self.assertEqual(
            quota.infer_429_group(a1, "gemini", None, now, threshold=0.20, line_summary=line_b),
            ("claude", "line_keyword_claude"),
        )
        state_b = {}
        hits_b = [{"source": "desktop", "path": self.desktop_log, "line_summary": line_b, "reset_secs": None, "detected_at": now}]
        st_b = engine.evaluate_pool_once(self._args(threshold=0.20, group="gemini"), state_b, now=now, dry_run=False, pre_hits=hits_b)
        self.assertEqual(st_b["decision"], "cross_group_429_isolated")
        self.assertEqual(st_b["action"], "none")
        self.assertFalse(os.path.exists(self.at_calls))
        self.assertEqual(quota.quarantine_left(state_b, "acct1@example.com", now=now, group="gemini"), 0)
        self.assertGreater(quota.quarantine_left(state_b, "acct1@example.com", now=now, group="claude"), 0)

    def test_27_gemini_stair_cycle_and_short_debounce_only(self):
        now = int(time.time())
        future_weekly_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        future_5h_iso = _dt.datetime.fromtimestamp(now + 5 * 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _mk(aid, email, frac):
            a = _acct_payload(aid, email, w5h=frac, weekly=frac, gem_pct=int(round(frac * 100)), now=now)
            a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = future_weekly_iso
            a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = future_5h_iso
            for m in a["quota"]["models"]:
                if "gemini" in m["name"] and "argon" not in m["name"]:
                    m["reset_time"] = future_weekly_iso
            return a

        # 1) Step out at 0.18 (<= 0.20) -> advances stage_idx to 1 (T10%), 300s debounce only
        a1 = _mk("id-1", "acct1@example.com", 0.18)
        a2 = _mk("id-2", "acct2@example.com", 0.50)
        self._write_custom_pool([a1, a2], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        state = {}
        args = self._args(stair_thresholds="0.20,0.10,0.05,0.00")
        st1 = engine.evaluate_pool_once(args, state, now=now, dry_run=False)
        self.assertEqual(st1["decision"], "threshold_idle")
        self.assertEqual(st1["target_account"], "acct2@example.com")
        self.assertEqual(quota.quarantine_left(state, "acct1@example.com", now=now, group="gemini"), 300)
        stg1 = state["gemini_stages"]["acct1@example.com"]
        self.assertEqual(stg1["stage_idx"], 1)
        self.assertEqual(stg1["floor"], 0.10)

        # 2) Fast drop: acct1 drops to 0.08 -> wait past 300s debounce, switch back from acct2 (0.19) or test fast skip
        # Put acct1 at 0.08 (stage_idx=0) -> skips T10% directly to T5% (stage_idx=2)
        a1_fast = _mk("id-1", "acct1@example.com", 0.08)
        a2_hi = _mk("id-2", "acct2@example.com", 0.15)
        self._write_custom_pool([a1_fast, a2_hi], desktop_id="id-1")
        switcher.sync_cli_only(a1_fast, no_reload=True, sync_cursor_flag=False, force=True)
        state_fast = {}
        st_fast = engine.evaluate_pool_once(args, state_fast, now=now + 400, dry_run=False)
        self.assertEqual(st_fast["decision"], "threshold_idle")
        self.assertEqual(st_fast["target_account"], "acct2@example.com")
        self.assertEqual(state_fast["gemini_stages"]["acct1@example.com"]["stage_idx"], 2)
        self.assertEqual(state_fast["gemini_stages"]["acct1@example.com"]["floor"], 0.05)
        self.assertEqual(quota.quarantine_left(state_fast, "acct1@example.com", now=now + 400, group="gemini"), 300)

        # 3) Continue cycle on acct1: stage_idx=1 (floor 0.10) -> drops to 0.09 -> steps to stage_idx=2 (0.05) -> drops to 0.04 -> stage_idx=3 (0.00) -> 0.00 urgent full lock
        a1_10 = _mk("id-1", "acct1@example.com", 0.09)
        a2_15 = _mk("id-2", "acct2@example.com", 0.15)
        self._write_custom_pool([a1_10, a2_15], desktop_id="id-1")
        switcher.sync_cli_only(a1_10, no_reload=True, sync_cursor_flag=False, force=True)
        state_c = {
            "gemini_stages": {"acct1@example.com": {"stage_idx": 1, "floor": 0.10, "reset_ts": now + 4 * 86400, "last_eff": 0.18, "updated_at": now}}
        }
        st_c1 = engine.evaluate_pool_once(args, state_c, now=now + 1000, dry_run=False)
        self.assertEqual(st_c1["decision"], "threshold_idle")
        self.assertEqual(state_c["gemini_stages"]["acct1@example.com"]["stage_idx"], 2)
        self.assertEqual(state_c["gemini_stages"]["acct1@example.com"]["floor"], 0.05)

        a1_04 = _mk("id-1", "acct1@example.com", 0.04)
        a2_08 = _mk("id-2", "acct2@example.com", 0.08)
        self._write_custom_pool([a1_04, a2_08], desktop_id="id-1")
        switcher.sync_cli_only(a1_04, no_reload=True, sync_cursor_flag=False, force=True)
        state_c.pop("last_observed_desktop_email", None)
        st_c2 = engine.evaluate_pool_once(args, state_c, now=now + 2000, dry_run=False)
        self.assertEqual(st_c2["decision"], "threshold_idle")
        self.assertEqual(state_c["gemini_stages"]["acct1@example.com"]["stage_idx"], 3)
        self.assertEqual(state_c["gemini_stages"]["acct1@example.com"]["floor"], 0.00)
        self.assertEqual(quota.quarantine_left(state_c, "acct1@example.com", now=now + 2000, group="gemini"), 300)

        # At 0.00 (or models_min <= 0), urgent=True and full reset_time lock is written
        a1_zero = _mk("id-1", "acct1@example.com", 0.0)
        self._write_custom_pool([a1_zero, a2_08], desktop_id="id-1")
        switcher.sync_cli_only(a1_zero, no_reload=True, sync_cursor_flag=False, force=True)
        state_c.pop("last_observed_desktop_email", None)
        st_c3 = engine.evaluate_pool_once(args, state_c, now=now + 3000, dry_run=False)
        self.assertEqual(st_c3["decision"], "threshold_urgent")
        self.assertGreater(quota.quarantine_left(state_c, "acct1@example.com", now=now + 3000, group="gemini"), 3 * 86400)

    def test_28_gemini_stair_same_tier_priority_order(self):
        now = int(time.time())
        stairs = (0.20, 0.10, 0.05, 0.00)

        def _mk(aid, email, w5h, weekly, obs_ts, reset_offset_s):
            a = _acct_payload(aid, email, w5h=w5h, weekly=weekly, gem_pct=int(min(w5h, weekly) * 100), now=obs_ts)
            wk_iso = _dt.datetime.fromtimestamp(now + reset_offset_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            h5_iso = _dt.datetime.fromtimestamp(now + min(reset_offset_s, 14400), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = wk_iso
            a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = h5_iso
            return a

        # 1) Fresh snapshot beats stale even if stale has higher quota & active_weekly_ready
        a_stale = _mk("id-1", "stale@example.com", 0.90, 0.80, now - 15 * 3600, 3 * 3600)
        a_fresh_untouched = _mk("id-2", "freshfull@example.com", 1.0, 1.0, now, 5 * 86400)
        self._write_custom_pool([a_stale, a_fresh_untouched])
        p1, _, _, pool_tier1, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(pool_tier1, 0.20)
        self.assertEqual(p1["email"], "freshfull@example.com")

        # 2) active_weekly_ready beats untouched 100%
        a_active = _mk("id-3", "active@example.com", 0.90, 0.60, now, 4 * 86400)
        self._write_custom_pool([a_fresh_untouched, a_active])
        p2, _, _, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(p2["email"], "active@example.com")

        # 3) Among active_weekly_ready, closer reset wins (imminent first)
        a_closer = _mk("id-4", "closer@example.com", 0.80, 0.45, now, 5400)
        self._write_custom_pool([a_active, a_closer])
        p3, _, _, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(p3["email"], "closer@example.com")

        # 4) Same reset closeness -> higher effective_frac wins
        a_higher_same_reset = _mk("id-5", "higher@example.com", 0.80, 0.75, now, 5400)
        self._write_custom_pool([a_closer, a_higher_same_reset])
        p4, _, _, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(p4["email"], "higher@example.com")

    def test_28b_never_targets_dying_account_below_safe_floor(self):
        """回归 2026-12-11 17:22 事故：T0% 阶梯不得把“将死号”(eff≈0.4%) 当成切换目标。

        事故链：全池额度刷新失败 -> 只有一台 0.4% 的号“已知” -> 阶梯掉到 T0%(0%) 选中它
        -> 该号几十秒后归零 -> 守护静默干等 61 分钟才换号。
        """
        now = int(time.time())
        stairs = (0.20, 0.10, 0.05, 0.00)
        # eff=0.004 但 models_min=0.01>0，确保不是被 models_min<=0 规则挡掉（避免假绿）
        dying = _acct_payload("id-1", "dying@example.com", w5h=0.004, weekly=0.004, gem_pct=1, now=now)
        self._write_custom_pool([dying])

        picked, _, _, _, tier = quota.pick_healthy_stair(stairs, now=now)
        self.assertIsNone(picked, "eff=0.4%% 的将死号不得成为阶梯切换目标")
        self.assertIsNone(tier)

        # Part 2: 非阶梯吃干抹净模式 (threshold<=0.0) 准入统一 >0% (不卡 5% 安全下限)
        picked_nonstair, _, _ = quota.pick_healthy(0.0, now=now)
        self.assertIsNotNone(picked_nonstair, "非阶梯 threshold=0.0 时应准入 eff>0 且 models_min>0 的账号")
        self.assertEqual(picked_nonstair["email"], "dying@example.com")

        # 边界 1：正好等于安全下限(5%)不算过线（必须严格高于），不得被选中
        exactly_floor = _acct_payload("id-4", "exactlyfloor@example.com", w5h=0.05, weekly=0.05, gem_pct=5, now=now)
        self._write_custom_pool([exactly_floor])
        picked_edge, _, _, _, tier_edge = quota.pick_healthy_stair(stairs, now=now)
        self.assertIsNone(picked_edge, "eff 恰好 5%% 时按“严格高于”规则不得入选")
        self.assertIsNone(tier_edge)

        # 边界 2：高于安全下限(5%)的号仍应作为最后手段被选中，别把“兜底换号”一刀切死
        low_but_alive = _acct_payload("id-2", "lowbutalive@example.com", w5h=0.06, weekly=0.06, gem_pct=6, now=now)
        self._write_custom_pool([low_but_alive])
        picked3, _, _, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertIsNotNone(picked3)
        self.assertEqual(picked3["email"], "lowbutalive@example.com")

        # 有健康号时优先健康号，将死号连候选都进不去
        healthy = _acct_payload("id-3", "healthy@example.com", w5h=0.9, weekly=0.9, gem_pct=90, now=now)
        self._write_custom_pool([dying, healthy])
        picked4, _, _, pool_tier4, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(picked4["email"], "healthy@example.com")
        self.assertEqual(pool_tier4, 0.20)

    def test_29_gemini_stair_recovery_auto_reset(self):
        now = int(time.time())
        base_reset = now + 10000
        stairs = (0.20, 0.10, 0.05, 0.00)

        def _mk(eff, reset_ts):
            a = _acct_payload("id-1", "acct1@example.com", w5h=eff, weekly=eff, gem_pct=int(round(eff * 100)), now=now)
            iso = _dt.datetime.fromtimestamp(reset_ts, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = iso
            a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = iso
            return a

        # Condition A: eff > 0.20 resets stage_idx back to 0
        st_a = {"gemini_stages": {"acct1@example.com": {"stage_idx": 2, "floor": 0.05, "reset_ts": base_reset, "last_eff": 0.08, "updated_at": now - 100}}}
        res_a = quota.reconcile_gemini_stages(st_a, {"acct1@example.com": _mk(0.25, base_reset)}, stairs, now=now)
        self.assertEqual(res_a, [("acct1@example.com", "eff_above_top")])
        self.assertEqual(st_a["gemini_stages"]["acct1@example.com"]["stage_idx"], 0)
        self.assertEqual(st_a["gemini_stages"]["acct1@example.com"]["floor"], 0.20)

        # Condition B: bottleneck reset_ts advanced > 600s resets stage_idx back to 0
        st_b = {"gemini_stages": {"acct1@example.com": {"stage_idx": 2, "floor": 0.05, "reset_ts": base_reset, "last_eff": 0.08, "updated_at": now - 100}}}
        res_b = quota.reconcile_gemini_stages(st_b, {"acct1@example.com": _mk(0.08, base_reset + 700)}, stairs, now=now)
        self.assertEqual(res_b, [("acct1@example.com", "reset_advanced")])
        self.assertEqual(st_b["gemini_stages"]["acct1@example.com"]["stage_idx"], 0)

        # Condition C: eff rebound >= 0.15 (even while still <= 0.20, e.g. 0.04 -> 0.19) resets stage_idx back to 0
        st_c = {"gemini_stages": {"acct1@example.com": {"stage_idx": 3, "floor": 0.00, "reset_ts": base_reset, "last_eff": 0.04, "updated_at": now - 100}}}
        res_c = quota.reconcile_gemini_stages(st_c, {"acct1@example.com": _mk(0.19, base_reset)}, stairs, now=now)
        self.assertEqual(res_c, [("acct1@example.com", "eff_rebound")])
        self.assertEqual(st_c["gemini_stages"]["acct1@example.com"]["stage_idx"], 0)

        # Negative: small fluctuation without meeting any condition stays at stage 2
        st_no = {"gemini_stages": {"acct1@example.com": {"stage_idx": 2, "floor": 0.05, "reset_ts": base_reset, "last_eff": 0.08, "updated_at": now - 100}}}
        res_no = quota.reconcile_gemini_stages(st_no, {"acct1@example.com": _mk(0.09, base_reset + 300)}, stairs, now=now)
        self.assertEqual(res_no, [])
        self.assertEqual(st_no["gemini_stages"]["acct1@example.com"]["stage_idx"], 2)

    def test_30_gemini_stair_imminent_burn_through(self):
        now = int(time.time())
        args = self._args(stair_thresholds="0.20,0.10,0.05,0.00", burn_through_seconds=7200)
        a_backup = _acct_payload("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, now=now)

        # 1) 5h is bottleneck and resets in 3600s (<= 7200s) -> floor temporarily drops to 0.0, stays on acct1 at 15%
        a1_5h = _acct_payload("id-1", "acct1@example.com", w5h=0.15, weekly=0.80, gem_pct=15, now=now)
        a1_5h["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a1_5h["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = _dt.datetime.fromtimestamp(now + 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._write_custom_pool([a1_5h, a_backup], desktop_id="id-1")
        switcher.sync_cli_only(a1_5h, no_reload=True, sync_cursor_flag=False, force=True)
        st1 = engine.evaluate_pool_once(args, {}, now=now, dry_run=False)
        self.assertEqual(st1["decision"], "pool_keep")
        self.assertTrue(st1["active_stage"]["burn_through"])
        self.assertEqual(st1["active_stage"]["floor"], 0.0)
        self.assertEqual(st1["active_stage"]["bottleneck_window"], "5h")

        # 2) weekly is bottleneck and resets in 5000s (<= 7200s) -> burn_through=True, stays at 8%
        a1_wk = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.08, gem_pct=8, now=now)
        a1_wk["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = _dt.datetime.fromtimestamp(now + 5000, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a1_wk["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = _dt.datetime.fromtimestamp(now + 10800, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._write_custom_pool([a1_wk, a_backup], desktop_id="id-1")
        switcher.sync_cli_only(a1_wk, no_reload=True, sync_cursor_flag=False, force=True)
        st2 = engine.evaluate_pool_once(args, {}, now=now, dry_run=False)
        self.assertEqual(st2["decision"], "pool_keep")
        self.assertTrue(st2["active_stage"]["burn_through"])
        self.assertEqual(st2["active_stage"]["floor"], 0.0)
        self.assertEqual(st2["active_stage"]["bottleneck_window"], "weekly")

        # 3) 5h resets in 30m, BUT weekly is bottleneck (0.12 < 0.50) resetting in 4d -> NOT burn_through -> switches out!
        a1_wk_bn = _acct_payload("id-1", "acct1@example.com", w5h=0.50, weekly=0.12, gem_pct=12, now=now)
        a1_wk_bn["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a1_wk_bn["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = _dt.datetime.fromtimestamp(now + 1800, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._write_custom_pool([a1_wk_bn, a_backup], desktop_id="id-1")
        switcher.sync_cli_only(a1_wk_bn, no_reload=True, sync_cursor_flag=False, force=True)
        st3 = engine.evaluate_pool_once(args, {}, now=now, dry_run=False)
        self.assertEqual(st3["decision"], "threshold_idle")
        self.assertFalse(st3["active_stage"]["burn_through"])
        self.assertEqual(st3["target_account"], "acct2@example.com")

        # 4) Even with burn_through=True, hitting 0.0 still switches urgently
        a1_zero = _acct_payload("id-1", "acct1@example.com", w5h=0.0, weekly=0.80, gem_pct=0, now=now)
        a1_zero["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = _dt.datetime.fromtimestamp(now + 1800, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._write_custom_pool([a1_zero, a_backup], desktop_id="id-1")
        switcher.sync_cli_only(a1_zero, no_reload=True, sync_cursor_flag=False, force=True)
        st4 = engine.evaluate_pool_once(args, {}, now=now, dry_run=False)
        self.assertEqual(st4["decision"], "threshold_urgent")

    def test_31_gemini_stair_graceful_idle_and_anti_ping_pong(self):
        now = int(time.time())
        args = self._args(stair_thresholds="0.20,0.10,0.05,0.00")

        # 1) Even at eff=0.04 (below legacy urgent_threshold=0.05), stair floor 5% has urgent=False -> deferred_busy
        ts_str = _dt.datetime.fromtimestamp(now).strftime("%m%d %H:%M:%S")
        with open(self.desktop_log, "w", encoding="utf-8") as fh:
            fh.write("I%s 1 http_helpers.go:709] streamGenerateContent?alt=sse\n" % ts_str)
        os.utime(self.desktop_log, (now, now))

        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.04, weekly=0.04, gem_pct=4, now=now)
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.50, weekly=0.50, gem_pct=50, now=now)
        self._write_custom_pool([a1, a2], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)
        state_busy = {"gemini_stages": {"acct1@example.com": {"stage_idx": 2, "floor": 0.05, "reset_ts": now + 10000, "last_eff": 0.09, "updated_at": now - 500}}}
        st_busy = engine.evaluate_pool_once(args, state_busy, now=now, dry_run=False)
        self.assertEqual(st_busy["decision"], "deferred_busy")
        self.assertFalse(os.path.exists(self.at_calls))
        self.assertEqual(state_busy["gemini_stages"]["acct1@example.com"]["stage_idx"], 2)

        # Clear busy log (make idle) for anti-ping-pong checks
        os.utime(self.desktop_log, (now - 120, now - 120))

        # 2) Same tier diff < 0.03 (0.18 vs 0.17) -> rejected (pool_exhausted, no ping-pong)
        a1_18 = _acct_payload("id-1", "acct1@example.com", w5h=0.18, weekly=0.18, gem_pct=18, now=now)
        a2_17 = _acct_payload("id-2", "acct2@example.com", w5h=0.17, weekly=0.17, gem_pct=17, now=now)
        self._write_custom_pool([a1_18, a2_17], desktop_id="id-1")
        switcher.sync_cli_only(a1_18, no_reload=True, sync_cursor_flag=False, force=True)
        st_no = engine.evaluate_pool_once(args, {}, now=now, dry_run=False)
        self.assertEqual(st_no["decision"], "pool_exhausted")

        # 3) Same tier diff >= 0.03 (0.14 vs 0.18) -> accepted
        a1_14 = _acct_payload("id-1", "acct1@example.com", w5h=0.14, weekly=0.14, gem_pct=14, now=now)
        a2_18 = _acct_payload("id-2", "acct2@example.com", w5h=0.18, weekly=0.18, gem_pct=18, now=now)
        self._write_custom_pool([a1_14, a2_18], desktop_id="id-1")
        switcher.sync_cli_only(a1_14, no_reload=True, sync_cursor_flag=False, force=True)
        st_yes_delta = engine.evaluate_pool_once(args, {}, now=now, dry_run=False)
        self.assertEqual(st_yes_delta["decision"], "threshold_idle")
        self.assertEqual(st_yes_delta["target_account"], "acct2@example.com")

        # 4) Strictly higher tier (0.21 in T20% vs 0.19 in T10%, diff=0.02 < 0.03) -> accepted
        a1_19 = _acct_payload("id-1", "acct1@example.com", w5h=0.19, weekly=0.19, gem_pct=19, now=now)
        a2_21 = _acct_payload("id-2", "acct2@example.com", w5h=0.21, weekly=0.21, gem_pct=21, now=now)
        self._write_custom_pool([a1_19, a2_21], desktop_id="id-1")
        switcher.sync_cli_only(a1_19, no_reload=True, sync_cursor_flag=False, force=True)
        st_yes_tier = engine.evaluate_pool_once(args, {}, now=now, dry_run=False)
        self.assertEqual(st_yes_tier["decision"], "threshold_idle")
        self.assertEqual(st_yes_tier["target_account"], "acct2@example.com")

    def test_32_manual_switches_never_modify_gemini_stages(self):
        now = int(time.time())
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=80, now=now)
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, claude_pct=90, now=now)
        a3 = _acct_payload("id-3", "acct3@example.com", w5h=0.70, weekly=0.70, gem_pct=70, claude_pct=70, now=now)
        self._write_custom_pool([a1, a2, a3], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        sentinel_stages = {
            "acct1@example.com": {"stage_idx": 1, "floor": 0.10, "reset_ts": now + 10000, "last_eff": 0.18, "updated_at": now - 200},
            "acct2@example.com": {"stage_idx": 2, "floor": 0.05, "reset_ts": now + 10000, "last_eff": 0.08, "updated_at": now - 100},
        }
        config.save_state({"gemini_stages": json.loads(json.dumps(sentinel_stages))})

        # 1) --switch-to
        with redirect_stdout(io.StringIO()):
            rc1 = engine.main(["--switch-to", "acct2@example.com", "--no-notify", "--json"])
        self.assertEqual(rc1, 0)
        self.assertEqual(config.load_state().get("gemini_stages"), sentinel_stages)

        # 2) --rotate --group gemini --rotate-reason manual (ruoyu-agy-cli swap path)
        with redirect_stdout(io.StringIO()):
            rc2 = engine.main(["--rotate", "--group", "gemini", "--threshold", "0.20", "--rotate-reason", "manual", "--no-notify", "--json"])
        self.assertEqual(rc2, 0)
        self.assertEqual(config.load_state().get("gemini_stages"), sentinel_stages)

        # 3) --rotate --group claude --rotate-reason manual
        with redirect_stdout(io.StringIO()):
            rc3 = engine.main(["--rotate", "--group", "claude", "--threshold", "0.20", "--rotate-reason", "manual", "--no-notify", "--json"])
        self.assertEqual(rc3, 0)
        self.assertEqual(config.load_state().get("gemini_stages"), sentinel_stages)

        # 4) Desktop manual switch triggering sync_cli_to_desktop
        cur_state = config.load_state()
        config.atomic_write_json(
            os.path.join(self.tools, "accounts.json"),
            {"current_account_id": "id-1", "current_classic_account_id": "id-1", "current_agy_account_id": "id-1"},
        )
        switcher.sync_cli_only(a3, no_reload=True, sync_cursor_flag=False, force=True)
        # Keep acct1 at 0.18 (stage_idx=1) and acct2 at 0.08 (stage_idx=2) so neither triggers recovery reset
        a1_18 = _acct_payload("id-1", "acct1@example.com", w5h=0.18, weekly=0.18, gem_pct=18, now=now)
        a2_08 = _acct_payload("id-2", "acct2@example.com", w5h=0.08, weekly=0.08, gem_pct=8, now=now)
        for p_id, payload in (("id-1", a1_18), ("id-2", a2_08)):
            payload["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = _dt.datetime.fromtimestamp(now + 10000, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            payload["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = _dt.datetime.fromtimestamp(now + 10000, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            config.atomic_write_json(os.path.join(self.tools, "accounts", "%s.json" % p_id), payload)
        st_sync = engine.evaluate_pool_once(
            self._args(stair_thresholds="0.20,0.10,0.05,0.00"),
            cur_state,
            now=now + 400,
            dry_run=False,
        )
        self.assertEqual(st_sync["decision"], "sync_cli_to_desktop")
        self.assertEqual(cur_state.get("gemini_stages"), sentinel_stages)

    def test_33_claude_completely_excluded_from_stair_and_auto_switch(self):
        now = int(time.time())
        claude_reset_iso = _dt.datetime.fromtimestamp(now + 3 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=0, now=now)
        a1["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, claude_pct=90, now=now)
        self._write_custom_pool([a1, a2], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        # 1) --group claude disables stair mode completely
        st_claude = engine.evaluate_pool_once(
            self._args(group="claude", stair_thresholds="0.20,0.10,0.05,0.00"),
            {},
            now=now,
            dry_run=True,
        )
        self.assertFalse(st_claude["stair_enabled"])
        self.assertIsNone(st_claude["pool_tier"])

        # 2) Claude 429 under Gemini stair mode isolates claude only, never switches, never creates gemini_stages
        state = {}
        hits = [{"source": "desktop", "path": self.desktop_log, "line_summary": "claude-opus RESOURCE_EXHAUSTED (code 429)", "reset_secs": 3 * 86400, "detected_at": now}]
        st_429 = engine.evaluate_pool_once(
            self._args(group="gemini", stair_thresholds="0.20,0.10,0.05,0.00"),
            state,
            now=now,
            dry_run=False,
            pre_hits=hits,
        )
        self.assertEqual(st_429["decision"], "cross_group_429_isolated")
        self.assertEqual(st_429["action"], "none")
        self.assertNotIn("gemini_stages", state)

    def test_34_check_dashboard_stair_fields_and_cli_compat(self):
        now = int(time.time())
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.14, weekly=0.80, gem_pct=14, now=now)
        a1["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = _dt.datetime.fromtimestamp(now + 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.50, weekly=0.50, gem_pct=50, now=now)
        self._write_custom_pool([a1, a2], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)
        config.save_state({"gemini_stages": {"acct1@example.com": {"stage_idx": 1, "floor": 0.10, "reset_ts": now + 3600, "last_eff": 0.18, "updated_at": now}}})

        # CLI defaults stair_thresholds to "off" (Part 2 burn-to-zero policy)
        ap = engine.build_parser()
        self.assertEqual(ap.parse_args(["--check"]).stair_thresholds, "off")
        self.assertEqual(ap.parse_args(["--check"]).threshold, 0.0)
        self.assertIsNone(quota.parse_stair_thresholds(ap.parse_args(["--check", "--stair-thresholds", "off"]).stair_thresholds, group="gemini"))

        buf_json = io.StringIO()
        with redirect_stdout(buf_json):
            rc_j = engine.main(["--check", "--stair-thresholds", "0.20,0.10,0.05,0.00", "--json"])
        self.assertEqual(rc_j, 0)
        payload = json.loads(buf_json.getvalue().strip())
        self.assertTrue(payload["stair_enabled"])
        self.assertEqual(payload["pool_tier"], "T20%")
        self.assertEqual(payload["active_stage"]["stage_label"], "T10%")
        self.assertEqual(payload["active_stage"]["floor"], 0.0)
        self.assertTrue(payload["active_stage"]["burn_through"])
        by_em = {r["email"]: r for r in payload["pool"]}
        self.assertEqual(by_em["acct2@example.com"]["tier_label"], "T20%")
        self.assertEqual(by_em["acct1@example.com"]["tier_label"], "T10%")
        self.assertTrue(by_em["acct1@example.com"]["bottleneck_reset_left_human"])

        buf_txt = io.StringIO()
        with redirect_stdout(buf_txt):
            engine.main(["--check", "--stair-thresholds", "0.20,0.10,0.05,0.00"])
        txt = buf_txt.getvalue()
        self.assertIn("pool_tier=T20%", txt)
        self.assertIn("stage=T10%", txt)
        self.assertIn("burn_through=是", txt)
        self.assertIn("直烧", txt)
        self.assertIn("5h剩", txt)

    def test_35_stair_review_fixes_regression(self):
        now = int(time.time())
        stairs = (0.20, 0.10, 0.05, 0.00)
        args = self._args(stair_thresholds="0.20,0.10,0.05,0.00")

        claude_reset_iso = _dt.datetime.fromtimestamp(now + 3 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        gem_reset_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _mk(aid, email, gem_eff, claude_pct=100, obs_ts=None):
            a = _acct_payload(aid, email, w5h=gem_eff, weekly=gem_eff, gem_pct=int(round(gem_eff * 100)), claude_pct=claude_pct, now=(obs_ts or now))
            a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = gem_reset_iso
            a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = gem_reset_iso
            a["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
            return a

        # 1a) Low-tier T10% active account (eff=0.16) + keywordless Claude 429 -> cross_group_429_isolated, no Gemini lock, no switch
        a1 = _mk("id-1", "acct1@example.com", 0.16, claude_pct=0)
        a2 = _mk("id-2", "acct2@example.com", 0.50, claude_pct=80)
        self._write_custom_pool([a1, a2], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)
        st_429_state = {"gemini_stages": {"acct1@example.com": {"stage_idx": 1, "floor": 0.10, "reset_ts": now + 4 * 86400, "last_eff": 0.19, "updated_at": now - 400}}}
        hits_kwless = [{"source": "desktop", "path": self.desktop_log, "line_summary": "RESOURCE_EXHAUSTED (code 429): Resets in 3d", "reset_secs": 3 * 86400, "detected_at": now}]
        st_429 = engine.evaluate_pool_once(args, st_429_state, now=now, dry_run=False, pre_hits=hits_kwless)
        self.assertEqual(st_429["decision"], "cross_group_429_isolated")
        self.assertEqual(st_429["action"], "none")
        self.assertEqual(quota.quarantine_left(st_429_state, "acct1@example.com", now=now, group="gemini"), 0)
        self.assertGreater(quota.quarantine_left(st_429_state, "acct1@example.com", now=now, group="claude"), 2 * 86400)

        # 1b) Path containing .gemini/ + claude-opus 429 (no reset_secs) -> still claude
        inferred_g, reason_g = quota.infer_429_group(
            a1,
            "gemini",
            None,
            now,
            threshold=0.10,
            line_summary="log=/Users/test/.gemini/antigravity/log/cli.log error: claude-opus RESOURCE_EXHAUSTED (code 429)",
        )
        self.assertEqual(inferred_g, "claude")
        self.assertEqual(reason_g, "line_keyword_claude")

        # 2) reconcile_cooldowns(..., stairs=stairs) heals legacy threshold_* & stale long locks on T10%/T0%, keeps 0.0 & 300s debounce
        a_t10 = _mk("id-1", "t10@example.com", 0.16, obs_ts=now)
        a_t0 = _mk("id-2", "t0@example.com", 0.01, obs_ts=now)
        a_zero = _mk("id-3", "zero@example.com", 0.0, obs_ts=now)
        a_deb = _mk("id-4", "deb@example.com", 0.14, obs_ts=now)
        a_stale_429 = _mk("id-5", "stale429@example.com", 0.14, obs_ts=now)
        by_em = {x["email"]: x for x in (a_t10, a_t0, a_zero, a_deb, a_stale_429)}
        cd_state = {
            "account_cooldowns": {
                "t10@example.com": {"groups": {"gemini": {"until": now + 3 * 86400, "reason": "threshold_max_wait", "set_at": now - 3600}}},
                "t0@example.com": {"groups": {"gemini": {"until": now + 3 * 86400, "reason": "threshold_idle", "set_at": now - 3600}}},
                "zero@example.com": {"groups": {"gemini": {"until": now + 3 * 86400, "reason": "threshold_urgent", "set_at": now - 3600}}},
                "deb@example.com": {"groups": {"gemini": {"until": now + 200, "reason": "threshold_idle", "set_at": now - 100}}},
                "stale429@example.com": {"groups": {"gemini": {"until": now + 3 * 86400, "reason": "quota_error_429", "set_at": now - 3600}}},
            }
        }
        healed = dict(quota.reconcile_cooldowns(cd_state, by_em, "gemini", 0.20, now=now, stairs=stairs))
        self.assertEqual(healed.get("t10@example.com"), "healed_gemini")
        self.assertEqual(healed.get("t0@example.com"), "healed_gemini")
        self.assertEqual(healed.get("stale429@example.com"), "healed_gemini")
        self.assertNotIn("zero@example.com", healed)
        self.assertNotIn("deb@example.com", healed)
        self.assertEqual(quota.quarantine_left(cd_state, "t10@example.com", now=now, group="gemini"), 0)
        self.assertEqual(quota.quarantine_left(cd_state, "t0@example.com", now=now, group="gemini"), 0)
        self.assertEqual(quota.quarantine_left(cd_state, "stale429@example.com", now=now, group="gemini"), 0)
        self.assertGreater(quota.quarantine_left(cd_state, "zero@example.com", now=now, group="gemini"), 2 * 86400)
        self.assertEqual(quota.quarantine_left(cd_state, "deb@example.com", now=now, group="gemini"), 200)

        # 3) Entering acct2 (eff=0.12, stage_idx=0) aligns acct2 to stage_idx=1 (floor=0.10) -> no 60s bounce to acct3 (0.16)
        a_out = _mk("id-1", "acct1@example.com", 0.0, obs_ts=now)
        a_in = _acct_payload("id-2", "acct2@example.com", w5h=0.12, weekly=0.50, gem_pct=12, claude_pct=100, now=now)
        a_in["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = _dt.datetime.fromtimestamp(now + 2 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a_in["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = _dt.datetime.fromtimestamp(now + 10800, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a_other = _mk("id-3", "acct3@example.com", 0.16, obs_ts=now)
        self._write_custom_pool([a_out, a_in, a_other], desktop_id="id-1")
        switcher.sync_cli_only(a_out, no_reload=True, sync_cursor_flag=False, force=True)
        enter_state = {}
        st_enter = engine.evaluate_pool_once(args, enter_state, now=now, dry_run=False)
        self.assertEqual(st_enter["decision"], "threshold_urgent")
        self.assertEqual(st_enter["target_account"], "acct2@example.com")
        self.assertEqual(enter_state["gemini_stages"]["acct2@example.com"]["stage_idx"], 1)
        self.assertEqual(enter_state["gemini_stages"]["acct2@example.com"]["floor"], 0.10)

        # 70s later (> MIN_SWITCH_INTERVAL_THRESHOLD), acct2 stays pool_keep instead of bouncing to acct3 (0.16)
        st_stay = engine.evaluate_pool_once(args, enter_state, now=now + 70, dry_run=False)
        self.assertEqual(st_stay["decision"], "pool_keep")
        self.assertEqual(st_stay["target_account"], "acct2@example.com")

        # 4) is_burn_through=False for eff=0.0; malformed stage_idx does not raise; describe_table sets below_threshold=False for aligned T10%
        a_zero_bt = _mk("id-z", "z@example.com", 0.0, obs_ts=now)
        a_zero_bt["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = _dt.datetime.fromtimestamp(now + 1800, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        s_zero = quota.quota_score(a_zero_bt, now=now, group="gemini", threshold=0.20)
        self.assertFalse(quota.is_burn_through(s_zero))

        bad_state = {"gemini_stages": {"acct2@example.com": {"stage_idx": "bad", "floor": 0.10, "reset_ts": now + 1000, "last_eff": 0.12}}}
        s_ok = quota.quota_score(a_in, now=now, group="gemini", threshold=0.20)
        info_bad = quota.get_account_stage_info(bad_state, "acct2@example.com", s_ok, stairs)
        self.assertEqual(info_bad["stage_idx"], 0)
        self.assertEqual(quota.reconcile_gemini_stages(bad_state, {"acct2@example.com": a_in}, stairs, now=now), [])

        rows = quota.describe_table(
            [(a_in, s_ok)],
            "acct2@example.com",
            "acct2@example.com",
            cooldowns={},
            now=now,
            threshold=0.20,
            group="gemini",
            stairs=stairs,
            gemini_stages={"acct2@example.com": {"stage_idx": 1}},
        )
        self.assertFalse(rows[0]["below_threshold"])
        self.assertEqual(rows[0]["lock_left_s"], 0)

    def test_36_manual_pin_cold_start_and_daemon_switch_no_false_trigger(self):
        now = int(time.time())
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=80, now=now)
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, claude_pct=90, now=now)
        self._write_custom_pool([a1, a2], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        # Cold start: initializes last_observed_desktop_email without triggering manual_pin
        state = {}
        st1 = engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False)
        self.assertEqual(st1["decision"], "pool_keep")
        self.assertEqual(state.get("last_observed_desktop_email"), "acct1@example.com")
        self.assertEqual(config.load_state().get("last_observed_desktop_email"), "acct1@example.com")
        self.assertNotIn("manual_pin", state)
        self.assertFalse(st1["manual_pin"]["active"])

        # Daemon auto-switch: acct1 drops to 0% -> daemon switches to acct2, updates last_observed_desktop_email, NO manual_pin
        a1_low = _acct_payload("id-1", "acct1@example.com", w5h=0.0, weekly=0.0, gem_pct=0, claude_pct=80, now=now)
        config.atomic_write_json(os.path.join(self.tools, "accounts", "id-1.json"), a1_low)
        st2 = engine.evaluate_pool_once(self._args(), state, now=now + 10, dry_run=False)
        self.assertEqual(st2["decision"], "threshold_urgent")
        self.assertEqual(st2["target_account"], "acct2@example.com")
        self.assertEqual(state.get("last_observed_desktop_email"), "acct2@example.com")
        self.assertEqual(config.load_state().get("last_observed_desktop_email"), "acct2@example.com")
        self.assertNotIn("manual_pin", state)

        # Next poll on acct2: no false GUI trigger
        st3 = engine.evaluate_pool_once(self._args(), state, now=now + 15, dry_run=False)
        self.assertEqual(st3["decision"], "pool_keep")
        self.assertNotIn("manual_pin", state)

    def test_37_manual_pin_gui_switch_sync_hold_and_overwrite(self):
        now = int(time.time())
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=80, now=now)
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, claude_pct=90, now=now)
        a4 = _acct_payload("id-4", "acct4@example.com", w5h=0.0, weekly=0.01, gem_pct=0, claude_pct=60, now=now)
        self._write_custom_pool([a1, a2, a4], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        state = {}
        engine.evaluate_pool_once(self._args(), state, now=now, dry_run=False)
        hub_path = config.get_paths()["HUB_RELOAD"]
        if os.path.exists(hub_path):
            os.remove(hub_path)

        # User manually switches in GUI to acct4 (Gemini 0%/1%, Claude 60%) while CLI was still acct1 (or even cached acct4)
        idx = config.read_json(os.path.join(self.tools, "accounts.json"))
        idx["current_classic_account_id"] = "id-4"
        idx["current_account_id"] = "id-4"
        config.atomic_write_json(os.path.join(self.tools, "accounts.json"), idx)
        # Put a 300s Gemini quarantine on acct4 too, to prove pin ignores it
        quota.set_account_cooldown(state, "acct4@example.com", now + 300, "threshold_idle", now=now, group="gemini")

        st_gui = engine.evaluate_pool_once(
            self._args(stair_thresholds="0.20,0.10,0.05,0.00"),
            state,
            now=now + 5,
            dry_run=False,
        )
        self.assertEqual(st_gui["decision"], "sync_cli_to_desktop")
        self.assertEqual(st_gui["action"], "cli_synced")
        self.assertEqual(switcher.cli_identity()[0], "acct4@example.com")
        self.assertTrue(os.path.exists(hub_path))
        self.assertTrue(st_gui["manual_pin"]["active"])
        self.assertEqual(st_gui["manual_pin"]["email"], "acct4@example.com")
        self.assertEqual(st_gui["manual_pin"]["source"], "gui")
        self.assertFalse(os.path.exists(self.at_calls))

        # Subsequent polls: Gemini 0%, stair floor, 300s quarantine, and Gemini 429 are ALL ignored
        gem_hits = [{"source": "desktop", "path": self.desktop_log, "line_summary": "gemini-4-hydrogen RESOURCE_EXHAUSTED (code 429)", "reset_secs": 3600, "detected_at": now + 10}]
        st_hold = engine.evaluate_pool_once(
            self._args(stair_thresholds="0.20,0.10,0.05,0.00"),
            state,
            now=now + 10,
            dry_run=False,
            pre_hits=gem_hits,
        )
        self.assertEqual(st_hold["decision"], "manual_pin_hold")
        self.assertEqual(st_hold["action"], "none")
        self.assertEqual(st_hold["target_account"], "acct4@example.com")
        self.assertFalse(os.path.exists(self.at_calls))

        # User manually switches GUI again from acct4 -> acct2 (even if CLI identity happened to already be acct2, force=True bumps hub_reload)
        switcher.sync_cli_only(a2, no_reload=True, sync_cursor_flag=False, force=True)
        if os.path.exists(hub_path):
            os.remove(hub_path)
        idx["current_classic_account_id"] = "id-2"
        idx["current_account_id"] = "id-2"
        config.atomic_write_json(os.path.join(self.tools, "accounts.json"), idx)
        st_gui2 = engine.evaluate_pool_once(self._args(), state, now=now + 100, dry_run=False)
        self.assertEqual(st_gui2["decision"], "sync_cli_to_desktop")
        self.assertTrue(os.path.exists(hub_path))
        self.assertEqual(state["manual_pin"]["email"], "acct2@example.com")
        self.assertEqual(state["manual_pin"]["pinned_at"], now + 100)
        self.assertEqual(state["manual_pin"]["expires_at"], now + 100 + 7200)

    def test_38_manual_pin_cli_switch_to_unpin_and_check_readonly(self):
        now = int(time.time())
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=80, now=now)
        a4 = _acct_payload("id-4", "acct4@example.com", w5h=0.0, weekly=0.0, gem_pct=0, claude_pct=70, now=now)
        self._write_custom_pool([a1, a4], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        # --switch-to with custom --pin-ttl
        buf_sw = io.StringIO()
        with redirect_stdout(buf_sw):
            rc = engine.main(["--switch-to", "acct4@example.com", "--pin-ttl", "3600", "--no-notify", "--json"])
        self.assertEqual(rc, 0)
        sw_out = json.loads(buf_sw.getvalue().strip())
        self.assertTrue(sw_out["manual_pin"]["active"])
        self.assertEqual(sw_out["manual_pin"]["email"], "acct4@example.com")
        self.assertEqual(sw_out["manual_pin"]["ttl_seconds"], 3600)
        st_disk = config.load_state()
        self.assertEqual(st_disk["manual_pin"]["source"], "cli")
        self.assertEqual(st_disk.get("last_observed_desktop_email"), "acct4@example.com")

        # --check is strictly read-only even when GUI accounts.json changes behind its back, and outputs manual_pin JSON
        with open(self.state_path, "r", encoding="utf-8") as fh:
            raw_before = fh.read()
        hub_path = config.get_paths()["HUB_RELOAD"]
        if os.path.exists(hub_path):
            os.remove(hub_path)
        idx = config.read_json(os.path.join(self.tools, "accounts.json"))
        idx_orig = dict(idx)
        idx["current_classic_account_id"] = "id-1"
        idx["current_account_id"] = "id-1"
        config.atomic_write_json(os.path.join(self.tools, "accounts.json"), idx)
        buf_chk = io.StringIO()
        with redirect_stdout(buf_chk):
            rc_chk = engine.main(["--check", "--json"])
        self.assertEqual(rc_chk, 2)  # CLI (acct4) != desktop (acct1) -> not in_sync, no sync triggered
        chk_out = json.loads(buf_chk.getvalue().strip())
        self.assertEqual(chk_out["desktop_account"], "acct1@example.com")
        self.assertEqual(chk_out["cli_account"], "acct4@example.com")
        self.assertFalse(chk_out["manual_pin"]["active"])
        with open(self.state_path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), raw_before)
        self.assertFalse(os.path.exists(hub_path))
        self.assertEqual(switcher.cli_identity()[0], "acct4@example.com")

        # Restore accounts.json to id-4 and check steady pinned --check output
        config.atomic_write_json(os.path.join(self.tools, "accounts.json"), idx_orig)
        buf_chk2 = io.StringIO()
        with redirect_stdout(buf_chk2):
            rc_chk2 = engine.main(["--check", "--json"])
        self.assertEqual(rc_chk2, 0)
        chk_out2 = json.loads(buf_chk2.getvalue().strip())
        self.assertEqual(chk_out2["decision"], "manual_pin_hold")
        self.assertTrue(chk_out2["manual_pin"]["active"])
        self.assertEqual(chk_out2["manual_pin"]["email"], "acct4@example.com")
        self.assertGreater(chk_out2["manual_pin"]["remaining_seconds"], 0)
        with open(self.state_path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), raw_before)
        self.assertFalse(os.path.exists(hub_path))

        # --unpin clears lock, then next evaluate switches away from Gemini 0% acct4 back to healthy acct1
        buf_unpin = io.StringIO()
        with redirect_stdout(buf_unpin):
            rc_up = engine.main(["--unpin", "--json"])
        self.assertEqual(rc_up, 0)
        up_out = json.loads(buf_unpin.getvalue().strip())
        self.assertEqual(up_out["action"], "unpinned")
        self.assertEqual(up_out["unpinned_email"], "acct4@example.com")
        self.assertFalse(up_out["manual_pin"]["active"])

        st_after = engine.evaluate_pool_once(self._args(), config.load_state(), now=time.time(), dry_run=False)
        self.assertEqual(st_after["decision"], "threshold_urgent")
        self.assertEqual(st_after["target_account"], "acct1@example.com")

    def test_39_manual_pin_unlock_ttl_claude_429_and_claude_zero(self):
        now = int(time.time())
        claude_reset_iso = _dt.datetime.fromtimestamp(now + 3 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=80, now=now)
        a4 = _acct_payload("id-4", "acct4@example.com", w5h=0.0, weekly=0.0, gem_pct=0, claude_pct=50, now=now)
        a4["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
        self._write_custom_pool([a1, a4], desktop_id="id-4")
        switcher.sync_cli_only(a4, no_reload=True, sync_cursor_flag=False, force=True)

        # 1) Timeout 2h unlock (MANUAL_PIN_EXPIRED) -> flows to Gemini pool and switches to acct1
        st_exp = {
            "last_observed_desktop_email": "acct4@example.com",
            "manual_pin": {
                "email": "acct4@example.com",
                "pinned_at": now,
                "expires_at": now + 7200,
                "ttl_seconds": 7200,
                "source": "gui",
            },
        }
        res_hold = engine.evaluate_pool_once(self._args(), st_exp, now=now + 7199, dry_run=False)
        self.assertEqual(res_hold["decision"], "manual_pin_hold")
        res_expired = engine.evaluate_pool_once(self._args(), st_exp, now=now + 7200, dry_run=False)
        self.assertEqual(res_expired["decision"], "threshold_urgent")
        self.assertEqual(res_expired["target_account"], "acct1@example.com")
        self.assertNotIn("manual_pin", st_exp)

        # 2) Claude 429 unlock (ignores pre-pin / delayed old-acct 429, unlocks on new Claude 429)
        self._write_custom_pool([a1, a4], desktop_id="id-4")
        switcher.sync_cli_only(a4, no_reload=True, sync_cursor_flag=False, force=True)
        st_429 = {
            "last_observed_desktop_email": "acct4@example.com",
            "last_switch_ts": now,
            "last_switch": {"from": "acct1@example.com", "to": "acct4@example.com", "trigger": "manual_switch_to", "ts": now},
            "manual_pin": {
                "email": "acct4@example.com",
                "pinned_at": now,
                "expires_at": now + 7200,
                "ttl_seconds": 7200,
                "source": "cli",
            },
        }
        # Hit dated before pinned_at -> ignored
        old_hit = [{"source": "desktop", "path": self.desktop_log, "line_summary": "claude-opus RESOURCE_EXHAUSTED (code 429)", "reset_secs": 3600, "detected_at": now - 5}]
        res_pre = engine.evaluate_pool_once(self._args(), st_429, now=now + 5, dry_run=False, pre_hits=old_hit)
        self.assertEqual(res_pre["decision"], "manual_pin_hold")
        # New Claude 429 during pin -> unlocks, records claude cooldown, flows to Gemini and switches to acct1
        new_hit = [{"source": "desktop", "path": self.desktop_log, "line_summary": "claude-sonnet RESOURCE_EXHAUSTED (code 429)", "reset_secs": 3 * 86400, "detected_at": now + 20}]
        res_429 = engine.evaluate_pool_once(self._args(), st_429, now=now + 20, dry_run=False, pre_hits=new_hit)
        self.assertEqual(res_429["decision"], "threshold_urgent")
        self.assertEqual(res_429["target_account"], "acct1@example.com")
        self.assertNotIn("manual_pin", st_429)
        self.assertGreater(quota.quarantine_left(st_429, "acct4@example.com", now=now + 20, group="claude"), 0)

        # 3) Claude 0% stale -> stays pinned; Claude 0% real-time (non-stale) -> unlocks & switches to acct1
        a4_stale_zero = _acct_payload("id-4", "acct4@example.com", w5h=0.0, weekly=0.0, gem_pct=0, claude_pct=0, now=now - config.STALE_SECONDS - 600)
        self._write_custom_pool([a1, a4_stale_zero], desktop_id="id-4")
        switcher.sync_cli_only(a4_stale_zero, no_reload=True, sync_cursor_flag=False, force=True)
        st_zero = {
            "last_observed_desktop_email": "acct4@example.com",
            "manual_pin": {
                "email": "acct4@example.com",
                "pinned_at": now,
                "expires_at": now + 7200,
                "ttl_seconds": 7200,
                "source": "gui",
            },
        }
        res_stale = engine.evaluate_pool_once(self._args(), st_zero, now=now + 10, dry_run=False)
        self.assertEqual(res_stale["decision"], "manual_pin_hold")
        self.assertIn("manual_pin", st_zero)

        a4_fresh_zero = _acct_payload("id-4", "acct4@example.com", w5h=0.0, weekly=0.0, gem_pct=0, claude_pct=0, now=now)
        config.atomic_write_json(os.path.join(self.tools, "accounts", "id-4.json"), a4_fresh_zero)
        res_fresh = engine.evaluate_pool_once(self._args(), st_zero, now=now + 20, dry_run=False)
        self.assertEqual(res_fresh["decision"], "threshold_urgent")
        self.assertEqual(res_fresh["target_account"], "acct1@example.com")
        self.assertNotIn("manual_pin", st_zero)

    def test_40_manual_pin_claude_429_within_10s_on_gemini_healthy_and_bad_expires_at(self):
        now = int(time.time())
        claude_reset_iso = _dt.datetime.fromtimestamp(now + 3 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=80, now=now)
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=50, now=now)
        a2["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
        self._write_custom_pool([a1, a2], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        # P1-1: --switch-to acct2 (Gemini healthy 80%), then <10s later desktop Claude 429 hits
        with redirect_stdout(io.StringIO()):
            rc = engine.main(["--switch-to", "acct2@example.com", "--no-notify", "--json"])
        self.assertEqual(rc, 0)
        st = config.load_state()
        pin_ts = st["manual_pin"]["pinned_at"]
        hits = [{
            "source": "desktop",
            "path": self.desktop_log,
            "line_summary": "claude-sonnet RESOURCE_EXHAUSTED (code 429)",
            "reset_secs": 3 * 86400,
            "detected_at": pin_ts + 3,
        }]
        res = engine.evaluate_pool_once(
            self._args(stair_thresholds="0.20,0.10,0.05,0.00"),
            st,
            now=pin_ts + 3,
            dry_run=False,
            pre_hits=hits,
        )
        self.assertEqual(res["decision"], "pool_keep")
        self.assertEqual(res["action"], "none")
        self.assertEqual(res["target_account"], "acct2@example.com")
        self.assertFalse(res["manual_pin"]["active"])
        self.assertNotIn("manual_pin", st)
        self.assertGreater(quota.quarantine_left(st, "acct2@example.com", now=pin_ts + 3, group="claude"), 0)

        # P2-2: Malformed expires_at in manual_pin must not crash and is treated as expired
        bad_state = {
            "last_observed_desktop_email": "acct2@example.com",
            "manual_pin": {
                "email": "acct2@example.com",
                "pinned_at": now,
                "expires_at": "corrupted-value",
                "ttl_seconds": 7200,
                "source": "gui",
            },
        }
        res_bad = engine.evaluate_pool_once(self._args(), bad_state, now=now + 5, dry_run=False)
        self.assertEqual(res_bad["decision"], "pool_keep")
        self.assertFalse(res_bad["manual_pin"]["active"])
        self.assertNotIn("manual_pin", bad_state)

    def test_41_infer_429_other_group_any_reset_match_prevents_gemini_misattribution(self):
        now = int(time.time())
        gem_reset_iso = _dt.datetime.fromtimestamp(now + 5 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        claude_reset_iso = _dt.datetime.fromtimestamp(now + 2 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Snapshot hasn't refreshed Claude below cutoff yet (still shows 60%), Gemini healthy (80%)
        a1 = _acct_payload("id-1", "acct1@example.com", w5h=0.80, weekly=0.80, gem_pct=80, claude_pct=60, now=now)
        a1["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = gem_reset_iso
        a1["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = gem_reset_iso
        a1["quota"]["quota_groups"][1]["buckets"][0]["reset_time"] = claude_reset_iso
        a2 = _acct_payload("id-2", "acct2@example.com", w5h=0.90, weekly=0.90, gem_pct=90, claude_pct=90, now=now)
        self._write_custom_pool([a1, a2], desktop_id="id-1")
        switcher.sync_cli_only(a1, no_reload=True, sync_cursor_flag=False, force=True)

        # Keyword-less 429 whose reset_secs matches Claude's reset_time -> isolated as claude, no Gemini lock, no switch
        inferred_g, match_reason = quota.infer_429_group(
            a1, "gemini", 2 * 86400, now, threshold=0.20, line_summary="RESOURCE_EXHAUSTED (code 429): Resets in 2d"
        )
        self.assertEqual(inferred_g, "claude")
        self.assertEqual(match_reason, "other_group_any_reset_match")

        st = {}
        hits = [{"source": "desktop", "path": self.desktop_log, "line_summary": "RESOURCE_EXHAUSTED (code 429)", "reset_secs": 2 * 86400, "detected_at": now}]
        res = engine.evaluate_pool_once(self._args(threshold=0.20, group="gemini"), st, now=now, dry_run=False, pre_hits=hits)
        self.assertEqual(res["decision"], "cross_group_429_isolated")
        self.assertEqual(res["action"], "none")
        self.assertEqual(quota.quarantine_left(st, "acct1@example.com", now=now, group="gemini"), 0)
        self.assertGreater(quota.quarantine_left(st, "acct1@example.com", now=now, group="claude"), 86400)

        # Explicit Gemini keyword must short-circuit to gemini even if Claude reset_time matches
        inferred_g_kw, match_reason_kw = quota.infer_429_group(
            a1, "gemini", 2 * 86400, now, threshold=0.20, line_summary="gemini-4-hydrogen RESOURCE_EXHAUSTED (code 429)"
        )
        self.assertEqual(inferred_g_kw, "gemini")
        self.assertEqual(match_reason_kw, "line_keyword_gemini")

        # If Gemini's own bucket reset_time also matches hit_reset_ts (even at 80%), do NOT misattribute to claude
        a1["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = claude_reset_iso
        inferred_g2, match_reason2 = quota.infer_429_group(
            a1, "gemini", 2 * 86400, now, threshold=0.20, line_summary="RESOURCE_EXHAUSTED (code 429)"
        )
        self.assertEqual(inferred_g2, "gemini")
        self.assertEqual(match_reason2, "default")

    def test_42_signal_remote_control_reload_and_wrapper_hook_remote_control_case(self):
        import importlib.machinery
        import importlib.util
        import signal as _sig

        # 1) signal_remote_control_reload targets real agy / .agy.real adjacent `remote-control serve`, ignores sh wrapper & non-adjacent args
        fake_ps = "\n".join([
            "101 /bin/sh /Users/test/.local/bin/agy remote-control serve",
            "102 /Users/test/.local/libexec/agy remote-control serve",
            "103 /Users/test/.gemini/bin/.agy.real remote-control serve --port 9999",
            "104 /Users/test/.local/libexec/agy --hub",
            "105 /usr/bin/python3 agy remote-control serve",
            "106 /Users/test/.local/libexec/agy -p remote-control foo serve",
        ])
        killed = []
        orig_check_output = switcher.subprocess.check_output
        orig_kill = switcher.os.kill
        os.environ.pop("AGY_NO_RELOAD_SIGNAL", None)
        try:
            switcher.subprocess.check_output = lambda *a, **kw: fake_ps
            switcher.os.kill = lambda pid, sig: killed.append((pid, sig))
            cnt = switcher.signal_remote_control_reload()
            self.assertEqual(cnt, 2)
            self.assertEqual(killed, [(102, _sig.SIGTERM), (103, _sig.SIGTERM)])
        finally:
            switcher.subprocess.check_output = orig_check_output
            switcher.os.kill = orig_kill
            os.environ["AGY_NO_RELOAD_SIGNAL"] = "1"

        # 2) agy-follow-wrapper-hook extends hub case to remote-control serve and reverts cleanly
        hook_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "agy-follow-wrapper-hook")
        loader = importlib.machinery.SourceFileLoader("agy_follow_wrapper_hook_mod", hook_path)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        hook_mod = importlib.util.module_from_spec(spec)
        loader.exec_module(hook_mod)

        sample_wrapper = (
            "#!/bin/sh\n"
            "case \"${1:-}\" in\n"
            "  --version) exec real \"$@\" ;;\n"
            "esac\n"
            "if [ -x \"$swap_command\" ]; then\n"
            "  \"$swap_command\" --sync-session\n"
            "fi\n"
            "case \" $* \" in\n"
            "  *\" --hub \"*)\n"
            "    echo loop\n"
            "    ;;\n"
            "esac\n"
        )
        injected = hook_mod._inject_hook(sample_wrapper)
        self.assertIsNotNone(injected)
        self.assertIn('*" --hub "*|*" remote-control serve "*)', injected)
        self.assertIn('--apply --mode "${AGY_FOLLOW_MODE:-pool}" --cli-only --jit', injected)
        self.assertTrue(hook_mod.is_hook_current(injected))

        # Old hooked wrapper (without --cli-only) must be flagged non-current
        old_no_cli_only = injected.replace(" --cli-only --jit", " --jit")
        self.assertFalse(hook_mod.is_hook_current(old_no_cli_only))

        # Old hooked wrapper (without remote-control serve) must be flagged non-current
        old_hooked = injected.replace('*" --hub "*|*" remote-control serve "*)', '*" --hub "*)')
        self.assertFalse(hook_mod.is_hook_current(old_hooked))

        # Stripping reverts back to original hub case
        stripped = hook_mod._strip_hook(injected)
        self.assertIn('*" --hub "*)', stripped)
        self.assertNotIn("remote-control serve", stripped)

    def test_43_gemini_stair_upgrade_rebalance_on_higher_tier_entry(self):
        now = int(time.time())
        future_weekly_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        future_5h_iso = _dt.datetime.fromtimestamp(now + 5 * 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _mk(aid, email, frac):
            a = _acct_payload(aid, email, w5h=frac, weekly=frac, gem_pct=int(round(frac * 100)), now=now)
            a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = future_weekly_iso
            a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = future_5h_iso
            for m in a["quota"]["models"]:
                if "gemini" in m["name"] and "argon" not in m["name"]:
                    m["reset_time"] = future_weekly_iso
            return a

        args_cli = self._args(cli_only=True, stair_thresholds="0.20,0.10,0.05,0.00")

        # 1) Active account retreated to T0% (stage_idx=3, floor=0.00) with 3% left; fresh 100% account enters -> stair_upgrade!
        a_low = _mk("id-1", "low@example.com", 0.03)
        a_full = _mk("id-2", "full@example.com", 1.00)
        self._write_custom_pool([a_low, a_full], desktop_id="id-1")
        switcher.sync_cli_only(a_low, no_reload=True, sync_cursor_flag=False, force=True)
        state = {
            "gemini_stages": {
                "low@example.com": {"stage_idx": 3, "floor": 0.00, "reset_ts": now + 4 * 86400, "last_eff": 0.04, "updated_at": now - 600}
            }
        }
        st_up = engine.evaluate_pool_once(args_cli, state, now=now, dry_run=False)
        self.assertEqual(st_up["decision"], "stair_upgrade")
        self.assertEqual(st_up["action"], "switched")
        self.assertEqual(st_up["target_account"], "full@example.com")
        self.assertTrue(st_up["acp_reload_requested"])
        # Old low-tier account gets short debounce (300s), stage preserved (not pushed beyond T0%)
        self.assertEqual(quota.quarantine_left(state, "low@example.com", now=now, group="gemini"), 300)
        self.assertEqual(state["gemini_stages"]["low@example.com"]["stage_idx"], 3)

        # 2) Active account in T10% (14%, stage_idx=1, floor=0.10) with only another T10% (18%) in pool -> stays pool_keep (no same-tier bounce)
        a_t10_a = _mk("id-1", "t10a@example.com", 0.14)
        a_t10_b = _mk("id-2", "t10b@example.com", 0.18)
        self._write_custom_pool([a_t10_a, a_t10_b], desktop_id="id-1")
        switcher.sync_cli_only(a_t10_a, no_reload=True, sync_cursor_flag=False, force=True)
        state_same = {
            "gemini_stages": {
                "t10a@example.com": {"stage_idx": 1, "floor": 0.10, "reset_ts": now + 4 * 86400, "last_eff": 0.18, "updated_at": now - 600}
            }
        }
        st_same = engine.evaluate_pool_once(args_cli, state_same, now=now, dry_run=False)
        self.assertEqual(st_same["decision"], "pool_keep")
        self.assertEqual(st_same["target_account"], "t10a@example.com")

        # 3) Active account in T10% (14%, stage_idx=1) when a T20% (50%) enters -> upgrades to T20%
        a_t20 = _mk("id-3", "t20@example.com", 0.50)
        self._write_custom_pool([a_t10_a, a_t10_b, a_t20], desktop_id="id-1")
        switcher.sync_cli_only(a_t10_a, no_reload=True, sync_cursor_flag=False, force=True)
        st_up2 = engine.evaluate_pool_once(args_cli, state_same, now=now + 100, dry_run=False)
        self.assertEqual(st_up2["decision"], "stair_upgrade")
        self.assertEqual(st_up2["target_account"], "t20@example.com")
        # Stage of t10a stays at 1 (14% not burned yet)
        self.assertEqual(state_same["gemini_stages"]["t10a@example.com"]["stage_idx"], 1)

        # 4) L1 circuit breaker still blocks proactive stair_upgrade (non-0%)
        from agy_follow_lib import cooldown_policy
        state_l1 = {
            "gemini_stages": {
                "low@example.com": {"stage_idx": 3, "floor": 0.00, "reset_ts": now + 4 * 86400, "last_eff": 0.04, "updated_at": now - 600}
            },
        }
        cooldown_policy.record_auto_switch(state_l1, now=now + 80, no_notify=True)
        cooldown_policy.record_auto_switch(state_l1, now=now + 140, no_notify=True)
        cooldown_policy.record_auto_switch(state_l1, now=now + 190, no_notify=True)
        self._write_custom_pool([a_low, a_full], desktop_id="id-1")
        switcher.sync_cli_only(a_low, no_reload=True, sync_cursor_flag=False, force=True)
        st_l1 = engine.evaluate_pool_once(args_cli, state_l1, now=now + 200, dry_run=False)
        self.assertEqual(st_l1["decision"], "circuit_breaker_l1_hold")

    def test_44_gemini_weekly_reset_priority_when_5h_usable(self):
        now = int(time.time())
        stairs = (0.20, 0.10, 0.05, 0.00)

        def _mk(aid, email, w5h, weekly, h5_off_s, wk_off_s):
            a = _acct_payload(aid, email, w5h=w5h, weekly=weekly, gem_pct=int(round(min(w5h, weekly) * 100)), now=now)
            wk_iso = _dt.datetime.fromtimestamp(now + wk_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            h5_iso = _dt.datetime.fromtimestamp(now + h5_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = wk_iso
            a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = h5_iso
            bn_iso = wk_iso if weekly < w5h - 1e-9 else h5_iso
            for m in a["quota"]["models"]:
                if "gemini" in m["name"] and "argon" not in m["name"]:
                    m["reset_time"] = bn_iso
            return a

        # 1) Core rule: when 5h is usable, fastest-resetting weekly wins over faster-resetting 5h,
        #    while dying 5h (<=5%) is excluded even if its weekly resets sooner.
        a_dying_5h = _mk("id-dying5h", "dying5h@example.com", 0.04, 0.40, 1800, 6 * 3600)
        a_5h_fast_wk_slow = _mk("id-5hfast", "fivehfast@example.com", 0.80, 0.95, 7200, 6 * 86400)
        a_wk_fast = _mk("id-wkfast", "wkfast@example.com", 1.0, 0.40, 5 * 3600, 12 * 3600)
        a_untouched = _mk("id-full", "full@example.com", 1.0, 1.0, 1200, 5 * 86400)
        self._write_custom_pool([a_dying_5h, a_5h_fast_wk_slow, a_wk_fast, a_untouched])

        picked0, _, _, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertIsNotNone(picked0)
        self.assertEqual(picked0["email"], "wkfast@example.com")

        # 2) Cross-tier: T5% (5h=80%, weekly=9% 12h) beats T20% (5h=90%, weekly=50% 4d) and untouched 100%
        a_t5_wk_fast = _mk("id-t5wk", "t5wkfast@example.com", 0.80, 0.09, 4 * 3600, 12 * 3600)
        a_t20_wk_slow = _mk("id-t20wk", "t20wkslow@example.com", 0.90, 0.50, 4 * 3600, 4 * 86400)
        self._write_custom_pool([a_dying_5h, a_untouched, a_t5_wk_fast, a_t20_wk_slow])

        picked, _, _, pool_tier, picked_tier = quota.pick_healthy_stair(stairs, now=now)
        self.assertIsNotNone(picked)
        self.assertEqual(picked["email"], "t5wkfast@example.com")
        self.assertEqual(pool_tier, 0.20)
        self.assertEqual(picked_tier, 0.05)

        # 3) Consuming weekly (60%, 4d) beats untouched weekly=100% even if 5h=15% resets in 30m
        a_5h_wk100 = _mk("id-5h", "fiveh@example.com", 0.15, 1.0, 1800, 6 * 86400)
        a_wk60 = _mk("id-wk", "wk60@example.com", 0.90, 0.60, 14400, 4 * 86400)
        self._write_custom_pool([a_untouched, a_5h_wk100, a_wk60])
        picked2, _, _, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(picked2["email"], "wk60@example.com")

        # 4) require_upgrade step-out from 14% (weekly 4d) selects 9% (weekly 12h)
        self._write_custom_pool([a_t5_wk_fast, a_t20_wk_slow])
        picked3, _, _, _, _ = quota.pick_healthy_stair(
            stairs,
            now=now,
            active_eff=0.14,
            require_upgrade=True,
            active_reset_left_s=4 * 86400,
            active_priority_band=0,
        )
        self.assertEqual(picked3["email"], "t5wkfast@example.com")

        # 5a) Healthy active T5% with faster weekly (9%, 12h) stays pool_keep when T20% (50%, 4d) enters
        self._write_custom_pool([a_t5_wk_fast, a_t20_wk_slow], desktop_id="id-t5wk")
        switcher.sync_cli_only(a_t5_wk_fast, no_reload=True, sync_cursor_flag=False, force=True)
        args_cli = self._args(cli_only=True, stair_thresholds="0.20,0.10,0.05,0.00")
        st_keep = engine.evaluate_pool_once(
            args_cli,
            {"gemini_stages": {"t5wkfast@example.com": {"stage_idx": 2, "floor": 0.05, "reset_ts": now + 12 * 3600, "last_eff": 0.12, "updated_at": now - 600}}},
            now=now,
            dry_run=False,
        )
        self.assertEqual(st_keep["decision"], "pool_keep")
        self.assertEqual(st_keep["target_account"], "t5wkfast@example.com")

        # 5b) Active T5% with fast 5h (9%, 2h30m) but slow weekly (70%, 6d) DOES upgrade to T20% with fast weekly (40%, 12h)
        a_t5_slow_wk = _mk("id-t5slowwk", "t5slowwk@example.com", 0.09, 0.70, 9000, 6 * 86400)
        self._write_custom_pool([a_t5_slow_wk, a_wk_fast], desktop_id="id-t5slowwk")
        switcher.sync_cli_only(a_t5_slow_wk, no_reload=True, sync_cursor_flag=False, force=True)
        st_up = engine.evaluate_pool_once(
            args_cli,
            {"gemini_stages": {"t5slowwk@example.com": {"stage_idx": 2, "floor": 0.05, "reset_ts": now + 9000, "last_eff": 0.12, "updated_at": now - 600}}},
            now=now,
            dry_run=False,
        )
        self.assertEqual(st_up["decision"], "stair_upgrade")
        self.assertEqual(st_up["target_account"], "wkfast@example.com")

        # 6) --rotate --group gemini --threshold 0.20 selects cross-tier fastest-weekly-resetting account
        self._write_custom_pool([a_t5_wk_fast, a_t20_wk_slow, a_wk60], desktop_id="id-wk")
        switcher.sync_cli_only(a_wk60, no_reload=True, sync_cursor_flag=False, force=True)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = engine.main(
                ["--rotate", "--cli-only", "--group", "gemini", "--threshold", "0.20", "--stair-thresholds", "0.20,0.10,0.05,0.00", "--no-notify", "--json"]
            )
        self.assertEqual(rc, 0)
        res = json.loads(buf.getvalue().strip())
        self.assertEqual(res["to_account"], "t5wkfast@example.com")

        # 7) Non-stair pick_healthy(..., group="gemini") also prioritizes fastest weekly reset over faster 5h reset
        a_5h_1h_wk_5d = _mk("id-5h1h", "fast5hslowwk@example.com", 0.25, 0.80, 3600, 5 * 86400)
        self._write_custom_pool([a_5h_1h_wk_5d, a_wk_fast, a_t20_wk_slow])
        picked_ns, _, _ = quota.pick_healthy(0.15, now=now, group="gemini")
        self.assertEqual(picked_ns["email"], "wkfast@example.com")

    def test_45_burn_through_allows_model_bottleneck_and_blocks_untouched_or_projected(self):
        now = int(time.time())
        args = self._args(cli_only=True, stair_thresholds="0.20,0.10,0.05,0.00", burn_through_seconds=7200)

        # Model percentage rounding (6% < 6.48% 5h bucket) marks bottleneck_window="model"
        a_model_round = _acct_payload("id-m", "mround@example.com", w5h=0.0648, weekly=0.80, gem_pct=6, now=now)
        h5_iso = _dt.datetime.fromtimestamp(now + 3600, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        wk_iso = _dt.datetime.fromtimestamp(now + 4 * 86400, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        a_model_round["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = wk_iso
        a_model_round["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = h5_iso
        for m in a_model_round["quota"]["models"]:
            if "gemini" in m["name"] and "argon" not in m["name"]:
                m["reset_time"] = h5_iso

        s_round = quota.quota_score(a_model_round, now=now, group="gemini", threshold=0.20)
        self.assertEqual(s_round["bottleneck_window"], "model")
        self.assertTrue(quota.is_burn_through(s_round, burn_through_seconds=7200))

        # Stays pool_keep at 6% with T10% stage when model bottleneck resets in 1h
        a_backup = _acct_payload("id-b", "backup@example.com", w5h=0.90, weekly=0.90, gem_pct=90, now=now)
        self._write_custom_pool([a_model_round, a_backup], desktop_id="id-m")
        switcher.sync_cli_only(a_model_round, no_reload=True, sync_cursor_flag=False, force=True)
        st = engine.evaluate_pool_once(
            args,
            {"gemini_stages": {"mround@example.com": {"stage_idx": 1, "floor": 0.10, "reset_ts": now + 3600, "last_eff": 0.12, "updated_at": now - 600}}},
            now=now,
            dry_run=False,
        )
        self.assertEqual(st["decision"], "pool_keep")
        self.assertTrue(st["active_stage"]["burn_through"])
        self.assertEqual(st["active_stage"]["floor"], 0.0)

        # Untouched 100% account or projected_reset=True must NOT trigger burn_through
        a_full = _acct_payload("id-full", "full@example.com", w5h=1.0, weekly=1.0, gem_pct=100, now=now)
        a_full["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = h5_iso
        s_full = quota.quota_score(a_full, now=now, group="gemini", threshold=0.20)
        self.assertFalse(quota.is_burn_through(s_full, burn_through_seconds=7200))

        s_proj = dict(s_round, projected_reset=True)
        self.assertFalse(quota.is_burn_through(s_proj, burn_through_seconds=7200))

    def test_46_legacy_evaluate_and_daemon_main_prune_cooldowns_write_intent(self):
        now = time.time()
        accts = self._seed_pool(desktop_id="id-2")
        cli_acct = accts["acct4@example.com"]
        switcher.sync_cli_only(cli_acct, no_reload=True, sync_cursor_flag=False, force=True)
        config.atomic_write_json(
            self.state_path,
            {
                "account_cooldowns": {
                    "expired@example.com": {"until": now - 60, "reason": "429"},
                    "acct3@example.com": {"until": now + 600, "reason": "429"},
                }
            },
        )

        with (
            patch.object(daemon_loop, "reap_orphan_sidecars", return_value=(0, 0)),
            patch.object(switch_decision, "trigger_acp_reload_async", return_value=False),
            patch.object(switcher, "signal_remote_control_reload", return_value=0),
            patch.object(switcher, "notify_macos", return_value=None),
            patch.object(switcher, "switch_classic_via_tools", side_effect=AssertionError("unexpected classic switch")),
            patch.object(
                switch_decision,
                "sync_cli_only",
                return_value={"action": "synced", "hub_reload": False, "cursor_synced": False, "backups": 0, "verified": True},
            ) as mock_sync,
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_main = daemon_loop.main(["--mode", "hybrid", "--apply", "--no-reload", "--no-notify", "--json"])
            self.assertEqual(rc_main, 0)
            out = json.loads(buf.getvalue().strip())
            self.assertTrue(out["ok"])
            self.assertEqual(out["decision"], "follow_tools")
            self.assertEqual(out["target_account"], "acct2@example.com")
            self.assertEqual(mock_sync.call_count, 1)
            self.assertEqual(mock_sync.call_args[0][0]["email"], "acct2@example.com")

            state_after_main = config.load_state()
            self.assertNotIn("expired@example.com", state_after_main.get("account_cooldowns", {}))
            self.assertIn("acct3@example.com", state_after_main.get("account_cooldowns", {}))
            self.assertEqual((state_after_main.get("last_switch") or {}).get("to"), "acct2@example.com")

            mock_sync.reset_mock()
            state_direct = {
                "account_cooldowns": {
                    "expired2@example.com": {"until": now - 30, "reason": "429"},
                    "acct3@example.com": {"until": now + 600, "reason": "429"},
                }
            }
            res_direct, rc_direct = switch_decision._evaluate_legacy(
                self._args(mode="hybrid", source="classic", cli_only=False, no_reload=True),
                state_direct,
                now,
                dry_run=False,
            )
            self.assertEqual(rc_direct, 2)
            self.assertTrue(res_direct["ok"])
            self.assertEqual(res_direct["decision"], "follow_tools")
            self.assertEqual(res_direct["target_account"], "acct2@example.com")
            self.assertEqual(mock_sync.call_count, 1)
            self.assertEqual(mock_sync.call_args[0][0]["email"], "acct2@example.com")
            self.assertNotIn("expired2@example.com", state_direct.get("account_cooldowns", {}))
            self.assertIn("acct3@example.com", state_direct.get("account_cooldowns", {}))

        self.assertIs(switch_decision.prune_cooldowns, quota.prune_cooldowns)

    def test_47_full_weekly_shorter_reset_priority_and_idle_switch(self):
        now = int(time.time())
        stairs = (0.20, 0.10, 0.05, 0.00)

        def _mk(aid, email, w5h, weekly, h5_off_s, wk_off_s, obs_ts=None, has_weekly=True):
            a = _acct_payload(aid, email, w5h=w5h, weekly=weekly, gem_pct=int(round(min(w5h, weekly) * 100)), now=(now if obs_ts is None else obs_ts))
            h5_iso = _dt.datetime.fromtimestamp(now + h5_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if has_weekly:
                wk_iso = _dt.datetime.fromtimestamp(now + wk_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = wk_iso
                a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = h5_iso
            else:
                a["quota"]["quota_groups"][0]["buckets"] = [b for b in a["quota"]["quota_groups"][0]["buckets"] if b.get("window") != "weekly"]
                a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = h5_iso
            return a

        # 1) Untouched 100% account resetting in 4.6h gets band 0 and beats consuming 98% resetting in 150.8h
        a_full_4h = _mk("id-4h", "full4h@example.com", 1.0, 1.0, 4 * 3600, int(4.6 * 3600))
        a_full_6h = _mk("id-6h", "full6h@example.com", 1.0, 1.0, 4 * 3600, int(6.6 * 3600))
        a_used_150h = _mk("id-150h", "used150h@example.com", 0.91, 0.98, 4 * 3600, int(150.8 * 3600))
        s_full_4h = quota.quota_score(a_full_4h, now=now, group="gemini", threshold=0.20)
        s_used_150h = quota.quota_score(a_used_150h, now=now, group="gemini", threshold=0.20)
        self.assertEqual(quota._weekly_priority_key(s_full_4h)[0], 0)
        self.assertLess(quota._weekly_priority_key(s_full_4h)[1], quota._weekly_priority_key(s_used_150h)[1])

        self._write_custom_pool([a_used_150h, a_full_6h, a_full_4h], desktop_id="id-150h")
        p_stair, _, table_stair, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(p_stair["email"], "full4h@example.com")
        p_plain, _, _ = quota.pick_healthy(0.15, now=now, group="gemini")
        self.assertEqual(p_plain["email"], "full4h@example.com")

        # 2) describe_table includes weekly_reset_left_s & weekly_reset_left_human
        rows = quota.describe_table(table_stair, None, "used150h@example.com", now=now, threshold=0.20, group="gemini", stairs=stairs)
        self.assertGreater(rows[0]["weekly_reset_left_s"], 0)
        self.assertTrue(bool(rows[0]["weekly_reset_left_human"]))

        # 3) No-weekly-bucket fallback: consuming 5h bucket (band 1) beats untouched no-weekly (band 2)
        a_nowk_used = _mk("id-nwu", "nowkused@example.com", 0.60, 0.60, 3600, 0, has_weekly=False)
        a_nowk_full = _mk("id-nwf", "nowkfull@example.com", 1.0, 1.0, 3600, 0, has_weekly=False)
        self.assertEqual(quota._weekly_priority_key(quota.quota_score(a_nowk_used, now=now, group="gemini", threshold=0.20))[0], 1)
        self.assertEqual(quota._weekly_priority_key(quota.quota_score(a_nowk_full, now=now, group="gemini", threshold=0.20))[0], 2)
        self._write_custom_pool([a_nowk_full, a_nowk_used])
        self.assertEqual(quota.pick_healthy_stair(stairs, now=now)[0]["email"], "nowkused@example.com")

        # 4) Proactive weekly_reset_upgrade switches healthy active (150.8h) -> healthy shorter-reset candidate (4.6h)
        #    when explicitly enabled; CLI mode requires CLI idle confirmation regardless of work_lease_enabled.
        args_cli = self._args(cli_only=True, stair_thresholds="0.20,0.10,0.05,0.00", weekly_reset_upgrade=True)
        self._write_custom_pool([a_used_150h, a_full_6h, a_full_4h], desktop_id="id-150h")
        switcher.sync_cli_only(a_used_150h, no_reload=True, sync_cursor_flag=False, force=True)
        st_no_guard = engine.evaluate_pool_once(args_cli, {}, now=now, dry_run=False)
        self.assertEqual(st_no_guard["decision"], "deferred_busy")
        self.assertEqual(st_no_guard["action"], "none")
        # Create a quiet CLI log so CLI idle guard confirms safe window
        quiet_cli_log = os.path.join(self.cli_logs, "cli-quiet.log")
        with open(quiet_cli_log, "w", encoding="utf-8") as fh:
            fh.write("idle\n")
        os.utime(quiet_cli_log, (now - 120, now - 120))
        state = {}
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            st_sw = engine.evaluate_pool_once(args_cli, state, now=now, dry_run=False)
        self.assertEqual(st_sw["decision"], "weekly_reset_upgrade")
        self.assertEqual(st_sw["action"], "switched")
        self.assertEqual(st_sw["target_account"], "full4h@example.com")
        self.assertEqual(quota.quarantine_left(state, "used150h@example.com", now=now, group="gemini"), config.STAIR_DEBOUNCE_SECONDS)
        self.assertNotIn("used150h@example.com", state.get("gemini_stages") or {})

        # 5) Anti-thrash debounce: candidate only 5h59m sooner (< 6h) stays pool_keep
        a_act_10h = _mk("id-a10", "act10h@example.com", 1.0, 1.0, 4 * 3600, 10 * 3600)
        a_cand_4h01 = _mk("id-c401", "cand4h01@example.com", 1.0, 1.0, 4 * 3600, 4 * 3600 + 60)
        self._write_custom_pool([a_act_10h, a_cand_4h01], desktop_id="id-a10")
        switcher.sync_cli_only(a_act_10h, no_reload=True, sync_cursor_flag=False, force=True)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            st_deb = engine.evaluate_pool_once(args_cli, {}, now=now, dry_run=False)
        self.assertEqual(st_deb["decision"], "pool_keep")
        self.assertEqual(st_deb["target_account"], "act10h@example.com")

        # 6) Stale or projected candidate must NOT trigger weekly_reset_upgrade
        a_stale_1h = _mk("id-st", "stale1h@example.com", 1.0, 1.0, 3600, 3600, obs_ts=now - 15 * 3600)
        self._write_custom_pool([a_used_150h, a_stale_1h], desktop_id="id-150h")
        switcher.sync_cli_only(a_used_150h, no_reload=True, sync_cursor_flag=False, force=True)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            st_stale = engine.evaluate_pool_once(args_cli, {}, now=now, dry_run=False)
        self.assertEqual(st_stale["decision"], "pool_keep")

        # 7) Active account without future weekly reset must NOT proactively upgrade (Astra R4 guardrail)
        self._write_custom_pool([a_nowk_full, a_full_4h], desktop_id="id-nwf")
        switcher.sync_cli_only(a_nowk_full, no_reload=True, sync_cursor_flag=False, force=True)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            st_nowk = engine.evaluate_pool_once(args_cli, {}, now=now, dry_run=False)
        self.assertEqual(st_nowk["decision"], "pool_keep")
        self.assertEqual(st_nowk["target_account"], "nowkfull@example.com")

        # 8) Safety gates: manual_pin and L1 circuit breaker block weekly_reset_upgrade
        self._write_custom_pool([a_used_150h, a_full_4h], desktop_id="id-150h")
        switcher.sync_cli_only(a_used_150h, no_reload=True, sync_cursor_flag=False, force=True)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            st_pin = engine.evaluate_pool_once(
                args_cli,
                {"manual_pin": {"email": "used150h@example.com", "pinned_at": now - 10, "expires_at": now + 3600, "ttl_seconds": 3600, "source": "cli"}},
                now=now,
                dry_run=False,
            )
        self.assertEqual(st_pin["decision"], "manual_pin_hold")

        from agy_follow_lib import cooldown_policy
        l1_state = {}
        cooldown_policy.record_auto_switch(l1_state, now=now - 120, no_notify=True)
        cooldown_policy.record_auto_switch(l1_state, now=now - 60, no_notify=True)
        cooldown_policy.record_auto_switch(l1_state, now=now - 10, no_notify=True)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            st_l1 = engine.evaluate_pool_once(args_cli, l1_state, now=now, dry_run=False)
        self.assertEqual(st_l1["decision"], "pool_keep")
        self.assertEqual(st_l1["target_account"], "used150h@example.com")

        # 9) Desktop busy defers non-urgent weekly_reset_upgrade when cli_only=False
        args_desk = self._args(cli_only=False, stair_thresholds="0.20,0.10,0.05,0.00", weekly_reset_upgrade=True, idle_seconds=60, idle_max_wait=300)
        with patch.object(switch_decision, "is_desktop_busy", return_value=(True, "streaming")):
            st_busy = engine.evaluate_pool_once(args_desk, {"last_observed_desktop_email": "used150h@example.com"}, now=now, dry_run=False)
        self.assertEqual(st_busy["decision"], "deferred_busy")

        # 10) Stair upgrade fallback: active T10% (4d), pool has T20% (4d) + T5% (12h) -> picks T5% (12h) via weekly_reset_upgrade
        a_t10_4d = _mk("id-t10", "t10@example.com", 0.14, 0.14, 4 * 3600, 4 * 86400)
        a_t20_4d = _mk("id-t20", "t20@example.com", 0.50, 0.50, 4 * 3600, 4 * 86400)
        a_t5_12h = _mk("id-t5", "t5@example.com", 0.80, 0.09, 4 * 3600, 12 * 3600)
        self._write_custom_pool([a_t10_4d, a_t20_4d, a_t5_12h], desktop_id="id-t10")
        switcher.sync_cli_only(a_t10_4d, no_reload=True, sync_cursor_flag=False, force=True)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            st_fb = engine.evaluate_pool_once(
                args_cli,
                {"gemini_stages": {"t10@example.com": {"stage_idx": 1, "floor": 0.10, "reset_ts": now + 4 * 86400, "last_eff": 0.18, "updated_at": now - 600}}},
                now=now,
                dry_run=False,
            )
        self.assertEqual(st_fb["decision"], "weekly_reset_upgrade")
        self.assertEqual(st_fb["target_account"], "t5@example.com")

    def test_48_weekly_then_5h_reset_priority_and_display_fields(self):
        now = int(time.time())
        stairs = (0.20, 0.10, 0.05, 0.00)

        def _mk(aid, email, w5h, weekly, h5_off_s, wk_off_s, has_weekly=True, obs_ts=None):
            a = _acct_payload(
                aid,
                email,
                w5h=w5h,
                weekly=weekly,
                gem_pct=int(round(min(w5h, weekly) * 100)),
                now=(now if obs_ts is None else obs_ts),
            )
            h5_iso = _dt.datetime.fromtimestamp(now + h5_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if has_weekly:
                wk_iso = _dt.datetime.fromtimestamp(now + wk_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = wk_iso
                a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = h5_iso
            else:
                a["quota"]["quota_groups"][0]["buckets"] = [
                    b for b in a["quota"]["quota_groups"][0]["buckets"] if b.get("window") != "weekly"
                ]
                a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = h5_iso
            for m in a["quota"]["models"]:
                if "gemini" in m["name"] and "argon" not in m["name"]:
                    m["reset_time"] = h5_iso
            return a

        # 1) Weekly reset shorter wins over 5h reset shorter (weekly is priority 1)
        a_wk_short = _mk("id-wks", "wkshort@example.com", 0.90, 0.90, 4 * 3600, 12 * 3600)
        a_5h_short = _mk("id-5hs", "fivehshort@example.com", 0.90, 0.90, 1800, 5 * 86400)
        self._write_custom_pool([a_5h_short, a_wk_short], desktop_id="id-5hs")
        self.assertEqual(quota.pick_healthy_stair(stairs, now=now)[0]["email"], "wkshort@example.com")
        self.assertEqual(quota.pick_healthy(0.15, now=now, group="gemini")[0]["email"], "wkshort@example.com")

        # 2) Same weekly reset time -> shorter 5h refresh wins (stair, plain, and --rotate)
        a_same_wk_5h_slow = _mk("id-sw-slow", "samewk_slow5h@example.com", 0.80, 0.80, 4 * 3600, 2 * 86400)
        a_same_wk_5h_fast = _mk("id-sw-fast", "samewk_fast5h@example.com", 0.80, 0.80, 1800, 2 * 86400)
        a_same_wk_5h_mid = _mk("id-sw-mid", "samewk_mid5h@example.com", 0.80, 0.80, 2 * 3600, 2 * 86400)
        self._write_custom_pool([a_same_wk_5h_slow, a_same_wk_5h_mid, a_same_wk_5h_fast], desktop_id="id-sw-slow")
        switcher.sync_cli_only(a_same_wk_5h_slow, no_reload=True, sync_cursor_flag=False, force=True)

        p_stair, _, tbl_stair, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(p_stair["email"], "samewk_fast5h@example.com")
        self.assertEqual(
            [a["email"] for a, _ in tbl_stair],
            ["samewk_fast5h@example.com", "samewk_mid5h@example.com", "samewk_slow5h@example.com"],
        )
        p_plain, _, tbl_plain = quota.pick_healthy(0.15, now=now, group="gemini")
        self.assertEqual(p_plain["email"], "samewk_fast5h@example.com")
        self.assertEqual(
            [a["email"] for a, _ in tbl_plain],
            ["samewk_fast5h@example.com", "samewk_mid5h@example.com", "samewk_slow5h@example.com"],
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = engine.main(["--rotate", "--cli-only", "--group", "gemini", "--threshold", "0.20", "--no-notify", "--json"])
        self.assertEqual(rc, 0)
        rot = json.loads(buf.getvalue().strip())
        self.assertEqual(rot["to_account"], "samewk_fast5h@example.com")

        # 3) No future weekly reset (no weekly bucket OR wk_left == 0 just-expired) -> sort by 5h ascending
        a_nowk_slow = _mk("id-nws", "nowk_slow@example.com", 0.70, 0.70, 3 * 3600, 0, has_weekly=False)
        a_nowk_fast = _mk("id-nwf", "nowk_fast@example.com", 0.70, 0.70, 1200, 0, has_weekly=False)
        a_expwk_mid = _mk("id-ewm", "expwk_mid@example.com", 0.70, 0.70, 2400, -30, has_weekly=True)
        # Ensure expired weekly reset with grace window not elapsed yields wk_left == 0 and non-projected
        self.assertEqual(quota.quota_score(a_expwk_mid, now=now, group="gemini", threshold=0.20)["weekly_reset_left_s"], 0)
        self.assertFalse(quota.quota_score(a_expwk_mid, now=now, group="gemini", threshold=0.20)["projected_reset"])
        self.assertEqual(quota._weekly_priority_key(quota.quota_score(a_expwk_mid, now=now, group="gemini", threshold=0.20))[0], 1)

        self._write_custom_pool([a_nowk_slow, a_expwk_mid, a_nowk_fast], desktop_id="id-nws")
        p_fb_stair, _, tbl_fb_stair, _, _ = quota.pick_healthy_stair(stairs, now=now)
        self.assertEqual(p_fb_stair["email"], "nowk_fast@example.com")
        self.assertEqual(
            [a["email"] for a, _ in tbl_fb_stair],
            ["nowk_fast@example.com", "expwk_mid@example.com", "nowk_slow@example.com"],
        )
        p_fb_plain, _, tbl_fb_plain = quota.pick_healthy(0.15, now=now, group="gemini")
        self.assertEqual(p_fb_plain["email"], "nowk_fast@example.com")
        self.assertEqual(
            [a["email"] for a, _ in tbl_fb_plain],
            ["nowk_fast@example.com", "expwk_mid@example.com", "nowk_slow@example.com"],
        )

        # Also untouched no-weekly / expired-weekly accounts fall through to _w5h_priority_key (band 2 weekly, band 0 5h)
        a_expwk_full_slow = _mk("id-ewfs", "expwk_full_slow@example.com", 1.0, 1.0, 4 * 3600, -30, has_weekly=True)
        a_nowk_full_fast = _mk("id-nwff", "nowk_full_fast@example.com", 1.0, 1.0, 1800, 0, has_weekly=False)
        self._write_custom_pool([a_expwk_full_slow, a_nowk_full_fast], desktop_id="id-ewfs")
        self.assertEqual(quota.pick_healthy_stair(stairs, now=now)[0]["email"], "nowk_full_fast@example.com")
        self.assertEqual(quota.pick_healthy(0.15, now=now, group="gemini")[0]["email"], "nowk_full_fast@example.com")

        # 4) describe_table outputs w5h_reset_left_s and w5h_reset_left_human alongside weekly fields
        rows = quota.describe_table(tbl_stair, None, "samewk_slow5h@example.com", now=now, threshold=0.20, group="gemini", stairs=stairs)
        self.assertEqual(rows[0]["email"], "samewk_fast5h@example.com")
        self.assertEqual(rows[0]["w5h_reset_left_s"], 1800)
        self.assertEqual(rows[0]["w5h_reset_left_human"], "30m")
        self.assertEqual(rows[0]["weekly_reset_left_s"], 2 * 86400)
        self.assertEqual(rows[0]["weekly_reset_left_human"], "2d")

        # 5) _print_check displays both wk剩 and 5h剩 even when bottleneck is 5h
        chk_buf = io.StringIO()
        with redirect_stdout(chk_buf):
            engine._print_check(
                {
                    "mode": "pool",
                    "cli_only": True,
                    "quota_group": "gemini",
                    "stair_enabled": True,
                    "stair_thresholds": stairs,
                    "pool_tier": "T20%",
                    "pool": [
                        {
                            "email": "both@example.com",
                            "weekly_5h": 0.6,
                            "models_min_frac": 0.6,
                            "effective_frac": 0.6,
                            "tier_label": "T20%",
                            "stage_label": "T20%",
                            "bottleneck_window": "5h",
                            "bottleneck_reset_left_human": "30m",
                            "weekly_reset_left_human": "2d",
                            "w5h_reset_left_human": "30m",
                        }
                    ],
                    "decision": "pool_keep",
                    "target_account": "both@example.com",
                    "in_sync": True,
                }
            )
        chk_out = chk_buf.getvalue()
        self.assertIn("wk剩2d", chk_out)
        self.assertIn("5h剩30m", chk_out)

    def test_49_burn_to_zero_scheme_a_precise_cooldown_and_429_lag_guard(self):
        now = int(time.time())

        def _mk(aid, email, w5h, weekly, h5_off_s, wk_off_s, mod_pct=None, obs_ts=None):
            gm = int(round(min(w5h, weekly) * 100)) if mod_pct is None else mod_pct
            a = _acct_payload(
                aid,
                email,
                w5h=w5h,
                weekly=weekly,
                gem_pct=gm,
                now=(now if obs_ts is None else obs_ts),
            )
            h5_iso = _dt.datetime.fromtimestamp(now + h5_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            wk_iso = _dt.datetime.fromtimestamp(now + wk_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = wk_iso
            a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = h5_iso
            for m in a["quota"]["models"]:
                if "gemini" in m["name"] and "argon" not in m["name"]:
                    m["reset_time"] = h5_iso
            return a

        # 1) Default policy: threshold=0.0, urgent_threshold=0.0, stair_thresholds="off", weekly_reset_upgrade=False
        pol = config.get_effective_policy({})
        self.assertEqual(pol["threshold"], 0.0)
        self.assertEqual(pol["urgent_threshold"], 0.0)
        self.assertEqual(pol["stair_thresholds"], "off")
        self.assertFalse(pol["weekly_reset_upgrade"])

        args_burn = self._args(cli_only=True, threshold=0.0, urgent_threshold=0.05, stair_thresholds="off")

        # 2) Burn-to-zero: eff=0.15 / 0.05 / 0.02 all keep active (even with legacy urgent_threshold=0.05!)
        for eff_val in (0.15, 0.05, 0.02):
            a_cur = _mk("id-1", "cur@example.com", eff_val, eff_val, 4 * 3600, 12 * 3600, mod_pct=max(1, int(round(eff_val * 100))))
            a_alt = _mk("id-2", "alt@example.com", 1.0, 1.0, 4 * 3600, 5 * 86400)
            self._write_custom_pool([a_cur, a_alt], desktop_id="id-1")
            switcher.sync_cli_only(a_cur, no_reload=True, sync_cursor_flag=False, force=True)
            st = engine.evaluate_pool_once(args_burn, {}, now=now, dry_run=False)
            self.assertEqual(st["decision"], "pool_keep", "eff=%s must NOT switch out early" % eff_val)
            self.assertEqual(st["target_account"], "cur@example.com")

        # 3) Burn-to-zero switch-out at models_min==0.0 (even if w5h/weekly still > 0)
        a_m0 = _mk("id-1", "m0@example.com", 0.40, 0.60, 2 * 3600, 4 * 86400, mod_pct=0)
        a_next = _mk("id-2", "next@example.com", 0.90, 0.90, 4 * 3600, 5 * 86400)
        self._write_custom_pool([a_m0, a_next], desktop_id="id-1")
        switcher.sync_cli_only(a_m0, no_reload=True, sync_cursor_flag=False, force=True)
        st_m0 = engine.evaluate_pool_once(args_burn, {}, now=now, dry_run=False)
        self.assertEqual(st_m0["action"], "switched")
        self.assertEqual(st_m0["target_account"], "next@example.com")

        # 4) Admission >0%: weekly remaining 3% (earliest weekly reset) MUST be selected without 5% floor block
        a_3pct = _mk("id-3p", "three@example.com", 0.80, 0.03, 4 * 3600, 6 * 3600, mod_pct=3)
        a_full = _mk("id-fu", "full@example.com", 1.0, 1.0, 4 * 3600, 5 * 86400, mod_pct=100)
        self._write_custom_pool([a_full, a_3pct], desktop_id="id-fu")
        picked, _, _ = quota.pick_healthy(0.0, now=now, group="gemini")
        self.assertIsNotNone(picked)
        self.assertEqual(picked["email"], "three@example.com")

        # 5) Scheme A zero-jitter: using #2 (healthy, later wk reset), #1 recovers 5h=100% with much earlier wk reset -> NO interruption;
        #    once #2 hits 0%, switch right back to #1!
        a_1 = _mk("id-1", "acct1@example.com", 1.0, 0.60, 4 * 3600, 6 * 3600, mod_pct=60)
        a_2 = _mk("id-2", "acct2@example.com", 0.50, 0.80, 4 * 3600, 6 * 86400, mod_pct=50)
        self._write_custom_pool([a_1, a_2], desktop_id="id-2")
        switcher.sync_cli_only(a_2, no_reload=True, sync_cursor_flag=False, force=True)
        st_keep = engine.evaluate_pool_once(args_burn, {}, now=now, dry_run=False)
        self.assertEqual(st_keep["decision"], "pool_keep")
        self.assertEqual(st_keep["target_account"], "acct2@example.com")

        a_2_empty = _mk("id-2", "acct2@example.com", 0.0, 0.70, 3 * 3600, 6 * 86400, mod_pct=0)
        self._write_custom_pool([a_1, a_2_empty], desktop_id="id-2")
        st_back = engine.evaluate_pool_once(args_burn, {}, now=now, dry_run=False)
        self.assertEqual(st_back["action"], "switched")
        self.assertEqual(st_back["target_account"], "acct1@example.com")

        # 6) Precise cooldown windows:
        #    (a) 5h=0, weekly=0.5 -> lock to 5h reset (2h), NOT weekly reset (4d); auto-unlocks after 2h
        a_5h0 = _mk("id-5h0", "fiveh0@example.com", 0.0, 0.50, 2 * 3600, 4 * 86400, mod_pct=0)
        s_5h0 = quota.quota_score(a_5h0, now=now, group="gemini", threshold=0.0)
        self.assertEqual(engine._quarantine_secs_from_score(s_5h0, now), 2 * 3600)
        self._write_custom_pool([a_5h0, a_full], desktop_id="id-5h0")
        switcher.sync_cli_only(a_5h0, no_reload=True, sync_cursor_flag=False, force=True)
        cd_state_5h = {}
        st_5h_sw = engine.evaluate_pool_once(args_burn, cd_state_5h, now=now, dry_run=False)
        self.assertEqual(st_5h_sw["target_account"], "full@example.com")
        self.assertEqual(quota.quarantine_left(cd_state_5h, "fiveh0@example.com", now=now, group="gemini"), 2 * 3600)
        self.assertEqual(quota.quarantine_left(cd_state_5h, "fiveh0@example.com", now=now + 2 * 3600 + 1, group="gemini"), 0)

        #    (b) weekly=0, 5h=1.0 -> lock to weekly reset (4d); even if 5h advances in a later snapshot, stay locked
        a_wk0 = _mk("id-wk0", "wk0@example.com", 1.0, 0.0, 2 * 3600, 4 * 86400, mod_pct=0)
        s_wk0 = quota.quota_score(a_wk0, now=now, group="gemini", threshold=0.0)
        self.assertEqual(engine._quarantine_secs_from_score(s_wk0, now), 4 * 86400)
        self.assertEqual(engine._quarantine_secs_from_score(s_wk0, now, hit_reset_secs=1800), 4 * 86400)
        wk_state = {}
        quota.set_account_cooldown(
            wk_state,
            "wk0@example.com",
            now + 4 * 86400,
            "threshold_urgent",
            now=now,
            group="gemini",
            meta=quota.cooldown_meta_from_score(s_wk0),
        )
        # Snapshot 120s later with 5h reset advanced +1h but weekly still 0 (and even lagged non-zero weekly in same window)
        a_wk0_5h_adv = _mk("id-wk0", "wk0@example.com", 1.0, 0.0, 3 * 3600, 4 * 86400, mod_pct=0, obs_ts=now + 120)
        a_wk0_lag_same_win = _mk("id-wk0", "wk0@example.com", 1.0, 0.40, 3 * 3600, 4 * 86400, mod_pct=40, obs_ts=now + 120)
        self.assertEqual(quota.reconcile_cooldowns(wk_state, {"wk0@example.com": a_wk0_5h_adv}, "gemini", 0.0, now=now + 120), [])
        self.assertEqual(quota.reconcile_cooldowns(wk_state, {"wk0@example.com": a_wk0_lag_same_win}, "gemini", 0.0, now=now + 120), [])
        self.assertGreater(quota.quarantine_left(wk_state, "wk0@example.com", now=now + 120, group="gemini"), 3 * 86400)
        # When weekly reset window genuinely advances, unlock succeeds
        a_wk0_reset = _mk("id-wk0", "wk0@example.com", 1.0, 1.0, 5 * 3600, 7 * 86400, mod_pct=100, obs_ts=now + 120)
        healed_wk = dict(quota.reconcile_cooldowns(wk_state, {"wk0@example.com": a_wk0_reset}, "gemini", 0.0, now=now + 120))
        self.assertEqual(healed_wk.get("wk0@example.com"), "healed_gemini")
        self.assertEqual(quota.quarantine_left(wk_state, "wk0@example.com", now=now + 120, group="gemini"), 0)

        # 7) 429 lagging-snapshot guard in reconcile_cooldowns Case B:
        #    Locked on 429 when snapshot lagged at 50%; 65s later still 50% with same reset_ts -> MUST stay locked!
        a_lag = _mk("id-lag", "lag@example.com", 0.50, 0.50, 3 * 3600, 4 * 86400, mod_pct=50, obs_ts=now)
        s_lag = quota.quota_score(a_lag, now=now, group="gemini", threshold=0.0)
        lag_state = {}
        quota.set_account_cooldown(
            lag_state,
            "lag@example.com",
            now + 3 * 3600,
            "quota_error_429",
            now=now,
            group="gemini",
            meta=quota.cooldown_meta_from_score(s_lag),
        )
        a_lag_later = _mk("id-lag", "lag@example.com", 0.50, 0.50, 3 * 3600, 4 * 86400, mod_pct=50, obs_ts=now + 65)
        self.assertEqual(
            quota.reconcile_cooldowns(lag_state, {"lag@example.com": a_lag_later}, "gemini", 0.0, now=now + 65),
            [],
        )
        self.assertGreater(quota.quarantine_left(lag_state, "lag@example.com", now=now + 65, group="gemini"), 2 * 3600)

        #    When reset_ts genuinely advances (>600s), unlock succeeds
        a_lag_reset = _mk("id-lag", "lag@example.com", 1.0, 0.50, 5 * 3600, 4 * 86400, mod_pct=50, obs_ts=now + 65)
        healed_reset = dict(quota.reconcile_cooldowns(lag_state, {"lag@example.com": a_lag_reset}, "gemini", 0.0, now=now + 65))
        self.assertEqual(healed_reset.get("lag@example.com"), "healed_gemini")
        self.assertEqual(quota.quarantine_left(lag_state, "lag@example.com", now=now + 65, group="gemini"), 0)

        #    When locked at low eff (0.02) and later rebounds (>0.20 with models_min>0), unlock succeeds
        a_low = _mk("id-low", "low@example.com", 0.02, 0.50, 3 * 3600, 4 * 86400, mod_pct=2, obs_ts=now)
        s_low = quota.quota_score(a_low, now=now, group="gemini", threshold=0.0)
        rebound_state = {}
        quota.set_account_cooldown(
            rebound_state,
            "low@example.com",
            now + 3 * 3600,
            "quota_error_429",
            now=now,
            group="gemini",
            meta=quota.cooldown_meta_from_score(s_low),
        )
        a_rebound = _mk("id-low", "low@example.com", 0.80, 0.50, 3 * 3600, 4 * 86400, mod_pct=50, obs_ts=now + 65)
        healed_reb = dict(quota.reconcile_cooldowns(rebound_state, {"low@example.com": a_rebound}, "gemini", 0.0, now=now + 65))
        self.assertEqual(healed_reb.get("low@example.com"), "healed_gemini")
        self.assertEqual(quota.quarantine_left(rebound_state, "low@example.com", now=now + 65, group="gemini"), 0)

    def test_50_429_two_phase_window_prelock_and_calibration(self):
        now = int(time.time())

        def _mk(aid, email, w5h, weekly, h5_off_s, wk_off_s, mod_pct=None, obs_ts=None, has_resets=True):
            gm = int(round(min(w5h, weekly) * 100)) if mod_pct is None else mod_pct
            a = _acct_payload(
                aid,
                email,
                w5h=w5h,
                weekly=weekly,
                gem_pct=gm,
                now=(now if obs_ts is None else obs_ts),
            )
            if has_resets:
                h5_iso = _dt.datetime.fromtimestamp(now + h5_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                wk_iso = _dt.datetime.fromtimestamp(now + wk_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                a["quota"]["quota_groups"][0]["buckets"][0]["reset_time"] = wk_iso
                a["quota"]["quota_groups"][0]["buckets"][1]["reset_time"] = h5_iso
                for m in a["quota"]["models"]:
                    if "gemini" in m["name"] and "argon" not in m["name"]:
                        m["reset_time"] = h5_iso
            else:
                for b in a["quota"]["quota_groups"][0]["buckets"]:
                    b.pop("reset_time", None)
                for m in a["quota"]["models"]:
                    if "gemini" in m["name"] and "argon" not in m["name"]:
                        m.pop("reset_time", None)
            return a

        # 1) 429 without reset_after + lagging snapshot (w5h=0.50, weekly=0.60, w5h_rts=now+7200) -> prelock to 7200s & pending=True
        a_lag = _mk("id-1", "lag1@example.com", 0.50, 0.60, 7200, 4 * 86400, mod_pct=50, obs_ts=now)
        s_lag = quota.quota_score(a_lag, now=now, group="gemini", threshold=0.0)
        self.assertEqual(engine._quarantine_secs_from_score(s_lag, now, hit_reset_secs=None, is_429=True), 7200)
        meta1 = quota.cooldown_meta_from_score(s_lag, is_429=True)
        self.assertTrue(meta1.get("pending_window_confirm"))
        self.assertEqual(meta1.get("locked_weekly_frac"), 0.6)

        st1 = {}
        quota.set_account_cooldown(st1, "lag1@example.com", now + 7200, "quota_error_429", now=now, group="gemini", meta=meta1)

        # 5) Subsequent lagging snapshot still showing w5h=0.50, weekly=0.60 -> holds prelock, NO premature unlock
        a_still_lag = _mk("id-1", "lag1@example.com", 0.50, 0.60, 7200, 4 * 86400, mod_pct=50, obs_ts=now + 120)
        self.assertEqual(quota.reconcile_cooldowns(st1, {"lag1@example.com": a_still_lag}, "gemini", 0.0, now=now + 120), [])
        self.assertEqual(quota.quarantine_left(st1, "lag1@example.com", now=now + 120, group="gemini"), 7200 - 120)

        # 2) New snapshot confirms weekly=0.0 -> upgrades until to weekly_reset_ts & clears pending_window_confirm
        a_wk0 = _mk("id-1", "lag1@example.com", 0.50, 0.0, 7200, 4 * 86400, mod_pct=0, obs_ts=now + 180)
        cal_wk = dict(quota.reconcile_cooldowns(st1, {"lag1@example.com": a_wk0}, "gemini", 0.0, now=now + 180))
        self.assertEqual(cal_wk.get("lag1@example.com"), "calibrated_weekly_gemini")
        ent1 = st1["account_cooldowns"]["lag1@example.com"]["groups"]["gemini"]
        self.assertEqual(ent1["until"], now + 4 * 86400)
        self.assertFalse(ent1["pending_window_confirm"])
        self.assertEqual(ent1["locked_weekly_frac"], 0.0)
        self.assertEqual(ent1["locked_bottleneck"], "weekly")

        # 3) 429 without reset_after + weekly low prelock (weekly=0.08, w5h=0.20) -> prelocks weekly_rts;
        #    later snapshot proves w5h=0.0, weekly=0.08 -> calibrates DOWN to exact w5h_rts & clears pending
        a_wklow = _mk("id-2", "wklow@example.com", 0.20, 0.08, 3600, 3 * 86400, mod_pct=8, obs_ts=now)
        s_wklow = quota.quota_score(a_wklow, now=now, group="gemini", threshold=0.0)
        self.assertEqual(engine._quarantine_secs_from_score(s_wklow, now, hit_reset_secs=None, is_429=True), 3 * 86400)
        meta2 = quota.cooldown_meta_from_score(s_wklow, is_429=True)
        self.assertTrue(meta2.get("pending_window_confirm"))
        self.assertEqual(meta2.get("locked_weekly_frac"), 0.08)

        st2 = {}
        quota.set_account_cooldown(st2, "wklow@example.com", now + 3 * 86400, "quota_error_429", now=now, group="gemini", meta=meta2)
        a_5h0_confirm = _mk("id-2", "wklow@example.com", 0.0, 0.08, 3600, 3 * 86400, mod_pct=0, obs_ts=now + 90)
        cal_5h = dict(quota.reconcile_cooldowns(st2, {"wklow@example.com": a_5h0_confirm}, "gemini", 0.0, now=now + 90))
        self.assertEqual(cal_5h.get("wklow@example.com"), "calibrated_5h_gemini")
        ent2 = st2["account_cooldowns"]["wklow@example.com"]["groups"]["gemini"]
        self.assertEqual(ent2["until"], now + 3600)
        self.assertFalse(ent2["pending_window_confirm"])
        self.assertEqual(ent2["locked_bottleneck"], "5h")
        self.assertEqual(ent2["locked_weekly_frac"], 0.08)

        # 4) 429 without reset_after + missing reset timestamps -> fallback 1800s;
        #    later snapshot shows w5h=0.0 with w5h_rts=now+5400 -> upgrades to 5400s
        a_no_rts = _mk("id-3", "norts@example.com", 0.50, 0.60, 0, 0, mod_pct=50, obs_ts=now, has_resets=False)
        s_no_rts = quota.quota_score(a_no_rts, now=now, group="gemini", threshold=0.0)
        self.assertEqual(engine._quarantine_secs_from_score(s_no_rts, now, hit_reset_secs=None, is_429=True), config.DEFAULT_QUARANTINE_SECONDS)
        meta3 = quota.cooldown_meta_from_score(s_no_rts, is_429=True)
        self.assertTrue(meta3.get("pending_window_confirm"))

        st3 = {}
        quota.set_account_cooldown(st3, "norts@example.com", now + config.DEFAULT_QUARANTINE_SECONDS, "quota_error_429", now=now, group="gemini", meta=meta3)
        a_5h0_later = _mk("id-3", "norts@example.com", 0.0, 0.60, 5400, 4 * 86400, mod_pct=0, obs_ts=now + 60)
        cal_up = dict(quota.reconcile_cooldowns(st3, {"norts@example.com": a_5h0_later}, "gemini", 0.0, now=now + 60))
        self.assertEqual(cal_up.get("norts@example.com"), "calibrated_5h_gemini")
        ent3 = st3["account_cooldowns"]["norts@example.com"]["groups"]["gemini"]
        self.assertEqual(ent3["until"], now + 5400)
        self.assertFalse(ent3["pending_window_confirm"])


if __name__ == "__main__":
    unittest.main()
