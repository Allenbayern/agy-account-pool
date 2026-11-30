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

from agy_follow_lib import config, engine, monitor, quota, switcher  # noqa: E402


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
            "AGY_FOLLOW_CONFIG": self.cfg_path,
            "AGY_NO_NOTIFY": "1",
            "AGY_ASSUME_DESKTOP_RUNNING": "1",
            "AGY_FOLLOW_QUIET": "1",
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


if __name__ == "__main__":
    unittest.main()
