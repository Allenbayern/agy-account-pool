#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase 4a tests: 4-module split, read-only status/quota contracts, concurrency/busy/anti-chimera, cross-platform daemon alignment."""

import base64
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agy_follow_lib import (  # noqa: E402
    config,
    cooldown_policy,
    daemon_loop,
    engine,
    quota_probe,
    switch_decision,
)


def _make_jwt(email):
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"email": email}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pld}.sig"


def _acct_payload(
    email,
    *,
    gemini_5h=0.80,
    gemini_weekly=0.90,
    claude_5h=0.70,
    claude_weekly=0.80,
    models=None,
    id_token_email=None,
    now=None,
):
    now_ts = int(now or time.time())
    reset_5h = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts + 3600))
    reset_wk = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts + 3 * 86400))
    if models is None:
        models = [
            {"name": "gemini-4-hydrogen", "percentage": int(gemini_5h * 100), "reset_time": reset_5h},
            {"name": "gemini-4-neon", "percentage": int(gemini_5h * 100), "reset_time": reset_5h},
            {"name": "claude-sonnet-4-5", "percentage": int(claude_5h * 100), "reset_time": reset_5h},
        ]
    return {
        "id": email,
        "email": email,
        "disabled": False,
        "token": {
            "access_token": "ya29.secret_access_token_" + email,
            "refresh_token": "1//secret_refresh_token_" + email,
            "id_token": _make_jwt(id_token_email or email),
            "expiry_timestamp": now_ts + 7200,
        },
        "quota": {
            "last_updated": now_ts,
            "models": models,
            "quota_groups": [
                {
                    "display_name": "Gemini",
                    "remaining_fraction": gemini_5h,
                    "buckets": [
                        {"window_seconds": 18000, "remaining_fraction": gemini_5h, "reset_time": reset_5h},
                        {"window_seconds": 604800, "remaining_fraction": gemini_weekly, "reset_time": reset_wk},
                    ],
                },
                {
                    "display_name": "Claude",
                    "remaining_fraction": claude_5h,
                    "buckets": [
                        {"window_seconds": 18000, "remaining_fraction": claude_5h, "reset_time": reset_5h},
                        {"window_seconds": 604800, "remaining_fraction": claude_weekly, "reset_time": reset_wk},
                    ],
                },
            ],
        },
    }


class TestPhase4aModularAndContracts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agy-v4-4a-")
        self.tools = os.path.join(self.tmp, "tools")
        self.gemini = os.path.join(self.tmp, "gemini")
        os.makedirs(os.path.join(self.tools, "accounts"), exist_ok=True)
        os.makedirs(os.path.join(self.gemini, "antigravity-cli", "cache"), exist_ok=True)
        self.old_env = dict(os.environ)
        os.environ["AGY_FOLLOW_TOOLS_DIR"] = self.tools
        os.environ["AGY_FOLLOW_GEMINI_DIR"] = self.gemini
        os.environ["AGY_FOLLOW_LOG_PATH"] = os.path.join(self.tmp, "follow.log")
        os.environ["AGY_LOCK_PATH"] = os.path.join(self.tmp, "follow.lock")
        os.environ["AGY_STATE_PATH"] = os.path.join(self.tmp, "state.json")
        os.environ["AGY_ACTIVE_QUOTA_SNAPSHOT_PATH"] = os.path.join(self.tmp, "active-quota-snapshot.json")
        os.environ["AGY_FOLLOW_CONFIG"] = os.path.join(self.tmp, "config.json")
        os.environ["AGY_DESKTOP_LS_LOG"] = os.path.join(self.tmp, "ls.log")
        os.environ["AGY_FOLLOW_QUIET"] = "1"
        os.environ["AGY_NO_NOTIFY"] = "1"
        os.environ["AGY_NO_RELOAD_SIGNAL"] = "1"

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _seed(self, accounts, active_email):
        idx = {"current_account_id": active_email, "accounts": []}
        for a in accounts:
            em = a["email"]
            with open(os.path.join(self.tools, "accounts", f"{em}.json"), "w", encoding="utf-8") as fh:
                json.dump(a, fh)
            idx["accounts"].append({"id": em, "email": em})
        with open(os.path.join(self.tools, "accounts.json"), "w", encoding="utf-8") as fh:
            json.dump(idx, fh)
        with open(os.path.join(self.gemini, "google_accounts.json"), "w", encoding="utf-8") as fh:
            json.dump({"active": active_email}, fh)

    def test_1_four_module_split_and_facade_exports(self):
        self.assertIs(engine.probe_pool_status, quota_probe.probe_pool_status)
        self.assertIs(engine.probe_model_quota, quota_probe.probe_model_quota)
        self.assertIs(engine._quarantine_secs_from_score, cooldown_policy._quarantine_secs_from_score)
        self.assertIs(engine.evaluate_pool_once, switch_decision.evaluate_pool_once)
        self.assertIs(engine.run_watch, daemon_loop.run_watch)
        self.assertIs(engine.main, daemon_loop.main)

    def test_2_status_json_and_table_are_readonly_and_secret_free(self):
        now = time.time()
        self._seed(
            [
                _acct_payload("alpha@example.com", gemini_5h=0.65, gemini_weekly=0.80, now=now),
                _acct_payload("beta@example.com", gemini_5h=0.10, gemini_weekly=0.50, now=now),
            ],
            active_email="alpha@example.com",
        )
        state_path = os.environ["AGY_STATE_PATH"]
        self.assertFalse(os.path.exists(state_path))

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = engine.main(["status", "--json"])
        self.assertEqual(rc, 0)
        raw = buf.getvalue()
        self.assertNotIn("ya29.", raw)
        self.assertNotIn("1//", raw)
        self.assertNotIn("id_token", raw)
        data = json.loads(raw)
        self.assertEqual(data["schema_version"], "pool-status-v1")
        self.assertEqual(data["active_account"], "alpha@example.com")
        self.assertTrue(data["in_sync"])
        self.assertEqual(data["pool_summary"]["total"], 2)
        self.assertEqual(data["pool_summary"]["healthy"], 2)
        self.assertEqual(data["active_quota"]["effective_pct"], 65.0)
        # Strictly read-only: state.json must NOT be created
        self.assertFalse(os.path.exists(state_path))

        tbuf = io.StringIO()
        with contextlib.redirect_stdout(tbuf):
            rc_t = engine.main(["status", "--table"])
        self.assertEqual(rc_t, 0)
        self.assertIn("alpha@example.com", tbuf.getvalue())
        self.assertIn("ACTIVE", tbuf.getvalue())

    def test_3_quota_subcommand_model_matching_and_warning_levels(self):
        now = time.time()
        self._seed(
            [
                _acct_payload("alpha@example.com", gemini_5h=0.12, gemini_weekly=0.80, claude_5h=0.04, now=now),
                _acct_payload("beta@example.com", gemini_5h=0.85, gemini_weekly=0.90, claude_5h=0.70, now=now),
            ],
            active_email="alpha@example.com",
        )
        # Low Gemini hydrogen
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = engine.main(["quota", "--model", "gemini-4-hydrogen", "--json"])
        self.assertEqual(rc, 0)
        raw = buf.getvalue()
        self.assertNotIn("ya29.", raw)
        q = json.loads(raw)
        self.assertEqual(q["schema_version"], "pool-quota-v1")
        self.assertEqual(q["resolved_group"], "gemini")
        self.assertEqual(q["matched_model_id"], "gemini-4-hydrogen")
        self.assertEqual(q["active_remaining_pct"], 12.0)
        self.assertEqual(q["pool_max_remaining_pct"], 85.0)
        self.assertEqual(q["pool_healthy_accounts"], 2)
        self.assertEqual(q["status"], "low")
        self.assertTrue(q["warning"])

        # Critical Claude
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = engine.main(["quota", "--model", "claude-sonnet-4-5", "--json"])
        self.assertEqual(rc2, 0)
        q2 = json.loads(buf2.getvalue())
        self.assertEqual(q2["resolved_group"], "claude")
        self.assertEqual(q2["status"], "critical")
        self.assertEqual(q2["active_remaining_pct"], 4.0)

    def test_4_concurrent_lock_and_anti_chimera_boundaries(self):
        now = time.time()
        chimera = _acct_payload(
            "alpha@example.com",
            id_token_email="wrong@example.com",
            now=now,
        )
        ok, res = cooldown_policy._safe_sync_cli_only(chimera, "beta@example.com", no_reload=True)
        self.assertFalse(ok)
        self.assertIn("error", res)

        # Same-thread reentrancy covers nonblocking=True (P2-1), while another thread still observes False
        with config.acquire_lock(nonblocking=False) as first:
            self.assertTrue(first)
            with config.acquire_lock(nonblocking=True) as reentrant:
                self.assertTrue(reentrant)
            other_res = []
            def _try_other():
                with config.acquire_lock(nonblocking=True) as got:
                    other_res.append(got)
            t = threading.Thread(target=_try_other)
            t.start()
            t.join(timeout=5.0)
            self.assertEqual(other_res, [False])

    def test_5_cross_platform_log_rotation_and_alert_hook_and_templates(self):
        os.environ["AGY_FOLLOW_LOG_MAX_BYTES"] = "80"
        os.environ["AGY_FOLLOW_LOG_BACKUPS"] = "3"
        log_path = os.environ["AGY_FOLLOW_LOG_PATH"]
        for i in range(12):
            config.log(f"rotation-line-{i}-" + "x" * 60)
        self.assertTrue(os.path.exists(log_path))
        self.assertTrue(os.path.exists(log_path + ".1"))
        self.assertTrue(os.path.exists(log_path + ".2"))

        marker = os.path.join(self.tmp, "alert_marker.txt")
        os.environ["AGY_FOLLOW_ALERT_CMD"] = f'printf "%s|%s" "$AGY_ALERT_TITLE" "$AGY_ALERT_MESSAGE" > "{marker}"'
        config.emit_failure_alert("pool-err", "token=ya29.topsecret123 failed", no_notify=True)
        self.assertTrue(os.path.exists(marker))
        content = Path(marker).read_text(encoding="utf-8")
        self.assertIn("pool-err", content)
        self.assertIn("<REDACTED>", content)
        self.assertNotIn("ya29.topsecret123", content)

        # Both LaunchAgent & systemd templates must define aligned log rotation & alert placeholders
        plist_tmpl = Path(ROOT, "templates", "com.agy.account-follow.plist.tmpl").read_text(encoding="utf-8")
        svc_tmpl = Path(ROOT, "templates", "agy-account-follow.service.tmpl").read_text(encoding="utf-8")
        for key in ("AGY_FOLLOW_LOG_MAX_BYTES", "AGY_FOLLOW_LOG_BACKUPS", "{{LOG_MAX_BYTES}}", "{{LOG_BACKUPS}}"):
            self.assertIn(key, plist_tmpl)
            self.assertIn(key, svc_tmpl)
        self.assertIn("StartLimitBurst=5", svc_tmpl)
        self.assertIn("ExitTimeOut", plist_tmpl)

    def test_6_status_json_and_table_sorted_by_weekly_then_5h_reset(self):
        now = int(time.time())

        def _mk(email, g5h, gwk, h5_off_s, wk_off_s, disabled=False):
            p = _acct_payload(email, gemini_5h=g5h, gemini_weekly=gwk, now=now)
            p["disabled"] = disabled
            h5_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + h5_off_s))
            wk_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + wk_off_s))
            p["quota"]["quota_groups"][0]["buckets"] = [
                {"window": "weekly", "remaining_fraction": gwk, "reset_time": wk_iso, "observed_at": now * 1000},
                {"window": "5h", "remaining_fraction": g5h, "reset_time": h5_iso, "observed_at": now * 1000},
            ]
            for m in p["quota"]["models"]:
                if "gemini" in m["name"]:
                    m["reset_time"] = h5_iso
            return p

        self._seed(
            [
                _mk("slow_wk@example.com", 0.90, 0.90, 1800, 5 * 86400),
                _mk("same_wk_5h_slow@example.com", 0.80, 0.80, 4 * 3600, 2 * 86400),
                _mk("same_wk_5h_fast@example.com", 0.80, 0.80, 1200, 2 * 86400),
                _mk("disabled_fast@example.com", 0.95, 0.95, 600, 3600, disabled=True),
            ],
            active_email="slow_wk@example.com",
        )
        state_path = os.environ["AGY_STATE_PATH"]
        self.assertFalse(os.path.exists(state_path))

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = engine.main(["status", "--json", "--cli-only"])
        self.assertEqual(rc, 0)
        raw = buf.getvalue()
        self.assertNotIn("ya29.", raw)
        self.assertNotIn("1//", raw)
        self.assertNotIn("id_token", raw)
        data = json.loads(raw)
        self.assertFalse(os.path.exists(state_path))

        accts = data["accounts"]
        self.assertEqual(
            [a["email"] for a in accts],
            [
                "same_wk_5h_fast@example.com",
                "same_wk_5h_slow@example.com",
                "slow_wk@example.com",
                "disabled_fast@example.com",
            ],
        )
        self.assertEqual([a["switch_order"] for a in accts], [1, 2, 3, 4])
        self.assertGreater(accts[0]["weekly_reset_left_s"], 0)
        self.assertTrue(accts[0]["weekly_reset_in"])
        self.assertGreater(accts[0]["five_h_reset_left_s"], 0)
        self.assertTrue(accts[0]["five_h_reset_in"])
        self.assertLess(accts[0]["five_h_reset_left_s"], accts[1]["five_h_reset_left_s"])

        aq = data["active_quota"]
        self.assertGreater(aq["weekly_reset_left_s"], 0)
        self.assertTrue(aq["weekly_reset_in"])
        self.assertGreater(aq["five_h_reset_left_s"], 0)
        self.assertTrue(aq["five_h_reset_in"])

        tbuf = io.StringIO()
        with contextlib.redirect_stdout(tbuf):
            rc_t = engine.main(["status", "--table", "--cli-only"])
        self.assertEqual(rc_t, 0)
        tbl = tbuf.getvalue()
        self.assertIn("WK_RST", tbl)
        self.assertIn("5H_RST", tbl)
        tbl_body = tbl.split("-" * 98, 1)[1]
        self.assertLess(tbl_body.index("same_wk_5h_fast@example.com"), tbl_body.index("same_wk_5h_slow@example.com"))
        self.assertLess(tbl_body.index("same_wk_5h_slow@example.com"), tbl_body.index("slow_wk@example.com"))
        self.assertLess(tbl_body.index("slow_wk@example.com"), tbl_body.index("disabled_fast@example.com"))


if __name__ == "__main__":
    unittest.main()
