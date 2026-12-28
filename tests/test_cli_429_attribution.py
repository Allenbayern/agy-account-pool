#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for cli-*.log 429 account attribution and stale-account isolation."""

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


REAL_429_LINE = (
    "E1228 09:50:10.000 1 errorreport.go:282] agent executor error: transport error "
    "(ResourceExhausted, HTTP 429): Individual quota reached. Resets in 2h30m"
)


class TestCli429Attribution(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="agy-cli429-test-")
        self.tools = os.path.join(self.root, "tools")
        self.gemini = os.path.join(self.root, "gemini")
        self.cli_logs = os.path.join(self.gemini, "antigravity-cli", "log")
        os.makedirs(os.path.join(self.tools, "accounts"), exist_ok=True)
        os.makedirs(os.path.join(self.gemini, "antigravity-cli", "cache"), exist_ok=True)
        os.makedirs(self.cli_logs, exist_ok=True)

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
            threshold=0.05,
            urgent_threshold=0.05,
            stair_thresholds="off",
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

    def test_1_monitor_cli_429_attaches_log_email_and_alias(self):
        now = int(time.time())
        cli_glob = os.path.join(self.cli_logs, "cli-*.log")
        self._mk_cli_log(
            "cli-20261228_095000.log",
            (
                "I1228 09:50:00.000 1 server_oauth.go:390] applyAuthResult: email=old@example.com, authMethod=consumer\n"
                + REAL_429_LINE
                + "\n"
            ),
            mtime=now,
        )
        state = {"daemon_start_ts": now - 10}
        hits, _ = monitor.scan_logs_for_events(
            state, now=now + 1, init_to_eof=True, cli_only=True, extra_logs=[cli_glob], daemon_start_ts=now - 10
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["source"], "cli")
        self.assertEqual(hits[0]["log_email"], "old@example.com")
        self.assertEqual(hits[0]["log_acct"], config.account_alias("old@example.com"))
        self.assertNotIn("acp_pid", hits[0])

    def test_2_stale_cli_429_isolated_without_switching_active_account(self):
        now = int(time.time())
        a1 = _acct("id-1", "old@example.com", w5h=0.5, gem_pct=50, now=now)
        a2 = _acct("id-2", "active@example.com", w5h=1.0, gem_pct=100, now=now)
        a3 = _acct("id-3", "other@example.com", w5h=0.9, gem_pct=90, now=now)
        self._seed([a1, a2, a3], cli_email="active@example.com")

        cli_glob = os.path.join(self.cli_logs, "cli-*.log")
        self._mk_cli_log(
            "cli-20261228_095100.log",
            (
                "I1228 09:51:00.000 1 server_oauth.go:390] applyAuthResult: email=old@example.com, authMethod=consumer\n"
                + REAL_429_LINE
                + "\n"
            ),
            mtime=now,
        )
        state = {"daemon_start_ts": now - 10}
        hits, _ = monitor.scan_logs_for_events(
            state, now=now + 1, init_to_eof=True, cli_only=True, extra_logs=[cli_glob], daemon_start_ts=now - 10
        )
        res = engine.evaluate_pool_once(self._args(extra_log=[cli_glob]), state, now=now + 1, dry_run=False, pre_hits=hits)
        self.assertEqual(res["decision"], "stale_acp_429_isolated")
        self.assertEqual(res["action"], "none")
        self.assertFalse(res.get("acp_reload_requested"))
        self.assertEqual(switcher.cli_identity()[0], "active@example.com")
        self.assertEqual(quota.quarantine_left(state, "active@example.com", now=now + 1, group="gemini"), 0)
        self.assertGreater(quota.quarantine_left(state, "old@example.com", now=now + 1, group="gemini"), 7000)
        self.assertEqual(
            state["account_cooldowns"]["old@example.com"]["groups"]["gemini"]["reason"],
            "quota_error_429_stale_cli",
        )
        self.assertEqual(state.get("acp_immediate_pids", {}), {})

    def test_3_active_cli_429_and_unattributed_cli_429_still_switch(self):
        now = int(time.time())
        a1 = _acct("id-1", "active@example.com", w5h=1.0, gem_pct=100, now=now)
        a2 = _acct("id-2", "backup@example.com", w5h=0.95, gem_pct=95, now=now)
        self._seed([a1, a2], cli_email="active@example.com")

        # Case A: cli log attributed to active account -> switches
        state_a = {}
        active_hit = {
            "source": "cli",
            "path": "/x/cli-active.log",
            "log_email": "active@example.com",
            "log_acct": config.account_alias("active@example.com"),
            "line_summary": REAL_429_LINE,
            "reset_secs": 9000,
            "detected_at": now,
        }
        res_a = engine.evaluate_pool_once(self._args(), state_a, now=now, dry_run=False, pre_hits=[active_hit])
        self.assertEqual(res_a["decision"], "quota_error_429_switch")
        self.assertEqual(res_a["action"], "switched")
        self.assertEqual(switcher.cli_identity()[0], "backup@example.com")
        self.assertGreater(quota.quarantine_left(state_a, "active@example.com", now=now, group="gemini"), 7000)

        # Case B: cli log without log_email -> falls back to active and switches
        self._seed([a1, a2], cli_email="active@example.com")
        state_b = {}
        unattr_hit = {
            "source": "cli",
            "path": "/x/cli-no-email.log",
            "line_summary": REAL_429_LINE,
            "reset_secs": 9000,
            "detected_at": now,
        }
        res_b = engine.evaluate_pool_once(self._args(), state_b, now=now, dry_run=False, pre_hits=[unattr_hit])
        self.assertEqual(res_b["decision"], "quota_error_429_switch")
        self.assertEqual(res_b["action"], "switched")
        self.assertEqual(switcher.cli_identity()[0], "backup@example.com")
        self.assertGreater(quota.quarantine_left(state_b, "active@example.com", now=now, group="gemini"), 7000)


if __name__ == "__main__":
    unittest.main()
