#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for active-account low-quota fast refresh and 0.05,0.00 stair drain."""

import base64
import datetime as _dt
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agy_follow_lib import (  # noqa: E402
    engine,
    low_quota_refresh,
    switcher,
)


def _make_jwt(email):
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"email": email}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pld}.sig"


def _acct(aid, email, eff, wk_offset_s=3600, obs_ts=None, mod_pct=None):
    now_ts = int(obs_ts if obs_ts is not None else time.time())
    r5h = _dt.datetime.fromtimestamp(now_ts + 7200, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rwk = _dt.datetime.fromtimestamp(int(time.time()) + wk_offset_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pct = int(round(eff * 100)) if mod_pct is None else mod_pct
    return {
        "id": aid,
        "email": email,
        "disabled": False,
        "proxy_disabled": True,
        "token": {
            "access_token": "ya29.tok_" + aid,
            "refresh_token": "1//ref_" + aid,
            "id_token": _make_jwt(email),
            "expiry_timestamp": int(time.time()) + 7200,
        },
        "quota": {
            "last_updated": now_ts,
            "models": [
                {"name": "gemini-4-hydrogen", "percentage": pct, "reset_time": r5h},
                {"name": "gemini-4-neon", "percentage": pct, "reset_time": r5h},
            ],
            "quota_groups": [
                {
                    "display_name": "Gemini",
                    "remaining_fraction": eff,
                    "buckets": [
                        {"window": "weekly", "remaining_fraction": eff, "reset_time": rwk, "observed_at": now_ts * 1000},
                        {"window": "5h", "remaining_fraction": eff, "reset_time": r5h, "observed_at": now_ts * 1000},
                    ],
                },
            ],
        },
    }


class TestLowQuotaRefreshAndStair05(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="agy-lr-test-")
        self.tools = os.path.join(self.root, "tools")
        self.gemini = os.path.join(self.root, "gemini")
        os.makedirs(os.path.join(self.tools, "accounts"), exist_ok=True)
        os.makedirs(os.path.join(self.gemini, "antigravity-cli", "cache"), exist_ok=True)
        self.old_env = dict(os.environ)
        os.environ.update(
            {
                "AGY_FOLLOW_TOOLS_DIR": self.tools,
                "AGY_FOLLOW_GEMINI_DIR": self.gemini,
                "AGY_FOLLOW_CONFIG": os.path.join(self.root, "config.json"),
                "AGY_FOLLOW_LOG_PATH": os.path.join(self.root, "follow.log"),
                "AGY_STATE_PATH": os.path.join(self.root, "state.json"),
                "AGY_ACTIVE_QUOTA_SNAPSHOT_PATH": os.path.join(self.root, "active-quota-snapshot.json"),
                "AGY_LOCK_PATH": os.path.join(self.root, "follow.lock"),
                "AGY_FOLLOW_QUIET": "1",
                "AGY_NO_NOTIFY": "1",
                "AGY_NO_RELOAD_SIGNAL": "1",
                "AGY_NO_ACP_RELOAD": "1",
                "AGY_DUAL_MODEL_GATE": "0",
            }
        )

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        shutil.rmtree(self.root, ignore_errors=True)

    def _seed(self, accounts, cli_email):
        idx = {"current_account_id": accounts[0]["id"], "current_agy_account_id": accounts[0]["id"], "accounts": []}
        by_em = {}
        for a in accounts:
            with open(os.path.join(self.tools, "accounts", f"{a['id']}.json"), "w", encoding="utf-8") as fh:
                json.dump(a, fh)
            idx["accounts"].append({"id": a["id"], "email": a["email"]})
            by_em[a["email"]] = a
        with open(os.path.join(self.tools, "accounts.json"), "w", encoding="utf-8") as fh:
            json.dump(idx, fh)
        switcher.sync_cli_only(by_em[cli_email], no_reload=True, sync_cursor_flag=False, force=True)

    def _args(self, **kw):
        base = dict(
            mode="pool",
            source=None,
            group="gemini",
            threshold=0.05,
            urgent_threshold=0.05,
            stair_thresholds="0.05,0.00",
            weekly_reset_upgrade=False,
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

    def test_1_predicate_thresholds_freshness_and_throttle(self):
        now = 2_000_000_000.0
        self.assertEqual(
            low_quota_refresh.should_refresh_active_low_quota(
                {"known": True, "effective_frac": 0.26, "newest_observed_ts": now - 600},
                0.05,
                now=now,
            ),
            (False, "above_low_threshold"),
        )
        self.assertEqual(
            low_quota_refresh.should_refresh_active_low_quota(
                {"known": True, "effective_frac": 0.05, "newest_observed_ts": now - 600},
                0.05,
                now=now,
            ),
            (False, "at_or_below_floor"),
        )
        self.assertEqual(
            low_quota_refresh.should_refresh_active_low_quota(
                {"known": True, "effective_frac": 0.20, "newest_observed_ts": now - 100},
                0.05,
                now=now,
            ),
            (False, "snapshot_fresh"),
        )
        self.assertEqual(
            low_quota_refresh.should_refresh_active_low_quota(
                {"known": True, "effective_frac": 0.20, "newest_observed_ts": now - 600},
                0.05,
                last_attempt_ts=now - 60,
                now=now,
            ),
            (False, "throttled"),
        )
        self.assertEqual(
            low_quota_refresh.should_refresh_active_low_quota(
                {"known": True, "effective_frac": 0.25, "newest_observed_ts": now - 150},
                0.05,
                last_attempt_ts=now - 150,
                now=now,
            ),
            (True, "due"),
        )

    def test_2_refresher_targets_active_only_throttles_and_backs_off(self):
        now = int(time.time())
        a1 = _acct("11111111-1111-1111-1111-111111111111", "act@example.com", 0.20, obs_ts=now - 600)
        a2 = _acct("22222222-2222-2222-2222-222222222222", "other@example.com", 0.15, obs_ts=now - 600)
        self._seed([a1, a2], cli_email="act@example.com")

        calls = []
        mode = {"ok": True, "info": "http_200"}

        def fake_refresh(aid, api_base=None, timeout_seconds=20.0):
            calls.append((aid, timeout_seconds))
            return mode["ok"], mode["info"]

        ref = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "threshold": 0.25, "interval_seconds": 150, "backoff_max_seconds": 600, "timeout_seconds": 12.0},
            refresh_fn=fake_refresh,
        )
        args = self._args()
        self.assertTrue(ref.maybe_trigger_for_active(args, now=now, async_run=False))
        self.assertEqual(calls, [("11111111-1111-1111-1111-111111111111", 12.0)])
        self.assertFalse(ref.maybe_trigger_for_active(args, now=now + 100, async_run=False))
        self.assertEqual(len(calls), 1)
        mode["ok"], mode["info"] = False, "timeout"
        self.assertTrue(ref.maybe_trigger_for_active(args, now=now + 150, async_run=False))
        self.assertEqual(len(calls), 2)
        self.assertFalse(ref.maybe_trigger_for_active(args, now=now + 350, async_run=False))
        self.assertEqual(len(calls), 2)
        mode["ok"], mode["info"] = True, "http_200"
        self.assertTrue(ref.maybe_trigger_for_active(args, now=now + 450, async_run=False))
        self.assertEqual(len(calls), 3)

    def test_3_http_client_validates_id_and_redacts_auth(self):
        cfg_path = os.path.join(self.tools, "gui_config.json")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump({"proxy": {"api_" + "key": "dummy-local-val-123"}}, fh)

        seen = {}

        class _FakeResp:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, _n=-1):
                return b"{}"

        def fake_open(req, timeout=None):
            seen["url"] = req.full_url
            seen["auth"] = req.get_header("Authorization")
            seen["timeout"] = timeout
            return _FakeResp()

        ok, info = low_quota_refresh.refresh_single_account_quota(
            "abc-123",
            api_base="http://127.0.0.1:8045",
            timeout_seconds=15.0,
            gui_config_path=cfg_path,
            urlopen_fn=fake_open,
        )
        self.assertTrue(ok)
        self.assertEqual(info, "http_200")
        self.assertEqual(seen["url"], "http://127.0.0.1:8045/api/accounts/abc-123/quota")
        self.assertEqual(seen["auth"], "Bearer dummy-local-val-123")
        self.assertEqual(seen["timeout"], 15.0)
        bad_ok, bad_info = low_quota_refresh.refresh_single_account_quota("../bad", gui_config_path=cfg_path, urlopen_fn=fake_open)
        self.assertFalse(bad_ok)
        self.assertEqual(bad_info, "invalid_account_id")

    def test_4_inflight_guard_blocks_concurrent_refresh(self):
        now = int(time.time())
        a1 = _acct("11111111-1111-1111-1111-111111111111", "act@example.com", 0.18, obs_ts=now - 600)
        self._seed([a1], cli_email="act@example.com")
        entered = threading.Event()
        release = threading.Event()
        calls = []

        def slow_refresh(aid, **_kw):
            calls.append(aid)
            entered.set()
            release.wait(timeout=2.0)
            return True, "http_200"

        ref = low_quota_refresh.ActiveLowQuotaRefresher({"enabled": True}, refresh_fn=slow_refresh)
        args = self._args()
        self.assertTrue(ref.maybe_trigger_for_active(args, now=now, async_run=True))
        self.assertTrue(entered.wait(timeout=2.0))
        self.assertFalse(ref.maybe_trigger_for_active(args, now=now + 300, async_run=True))
        release.set()
        ref._last_thread.join(timeout=2.0)
        self.assertEqual(len(calls), 1)

    def test_5_stair_05_00_drains_to_5_pct_soonest_weekly_then_drains_last_5(self):
        now = int(time.time())
        args = self._args()
        state = {}

        a_act = _acct("id-a", "a@example.com", 0.06, wk_offset_s=5 * 86400, obs_ts=now)
        a_soon = _acct("id-b", "soon@example.com", 0.60, wk_offset_s=1 * 86400, obs_ts=now)
        a_later = _acct("id-c", "later@example.com", 0.90, wk_offset_s=4 * 86400, obs_ts=now)
        self._seed([a_act, a_soon, a_later], cli_email="a@example.com")
        r_keep = engine.evaluate_pool_once(args, state, now=now, dry_run=False)
        self.assertEqual(r_keep["decision"], "pool_keep")
        self.assertEqual(switcher.cli_identity()[0], "a@example.com")

        a_act_5 = _acct("id-a", "a@example.com", 0.05, wk_offset_s=5 * 86400, obs_ts=now + 100)
        self._seed([a_act_5, a_soon, a_later], cli_email="a@example.com")
        r_sw = engine.evaluate_pool_once(args, state, now=now + 100, dry_run=False)
        self.assertEqual(r_sw["action"], "switched")
        self.assertEqual(r_sw["target_account"], "soon@example.com")

        a_d0 = _acct("id-a", "a@example.com", 0.05, wk_offset_s=6 * 86400, obs_ts=now + 200)
        a_d1 = _acct("id-b", "d1@example.com", 0.04, wk_offset_s=1 * 86400, obs_ts=now + 200, mod_pct=4)
        a_d2 = _acct("id-c", "d2@example.com", 0.03, wk_offset_s=3 * 86400, obs_ts=now + 200, mod_pct=3)
        self._seed([a_d0, a_d1, a_d2], cli_email="a@example.com")
        state2 = {}
        r_hold = engine.evaluate_pool_once(args, state2, now=now + 200, dry_run=False)
        self.assertEqual(r_hold["decision"], "pool_exhausted")
        self.assertEqual(switcher.cli_identity()[0], "a@example.com")

        a_d0_zero = _acct("id-a", "a@example.com", 0.00, wk_offset_s=6 * 86400, obs_ts=now + 300, mod_pct=0)
        self._seed([a_d0_zero, a_d1, a_d2], cli_email="a@example.com")
        r_drain1 = engine.evaluate_pool_once(args, state2, now=now + 300, dry_run=False)
        self.assertEqual(r_drain1["action"], "switched")
        self.assertEqual(r_drain1["target_account"], "d1@example.com")

        a_d1_zero = _acct("id-b", "d1@example.com", 0.00, wk_offset_s=1 * 86400, obs_ts=now + 400, mod_pct=0)
        self._seed([a_d0_zero, a_d1_zero, a_d2], cli_email="d1@example.com")
        r_drain2 = engine.evaluate_pool_once(args, state2, now=now + 400, dry_run=False)
        self.assertEqual(r_drain2["action"], "switched")
        self.assertEqual(r_drain2["target_account"], "d2@example.com")

        a_d2_zero = _acct("id-c", "d2@example.com", 0.00, wk_offset_s=3 * 86400, obs_ts=now + 500, mod_pct=0)
        self._seed([a_d0_zero, a_d1_zero, a_d2_zero], cli_email="d2@example.com")
        r_done = engine.evaluate_pool_once(args, state2, now=now + 500, dry_run=False)
        self.assertEqual(r_done["decision"], "pool_exhausted")


if __name__ == "__main__":
    unittest.main()
