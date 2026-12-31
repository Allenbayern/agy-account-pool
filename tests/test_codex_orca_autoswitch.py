# -*- coding: utf-8 -*-
"""Offline tests for Orca codex account auto-switch (scripts/codex-orca-autoswitch)."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "codex-orca-autoswitch"

_loader = SourceFileLoader("codex_orca_autoswitch", str(SCRIPT))
_spec = importlib.util.spec_from_loader("codex_orca_autoswitch", _loader)
mod = importlib.util.module_from_spec(_spec)
_loader.exec_module(mod)


class _FakeProc:
    def __init__(self, rc: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr


def _rows(active_score: float, other_score: float = 80.0):
    return [
        {"id": "id-active", "email": "active@x", "short": "aaaa1111", "active": True, "score": active_score},
        {"id": "id-other", "email": "other@x", "short": "bbbb2222", "active": False, "score": other_score},
    ]


class CodexOrcaAutoswitchTests(unittest.TestCase):
    def test_healthy_active_is_noop(self) -> None:
        d = mod.decide(_rows(60.0), now=1_700_000_000.0)
        self.assertEqual(d["action"], "none")
        self.assertEqual(d["reason"], "active_healthy")

    def test_low_active_switches_to_healthiest_candidate(self) -> None:
        rows = [
            {"id": "a", "email": "a@x", "active": True, "score": 3.0},
            {"id": "b", "email": "b@x", "active": False, "score": 40.0},
            {"id": "c", "email": "c@x", "active": False, "score": 82.0},
            {"id": "d", "email": "d@x", "active": False, "score": 15.0},  # below in_pct
        ]
        d = mod.decide(rows, now=1_700_000_000.0)
        self.assertEqual(d["action"], "switch")
        self.assertEqual(d["to"]["id"], "c")

    def test_no_candidate_above_in_threshold_is_noop(self) -> None:
        d = mod.decide(_rows(3.0, other_score=20.0), now=1_700_000_000.0)
        self.assertEqual(d["action"], "none")
        self.assertEqual(d["reason"], "no_healthy_candidate")

    def test_cooldown_and_daily_cap_block(self) -> None:
        now = 1_700_000_000.0
        state = {"last_switch_ts": now - 60.0}
        d = mod.decide(_rows(3.0), now=now, cooldown_sec=1200.0, state=state)
        self.assertEqual(d["reason"], "cooldown")
        day = "2023-11-14"
        state2 = {"switch_day": day, "switch_count_today": 6}
        d2 = mod.decide(_rows(3.0), now=now, state=state2, max_per_day=6)
        self.assertEqual(d2["reason"], "max_per_day_reached")

    def test_window_reset_counts_as_full(self) -> None:
        now = 1_700_000_000.0
        w = {"used_percent": 97.0, "resets_at": int(now - 10)}
        self.assertEqual(mod.window_remaining_pct(w, now), 100.0)
        w2 = {"used_percent": 97.0, "resets_at": int(now + 600)}
        self.assertAlmostEqual(mod.window_remaining_pct(w2, now), 3.0)
        self.assertIsNone(mod.window_remaining_pct(None, now))

    def test_scan_rollouts_picks_latest_snapshot_per_account(self) -> None:
        now = 1_700_000_000.0
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f1 = root / "2026" / "12" / "31" / "rollout-a.jsonl"
            f1.parent.mkdir(parents=True)
            lines = [
                {"timestamp": "2026-12-31T01:00:00Z", "type": "session_meta",
                 "payload": {"id": "s1", "creator_account_id": "4a3d8bc8-1111-2222-3333-444455556666"}},
                {"timestamp": "2026-12-31T01:00:01Z", "type": "event_msg",
                 "payload": {"type": "token_count", "rate_limits": {
                     "limit_id": "codex",
                     "primary": {"used_percent": 50.0, "window_minutes": 300, "resets_at": int(now + 3600)},
                     "secondary": {"used_percent": 20.0, "window_minutes": 10080, "resets_at": int(now + 86400)}}}},
                {"timestamp": "2026-12-31T02:00:00Z", "type": "event_msg",
                 "payload": {"type": "token_count", "rate_limits": {
                     "limit_id": "codex",
                     "primary": {"used_percent": 97.0, "window_minutes": 300, "resets_at": int(now + 3600)},
                     "secondary": {"used_percent": 45.0, "window_minutes": 10080, "resets_at": int(now + 86400)}}}},
            ]
            f1.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
            snaps = mod.scan_rollout_rate_limits(root, now)
            self.assertIn("4a3d8bc8", snaps)
            self.assertEqual(snaps["4a3d8bc8"]["primary"]["used_percent"], 97.0)
            self.assertAlmostEqual(mod.account_score(snaps["4a3d8bc8"], now), 3.0)

    def test_run_once_switches_and_persists_state(self) -> None:
        now = 1_700_000_000.0
        calls = []

        def runner(cmd, **kwargs):
            calls.append(cmd)
            if "list" in cmd:
                return _FakeProc(0, json.dumps({"ok": True, "result": {
                    "accounts": [
                        {"id": "id-active", "email": "active@x", "providerAccountId": "aaaa1111-0000"},
                        {"id": "id-other", "email": "other@x", "providerAccountId": "bbbb2222-0000"},
                    ],
                    "activeAccountId": "id-active",
                }}))
            return _FakeProc(0, json.dumps({"ok": True}))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sess = root / "sessions"
            sess.mkdir()
            f = sess / "rollout-1.jsonl"
            f.write_text("\n".join(json.dumps(x) for x in [
                {"timestamp": "2026-12-31T01:00:00Z", "type": "session_meta",
                 "payload": {"id": "s1", "creator_account_id": "aaaa1111-0000-0000-0000-000000000000"}},
                {"timestamp": "2026-12-31T01:00:01Z", "type": "event_msg",
                 "payload": {"type": "token_count", "rate_limits": {
                     "limit_id": "codex",
                     "primary": {"used_percent": 97.0, "resets_at": int(now + 3600)},
                     "secondary": {"used_percent": 45.0, "resets_at": int(now + 86400)}}}},
                {"timestamp": "2026-12-31T01:00:00Z", "type": "session_meta",
                 "payload": {"id": "s2", "creator_account_id": "bbbb2222-0000-0000-0000-000000000000"}},
                {"timestamp": "2026-12-31T01:00:01Z", "type": "event_msg",
                 "payload": {"type": "token_count", "rate_limits": {
                     "limit_id": "codex",
                     "primary": {"used_percent": 10.0, "resets_at": int(now + 3600)},
                     "secondary": {"used_percent": 20.0, "resets_at": int(now + 86400)}}}},
            ]) + "\n", encoding="utf-8")

            args = mod.build_parser().parse_args([
                "--orca-cli", "/bin/true", "--sessions-dir", str(sess), "--state-dir", str(root / "state"),
            ])
            res = mod.run_once(args, runner=runner, now=now)
            self.assertTrue(res["switched"])
            self.assertEqual(res["decision"]["to"]["id"], "id-other")
            self.assertTrue(any("select" in " ".join(c) for c in calls))
            state = json.loads((root / "state" / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["last_switch_to"]["id"], "id-other")
            self.assertEqual(state["switch_count_today"], 1)

    def test_adopt_post_switch_snapshot_picks_freshest_donor(self) -> None:
        now = 1_700_000_000.0
        snaps = {
            "aaaa1111": {"ts": "2023-11-14T20:00:00Z", "primary": {"used_percent": 10.0}},
            "bbbb2222": {"ts": "2023-11-14T22:00:00Z", "primary": {"used_percent": 97.0}},
            "cccc3333": {"ts": "2023-11-14T21:30:00Z", "primary": {"used_percent": 40.0}},
        }
        switch_ts = now - 3600.0
        self.assertEqual(
            mod.adopt_post_switch_snapshot(snaps, "aaaa1111", switch_ts, now=now), "bbbb2222"
        )
        # Active account already has its own post-switch snapshot -> no adoption.
        snaps["aaaa1111"]["ts"] = "2023-11-14T21:59:00Z"
        self.assertIsNone(
            mod.adopt_post_switch_snapshot(snaps, "aaaa1111", switch_ts, now=now)
        )
        # Donor older than max_age_sec is ignored.
        snaps["aaaa1111"]["ts"] = "2023-11-14T20:00:00Z"
        self.assertIsNone(
            mod.adopt_post_switch_snapshot(snaps, "aaaa1111", switch_ts, now=now, max_age_sec=60.0)
        )

    def test_run_once_uses_post_switch_snapshot_instead_of_stale_active_score(self) -> None:
        now = 1_700_000_000.0
        calls = []

        def runner(cmd, **kwargs):
            calls.append(cmd)
            if "list" in cmd:
                return _FakeProc(0, json.dumps({"ok": True, "result": {
                    "accounts": [
                        {"id": "id-active", "email": "active@x", "providerAccountId": "aaaa1111-0000"},
                        {"id": "id-old", "email": "old@x", "providerAccountId": "bbbb2222-0000"},
                        {"id": "id-healthy", "email": "healthy@x", "providerAccountId": "cccc3333-0000"},
                    ],
                    "activeAccountId": "id-active",
                }}))
            return _FakeProc(0, json.dumps({"ok": True}))

        def snap_line(creator: str, ts: str, used: float) -> list:
            return [
                {"timestamp": ts, "type": "session_meta",
                 "payload": {"id": "s", "creator_account_id": creator}},
                {"timestamp": ts, "type": "event_msg",
                 "payload": {"type": "token_count", "rate_limits": {
                     "limit_id": "codex",
                     "primary": {"used_percent": used, "resets_at": int(now + 3600)},
                     "secondary": {"used_percent": used, "resets_at": int(now + 86400)}}}},
            ]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sess = root / "sessions"
            sess.mkdir()
            # Active account's own snapshot predates the switch (stale 82% score).
            (sess / "rollout-active.jsonl").write_text("\n".join(json.dumps(x) for x in
                snap_line("aaaa1111-0000-0000-0000-000000000000", "2023-11-14T20:00:00Z", 18.0)
            ) + "\n", encoding="utf-8")
            # Resumed session created under the old account keeps emitting post-switch.
            (sess / "rollout-old.jsonl").write_text("\n".join(json.dumps(x) for x in
                snap_line("bbbb2222-0000-0000-0000-000000000000", "2023-11-14T22:10:00Z", 97.0)
            ) + "\n", encoding="utf-8")
            # Healthy candidate.
            (sess / "rollout-healthy.jsonl").write_text("\n".join(json.dumps(x) for x in
                snap_line("cccc3333-0000-0000-0000-000000000000", "2023-11-14T22:05:00Z", 10.0)
            ) + "\n", encoding="utf-8")
            state_dir = root / "state"
            state_dir.mkdir()
            (state_dir / "state.json").write_text(json.dumps({
                "last_active_id": "id-active",
                "last_switch_ts": now - 1800.0,
                "last_switch_from": {"id": "id-old", "short": "bbbb2222"},
                "last_switch_to": {"id": "id-active", "short": "aaaa1111"},
            }), encoding="utf-8")

            args = mod.build_parser().parse_args([
                "--orca-cli", "/bin/true", "--sessions-dir", str(sess), "--state-dir", str(state_dir),
            ])
            res = mod.run_once(args, runner=runner, now=now)
            self.assertEqual(res.get("reattributed_snapshot_from"), "bbbb2222")
            self.assertEqual(res["decision"]["action"], "switch")
            self.assertEqual(res["decision"]["to"]["id"], "id-healthy")


    def test_run_once_switch_updates_last_active_id_and_emits_valid_hint(self) -> None:
        """B1: after a successful auto-switch the state must agree with itself
        (last_active_id == last_switch_to.id) so the guard hint stays valid."""
        now = 1_700_000_000.0

        def runner(cmd, **kwargs):
            if "list" in cmd:
                return _FakeProc(0, json.dumps({"ok": True, "result": {
                    "accounts": [
                        {"id": "id-active", "email": "active@x", "providerAccountId": "aaaa1111-0000"},
                        {"id": "id-other", "email": "other@x", "providerAccountId": "bbbb2222-0000"},
                    ],
                    "activeAccountId": "id-active",
                }}))
            return _FakeProc(0, json.dumps({"ok": True}))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sess = root / "sessions"
            sess.mkdir()
            (sess / "rollout-1.jsonl").write_text("\n".join(json.dumps(x) for x in [
                {"timestamp": "2026-12-31T01:00:00Z", "type": "session_meta",
                 "payload": {"id": "s1", "creator_account_id": "aaaa1111-0000-0000-0000-000000000000"}},
                {"timestamp": "2026-12-31T01:00:01Z", "type": "event_msg",
                 "payload": {"type": "token_count", "rate_limits": {
                     "limit_id": "codex",
                     "primary": {"used_percent": 97.0, "resets_at": int(now + 3600)},
                     "secondary": {"used_percent": 45.0, "resets_at": int(now + 86400)}}}},
                {"timestamp": "2026-12-31T01:00:00Z", "type": "session_meta",
                 "payload": {"id": "s2", "creator_account_id": "bbbb2222-0000-0000-0000-000000000000"}},
                {"timestamp": "2026-12-31T01:00:01Z", "type": "event_msg",
                 "payload": {"type": "token_count", "rate_limits": {
                     "limit_id": "codex",
                     "primary": {"used_percent": 10.0, "resets_at": int(now + 3600)},
                     "secondary": {"used_percent": 20.0, "resets_at": int(now + 86400)}}}},
            ]) + "\n", encoding="utf-8")
            state_dir = root / "state"
            args = mod.build_parser().parse_args([
                "--orca-cli", "/bin/true", "--sessions-dir", str(sess), "--state-dir", str(state_dir),
            ])
            res = mod.run_once(args, runner=runner, now=now)
            self.assertTrue(res["switched"])
            state = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["last_active_id"], "id-other")
            self.assertEqual(state["last_switch_to"]["id"], "id-other")
            # Hint consumer (guard) must accept it: last_active_id == last_switch_to.id.
            self.assertEqual(state["last_active_id"], state["last_switch_to"]["id"])

    def test_adopt_donor_restricted_to_previous_account(self) -> None:
        """B5: only the account we switched away from may donate its snapshot."""
        now = 1_700_000_000.0
        snaps = {
            "aaaa1111": {"ts": "2023-11-14T20:00:00Z"},
            "bbbb2222": {"ts": "2023-11-14T22:00:00Z"},
            "cccc3333": {"ts": "2023-11-14T22:10:00Z"},
        }
        switch_ts = now - 3600.0
        # Unrestricted: freshest donor wins (cccc3333).
        self.assertEqual(
            mod.adopt_post_switch_snapshot(snaps, "aaaa1111", switch_ts, now=now), "cccc3333"
        )
        # Restricted to the previous account: only bbbb2222 qualifies.
        self.assertEqual(
            mod.adopt_post_switch_snapshot(
                snaps, "aaaa1111", switch_ts, now=now, allowed_donors={"bbbb2222"}
            ),
            "bbbb2222",
        )


if __name__ == "__main__":
    unittest.main()
