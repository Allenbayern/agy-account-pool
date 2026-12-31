# -*- coding: utf-8 -*-
"""Offline tests for scripts/pool-triage (read-only dual-pool triage helper)."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "pool-triage"

_loader = SourceFileLoader("pool_triage", str(SCRIPT))
_spec = importlib.util.spec_from_loader("pool_triage", _loader)
mod = importlib.util.module_from_spec(_spec)
_loader.exec_module(mod)


class PoolTriageTests(unittest.TestCase):
    def test_redact_hides_emails(self) -> None:
        self.assertEqual(mod.redact("acct wangshuogongguan@gmail.com ok"), "acct <email> ok")

    def test_summarize_events_window_and_denials(self) -> None:
        now = 1_700_000_000.0
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "events.jsonl"
            rows = [
                {"event": "acquire_denied", "pool": "neon", "status": "wait_timeout",
                 "waited_ms": 300000, "ts": now - 60},
                {"event": "lease_granted", "pool": "astra", "ts": now - 30},
                {"event": "acquire_denied", "pool": "astra", "status": "wait_timeout",
                 "ts": now - 7200},  # outside window
                {"event": "launcher_decision", "mode": "guarded", "ts": "2026-12-31T07:00:00Z"},
            ]
            p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            out = mod.summarize_events(p, 30.0, now=now)
            self.assertEqual(out["counts"].get("acquire_denied:neon"), 1)
            self.assertEqual(out["counts"].get("lease_granted:astra"), 1)
            self.assertNotIn("acquire_denied:astra", out["counts"])
            self.assertEqual(len(out["denials"]), 1)
            self.assertEqual(out["denials"][0]["pool"], "neon")

    def test_build_facts_and_render(self) -> None:
        now = 1_700_000_000.0
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            events = root / "events.jsonl"
            events.write_text(json.dumps(
                {"event": "acquire_denied", "pool": "astra", "status": "wait_timeout", "ts": now - 10}
            ) + "\n", encoding="utf-8")
            monitor = root / "monitor.json"
            monitor.write_text(json.dumps({
                "account_status": "ok",
                "account_short": "4a3d8bc8",
                "account_5h_remaining_pct": 86.0,
                "account_5h_snapshot_ts": now - 30,
                "account_quota_paused": False,
            }), encoding="utf-8")
            neon = root / "neon.json"
            neon.write_text(json.dumps({
                "active_acct": "acct-e3107900",
                "effective_frac": 0.5,
                "sampled_epoch": now - 5,
            }), encoding="utf-8")
            facts = mod.build_facts(
                state_dir=root / "no-state",
                event_log=events,
                monitor_state=monitor,
                neon_snapshot=neon,
                autoswitch_state=root / "no-autoswitch.json",
                minutes=30.0,
                now=now,
            )
            self.assertEqual(facts["events"]["counts"]["acquire_denied:astra"], 1)
            self.assertEqual(facts["astra_monitor"]["remaining_pct"], 86.0)
            self.assertEqual(facts["neon_snapshot"]["effective_frac"], 0.5)
            text = mod.render_facts(facts)
            self.assertIn("acquire_denied:astra", text)
            self.assertIn("astra monitor", text)

    def test_no_ai_flag_skips_dsh_ask(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rc = mod.main([
                "--state-dir", str(root / "state"),
                "--event-log", str(root / "none.jsonl"),
                "--monitor-state", str(root / "none.json"),
                "--neon-snapshot", str(root / "none-neon.json"),
                "--autoswitch-state", str(root / "none-auto.json"),
                "--no-ai",
            ])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
