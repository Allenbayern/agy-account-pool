import builtins
import contextlib
import io
import unittest
from unittest.mock import patch

from agy_follow_lib import switcher


class TestDualSyncPpidLog(unittest.TestCase):
    def _run_switch(self, cli_only, ppid=4321, comm_content="bash\n", open_exc=None):
        acct = {"email": "to@example.com"}
        state = {}
        logs = []
        orig_open = builtins.open

        def _fake_open(path, *args, **kwargs):
            if path == f"/proc/{ppid}/comm":
                if open_exc is not None:
                    raise open_exc
                return io.StringIO(comm_content)
            return orig_open(path, *args, **kwargs)

        with patch.object(switcher, "acquire_lock", return_value=contextlib.nullcontext()), \
             patch.object(switcher, "gate_switch_locked", return_value={"allowed": True}), \
             patch.object(switcher, "desired_payloads", return_value={}), \
             patch.object(switcher, "switch_classic_via_tools", return_value=(True, None)), \
             patch.object(
                 switcher,
                 "sync_cli_only",
                 return_value={"verified": True, "backups": 2, "hub_reload": True},
             ), \
             patch.object(switcher, "reap_orphan_sidecars"), \
             patch.object(switcher, "advance_log_cursors_to_eof"), \
             patch.object(switcher, "save_state"), \
             patch.object(switcher, "log", side_effect=logs.append), \
             patch.object(switcher.os, "getppid", return_value=ppid), \
             patch.object(builtins, "open", side_effect=_fake_open):
            ok, res = switcher.switch_desktop_and_cli(
                acct,
                state,
                trigger="quota_low",
                from_email="from@example.com",
                now=1800000000,
                cli_only=cli_only,
                no_reload=True,
                notify=False,
            )
        self.assertTrue(ok)
        self.assertEqual(res.get("backups"), 2)
        return logs

    def test_dual_sync_log_contains_ppid_and_parent(self):
        logs = self._run_switch(cli_only=False, ppid=2468, comm_content="python3.14\n")
        self.assertEqual(len(logs), 1)
        line = logs[0]
        self.assertTrue(line.startswith("DUAL_SYNC from@example.com -> to@example.com "))
        self.assertIn("trigger=quota_low", line)
        self.assertIn("cli_only=False", line)
        self.assertIn("backups=2", line)
        self.assertIn("hub_reload=yes", line)
        self.assertIn("ppid=2468", line)
        self.assertIn("parent=python3.14", line)

    def test_cli_sync_log_contains_ppid_and_parent(self):
        logs = self._run_switch(cli_only=True, ppid=9753, comm_content="agy-account-fol\n")
        self.assertEqual(len(logs), 1)
        line = logs[0]
        self.assertTrue(line.startswith("CLI_SYNC from@example.com -> to@example.com "))
        self.assertIn("trigger=quota_low", line)
        self.assertIn("cli_only=True", line)
        self.assertIn("backups=2", line)
        self.assertIn("hub_reload=yes", line)
        self.assertIn("ppid=9753", line)
        self.assertIn("parent=agy-account-fol", line)

    def test_proc_read_failure_falls_back_to_unknown(self):
        logs = self._run_switch(
            cli_only=False,
            ppid=5555,
            open_exc=FileNotFoundError("no proc"),
        )
        self.assertEqual(len(logs), 1)
        line = logs[0]
        self.assertIn("ppid=5555", line)
        self.assertIn("parent=unknown", line)

    def test_parent_comm_sanitized_and_truncated(self):
        raw = "bad name/with (chars) & 中文 " + ("x" * 80) + "\n"
        logs = self._run_switch(cli_only=True, ppid=7777, comm_content=raw)
        self.assertEqual(len(logs), 1)
        line = logs[0]
        self.assertIn("ppid=7777", line)
        ppid, parent = (7777, line.split("parent=", 1)[1].rstrip(")"))
        self.assertEqual(len(parent), 48)
        self.assertTrue(all(ch.isascii() and (ch.isalnum() or ch in "._-") for ch in parent))


if __name__ == "__main__":
    unittest.main()
