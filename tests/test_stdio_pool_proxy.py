#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline tests for the optional dual-pool stdio JSON-RPC proxy."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agy_follow_lib.dual_pool_guard import (  # noqa: E402
    DualPoolGuard,
    read_live_astra_quota,
    read_live_neon_quota,
)
from agy_follow_lib.stdio_pool_proxy import (  # noqa: E402
    classify_model_pool,
    extract_model_from_mapping,
)

PROXY_CLI = REPO_ROOT / "scripts" / "pool-stdio-proxy"

FAKE_BACKEND_SCRIPT = r"""
import json
import os
import sys
import threading
import time

PROTOCOL = sys.argv[1]
FRAMING = sys.argv[2] if len(sys.argv) > 2 else "ndjson"
WRITE_LOCK = threading.Lock()
TURN_SEQ = 0
SEQ_LOCK = threading.Lock()
CANCELLED_SESSIONS = set()
CANCEL_LOCK = threading.Lock()
CRASH_FLAG = threading.Event()


def next_turn_id():
    global TURN_SEQ
    with SEQ_LOCK:
        TURN_SEQ += 1
        return f"t-{TURN_SEQ}"


def read_msg():
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            return None
        s = line.strip()
        if not s:
            continue
        if FRAMING == "lsp" or s.lower().startswith(b"content-length:"):
            headers = {}
            cur = line
            while cur and cur.strip():
                if b":" in cur:
                    k, v = cur.split(b":", 1)
                    headers[k.decode("ascii", "ignore").strip().lower()] = v.decode("ascii", "ignore").strip()
                cur = sys.stdin.buffer.readline()
            length = int(headers.get("content-length", "0"))
            body = sys.stdin.buffer.read(length)
            if len(body) < length:
                return None
            return json.loads(body.decode("utf-8"))
        return json.loads(line.decode("utf-8"))


def write_msg(obj):
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with WRITE_LOCK:
        if FRAMING == "lsp":
            hdr = f"Content-Length: {len(data)}\r\n\r\n".encode("ascii")
            sys.stdout.buffer.write(hdr + data)
        else:
            sys.stdout.buffer.write(data + b"\n")
        sys.stdout.buffer.flush()


def handle_codex_turn(msg):
    mid = msg["id"]
    params = msg.get("params") or {}
    delay = float(params.get("delaySec", 0.05))
    tid = next_turn_id()

    if params.get("forceError"):
        write_msg({"jsonrpc": "2.0", "id": mid, "error": {"code": -32010, "message": "boom"}})
        return

    if params.get("crashMidTurn"):
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"turn": {"id": tid}}})
        time.sleep(0.1)
        os._exit(42)

    if params.get("earlyComplete"):
        # Emit turn/completed BEFORE turn/start response to exercise race handling.
        write_msg({"jsonrpc": "2.0", "method": "turn/completed", "params": {"turn": {"id": tid}, "status": "completed"}})
        time.sleep(0.05)
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"turn": {"id": tid}}})
        return

    write_msg({"jsonrpc": "2.0", "id": mid, "result": {"turn": {"id": tid}}})
    time.sleep(delay)
    write_msg({
        "jsonrpc": "2.0",
        "method": "turn/completed",
        "params": {
            "turn": {"id": tid},
            "status": "completed",
            "note": params.get("secretPrompt", "ok"),
        },
    })


def handle_acp_prompt(msg):
    mid = msg["id"]
    params = msg.get("params") or {}
    sid = params.get("sessionId", "")
    delay = float(params.get("delaySec", 0.05))

    if params.get("forceError"):
        write_msg({"jsonrpc": "2.0", "id": mid, "error": {"code": -32011, "message": "acp_err"}})
        return

    if params.get("crashMidTurn"):
        time.sleep(0.1)
        os._exit(43)

    deadline = time.monotonic() + delay
    while time.monotonic() < deadline:
        with CANCEL_LOCK:
            if sid in CANCELLED_SESSIONS:
                CANCELLED_SESSIONS.discard(sid)
                write_msg({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "cancelled"}})
                return
        time.sleep(0.01)

    write_msg({
        "jsonrpc": "2.0",
        "id": mid,
        "result": {"stopReason": "end_turn", "echo": params.get("secretPrompt", "ok")},
    })


def main():
    workers = []
    while True:
        msg = read_msg()
        if msg is None:
            break
        method = msg.get("method")
        mid = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            res = {"protocolVersion": "1.0"}
            if "initModel" in params:
                res["model"] = params["initModel"]
            write_msg({"jsonrpc": "2.0", "id": mid, "result": res})
        elif method == "ping":
            write_msg({"jsonrpc": "2.0", "id": mid, "result": {"pong": True, "tag": params.get("tag")}})
        elif method == "thread/start":
            res = {"thread": {"id": params.get("threadId", "th-1")}}
            if "model" in params:
                res["model"] = params["model"]
            write_msg({"jsonrpc": "2.0", "id": mid, "result": res})
        elif method == "session/new":
            res = {"sessionId": params.get("sessionId", "s-1")}
            if "model" in params:
                res["models"] = {"currentModelId": params["model"]}
            write_msg({"jsonrpc": "2.0", "id": mid, "result": res})
        elif method == "session/set_model":
            if params.get("reject"):
                write_msg({"jsonrpc": "2.0", "id": mid, "error": {"code": -32005, "message": "bad_model"}})
            else:
                write_msg({"jsonrpc": "2.0", "id": mid, "result": {"ok": True}})
        elif method == "session/set_config_option":
            write_msg({"jsonrpc": "2.0", "id": mid, "result": {"ok": True}})
        elif method == "session/cancel":
            sid = params.get("sessionId")
            if sid:
                with CANCEL_LOCK:
                    CANCELLED_SESSIONS.add(sid)
            write_msg({"jsonrpc": "2.0", "method": "backend/saw_cancel", "params": {"sessionId": sid}})
        elif method == "$/cancelRequest":
            write_msg({"jsonrpc": "2.0", "method": "backend/saw_cancel_req", "params": {"id": params.get("id")}})
        elif PROTOCOL == "codex" and method == "turn/start":
            t = threading.Thread(target=handle_codex_turn, args=(msg,), daemon=True)
            t.start()
            workers.append(t)
        elif PROTOCOL == "acp" and method == "session/prompt":
            t = threading.Thread(target=handle_acp_prompt, args=(msg,), daemon=True)
            t.start()
            workers.append(t)
        elif mid is not None:
            write_msg({"jsonrpc": "2.0", "id": mid, "result": {"echoMethod": method}})

    for t in workers:
        t.join(timeout=2.0)


if __name__ == "__main__":
    main()
"""


class _ProxyHarness:
    def __init__(
        self,
        *,
        protocol: str,
        state_dir: Path,
        framing: str = "ndjson",
        extra_args: Optional[List[str]] = None,
        event_log: Optional[Path] = None,
    ) -> None:
        self.protocol = protocol
        self.state_dir = state_dir
        self.framing = framing
        self._tmpdir = state_dir
        self.backend_path = state_dir / f"fake_backend_{protocol}.py"
        self.backend_path.write_text(FAKE_BACKEND_SCRIPT, encoding="utf-8")

        cmd = [
            sys.executable,
            str(PROXY_CLI),
            "--protocol",
            protocol,
            "--state-dir",
            str(state_dir),
            "--framing",
            framing,
            "--no-sync-live",
            "--poll-interval",
            "0.02",
            "--heartbeat-interval",
            "0.25",
            "--drain-grace",
            "1.5",
        ]
        if event_log is not None:
            cmd.extend(["--event-log", str(event_log)])
        if extra_args:
            cmd.extend(extra_args)
        cmd.extend(["--", sys.executable, str(self.backend_path), protocol, framing])

        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._inbox: List[Dict[str, Any]] = []
        self._cond = threading.Condition()
        self._eof = False
        self._write_lock = threading.Lock()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    break
                s = line.strip()
                if not s:
                    continue
                if self.framing == "lsp" or s.lower().startswith(b"content-length:"):
                    headers: Dict[str, str] = {}
                    cur = line
                    while cur and cur.strip():
                        if b":" in cur:
                            k, v = cur.split(b":", 1)
                            headers[k.decode("ascii", "ignore").strip().lower()] = v.decode("ascii", "ignore").strip()
                        cur = self.proc.stdout.readline()
                    length = int(headers.get("content-length", "0"))
                    body = self.proc.stdout.read(length)
                    if len(body) < length:
                        break
                    msg = json.loads(body.decode("utf-8"))
                else:
                    msg = json.loads(line.decode("utf-8"))
                with self._cond:
                    self._inbox.append(msg)
                    self._cond.notify_all()
        finally:
            with self._cond:
                self._eof = True
                self._cond.notify_all()

    def send(self, obj: Dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        frame = (
            f"Content-Length: {len(data)}\r\n\r\n".encode("ascii") + data
            if self.framing == "lsp"
            else data + b"\n"
        )
        with self._write_lock:
            self.proc.stdin.write(frame)
            self.proc.stdin.flush()

    def wait_for(self, predicate, timeout: float = 5.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for i, msg in enumerate(self._inbox):
                    if predicate(msg):
                        return self._inbox.pop(i)
                if self._eof:
                    raise AssertionError(f"proxy stdout EOF before matching message; inbox={self._inbox!r}")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise AssertionError(f"timeout waiting for message; inbox={self._inbox!r}")
                self._cond.wait(timeout=rem)

    def close(self, timeout: float = 5.0) -> int:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            rc = self.proc.wait(timeout=2.0)
        self._reader.join(timeout=1.0)
        return rc


class TestModelClassification(unittest.TestCase):
    def test_explicit_models_and_passthrough(self) -> None:
        self.assertEqual(classify_model_pool("gpt-5-codex", "codex"), "astra")
        self.assertEqual(classify_model_pool("openai/gpt-4.1", "codex"), "astra")
        self.assertEqual(classify_model_pool("o3-pro", "codex"), "astra")
        self.assertEqual(classify_model_pool("astra-high", "codex"), "astra")
        self.assertIsNone(classify_model_pool("gemini-4-neon", "codex"))
        self.assertIsNone(classify_model_pool("claude-sonnet-4", "codex"))
        self.assertIsNone(classify_model_pool("deepseek-v4-pro", "codex"))
        self.assertIsNone(classify_model_pool("unknown-model-xyz", "codex"))
        self.assertIsNone(classify_model_pool("", "codex"))
        self.assertIsNone(classify_model_pool("o1xyz", "codex"))
        # force_pool must still pass through explicit other models
        self.assertIsNone(classify_model_pool("claude-opus-4", "codex", force_pool="astra"))
        self.assertIsNone(classify_model_pool("deepseek-v4.1-flash", "acp", force_pool="neon"))
        self.assertEqual(classify_model_pool("", "codex", force_pool="astra"), "astra")
        self.assertEqual(classify_model_pool("mystery-model", "acp", force_pool="neon"), "neon")
        # Neon / AGY models
        self.assertEqual(classify_model_pool("gemini-4-neon", "acp"), "neon")
        self.assertEqual(classify_model_pool("gemini-4-hydrogen", "acp"), "neon")
        self.assertEqual(classify_model_pool("google/gemini-pro-orchestrator-neon", "acp"), "neon")
        self.assertIsNone(classify_model_pool("gpt-5-codex", "acp"))
        # Conflicting/ambiguous marker passes through
        self.assertIsNone(classify_model_pool("gpt-gemini-bridge", "codex"))
        self.assertIsNone(classify_model_pool("gpt-gemini-bridge", "acp"))

    def test_extract_model_config_options(self) -> None:
        m = extract_model_from_mapping(
            {
                "configOptions": [
                    {"id": "thinking", "currentValue": "high"},
                    {"id": "model", "currentValue": "gemini-4-neon"},
                ]
            }
        )
        self.assertEqual(m, "gemini-4-neon")
        self.assertEqual(
            extract_model_from_mapping({"configId": "model", "value": "gemini-4-hydrogen"}),
            "gemini-4-hydrogen",
        )


class TestStdioPoolProxy(unittest.TestCase):
    def setUp(self) -> None:
        from agy_follow_lib import dual_pool_guard as dpg

        # Isolate from the host's live codex-orca-autoswitch hint file.
        self._old_hint_path = dpg.DEFAULT_ORCA_AUTOSWITCH_STATE
        dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = Path(tempfile.gettempdir()) / "no-such-autoswitch-state.json"

    def tearDown(self) -> None:
        from agy_follow_lib import dual_pool_guard as dpg

        dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = self._old_hint_path

    def _seed_pool(self, state_dir: Path, pool: str, rem_pct: float = 60.0) -> DualPoolGuard:
        guard = DualPoolGuard(state_root=state_dir)
        guard.pool(pool).update_quota(
            remaining_pct=rem_pct,
            sampled_epoch=time.time(),
            account_alias=f"acct-{pool}-1",
            source="unit-test",
        )
        return guard

    def _poll_counts(self, guard: DualPoolGuard, pool: str) -> Dict[str, int]:
        st = guard.pool(pool).status(readonly=True)
        return {
            "active": int(st["active_lease_count"]),
            "queued": int(st["queue_depth"]),
            "manual_cap": int(st["manual_cap"]),
            "effective_cap": int(st["effective_cap"]),
        }

    def test_idle_long_lived_connection_holds_zero_slots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            guard = self._seed_pool(state_dir, "astra", 65.0)
            guard.pool("neon").update_quota(remaining_pct=55.0, sampled_epoch=time.time(), source="unit-test")

            for proto, init_msg in (
                ("codex", {"jsonrpc": "2.0", "id": 2, "method": "thread/start", "params": {"threadId": "th-idle", "model": "gpt-5-codex"}}),
                ("acp", {"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"sessionId": "s-idle", "model": "gemini-4-neon"}}),
            ):
                h = _ProxyHarness(protocol=proto, state_dir=state_dir)
                try:
                    h.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                    h.wait_for(lambda m: m.get("id") == 1)
                    h.send(init_msg)
                    h.wait_for(lambda m: m.get("id") == 2)
                    time.sleep(0.25)
                    pool = "astra" if proto == "codex" else "neon"
                    counts = self._poll_counts(guard, pool)
                    self.assertEqual(counts["active"], 0)
                    self.assertEqual(counts["queued"], 0)
                    self.assertEqual(counts["manual_cap"], 4)
                finally:
                    self.assertEqual(h.close(), 0)

    def test_codex_astra_5th_queues_and_non_target_passthrough(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            ev_log = state_dir / "events.jsonl"
            guard = self._seed_pool(state_dir, "astra", 65.0)
            h = _ProxyHarness(protocol="codex", state_dir=state_dir, event_log=ev_log)
            max_active = 0
            saw_queued = False
            try:
                h.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                h.wait_for(lambda m: m.get("id") == 1)
                h.send({"jsonrpc": "2.0", "id": 2, "method": "thread/start", "params": {"threadId": "th-astra", "model": "gpt-5-codex"}})
                h.wait_for(lambda m: m.get("id") == 2)

                sentinel_prompt = "SECRET_ASTRA_PROMPT_DO_NOT_LOG_user@example.com"
                for i in range(5):
                    h.send(
                        {
                            "jsonrpc": "2.0",
                            "id": 100 + i,
                            "method": "turn/start",
                            "params": {
                                "threadId": "th-astra",
                                "delaySec": 0.45,
                                "secretPrompt": sentinel_prompt,
                            },
                        }
                    )

                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    c = self._poll_counts(guard, "astra")
                    max_active = max(max_active, c["active"])
                    if c["queued"] >= 1:
                        saw_queued = True
                        break
                    time.sleep(0.02)
                self.assertTrue(saw_queued, "5th Astra turn should queue at cap 4")

                # While pool is 4/4 full, non-target model & ping pass through immediately.
                t0 = time.monotonic()
                h.send({"jsonrpc": "2.0", "id": 200, "method": "ping", "params": {"tag": "fast-ping"}})
                pong = h.wait_for(lambda m: m.get("id") == 200, timeout=1.0)
                self.assertEqual(pong["result"]["tag"], "fast-ping")

                h.send(
                    {
                        "jsonrpc": "2.0",
                        "id": 201,
                        "method": "turn/start",
                        "params": {"threadId": "th-other", "model": "claude-sonnet-4", "delaySec": 0.02},
                    }
                )
                other_resp = h.wait_for(lambda m: m.get("id") == 201, timeout=1.0)
                other_tid = other_resp["result"]["turn"]["id"]
                h.wait_for(
                    lambda m: m.get("method") == "turn/completed" and m["params"]["turn"]["id"] == other_tid,
                    timeout=1.0,
                )
                self.assertLess(time.monotonic() - t0, 0.35)

                # Wait for all 5 Astra turns to complete.
                turn_ids = set()
                for i in range(5):
                    r = h.wait_for(lambda m, rid=100 + i: m.get("id") == rid, timeout=5.0)
                    turn_ids.add(r["result"]["turn"]["id"])
                for _ in range(5):
                    msg = h.wait_for(
                        lambda m: m.get("method") == "turn/completed" and m["params"]["turn"]["id"] in turn_ids,
                        timeout=5.0,
                    )
                    turn_ids.discard(msg["params"]["turn"]["id"])
                    c = self._poll_counts(guard, "astra")
                    max_active = max(max_active, c["active"])

                self.assertLessEqual(max_active, 4)
                final_c = self._poll_counts(guard, "astra")
                self.assertEqual(final_c["active"], 0)
                self.assertEqual(final_c["queued"], 0)

                # Verify zero payload/email logging.
                log_text = ev_log.read_text(encoding="utf-8")
                self.assertNotIn("SECRET_ASTRA_PROMPT", log_text)
                self.assertNotIn("user@example.com", log_text)
                self.assertNotIn("@", log_text)
                self.assertIn("passthrough", log_text)
                self.assertIn("lease_granted", log_text)
                self.assertIn("lease_released", log_text)
            finally:
                self.assertEqual(h.close(), 0)

    def test_codex_early_complete_and_error_release(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            guard = self._seed_pool(state_dir, "astra", 65.0)
            h = _ProxyHarness(protocol="codex", state_dir=state_dir)
            try:
                h.send({"jsonrpc": "2.0", "id": 1, "method": "thread/start", "params": {"threadId": "th-r", "model": "gpt-5-codex"}})
                h.wait_for(lambda m: m.get("id") == 1)

                # Early turn/completed race before turn/start response.
                h.send({"jsonrpc": "2.0", "id": 2, "method": "turn/start", "params": {"threadId": "th-r", "earlyComplete": True}})
                h.wait_for(lambda m: m.get("method") == "turn/completed")
                h.wait_for(lambda m: m.get("id") == 2)
                time.sleep(0.05)
                self.assertEqual(self._poll_counts(guard, "astra")["active"], 0)

                # turn/start RPC error response releases immediately.
                h.send({"jsonrpc": "2.0", "id": 3, "method": "turn/start", "params": {"threadId": "th-r", "forceError": True}})
                err_resp = h.wait_for(lambda m: m.get("id") == 3)
                self.assertIn("error", err_resp)
                self.assertEqual(self._poll_counts(guard, "astra")["active"], 0)
            finally:
                self.assertEqual(h.close(), 0)

    def test_acp_neon_5th_queues_cancel_and_model_switch_tracking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            guard = self._seed_pool(state_dir, "neon", 60.0)
            h = _ProxyHarness(protocol="acp", state_dir=state_dir)
            try:
                h.send({"jsonrpc": "2.0", "id": 1, "method": "session/new", "params": {"sessionId": "s-1", "model": "claude-sonnet-4"}})
                h.wait_for(lambda m: m.get("id") == 1)
                # Switch to Neon via session/set_model, then reject switch to unknown (reverts to Neon).
                h.send({"jsonrpc": "2.0", "id": 2, "method": "session/set_model", "params": {"sessionId": "s-1", "modelId": "gemini-4-neon"}})
                h.wait_for(lambda m: m.get("id") == 2)
                h.send({"jsonrpc": "2.0", "id": 3, "method": "session/set_model", "params": {"sessionId": "s-1", "modelId": "deepseek-v4", "reject": True}})
                h.wait_for(lambda m: m.get("id") == 3)

                for i in range(4):
                    h.send({"jsonrpc": "2.0", "id": 10 + i, "method": "session/prompt", "params": {"sessionId": "s-1", "delaySec": 0.45}})
                # 5th queued turn on s-cancel, then cancel while queued.
                h.send({"jsonrpc": "2.0", "id": 14, "method": "session/prompt", "params": {"sessionId": "s-cancel", "model": "gemini-4-hydrogen", "delaySec": 0.2}})

                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    c = self._poll_counts(guard, "neon")
                    if c["active"] == 4 and c["queued"] == 1:
                        break
                    time.sleep(0.02)
                c = self._poll_counts(guard, "neon")
                self.assertEqual(c["active"], 4)
                self.assertEqual(c["queued"], 1)

                # Cancel the queued ACP prompt cleanly (emits cancelled result, not forwarded).
                h.send({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": "s-cancel"}})
                cancel_resp = h.wait_for(lambda m: m.get("id") == 14, timeout=2.0)
                self.assertEqual(cancel_resp["result"]["stopReason"], "cancelled")
                time.sleep(0.05)
                self.assertEqual(self._poll_counts(guard, "neon")["queued"], 0)

                # Switch via session/set_config_option to DeepSeek -> passes through while pool is full.
                h.send({"jsonrpc": "2.0", "id": 19, "method": "session/set_config_option", "params": {"sessionId": "s-ds", "configId": "model", "value": "deepseek-v4-pro"}})
                h.wait_for(lambda m: m.get("id") == 19)
                h.send({"jsonrpc": "2.0", "id": 20, "method": "session/prompt", "params": {"sessionId": "s-ds", "delaySec": 0.02}})
                ds_resp = h.wait_for(lambda m: m.get("id") == 20, timeout=1.0)
                self.assertEqual(ds_resp["result"]["stopReason"], "end_turn")

                # Wait for the 4 active prompts to finish.
                for i in range(4):
                    r = h.wait_for(lambda m, rid=10 + i: m.get("id") == rid, timeout=5.0)
                    self.assertEqual(r["result"]["stopReason"], "end_turn")

                c_end = self._poll_counts(guard, "neon")
                self.assertEqual(c_end["active"], 0)
                self.assertEqual(c_end["queued"], 0)
            finally:
                self.assertEqual(h.close(), 0)

    def test_codex_cancel_request_while_queued(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            guard = self._seed_pool(state_dir, "astra", 65.0)
            h = _ProxyHarness(protocol="codex", state_dir=state_dir)
            try:
                h.send({"jsonrpc": "2.0", "id": 1, "method": "thread/start", "params": {"threadId": "th-c", "model": "gpt-5-codex"}})
                h.wait_for(lambda m: m.get("id") == 1)
                for i in range(5):
                    h.send({"jsonrpc": "2.0", "id": 50 + i, "method": "turn/start", "params": {"threadId": "th-c", "delaySec": 0.4}})

                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    c = self._poll_counts(guard, "astra")
                    if c["active"] == 4 and c["queued"] == 1:
                        break
                    time.sleep(0.02)

                h.send({"jsonrpc": "2.0", "method": "$/cancelRequest", "params": {"id": 54}})
                resp = h.wait_for(lambda m: m.get("id") == 54, timeout=2.0)
                self.assertEqual(resp["error"]["code"], -32800)

                tids = set()
                for i in range(4):
                    r = h.wait_for(lambda m, rid=50 + i: m.get("id") == rid, timeout=5.0)
                    tids.add(r["result"]["turn"]["id"])
                for _ in range(4):
                    n = h.wait_for(lambda m: m.get("method") == "turn/completed" and m["params"]["turn"]["id"] in tids, timeout=5.0)
                    tids.discard(n["params"]["turn"]["id"])
                self.assertEqual(self._poll_counts(guard, "astra")["active"], 0)
                self.assertEqual(self._poll_counts(guard, "astra")["queued"], 0)
            finally:
                self.assertEqual(h.close(), 0)

    def test_backend_crash_releases_active_leases_and_cancels_waiters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            guard = self._seed_pool(state_dir, "neon", 60.0)
            h = _ProxyHarness(protocol="acp", state_dir=state_dir)
            h.send({"jsonrpc": "2.0", "id": 1, "method": "session/new", "params": {"sessionId": "s-crash", "model": "gemini-4-neon"}})
            h.wait_for(lambda m: m.get("id") == 1)
            for i in range(4):
                h.send({"jsonrpc": "2.0", "id": 30 + i, "method": "session/prompt", "params": {"sessionId": "s-crash", "delaySec": 2.0, "crashMidTurn": (i == 0)}})
            h.send({"jsonrpc": "2.0", "id": 34, "method": "session/prompt", "params": {"sessionId": "s-crash", "delaySec": 0.2}})
            rc = h.close(timeout=5.0)
            self.assertEqual(rc, 43)
            c = self._poll_counts(guard, "neon")
            self.assertEqual(c["active"], 0)
            self.assertEqual(c["queued"], 0)

    def test_lsp_content_length_framing_supported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            guard = self._seed_pool(state_dir, "neon", 60.0)
            h = _ProxyHarness(protocol="acp", state_dir=state_dir, framing="lsp")
            try:
                h.send({"jsonrpc": "2.0", "id": 1, "method": "session/new", "params": {"sessionId": "s-lsp", "model": "gemini-4-neon"}})
                h.wait_for(lambda m: m.get("id") == 1)
                h.send({"jsonrpc": "2.0", "id": 2, "method": "session/prompt", "params": {"sessionId": "s-lsp", "delaySec": 0.08}})
                resp = h.wait_for(lambda m: m.get("id") == 2, timeout=3.0)
                self.assertEqual(resp["result"]["stopReason"], "end_turn")
                self.assertEqual(self._poll_counts(guard, "neon")["active"], 0)
            finally:
                self.assertEqual(h.close(), 0)

    def test_manual_cap_6_off_by_default_and_stale_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            guard = DualPoolGuard(state_root=state_dir)
            for p in ("astra", "neon"):
                st = guard.pool(p).status(readonly=True)
                self.assertEqual(st["manual_cap"], 4)
                denied = guard.pool(p).set_manual_cap(6, confirm=False)
                self.assertFalse(denied["ok"])
                self.assertEqual(denied["reason"], "confirm_required_for_cap_6")

            # Verify live reader fail-closed handling on mocked stale/paused snapshots.
            neon_snap = state_dir / "neon.json"
            neon_snap.write_text(json.dumps({"effective_frac": 0.5, "sampled_epoch": time.time(), "active_acct": "acct-test"}), encoding="utf-8")
            nq = read_live_neon_quota(neon_snap)
            self.assertTrue(nq["ok"])
            self.assertEqual(nq["remaining_pct"], 50.0)

            astra_state = state_dir / "astra.json"
            astra_state.write_text(
                json.dumps(
                    {
                        "account_5h_remaining_pct": 65.0,
                        "account_5h_snapshot_ts": time.time(),
                        "account_5h_is_stale": True,
                        "account_status": "ok",
                        "account_short": "acct-a",
                    }
                ),
                encoding="utf-8",
            )
            aq = read_live_astra_quota(astra_state)
            self.assertTrue(aq["ok"])
            self.assertTrue(aq["is_stale"])
            self.assertFalse(aq["external_paused"])
            self.assertEqual(aq["external_pause_reason"], "monitor_marked_stale")

            # Stale + <= 5% before reset must hard-block (external_paused=True).
            astra_state.write_text(
                json.dumps(
                    {
                        "account_5h_remaining_pct": 4.0,
                        "account_5h_snapshot_ts": time.time() - 900,
                        "account_5h_resets_at": int(time.time() + 3600),
                        "account_5h_is_stale": True,
                        "account_status": "ok",
                        "account_short": "acct-a",
                    }
                ),
                encoding="utf-8",
            )
            aq_ex = read_live_astra_quota(astra_state)
            self.assertTrue(aq_ex["ok"])
            self.assertTrue(aq_ex["external_paused"])
            self.assertEqual(aq_ex["external_pause_reason"], "monitor_stale_exhausted")

            # Explicit hard pause must always block regardless of remaining %.
            astra_state.write_text(
                json.dumps(
                    {
                        "account_5h_remaining_pct": 65.0,
                        "account_5h_snapshot_ts": time.time(),
                        "account_5h_is_stale": False,
                        "account_quota_paused": True,
                        "account_quota_pause_reason": "rate_limit_pause",
                        "account_status": "ok",
                        "account_short": "acct-a",
                    }
                ),
                encoding="utf-8",
            )
            aq_hp = read_live_astra_quota(astra_state)
            self.assertTrue(aq_hp["ok"])
            self.assertTrue(aq_hp["external_paused"])
            self.assertEqual(aq_hp["external_pause_reason"], "rate_limit_pause")


if __name__ == "__main__":
    unittest.main()
