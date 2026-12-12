# -*- coding: utf-8 -*-
"""动号动作审计：把 antigravity-tools 的 warmup / clear-forbidden 等动作留痕。

为什么要它（2026-12-10 复盘）：
    面板上出现过一次"没人点过"的预热。查下来是「清除 403 锁定并重新测活」按钮的
    两步动作（clear-forbidden → 自动 warmup），既不是「一键预热」，也不是定时预热
    （scheduled_warmup 当时就是关的）。为了让"谁在什么时候动了号"以后一眼查清，
    本模块跟着 watch 守护一起跑，定期从 journal 里捞动号动作。

约束：
    * 只读 journal；不调管理 API；不改账号状态；
    * 所有输出经 redact_text；不写任何凭据；
    * journal 不可用时只警告一次，绝不影响切号主流程。
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import subprocess
import time

from .config import (
    account_alias,
    atomic_write_json,
    emit_failure_alert,
    get_paths,
    log,
    read_json,
    redact_text,
)

DEFAULT_UNIT = "antigravity-tools-headless.service"
DEFAULT_INTERVAL = 300          # 秒；0 = 关闭
FIRST_LOOKBACK = 6 * 3600       # 首次没有游标时回看窗口
UI_SESSION_WINDOW = 60          # 动作前 N 秒内出现过 GET /accounts → 判为 UI 会话触发
MAX_EVENTS_PER_POLL = 50

# 会消耗额度或改变账号状态的管理端点（尾段匹配）
MUTATING = {
    "warmup": "预热/测活：会真发一次小额模型请求（消耗额度）",
    "clear-forbidden": "清除 403 锁定：随后会自动测活",
    "remove-forbidden-model": "解除单模型 403 冻结",
    "bulk-delete": "批量删除账号",
    "batch-import": "批量导入账号",
    "restore-original": "恢复原始凭据",
    "switch": "切换当前账号",
    "refresh": "手动刷新配额（只查元数据，不消耗额度）",
    "toggle-proxy": "切换账号 proxy_disabled 标志",
    "config": "修改 8045 全局配置（触发防封号基线校验）",
    "proxy": "修改或操作 8045 代理端点",
    "system/updates": "操作 8045 系统更新端点",
}

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_REQ_RE = re.compile(
    r"Request:\s+(GET|POST|DELETE|PUT)\s+(/(?:api/)?(?:accounts|config|proxy|system/updates)\S*)"
)
_TS_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d))")


def check_tools_antiban_baseline(gui_config_path: str | None = None) -> list[str]:
    """校验 8045 gui_config.json 的 5 项防封号基线，返回偏离描述列表。"""
    cfg_path = gui_config_path or os.path.join(get_paths()["TOOLS_DIR"], "gui_config.json")
    cfg = read_json(cfg_path)
    if not isinstance(cfg, dict):
        return ["gui_config.json 不可读"]
    drifts: list[str] = []
    if cfg.get("refresh_interval") != 15:
        drifts.append("refresh_interval=%r (期望 15)" % (cfg.get("refresh_interval"),))
    if cfg.get("refresh_concurrency") != 2:
        drifts.append("refresh_concurrency=%r (期望 2)" % (cfg.get("refresh_concurrency"),))
    if cfg.get("startup_refresh") is not False:
        drifts.append("startup_refresh=%r (期望 False)" % (cfg.get("startup_refresh"),))
    proxy = cfg.get("proxy") if isinstance(cfg.get("proxy"), dict) else {}
    if proxy.get("enabled") is not False:
        drifts.append("proxy.enabled=%r (期望 False)" % (proxy.get("enabled"),))
    warmup = cfg.get("scheduled_warmup") if isinstance(cfg.get("scheduled_warmup"), dict) else {}
    if warmup.get("enabled") is not False:
        drifts.append("scheduled_warmup.enabled=%r (期望 False)" % (warmup.get("enabled"),))
    return drifts


def _parse_ts(raw: str) -> float | None:
    try:
        return _dt.datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


class ActionAuditor:
    """从 antigravity-tools 的 journal 里捞"动号动作"，写审计留痕。"""

    def __init__(self, unit: str = DEFAULT_UNIT, interval: int = DEFAULT_INTERVAL):
        paths = get_paths()
        state_home = os.path.expanduser(
            os.environ.get("XDG_STATE_HOME") or os.path.join(paths["HOME"], ".local", "state")
        )
        self.state_path = os.path.join(state_home, "agy-account-follow", "action-audit.json")
        self.log_path = os.path.join(paths["HOME"], ".dsh", "logs", "agy-action-audit.log")
        self.unit = os.environ.get("AG_AUDIT_UNIT") or unit
        self.interval = int(interval)
        self._warned = False

    # ---------- internals ----------
    def _warn(self, msg: str) -> None:
        if not self._warned:
            log("WARN " + msg)
            self._warned = True

    def _cursor(self) -> float:
        st = read_json(self.state_path) or {}
        try:
            return float(st.get("last_ts") or 0.0)
        except (TypeError, ValueError):
            return 0.0

    def _journal(self, since_ts: float) -> list[tuple[float, str]]:
        cmd = [
            "journalctl", "--user", "-u", self.unit,
            "--since", "@%d" % int(since_ts), "-o", "short-iso", "--no-pager",
        ]
        env = dict(os.environ)
        env.setdefault("XDG_RUNTIME_DIR", "/run/user/%d" % os.getuid())
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=25, env=env)
        except (OSError, subprocess.SubprocessError) as exc:
            self._warn("动号审计不可用（journalctl 执行失败）: %s" % exc)
            return []
        if out.returncode != 0:
            self._warn(
                "动号审计 journalctl 返回 %s: %s"
                % (out.returncode, (out.stderr or "").strip()[:160])
            )
            return []
        rows: list[tuple[float, str]] = []
        for line in (out.stdout or "").splitlines():
            m = _TS_RE.match(line)
            if not m:
                continue
            ts = _parse_ts(m.group(1))
            if ts is None:
                continue
            rows.append((ts, line))
        return rows

    def _email_map(self) -> dict[str, str]:
        idx = read_json(get_paths()["ACCOUNTS_INDEX"]) or {}
        return {
            a.get("id"): account_alias(a.get("email") or "")
            for a in (idx.get("accounts") or [])
            if isinstance(a, dict) and a.get("id")
        }

    # ---------- public ----------
    def poll(self, now: float | None = None) -> list[dict]:
        """扫一次 journal，返回本次新发现的动号动作（并落审计日志）。"""
        now = time.time() if now is None else now
        cursor = self._cursor()
        since = cursor if cursor > 0 else now - FIRST_LOOKBACK
        rows = self._journal(since)
        if not rows:
            self._save(max(cursor, now))
            return []

        emails = self._email_map()
        seen_requests: list[tuple[float, str, str]] = []
        events: list[dict] = []
        config_mutated = False
        for ts, line in rows:
            m = _REQ_RE.search(line)
            if not m:
                continue
            method, raw_path = m.group(1), m.group(2)
            path = raw_path.split("?", 1)[0]
            seen_requests.append((ts, method, path))
            parts = [p for p in path.split("/") if p]
            if parts and parts[0] == "api":
                parts = parts[1:]
            if not parts or ts <= cursor:
                continue

            action = ""
            desc = ""
            account_id = ""
            root = parts[0]
            if root == "accounts":
                tail = parts[-1]
                if tail not in MUTATING:
                    continue
                action = tail
                desc = MUTATING[tail]
                if len(parts) >= 2 and _UUID_RE.fullmatch(parts[1]):
                    account_id = parts[1]
            elif root == "config":
                if method not in ("POST", "PUT", "DELETE"):
                    continue
                action = "config"
                desc = MUTATING["config"]
                config_mutated = True
            elif root == "proxy":
                if method not in ("POST", "PUT", "DELETE"):
                    continue
                action = "proxy"
                desc = "%s (%s)" % (MUTATING["proxy"], path)
            elif parts[:2] == ["system", "updates"]:
                if method not in ("POST", "PUT", "DELETE"):
                    continue
                action = "system/updates"
                desc = "%s (%s)" % (MUTATING["system/updates"], path)
            else:
                continue

            listed_first = any(
                r_method == "GET"
                and r_path.rstrip("/") in ("/accounts", "/api/accounts", "/config", "/api/config")
                and 0 <= ts - r_ts <= UI_SESSION_WINDOW
                for r_ts, r_method, r_path in seen_requests
            )
            acct_label = emails.get(account_id) or (
                account_alias(account_id) if "@" in account_id else (account_id[:8] if account_id else None)
            )
            ev = {
                "ts": _iso(ts),
                "epoch": round(ts, 3),
                "method": method,
                "path": redact_text(path),
                "action": action,
                "desc": desc,
                "account": acct_label,
                "hint": "list-then-act" if listed_first else "direct",
            }
            if action == "config":
                drifts = check_tools_antiban_baseline()
                ev["baseline_drifts"] = drifts
            events.append(ev)
            if len(events) >= MAX_EVENTS_PER_POLL:
                break

        if events:
            self._append_log(events)
            summary = {}
            for e in events:
                summary[e["action"]] = summary.get(e["action"], 0) + 1
            log(
                "AUDIT 动号动作 %d 项: %s"
                % (
                    len(events),
                    ", ".join("%s×%d" % (k, v) for k, v in sorted(summary.items())),
                )
            )
            if config_mutated:
                drifts = check_tools_antiban_baseline()
                if drifts:
                    emit_failure_alert(
                        "8045 anti-ban baseline drift",
                        "检测到 /config 修改导致防封号基线漂移: " + "; ".join(drifts),
                        no_notify=(os.environ.get("AGY_NO_NOTIFY") == "1"),
                    )
        self._save(max([e["epoch"] for e in events] + [cursor, now]))
        return events

    def _append_log(self, events: list[dict]) -> None:
        try:
            os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as fh:
                for e in events:
                    line = "%s  %-6s %-22s %-18s hint=%-13s — %s" % (
                        e["ts"],
                        e["method"],
                        e["action"][:22],
                        (e["account"] or "-")[:18],
                        e["hint"],
                        e["desc"],
                    )
                    fh.write(redact_text(line) + "\n")
                fh.write(redact_text(json.dumps({"events": events}, ensure_ascii=False)) + "\n")
        except OSError as exc:
            self._warn("动号审计写日志失败: %s" % exc)

    def _save(self, last_ts: float) -> None:
        try:
            atomic_write_json(self.state_path, {"last_ts": round(float(last_ts), 3), "unit": self.unit})
        except OSError as exc:
            self._warn("动号审计写状态失败: %s" % exc)
