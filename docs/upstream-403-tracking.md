# 403 / `columbo403-link` 事件与上游跟进（P3）

> 建立：2026-12-10 ｜ 适用：Antigravity Tools 号池（`~/.antigravity_tools`）

## 一句话结论

池子里那个红色 ❄ `403` 标记**不是账号问题、不是配额问题、不是模型不可用**：

1. Google **ÜberProxy** 对「**沙盒端点** + **机房出口 IP**」这两个条件同时命中的请求返回 **HTML 格式的 403 页**（`acl_name=uberproxy`）；
2. Antigravity Tools 没先判断这是 HTML，就对整页分词找“模型名”，抓到了页面里隐藏链接的 **`id="columbo403-link"`**（`columb`+`o4`+`03-link` 命中 `o4` 家族判断），把它写进账号的 `forbidden_models`。

上游已有人报同一 bug：**lbjlaq/Antigravity-Manager issue #4257**（2026-12-10 提交，`v5.0.6-beta.6` 仍存在）。

## 本机证据（可复查）

```bash
journalctl --user -u antigravity-tools-headless -o short-iso | grep -E "up403|model-scoped 403"
curl -s https://ifconfig.me            # 130.94.12.222 == 403 页里的 srcip
python3 -c "import json;print(json.load(open('/home/allen/.antigravity_tools/accounts/official_models_live_cache.json'))['models'].keys())"
```

- 403 页关键字段：`acl_name=uberproxy`、`srcip=130.94.12.222`（AS154177 LIGHT NODE LIMITED，加州圣何塞，机房 IP）、`url=...sandbox.googleapis.com/v1internal:fetchAvailableModels`；
- 主端点 `daily-cloudcode-pa.googleapis.com` 正常 → 配额刷新 `7 success, 0 failed`，只有回退到沙盒端点时会 403；
- 时间线：最早 2026-12-09 04:17，此后每轮刷新都会撞到（改配置前 5 分钟一轮，今天 136 轮）。

## 危险变体（真正会把池子打死的那种）

| `forbidden_models` 内容 | 后果 |
|---|---|
| `["columbo403-link"]` | 无影响（不匹配任何真实模型） |
| `["columbo403-link","gemini-4-hydrogen"]` | 连**在用模型**一起冻结，健康号被踢出该模型池 |
| `["gemini", ...]` | 家族前缀全匹配 → **整个 Gemini 家族封死，且永不自动解冻** → 小池被打穿 → 全池 429 |

## 我们做了什么

- **P0（判定：不做，改条件触发）**：出口 IP 仍是机房 IP。**2026-12-10 复核结论——本机只用 `agy` CLI，不用反代**：
  CLI 由切号软件把号池 token 写进 agy 的 token 文件后**直连 Google**，完全不经过 8045 反代；
  `forbidden_models` 也只有反代路由会读，CLI 侧不读。CLI 日志（2026-12-10 11:18~13:20 多次运行）
  `uberproxy` / `columbo` / `403` 零命中 → 该 403 对 CLI 实际生成无影响。
  **触发换 IP 的三条判据**：① CLI 日志出现 `uberproxy` / `Error 403`；② 账号开始出现 `banned` 或 `invalid_grant` 增多；
  ③ 要开反代 / 给其它客户端供号。命中任一条再排期。
- **P1 已做**（2026-12-10 11:52，经 `/api/config` 写入，非手改文件）：
  `refresh_interval 5 → 15`、`startup_refresh true → false`、`refresh_concurrency 5 → 2`。
  回滚值：`runs/anti403/p1-rollback.json`（工作区 `Projects/ruoyu-film-daily/runs/anti403/`）。
- **P2 已做**：`~/.local/bin/forbidden-sentinel`（源：本目录 `forbidden-sentinel`）。
  分类 `family`（纯家族名，高危）/ `debris`（HTML 残留）/ `real`（官方目录内真模型）/ `unknown`（人工确认）；
  默认只报告，`--fix` 只清 `family`+`debris`，绝不碰 `real`/`unknown`。首轮已清 4/4 条假冻结并回读校验。
  定时器单元 `forbidden-sentinel.{service,timer}` 已创建、**未启用**。
- **P3 即在本文档** + 哨兵的 `--check-upstream-if-stale HOURS`。

## 日常用法

```bash
forbidden-sentinel --check                              # 只读体检（exit 1 = 有需要处理的条目）
forbidden-sentinel --fix                                # 清 family/debris 类假冻结
forbidden-sentinel --check --check-upstream-if-stale 0.001   # 顺带刷一次上游 issue/release 状态
cat ~/.local/state/account-pool-sentinel/last.json      # 最近一次报告
cat ~/.local/state/account-pool-sentinel/upstream.json  # 上游状态缓存
```

启用小时巡检（**需单独授权**）：

```bash
systemctl --user daemon-reload && systemctl --user enable --now forbidden-sentinel.timer
```

## 判据：上游到底修没修

三个都要看：

1. issue #4257 变成 `closed`，且 release notes 提到 HTML 403 / forbidden scope 的修复；
2. 源码 `forbidden_model_scope()` 先判 HTML（`<html` / `<!DOCTYPE` / `ÜberProxy`）再做分词；
3. `clean_model_token()` 不再对 `o1/o3/o4` 这类短家族名用 `contains()` 子串匹配。

升级步骤：备份 `~/.antigravity_tools` → 装新版本 → 观察 1~2 天 `--check` 是否还冒 `debris` → 仍有则说明没修，回滚到 `v5.0.6`。

## 回滚

```bash
# 配置：把三个字段改回去（POST 必须包 {"config": {...}}，带 config_revision 防并发）
# 值：refresh_interval=5, startup_refresh=true, refresh_concurrency=5
# 哨兵：不复位任何账号状态，停掉 timer 并删除软链即可
```

## 动号审计（已并入切号守护，2026-12-10）

起因：面板上出现过一次"没人点过"的预热。查证是「清除 403 锁定并重新测活」的两步动作
（`clear-forbidden` → 自动 `warmup`），不是「一键预热」，也不是定时预热（`scheduled_warmup` 当时即 `false`）。
为了让"谁在什么时候动了号"可追，审计**不单独起进程/定时器**，直接挂在 `agy-account-follow --watch` 主循环里。

- 代码：`agy_follow_lib/action_audit.py`（`ActionAuditor`），由 `agy_follow_lib/daemon_loop.py` 每轮节流调用
- 周期：`--audit-actions-seconds`（默认 300 秒，`0` 关闭）
- 抓取：从 `journalctl --user -u antigravity-tools-headless.service` 里匹配 8 类动号端点
  `warmup` / `clear-forbidden` / `remove-forbidden-model` / `bulk-delete` / `batch-import` /
  `restore-original` / `switch` / `refresh`
- 输出：
  - `~/.dsh/logs/agy-action-audit.log`（人读行 + 每轮一行 JSON）
  - 切号自身日志一行摘要 `AUDIT 动号动作 N 项: warmup×1, …`
  - 游标 `~/.local/state/agy-account-follow/action-audit.json`
- 边界：只读 journal、不调管理 API、不改账号状态；`journalctl` 不可用时只警告一次，绝不影响切号
- `hint` 字段含义：`list-then-act` = 动作前 60 秒内先拉过账号列表（通常是 UI 会话）；`direct` = 直接打 API

查法：

```bash
tail -20 ~/.dsh/logs/agy-action-audit.log
grep -E "warmup|clear-forbidden|bulk-delete" ~/.dsh/logs/agy-action-audit.log
```
