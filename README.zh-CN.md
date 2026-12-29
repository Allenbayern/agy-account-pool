# agy-account-pool (v4.0.0)

[English](README.md) | [简体中文](README.zh-CN.md)

面向 macOS / Linux 的 **Antigravity 客户端（Classic）+ `agy` CLI 统一账号池自动切换守护（v4.0.0）**。同时监听 **429 额度报错** 与 **Gemini 百分比阈值**，自动保持桌面端和 CLI 始终锁定同一健康账号，并在非紧急情况下避让正在生成的对话流。

---

## 解决什么问题

- **消除客户端与 CLI 账号分裂**：Antigravity Tools 自带热切只会更新桌面端凭据（Keychain 与 `oauth_creds.json` 等 3 个文件），漏写 `~/.gemini/antigravity-cli/antigravity-oauth-token`，导致 `agy` CLI 仍在用耗尽账号撞 429。
- **堵住“组均值虚高”盲区**：`quota_groups` 显示还剩 `6%`，但 `quota.models[]` 里具体 Gemini 模型往往早已 `0%`。本工具取 `min(分组余量, 主 Gemini 模型最小余量)` 判定真实健康度。
- **不打断正在生成的任务**：额度处于 `5%–15%` 时自动检查桌面端 `language_server.log` 是否正在流式生成，等空闲 `60s` 再切（最长等待 `300s`）；遇到 `429`、`≤ 5%` 或主模型 `0%` 则立刻强切。

## 核心架构

```text
  ~/.antigravity_tools/accounts/*.json      桌面端 language_server.log & cli-*.log
                  │                                        │
         (Gemini 余量 ≤ 15%)                      (429 RESOURCE_EXHAUSTED)
                  └───────────────────┬────────────────────┘
                                      ▼
                     agy-account-follow --watch (--mode pool)
                       ├─ 桌面端忙碌避让（静默 60s，最长等 300s）
                       ├─ 单账号隔离冷却（自动解析 Resets in ...）
                       └─ 桌面端健康优先：CLI 漂移时仅对齐 CLI，不重启客户端
                                      │
          ┌───────────────────────────┴───────────────────────────┐
          ▼                                                       ▼
  antigravity-tools switch --target classic          同步 ~/.gemini/* 4 份 CLI 凭据
       （更新 Keychain 与 language_server）            + current_agy_account_id 游标
```

## 主要特性

- **双条件自动触发**：
  1. **429 报错实时强切**：每 `3s` 按 `(inode, offset)` 增量监听客户端与最近 `cli-*.log`，过滤监控审计日志、503 与断网噪声；捕获真实 429 后解析 `Resets in XhYmZs` 隔离故障号，立刻双端切到最健康账号。
  2. **Gemini 双层百分比阈值（默认 `15%`）**：只盯 Gemini 主组与主模型，不受 Claude/GPT 组耗尽误伤；监听 `gemini` 组时若命中 Claude 429，仅隔离当前账号的 `claude` 组，绝不自动切号；`≤ 5%` 或主模型归 `0%` 立即切，其余情况等客户端空闲 `60s` 再切（最长等 `300s`）。
- **客户端健康优先原则**：若桌面端账号健康而 CLI 不一致，只同步 CLI 文件与游标，绝不无故重启桌面端 `language_server`。
- **CLI JIT 钩子（`--jit`）**：可选为 `~/.gemini/bin/agy` 打入轻量钩子，每次调用 `agy` 前非阻塞对齐一次凭据。
- **v4 模块化架构与只读 JSON 契约**：核心逻辑拆分为 `quota_probe.py`、`cooldown_policy.py`、`switch_decision.py`、`daemon_loop.py`（`engine.py` 保留兼容门面），提供严格只读子命令 `status --json`（`pool-status-v1`）与 `quota --model <m> --json`（`pool-quota-v1`）。
- **手动切号 Pin TTL 锁与安全轮换**：`--switch-to` 自动加锁 Manual Pin（可通过 `--pin-ttl` 调整或 `--unpin` 解除）；`--rotate` 支持防双跳与忙碌避让切号。
- **日志自动轮转、静默 stderr 与失败告警**：`~/Library/Logs/agy-account-follow.log` 达 2 MB 自动轮转（默认保留 3 份 `.log.1`–`.log.3`），LaunchAgent 预设 `AGY_FOLLOW_QUIET=1`，并支持通过 `AGY_FOLLOW_ALERT_CMD`（`./install.sh --alert-cmd ...` 或 `config.json` 中 `alert_command`）接入外部失败告警。
- **零第三方 Python 依赖**：仅使用系统自带 `Python 3.9+` 标准库。

## 运行前提

- **macOS**：依赖 `launchd`、`osascript` 通知、**Antigravity.app** 及 **[Antigravity Tools](https://github.com/lbjlaq/Antigravity-Manager)**（确保 `antigravity-tools` 在 `PATH`、`~/.local/bin/` 或 `/Applications/Antigravity Tools.app/Contents/MacOS/antigravity-tools`）。
- **Linux（纯 CLI `--cli-only` 模式）**：依赖 `systemd --user`（无需桌面端与 `antigravity-tools`）。将允许使用的账号 JSON 同步至 `~/.antigravity_tools/accounts/` 后执行 `./install.sh --cli-only --no-notify`，并可通过 `--extra-log <路径或通配符>`（或 `AGY_EXTRA_LOGS` / `config.json` 中 `extra_logs`）额外监听 `dsh` / `gemini` CLI 的 429 日志。
- **Python 3.9+**（零第三方依赖，系统 `/usr/bin/python3` 即可）

## 快速安装

```bash
git clone https://github.com/Allenbayern/agy-account-pool.git
cd agy-account-pool
./install.sh

# Linux 纯 CLI 模式（自动注册并启动 systemd --user 服务，可选附加 429 日志监听）：
./install.sh --cli-only --no-notify --extra-log "$HOME/.dsh/logs/*.log"
```

macOS 安装完成后，建议在 **Antigravity Tools 设置** 中确认以下 3 项（避免两套切换器冲突）：

1. **关闭** 自带 **Classic 自动热切换**（`classic_auto_switch.enabled = false`）
2. **开启后台自动刷新**，并将 **刷新间隔** 设为 **5 分钟**
3. **开启开机自启动**（保证重启电脑后额度 JSON 持续刷新）

## 账号白名单 / 黑名单配置（可选）

默认允许 `~/.antigravity_tools/accounts/` 下的全部可用账号参与轮换。如需排除个人主号或只允许指定工作号，可创建 `~/.config/agy-account-follow/config.json`（参考 `config.example.json`）：

```json
{
  "allowed_accounts": [],
  "excluded_accounts": ["personal@example.com"]
}
```

也支持环境变量 `AGY_EXCLUDED_ACCOUNTS` 与 `AGY_ALLOWED_ACCOUNTS`（逗号分隔）。

## 常用运维命令

```bash
# v4.0.0 严格只读 JSON 契约（绝不修改状态或凭据）
agy-account-follow status --json
agy-account-follow quota --model gemini-4-hydrogen --json

# Hydrogen + Neon 双模型权限硬门禁逐号核验（脱敏 JSON 输出）
agy-account-follow verify-models --cli-only --redact --json

# 查看当前桌面端 / CLI 账号与全池健康度排行
agy-account-follow --check --mode pool --threshold 0.15

# Linux 纯 CLI 模式查看状态
agy-account-follow --check --mode pool --cli-only --threshold 0.15

# 手动双端切换（带 Manual Pin TTL 锁）、安全轮换或解除锁定
agy-account-follow --switch-to acct2@example.com
agy-account-follow --rotate --respect-busy
agy-account-follow --unpin

# 清空所有单账号隔离冷却计时
agy-account-follow --clear-cooldowns

# 查看 / 重装 ~/.gemini/bin/agy JIT 钩子
agy-follow-wrapper-hook --status
agy-follow-wrapper-hook --install

# 实时查看切换日志（macOS / Linux）
tail -f ~/Library/Logs/agy-account-follow.log
tail -f ~/.local/state/agy-account-follow/agy-account-follow.log

# 运行单元测试
python3 -m unittest discover -s tests -v

# 卸载 LaunchAgent / systemd --user 服务、钩子与软链（不会删除你的账号凭据）
./uninstall.sh
```

## 冒烟测试 / 状态路径隔离（必须遵守）

任何临时冒烟测试或验收脚本，只要调用 `write_active_quota_snapshot()` 或
`evaluate_pool_once(..., dry_run=False)`，都必须用 `AGY_ACTIVE_QUOTA_SNAPSHOT_PATH`
（以及 `AGY_STATE_PATH` / `AGY_FOLLOW_HOME`）把状态文件指到临时目录，**严禁**写入生产路径
`~/.local/state/agy-account-follow/active-quota-snapshot.json`。曾有用假时钟的冒烟测试写坏
快照防回滚 epoch，导致自动切号静默失效。现在有两道兜底：写入时间比墙钟超前 300s 以上直接拒绝
（`SNAPSHOT_WRITE_REJECTED`）；读到未来 epoch 快照自动重置（`SNAPSHOT_CORRUPT_EPOCH_RESET`）。

## 安全与免责声明

- `status` / `quota` / `--check` 纯本地只读；双模型硬门禁仅在核验/导入/守护同步时使用本机已有 OAuth 授权调用原生账号级只读接口 `fetchAvailableModels`（绝不切换全局账号，无遥测上传）。
- 日志与报错自动脱敏（`ya29.*`、`1//*`、`eyJ*`、`Bearer ...` 等凭据串一律替换为 `<REDACTED>`）。
- 仅用于同步管理个人合法拥有的多账号本地客户端状态，请遵守相关平台服务条款。

## 开源协议

[MIT](LICENSE)
