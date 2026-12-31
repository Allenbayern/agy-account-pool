# Dual-Pool Stdio JSON-RPC Proxy（独立可选启动器）

`scripts/pool-stdio-proxy`（底层模块 `agy_follow_lib/stdio_pool_proxy.py`）是面向未来 Orca 专用启动器的**独立、可选** stdio JSON-RPC 代理。它复用现有 `DualPoolGuard` / `PoolGuard`（`agy_follow_lib/dual_pool_guard.py`），**当前未接入 Orca、未修改 `PATH`、未接管任何既有服务或非 stdio 流量，也不触发真实切号或手动升档到 6**。

## 行为边界

- **协议识别与占位周期**
  - `--protocol codex`（Astra 池）：仅对明确识别为 Astra 系列的 `turn/start` 申请占位，在匹配的 `turn/completed`（或 `turn/failed`/`turn/aborted`/`turn/cancelled`/`turn/interrupted`、`turn/start` error 响应）时释放。支持 `turn/completed` 先于 `turn/start` 响应到达的竞态释放。
  - `--protocol acp`（Neon 池）：仅对明确识别为 Neon 系列的 `session/prompt` 申请占位，在匹配的 JSON-RPC 响应（`result` 或 `error`）返回前释放。
- **模型追踪与透传**
  - 按 `threadId` / `sessionId` 追踪 `initialize`、`thread/start|resume|fork`、`session/new|load`、`session/set_model`、`session/set_config_option`、`model/set` 及后端 `model/changed|updated`、`session/update` 通知；setter 返回 `error` 时自动回滚先前模型。
  - 明确的其他模型（Claude / DeepSeek / Qwen / Kimi / GLM / Llama 等）**始终透传**（即使传入 `--force-pool` 也不占位）。
  - 缺省/未知/冲突模型默认透传；仅在显式 `--force-pool` 与协议池一致时才纳入排队。
- **长连接闲置 0 占位**：连接建立、`initialize`、`thread/start`、`session/new` 及空闲等待期间不持有任何槽位。
- **并发与取消**：等待中的请求各自在独立线程排队，不阻塞心跳、取消、响应、控制 RPC 或其他模型透传；`$/cancelRequest` 与 ACP `session/cancel` 命中排队请求时原子取消并直接返回 `-32800` / `{"stopReason": "cancelled"}`，不会转发给后端。
- **帧格式**：默认 `--framing auto`，自动识别 NDJSON 与 LSP `Content-Length`。
- **零载荷日志**：不读取或记录后端 `stderr`，不落盘 prompt/response/email/token；可选 `--event-log` 仅记录结构化允许字段（事件名、池、决策、租约 ID、等待毫秒、退出码、模型分类等）。
- **默认上限 4+4**：代理永远不调用 `set_manual_cap(6)`；`manual_cap=6` 仍需人工显式确认（`confirm=True`）。

## 用法示例（未来人工接入时）

```bash
# Codex app-server（Astra 池）
/home/allen/Projects/agy-account-pool/scripts/pool-stdio-proxy \
  --protocol codex \
  --state-dir /path/to/private-state \
  --event-log /path/to/proxy-events.jsonl \
  -- codex app-server

# AGY ACP（Neon 池）
/home/allen/Projects/agy-account-pool/scripts/pool-stdio-proxy \
  --protocol acp \
  --state-dir /path/to/private-state \
  --event-log /path/to/proxy-events.jsonl \
  -- agy acp
```

常用参数：

- `--framing {auto,ndjson,lsp}`：线协议帧格式（默认 `auto`）
- `--default-model MODEL`：请求未携带且会话未声明模型时的回退提示
- `--force-pool {astra,neon}`：将未知/缺省模型纳入对应协议池（明确其他模型仍透传）
- `--no-sync-live`：关闭实时只读配额快照采样（离线测试/演示用）
- `--wait-timeout SEC`：单请求最大排队等待时间（默认 `300.0`）
- `--drain-grace SEC`：客户端 EOF 或退出时等待后端排空的宽限秒数（默认 `2.0`）

## 仍需接入条件（当前未生效）

1. **Orca 启动器配置**：需在 Orca 侧确认或新增专用 stdio 启动配置，把 `codex app-server` / `agy acp` 显式指向 `scripts/pool-stdio-proxy --protocol codex|acp -- ...`，并先做单窗灰度验收。
2. **统一状态目录与权限**：需确定多窗口共享的私有 `--state-dir` 路径（确保本机所有受控启动器指向同一目录且目录权限仅当前用户可读写）。
3. **非 stdio 入口覆盖**：若 Orca 或终端 CLI 还存在非 stdio/直连请求路径，该代理不会覆盖，需另行在客户端入口或受控 wrapper 接入。
4. **真实切号授权**：Astra 当前无已授权自动切号 CLI；Neon 的切号锁定逻辑也未在本代理中自动触发。本代理仅提供限流排队、租约心跳与故障释放保护。
5. **模型命名校验**：首次灰度时需核对 Orca 实际发出的 `thread/start`、`session/new`、`session/set_config_option` 等字段格式，确认目标模型被准确归类而非误透传。

## 回滚方式

本交付全部为工作区内未跟踪新增文件，未修改任何受跟踪文件、服务、`PATH` 或系统配置。回滚只需删除以下新增文件：

- `agy_follow_lib/stdio_pool_proxy.py`
- `scripts/pool-stdio-proxy`
- `tests/test_stdio_pool_proxy.py`
- `docs/dual-pool-stdio-proxy.md`
- `docs/evidence-pool44-1231-stdio.txt`
