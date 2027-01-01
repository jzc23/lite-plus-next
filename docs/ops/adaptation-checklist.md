# Lite-Plus Next 项目适配清单（`project-lifecycle`）

> **说明**：本清单将 `project-lifecycle` 交付流程适配至 `lite-plus-next` 仓库；所有事实均来自当前仓库，不包含任何 TKtermial 专属条款、测试主机、凭证或私有数据。

| 项目 | Lite-Plus Next 事实 | 证据 / 路径 | 状态 |
|---|---|---|---|
| 技术选型 | Go 1.27.4（`CGO_ENABLED=0`）单根模块 + SQLite（`modernc.org/sqlite`，WAL + 外键）+ React 19 / TypeScript / Vite 6 / Tailwind 3.4 / TanStack Query 5 + 双内核 Agent（`sing-box` + `xray-core`）+ CF Worker | `go.mod`、`web/package.json`、`docs/CONTRACTS_LOCKED.md` | ✅ |
| 平台范围 | 面板后端与 Agent 面向 Linux 服务端（本地开发环境含 Windows PowerShell 5.1）；管理端 Web SPA；Cloudflare Pages/Worker 边缘端 | `.github/workflows/ci.yml`、`Dockerfile`、`web/`、`cf-worker/` | ✅ |
| 术语 / 文案 | QQ 机器人通知渠道（`qqbot`）、单聊 `c2c`（`user_openid`）、群聊 `group`（`group_openid`）、频道子频道 `channel`（`channel_id`）；禁用原生 `alert`/`confirm` 弹窗，统一内联反馈与确认 | `docs/CORE_FEATURES_SPEC.md`、`web/src/pages/NotifyPage.tsx`、`panel/internal/notify/qqbot.go` | ✅ |
| 设计规格 | CSS 变量令牌（light + `.dark`）、`Pill` / `Card` / `Button` / `Input` 原语；`docs/CONTRACTS_LOCKED.md` 第 6 节 | `web/src/styles/`、`web/src/components/ui/`、`docs/CONTRACTS_LOCKED.md` | ✅ |
| ops 文档 | `docs/ops/foundation.md`、`docs/ops/review-checklist.md`、`docs/ops/agent-roster.md`、`docs/ops/adaptation-checklist.md`；故障恢复手册 `docs/recovery-runbook.md` | `docs/ops/`、`docs/recovery-runbook.md` | ✅ |
| Foundation（本次修改范围） | QQBot「自动获取聊天 ID」主流程/入口/SSRF/脱敏/停机取消/凭据联动清理/`openapi.yaml` & `wiki/` 契约同步已由独立 scoped re-review（`af34e048-a464-4173-b515-e3904f687f79`）复查闭环 | `docs/ops/foundation.md`、`docs/plans/2027-01-01-qqbot-discover-lifecycle.md` | ✅ |
| 数据操作（本次修改范围） | QQBot 临时发现会话、内存 token cache（`qqTokenCacheGen`）、`DELETE /discover`、过期 10m 自动清理、凭据变更/清除联动清理已闭环；范围外全仓既有项（`F-3`）仅作观察登记，不阻塞本次改动 | `docs/ops/foundation.md`、`docs/plans/2027-01-01-qqbot-discover-lifecycle.md` | ✅ |
| 验收环境（本次修改范围） | 本地单元/集成测试（`go vet`、`go test`、`go build`、`web` `typecheck`/`lint`/`test`/`build`）及隔离实例浏览器实机走查（1280×800，含 Mock QQ OpenAPI/WS 全路径复核）已通过；真实 QQ 开放平台线上联调无凭据（`BLOCKED`）；Windows `CGO_ENABLED=0` 未跑 `go test -race` | `docs/plans/2027-01-01-qqbot-discover-lifecycle.md` | ⚠️ |
| 技能 / 脚本路径 | 运行时技能目录 `C:\Users\橙先生\.agents\skills\`；子代理通过 `invoke_subagent`（`research` 只读审计、`self` 实现、`browser` 页面交互）调用；无外部 SDD `task-brief` 脚本 | 当前会话工具集 | ✅ |
| 废弃条款 | 不带入 TKtermial 的“主机”禁用词、Tauri `appDirectoriesOverride`、CDP 端口 `9577`、SFTP 冲突三策略、`cargo`/`pnpm` 命令 | 已替换为 Go/Vite/SQLite 事实 | ✅ |
| backlog 边界 | 仅增强/未来能力可进 backlog；F-3 的 8 项全库基础设施缺口按 Foundation/Critical 阻塞记录，不写入 backlog | `docs/ops/review-checklist.md` | ✅ |
| 用户确认 | 用户要求「走生命周期」；高影响边界（是否豁免全库既有债 F-3 以单独放行 QQBot 改动、提供真实 QQ 测试凭据、提交/PR）待用户确认 | 会话记录 | ⚠️ 待用户决策 |
