# QQBot「自动获取聊天 ID」生命周期执行与验收报告

- **日期**：2027-01-01
- **基线 HEAD**：`b6cee495f5523ea2d045478fc2802b06bee5b0f3`（未提交工作树变更）
- **范围约定**：本次生命周期仅覆盖 **QQBot「自动获取聊天 ID」修改范围**，不对全仓执行（全仓既有问题仅列为范围外观察项，不阻塞本次改动）。
- **整体验收结论（本次修改范围）**：**代码 / 单测 / 契约 / 构建 / 独立复查 / 隔离浏览器走查 = PASS；真实 QQ 开放平台线上联调 = BLOCKED（待真实凭据）**
  - **QQBot 修改范围（代码 / Mock 单测 / 构建 / 契约文档 / 独立复查 / 隔离浏览器走查）**：✅ 全部闭环。
  - **范围外观察项（F-3）**：仓库既有的 8 项全库基础设施问题（见 [docs/ops/foundation.md](file:///e:/Projects/lite-plus-next/docs/ops/foundation.md) 第二节），本次未改动、不阻塞本次 QQBot 功能。
  - **外部环境门禁**：真实 QQ 开放平台联调 `BLOCKED`（无测试机器人凭据）；Windows `CGO_ENABLED=0` 未跑 `-race`。

---

## 1. 生命周期阶段账本（Ledger）

| 阶段 | 状态 | 输出 / 证据 | 备注 |
|---|---|---|---|
| 选型 | ✅（追溯） | 复用仓库已有 `github.com/coder/websocket v1.8.14` + `netguard`，采用临时 120s WebSocket Gateway 监听 + 可选被动回复（零 DB 迁移） | 避免要求用户另搭脚本/ngrok |
| 设计 / 适配 | ✅ | [adaptation-checklist.md](file:///e:/Projects/lite-plus-next/docs/ops/adaptation-checklist.md)、[foundation.md](file:///e:/Projects/lite-plus-next/docs/ops/foundation.md)、[review-checklist.md](file:///e:/Projects/lite-plus-next/docs/ops/review-checklist.md)、[agent-roster.md](file:///e:/Projects/lite-plus-next/docs/ops/agent-roster.md) | 已剔除所有 TKtermial 专属条款 |
| 执行 | ✅ | `qqbot_discover.go`、`qqbot.go`、`telegram.go`、`handler.go`、`app.go`、`types.ts`、`endpoints.ts`、`NotifyPage.tsx`、`openapi.yaml`、`wiki/` | 原实现先于生命周期文档完成，本轮已补齐流程与修复 |
| 独立代码审查（Round 1） | ✅ | fresh `research` 子代理（`e734320a-3825-4292-bdfc-e92b59846c33`） | 发现 2 High / 5 Medium / 6 Low + Nit，已全部修复 |
| 独立 Foundation + Data-Ops 审计（Round 2） | ✅（出具报告） | fresh `research` 子代理（`ea69a89d-7ebf-4761-8fa2-1c390f26f7c5`，原样附双门禁块） | 发现 F-1~F-4、I-1~I-4、M-1~M-5 |
| 修复 + 独立 Scoped Re-Review（Round 3） | ✅ | fresh `research` 子代理（`af34e048-a464-4173-b515-e3904f687f79`） | 本次范围内 F-1/F-2/I-1/I-2/I-3/I-4/M-1/M-3/M-4 全部闭环 ✅；F-4 文档同步本次已完成；F-3 归为范围外观察项 |
| 测试与构建验证 | ✅ | 见第 3 节命令输出 | `CGO_ENABLED=0` 限制 `-race` |
| 验收（隔离浏览器走查） | ✅ | 隔离 `lite-panel` + 独立临时 DB + Mock QQ OpenAPI/WS 网关（`127.0.0.1:18765`），1280×800 桌面视口 | 发现并修复 2 项真实问题（`getAppAccessToken` 误脱敏、`复制` 回退与反馈/卡片排版），复核通过后已清理进程与临时文件 |
| 验收（真实 QQ 开放平台） | **BLOCKED** | 待真实 QQ 测试机器人凭据 | 不用 Mock 冒充真机通过 |

---

## 2. 闭环记录（独立复查证据）

- **F-1（停机取消 `StopQQBotDiscover` + 被动回复 `replyWG`）**：⚠️ → **✅**（`panel/internal/app/app.go:390-392`、`panel/internal/notify/qqbot_discover.go:552-564`，复查代理 `af34e048`）
- **F-2（凭据变更/清除清理 `qqDiscover` + `qqTokenCacheGen` 防脏回填）**：⚠️ → **✅**（`panel/internal/notify/qqbot.go:261-265,583,598,715`，复查测试 `TestQQBotDiscoverCredentialChangeRetentionAndTokenGen` PASS；本轮并已补齐 `useSaveQQBotConfigMutation` invalidate `['notify', 'qqbot', 'discover']`）
- **F-4（契约与文档同步）**：`docs/openapi.yaml`、`wiki/Management-API.md`、`wiki/Monitoring-and-Alerts.md` 已闭环 ✅；`docs/ops/adaptation-checklist.md` 与 `docs/ops/foundation.md` 已同步现状并移除死链 ✅（本报告即目标路径）。
- **I-1 / I-2 / I-3 / I-4 / M-1 / M-3 / M-4**：全部经独立复查代理 `af34e048` 核验闭环 ✅。
- **F-3（8 项全库既有问题）**：已按用户要求划归为**范围外观察项**（本次未改动、不阻塞本次 QQBot 修改），详见 `docs/ops/foundation.md` 第二节。

---

## 3. 验证命令与退出码

| 命令 | 退出码 | 结果摘要 |
|---|---|---|
| `go vet ./panel/internal/notify/... ./panel/internal/app/... ./panel/cmd/lite-panel/...` | `0` | 无告警 |
| `go test -count=1 ./panel/internal/notify/... ./panel/internal/app/...` | `0` | `notify` 全部通过（含 `TestQQBotDiscover*` 8 项 + `TestQQBot*` 2 项） |
| `go build ./panel/cmd/lite-panel`（临时输出后已清理） | `0` | 构建成功 |
| `web`: `npm run typecheck` | `0` | `tsc --noEmit` 通过 |
| `web`: `npm run lint` | `0` | `eslint .` 通过 |
| `web`: `npm run test` | `0` | 9 个测试文件 / 52 项用例全部通过 |
| `web`: `npm run build` | `0` | Vite 生产构建通过 |
| `go test -race` | 未执行 | Windows `CGO_ENABLED=0` 环境限制（需在 Linux/CGO CI 补跑） |

> 注：最后一次微调仅在 `web/src/api/endpoints.ts` 的 `useSaveQQBotConfigMutation.onSuccess` 增加 1 行 `invalidateQueries({ queryKey: ['notify', 'qqbot', 'discover'] })`，将在收尾命令中再次执行 `npm run typecheck && npm run lint`。

---

## 4. 需用户决策 / 后续动作

1. **提交 / PR**：本次 QQBot 修改范围内的代码、测试、契约与文档均已闭环；如无需先做真机联调，即可提交/开 PR（全仓 `F-3` 不阻塞本次改动，可后续按需单独开任务）。
2. **真机联调（可选 / 当前 `BLOCKED`）**：若有测试用 QQ 机器人 `AppID` / `ClientSecret`，或部署后在 QQ 中实际发消息验证，即可把真机项从 `BLOCKED` 转为 `PASS`。
3. **非阻塞增强项（可进 backlog）**：`ClearQQBotDiscover()` 等待 `sess.done`、409 超时分支与审计 `target_type` 单测、`NotifyPage` 初始轮询失败提示与「重新监听」按钮 `title`。
