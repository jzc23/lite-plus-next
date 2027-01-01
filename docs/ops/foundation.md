# Lite-Plus Next 地基完整性清单（范围：本次 QQBot「自动获取聊天 ID」修改）

> 规范路径：`docs/ops/foundation.md`。除非明确要求全仓审计，门禁判定仅针对**本次修改范围**；范围外发现的全仓既有问题单独列为观察项，不作为本次改动的阻塞判定。状态已同步独立审计（`ea69a89d-7ebf-4761-8fa2-1c390f26f7c5`）与独立 scoped re-review（`af34e048-a464-4173-b515-e3904f687f79`）复查结果。

## 一、本次修改范围判定（QQBot「自动获取聊天 ID」）

| 项目 | 目标平台事实 | 当前能力 | 缺口 | 验证方法 / 证据 | 通过判据 | 状态 | 独立复查闭环 |
|---|---|---|---|---|---|---|---|
| 主流程入口 | `/notify` → QQ 机器人 → 填 `AppID` + `ClientSecret`（或复用已保存）→ 点「自动获取聊天 ID」→ QQ 发消息 → 一键填入 → 保存 | 后端 + 前端端到端已实现，且隔离 `lite-panel` + Mock 网关浏览器实机走查（1280×800）已通过（含鉴权失败、C2C/群聊捕获/被动回复/复制/填入/保存、`4014` 意图回落、停止清空） | 仅真实 QQ 开放平台线上联调无测试凭据（`BLOCKED`） | `go test -count=1 ./panel/internal/notify/...`；隔离浏览器走查截图（`final_step_28.png` / `final_step_49.png`） | Mock 与隔离浏览器端到端通过；真实 QQ 凭据联调前标 `BLOCKED` | ⚠️ | 代码/Mock/浏览器走查 ✅；真实 QQ 端 `BLOCKED` |
| 平台基础（QQBot 域） | 出站 HTTPS + WSS（无代理直连、SSRF 防护）、优雅停机取消、非 HTTPS 剪贴板降级 | `netguard` 公网 IP 与重定向校验；`app.Shutdown()` 调用 `StopQQBotDiscover()`；`replyWG` + `hbWG` LIFO 退出；剪贴板失败错误提示 + `select-all`；直连无代理提示已加 | 无（本次修改范围内） | `app.go:390-392`、`qqbot_discover.go:552-564`、`NotifyPage.tsx:2013` | 停机、SSRF、降级提示均成立 | ✅ | `af34e048-a464-4173-b515-e3904f687f79` 确认 ✅ |
| 入口可达 | `/notify` → QQ 机器人 → 目标 ID 行右侧可见按钮；4 个 discover API 已挂载并同步 `docs/openapi.yaml` 与 `wiki/` | 按钮可见、禁用态有 `title` 提示、活跃会话自动重开、提供「清空结果」与「重试查询状态」 | 无 | `handler.go:35-38`、`NotifyPage.tsx:1711-1840`、`docs/openapi.yaml:669-727,1245-1314`、`wiki/Management-API.md:443-446` | 首次使用者可见且文档契约一致 | ✅ | `af34e048-a464-4173-b515-e3904f687f79` 确认 ✅ |
| 安全 / 恢复（QQBot 域） | 4 个 discover 端点全部 `sessionOnly` + CSRF；`MaxBytesReader(1<<20)`；`redactSecretErr`；凭据变更/清除联动清理 `qqDiscover`；`qqTokenCacheGen` 防 in-flight 回填；超时返回 `409 Conflict`；`DELETE /discover` 与 10m 自动擦除 | 全部已实现并有回归测试覆盖 | 无（本次修改范围内） | `TestQQBotDiscoverRoutesSessionAuth`、`TestQQBotDiscoverCredentialChangeRetentionAndTokenGen`、`TestQQBotDiscoverReplyRollbackAndEviction` | QQBot 域无越权/泄露/脏缓存 | ✅ | `af34e048-a464-4173-b515-e3904f687f79` 确认 ✅ |
| 缺口处置 | 本次范围内的所有发现均已修复或显式标 `BLOCKED`；范围外既有问题单独留痕 | 已完成范围区分与文档同步 | 无 | `docs/plans/2027-01-01-qqbot-discover-lifecycle.md` | 状态与真实代码一致、无死链 | ✅ | 账本与代码一致 |

## 二、范围外观察项（全仓既有问题，本次未改动，**不阻塞本次改动**）

以下 8 项为审计期间顺带发现的仓库既有基础设施问题（非本次 QQBot 修改引入，留待用户单独排期）：

| 编号 | 缺口说明 | 代码证据位置 | 严重度 | 状态 |
|---|---|---|---|---|
| F-3.1 | 无主密钥轮换（rotate master key）及存量密文重加密能力 | `shared/crypto/crypto.go` | Foundation / Critical | ❌ 未修复（需独立任务） |
| F-3.2 | 无通用数据库 `backup` / `restore` CLI/API/UI（仅 `admin` 子命令写前快照 `BackupVACUUMInto`） | `panel/cmd/lite-panel/admin.go`、`docs/recovery-runbook.md` | Foundation / Critical | ❌ 未修复（需独立任务） |
| F-3.3 | 生产代码无 DB 损坏检测/修复命令（`PRAGMA integrity_check` 仅出现在测试文件） | `panel/internal/db/` | Foundation / Critical | ❌ 未修复（需独立任务） |
| F-3.4 | `Store.Migrate` 启动自动迁移前未执行 `BackupVACUUMInto` 快照 | `panel/internal/db/db.go:286-422` | Foundation / Critical | ❌ 未修复（需独立任务） |
| F-3.5 | `audit_logs` 无保留/归档/清理策略（长期运行无限增长） | `panel/internal/audit/audit.go` | Foundation / Critical | ❌ 未修复（需独立任务） |
| F-3.6 | `panel.db` 打开/创建时未显式 `chmod 0600`（依赖 umask） | `panel/internal/db/db.go:30-50` | Foundation / Critical | ❌ 未修复（需独立任务） |
| F-3.7 | `scripts/install-panel.sh --uninstall --purge` 无交互确认与备份直接 `rm -rf "$INSTALL_DIR" "$ENV_DIR"` | `scripts/install-panel.sh:189-199` | Foundation / Critical | ❌ 未修复（需独立任务） |
| F-3.8 | `master.key` 首次生成使用 `os.WriteFile` 非原子写（缺临时文件 + fsync + rename） | `shared/crypto/crypto.go:103` | Foundation / Critical | ❌ 未修复（需独立任务） |

## 三、环境阻塞与限制

- **真实 QQ 开放平台联调**：`BLOCKED`（无测试用真实机器人 `AppID` / `ClientSecret`）。
- **隔离浏览器走查**：**✅ 已通过**（隔离 `lite-panel` + Mock QQ OpenAPI/WS 网关，`127.0.0.1:18765`，走查发现并修复了 `getAppAccessToken` 误脱敏与非 HTTPS 复制反馈/卡片排版 2 项问题并完成二次复核，临时进程与目录已清理）。
- **Go race 检测**：当前 Windows 环境 `CGO_ENABLED=0`，`go test -race` 无法运行；需在 Linux/CGO CI 环境补跑。
