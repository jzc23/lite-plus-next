# Lite-Plus Next Agent 角色清单与派发规则

> 适配自 `project-lifecycle`，对应当前 Antigravity 运行时工具能力。

| 角色 | 运行时工具 / Subagent 类型 | 权限 | 职责与限制 |
|---|---|---|---|
| 控制器（Controller） | 主会话（不复用实现上下文做自审） | 编排、文档、ledger、门禁执行 | 负责流程推进、派发独立代理、汇总结论；不得自审替代独立评审，不得自行把 `⚠️` 改为 `✅` |
| 实现者（Implementer） | 独立 `self` 子代理（或当前已写入实现需补流程时标记追溯来源） | 读写 + 命令 | 严格按 Task 简报与修复项修改，不顺手重构，提交客观命令输出 |
| 独立审计 / 评审（Reviewer / Auditor） | fresh `research` 子代理（只读，不带实现者推理前提） | 只读 + 检索 | 每次必须原样附带 `foundation-gate-block.txt`；涉数据/秘密/配置任务必须同时原样附带 `data-operation-gate-block.txt` |
| 平台红队 / 浏览器验收（Red-Team / UI Verifier） | fresh `browser` 子代理（仅在启动隔离本地实例后） | 浏览器交互 + 截图 | 以首次使用者身份完成主流程并检查五态、焦点、错误与恢复入口；不得用 jsdom 替代真实浏览器 |
| 定向复审（Scoped Re-review） | fresh `research` 子代理 | 只读 | 复核修复轮后的 open findings 与 `⚠️` 闭环，核对复查命令与证据输出 |

## 运行时限制记录

- **Model 档位**：`invoke_subagent` 默认使用 `inherit`（`browser` 子代理默认 `flash`），按会话规则不擅自切换模型。
- **Race 检测**：当前 Windows 开发环境 `CGO_ENABLED=0`，`go test -race` 无法执行，仅可在 CI（Linux + CGO）或如实记录为限制。
- **外部凭据**：当前无真实 QQ 开放平台测试机器人凭据，真实 QQ 端到端收发验收需标记 `BLOCKED`。
