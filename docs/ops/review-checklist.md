# Lite-Plus Next 评审清单（adapted from `project-lifecycle`）

## 任务类型 → 技能 / 门禁

| 任务类型 | 必需技能 / 门禁 | 必带审查块 | 自动化门禁 |
|---|---|---|---|
| 后端功能 / API / 网络 | `systematic-debugging`（缺陷）、`code-review-skill`（按需）；独立 `research` 审查 | `foundation-gate-block.txt` | `go vet -tags with_utls,with_quic,with_gvisor ./...`、`go test -count=1`、`go build` |
| 涉数据 / 秘密 / 配置 / 缓存 | 同上 + `data-operations.md`（D0–D8 + 16 项自检） | `foundation-gate-block.txt` + `data-operation-gate-block.txt` | 增加失败注入、脱敏、并发/生命周期、权限/损坏/回滚断言 |
| 前端 UI / 交互 | `frontend-design-pro` / `oil-ui`（按需）；UX 五态与焦点/无障碍审查 | `foundation-gate-block.txt` | `web`: `npm run typecheck`、`npm run lint`、`npm run test`、`npm run build` |
| 操作链路（外连、状态机、副作用） | 韧性审查 A-E（异常矩阵、恢复不变式、挑战者、放行条件） | `foundation-gate-block.txt` | 至少 2 条失败路径恢复测试 |
| 验收 / 放行 | 隔离实例实测 + 平台红队首次使用者走查 + 收尾清理 | `foundation-gate-block.txt`（涉数据另加 `data-operation-gate-block.txt`） | 不可执行的真实外部环境必须显式标 `BLOCKED` |

## D. 地基完整性审查（强制）

1. 主流程是否端到端可完成（非仅 happy path）？
2. 目标平台基础能力与入口是否齐全（网络/鉴权/剪贴板降级/跨环境）？
3. UI/API 入口是否可发现、无隐藏路径？
4. 信任边界、失败状态、恢复入口是否成立？
5. 缺口不得进 backlog、不得标 Minor；标 ⚠️ 必须附复查命令、输出/退出码、证据路径、独立复查人/代理与结论。

## 术语与红线

- 禁止原生 `alert` / `confirm` / `prompt`。
- 秘密（`client_secret`、`access_token`、`bot_token`、`send_key`）不得明文落盘、入日志、入错误、入报告或入截图。
- `CGO_ENABLED=0` 环境无法运行 `go test -race`，须在测试证据中如实注明限制，不得声称已通过 race 检测。
- 未提供真实 QQ 开放平台凭据时，真实 QQ 端到端联调必须标记 `BLOCKED`，不得用 Mock 冒充真机通过。
