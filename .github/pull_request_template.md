## 改动说明

- 简述本次修改解决的问题或新增的能力
- 关联 Issue（如适用）：`Fixes #`

## 检查清单

- [ ] PR 范围尽量单一，不包含无关的依赖或格式化改动
- [ ] 已补充或更新对应测试
- [ ] 若涉及鉴权、反向代理请求头、命令拼接或防火墙规则，已校验信任边界与非法输入
- [ ] 若涉及数据库写入，已保证原子性（事务）并正确处理/记录错误

## 本地验证

- [ ] `go vet -tags "with_utls,with_quic,with_gvisor" ./...`
- [ ] `go test -count=1 -tags "with_utls,with_quic,with_gvisor" ./...`
- [ ] `cd web && npm run typecheck && npm run lint && npm run test && npm run build`
- [ ] `cd cf-worker && npm run typecheck && npm test`
