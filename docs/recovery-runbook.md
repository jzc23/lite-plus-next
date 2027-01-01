# 管理员账号本地 CLI 恢复手册 (`lite-panel admin`)

本手册用于管理员忘记用户名/密码、丢失 TOTP 设备或需要紧急吊销全部 Web 会话时，通过**受控本地 CLI** 安全恢复访问权限。

> **安全边界说明**
> - `lite-panel admin` 是严格独立的本地入口，**不会**启动 HTTP/TLS 服务、**不会**生成 `master.key`（仅在发送离线 Telegram 通知时**只读加载**既有 `master.key`）、**不会**创建 `panel.port` 或自动建库迁移。
> - **严禁**通过 `--password`、`--password-env` 或位置参数传递明文密码，CLI 会直接拒绝。
> - 写操作默认在修改前通过 `VACUUM INTO` 生成 `panel.db.bak-<UTC时间戳>` 快照；磁盘空间紧张时才应使用 `--no-backup`。
> - 离线 Telegram 通知仅在写操作提交成功后单次发送（0 重试、5s 超时），失败不会回滚已提交的数据库变更；若使用 `LITE_MASTER_KEY_HEX` 环境变量，其值必须为**严格 64 位十六进制字符**。

---

## 一、通用环境变量与旗标

| 旗标 | 环境变量回退 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--data-dir` | `LITE_DATA_DIR` | `./data` | 面板数据目录 |
| `--db` | `LITE_DB_PATH` | `<data-dir>/panel.db` | SQLite 数据库文件路径（拒绝 symlink） |
| `--master-key-file` | `LITE_MASTER_KEY_FILE` | `<data-dir>/master.key` | 主密钥文件（仅用于解密 Telegram Bot Token） |
| `--backup-dir` | — | `--db` 所在目录 | 写前 `.bak-*` 快照目录 |
| `--no-backup` | — | `false` | 跳过写前 `VACUUM INTO` 备份 |
| `--no-notify` | — | `false` | 跳过离线 Telegram 通知 |
| `--yes` | — | `false` | 非交互模式下跳过破坏性操作确认 |
| `--allow-root` | — | `false` | 允许 root 修改非 root 属主 DB（完成后自动恢复属主与权限） |
| `--json` | — | `false` | 输出不含任何秘密字段的结构化 JSON |

---

## 二、Linux systemd 部署

> **强烈建议**始终通过 `sudo -u lite-panel` 以服务属主身份执行，避免生成 root 属主的 WAL/SHM 或备份文件。

### 1. 查看当前账号状态（严格只读）
```bash
sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin status \
  --data-dir /opt/lite-plus-panel/data
```
JSON 输出：
```bash
sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin status \
  --data-dir /opt/lite-plus-panel/data --json
```

### 2. 重置密码（交互无回显，推荐）
```bash
sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin reset-password \
  --data-dir /opt/lite-plus-panel/data
```
非交互管道输入（通过 `--password-stdin`，避免把密码写入 shell history）：
```bash
read -rs NEW_PW && printf '%s\n' "$NEW_PW" | \
  sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin reset-password \
    --data-dir /opt/lite-plus-panel/data --password-stdin; unset NEW_PW
```
常用可选参数：
- `--enable-password=false`：仅更新密码哈希，不自动开启密码登录（默认为 `true`）。
- `--revoke-sessions=false`：保留当前活跃 Web 会话（默认为 `true`，即吊销全部会话）。

### 3. 修改管理员用户名
```bash
sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin set-username \
  --data-dir /opt/lite-plus-panel/data --username admin-new
```
（如不想吊销当前已登录会话，可附加 `--keep-sessions`。）

### 4. 重新启用密码登录
```bash
sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin enable-password \
  --data-dir /opt/lite-plus-panel/data
```

### 5. 禁用 TOTP 2FA（丢失验证器）
```bash
sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin disable-totp \
  --data-dir /opt/lite-plus-panel/data
```
可选参数：`--keep-sessions`（默认会吊销全部活跃 Web 会话；附加此旗标可保留现有会话）。
> 若输出提示 `WARNING: Cloudflare SSH_SECRET_KV still retains the old TOTP secret`，请在恢复登录后台后立即前往 Cloudflare / SSH 相关设置页清理或重新同步 `SSH_SECRET_KV`。

### 6. 吊销全部 Web 会话（保留 API Token）
```bash
sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin revoke-sessions \
  --data-dir /opt/lite-plus-panel/data
```

### 7. 必须执行的重启步骤
执行 `reset-password` 或 `revoke-sessions` 后，**务必重启面板服务**以清空进程内存中的 `RateLimiter` 锁定计数与在途 2FA 挑战：
```bash
sudo systemctl restart lite-panel
```

---

## 三、Docker 部署

将容器名替换为你实际使用的名称（下例使用占位名 `lite-plus-next-panel`）。

### 1. 查看状态（只读）
```bash
docker exec lite-plus-next-panel /app/lite-panel admin status
```

### 2. 重置密码（交互 TTY）
```bash
docker exec -it lite-plus-next-panel /app/lite-panel admin reset-password
```
非交互 stdin：
```bash
read -rs NEW_PW && printf '%s\n' "$NEW_PW" | \
  docker exec -i lite-plus-next-panel /app/lite-panel admin reset-password --password-stdin; unset NEW_PW
```

### 3. 其他常用子命令
```bash
docker exec -it lite-plus-next-panel /app/lite-panel admin set-username --username admin-new
docker exec -it lite-plus-next-panel /app/lite-panel admin enable-password
docker exec -it lite-plus-next-panel /app/lite-panel admin disable-totp
docker exec -it lite-plus-next-panel /app/lite-panel admin revoke-sessions
```
自动化脚本或非 TTY 执行破坏性命令（`enable-password` / `disable-totp` / `revoke-sessions`）时需显式附加 `--yes`。

### 4. 重启容器清空内存状态
```bash
docker restart lite-plus-next-panel
```

---

## 四、恢复后清理与排障

### 1. 清理恢复备份与崩溃残留
验证新账号/密码可正常登录面板后，及时清理写前生成的 `.bak-*` 快照以及异常中断可能遗留的 `.recovery-bak-*` 临时目录：
```bash
ls -la /opt/lite-plus-panel/data/panel.db.bak-* /opt/lite-plus-panel/data/.recovery-bak-* 2>/dev/null || true
rm -f /opt/lite-plus-panel/data/panel.db.bak-*
rm -rf /opt/lite-plus-panel/data/.recovery-bak-*
```

### 2. 紧急修复数据库文件属主（SEC-12）
若曾误用 `root` 直接操作数据库导致服务无法写入（出现 `SQLITE_READONLY` 或权限拒绝），**请勿使用裸 `chown lite-panel:lite-panel panel.db*`**，必须使用 `find` 限制为数据目录下的普通文件：
```bash
find /opt/lite-plus-panel/data -maxdepth 1 -type f -name 'panel.db*' -exec chown lite-panel:lite-panel {} +
sudo systemctl restart lite-panel
```

### 3. 清理/重同步 Cloudflare `SSH_SECRET_KV`
如果在启用了 Cloudflare SSH TOTP 同步的实例上执行过 `disable-totp`，旧密钥仍会保留在云端 `SSH_SECRET_KV` 中。登录面板后台后：
1. 若继续使用 SSH 2FA，请重新绑定 TOTP 并执行一次同步以覆盖旧值；
2. 若不再使用，请清除对应的 `SSH_SECRET_KV` 条目。

### 4. 跳过离线 Telegram 通知
在无外网或排查通知问题时，可附加 `--no-notify` 避免等待 5s 超时。

### 5. 从 `.bak-*` 快照回滚恢复
如果恢复操作后出现异常，需要回滚到写前生成的 `panel.db.bak-<UTC>-<rand4>` 快照，请严格按以下步骤操作：

1. **停止面板服务**（防止回滚期间并发写入）：
   ```bash
   sudo systemctl stop lite-panel
   # Docker 环境：docker stop lite-plus-next-panel
   ```
2. **隔离当前数据库文件及其 `-wal` / `-shm`（不要直接删除）**：
   ```bash
   DATA_DIR=/opt/lite-plus-panel/data
   ISO_DIR="$DATA_DIR/rollback-isolated-$(date -u +%Y%m%dT%H%M%SZ)"
   sudo mkdir -m 700 -p "$ISO_DIR"
   sudo find "$DATA_DIR" -maxdepth 1 -type f \( -name 'panel.db' -o -name 'panel.db-wal' -o -name 'panel.db-shm' \) -exec mv -t "$ISO_DIR" {} +
   ```
3. **校验备份快照完整性并复制为 `panel.db`**（将 `<BAK_FILE>` 替换为实际备份文件名）：
   ```bash
   BAK_FILE="$DATA_DIR/panel.db.bak-<UTC>-<rand4>"
   # 若系统安装了 sqlite3，可先执行完整性校验：
   sqlite3 "$BAK_FILE" "PRAGMA integrity_check;"
   sudo cp "$BAK_FILE" "$DATA_DIR/panel.db"
   ```
4. **修正属主与权限为 `0600`**（SEC-12：严禁裸 `chown ... panel.db*`）：
   ```bash
   sudo chmod 600 "$DATA_DIR/panel.db"
   sudo find "$DATA_DIR" -maxdepth 1 -type f -name 'panel.db*' -exec chown lite-panel:lite-panel {} +
   ```
5. **重启面板服务**：
   ```bash
   sudo systemctl start lite-panel
   # Docker 环境：docker start lite-plus-next-panel
   ```
6. **验证登录与业务状态正常**：
   ```bash
   sudo -u lite-panel /opt/lite-plus-panel/lite-panel admin status --data-dir "$DATA_DIR"
   ```
7. **确认无误后清理隔离目录与旧备份文件**：
   ```bash
   sudo rm -rf "$ISO_DIR"
   sudo rm -f "$DATA_DIR"/panel.db.bak-*
   sudo rm -rf "$DATA_DIR"/.recovery-bak-*
   ```

---

## 五、非 root Agent 自升级异常与手动回滚排障

非 root Agent 二进制位于 `/opt/lite-plus-agent/bin/lite-agent`（软链 `/usr/local/bin/lite-agent`），Layer-3 只读崩溃守卫位于 `/usr/local/libexec/lite-agent/prestart-guard.sh`（`root:root 0755`），升级状态文件位于 `/opt/lite-plus-agent/upgrade/state.json`（`0600`）。

### 1. 面板端一键恢复（优先）
- 在「服务器管理 → 编辑服务器 → Agent 升级策略」标签页：
  - **手动回滚**：若新版本已连上主控但代理业务异常，点击「手动回滚至上一版本」（调用 `agent.upgrade.rollback` 还原 `lite-agent.bak` 并重启）。
  - **解除熔断 / 重置状态**：排查完自动回滚原因后，点击「确认异常并重置/解除熔断」（清除 `upgrade_rolled_back_version` 与 `rolled_back`/`failed` 状态）。
  - **刷新主控发布缓存**：点击「刷新主控发布缓存」（`POST /api/v1/servers/upgrade-cache/clear`）清除主控 `<dataDir>/releases/` 中的 `checksums.txt` 与旧二进制缓存。

### 2. 节点本地手工回滚（节点已离线无法连回主控）
```bash
sudo systemctl stop lite-plus-agent
sudo mv -f /opt/lite-plus-agent/bin/lite-agent.bak /opt/lite-plus-agent/bin/lite-agent
sudo chown lite-agent:lite-agent /opt/lite-plus-agent/bin/lite-agent
sudo chmod 0755 /opt/lite-plus-agent/bin/lite-agent
sudo rm -f /opt/lite-plus-agent/upgrade/state.json
sudo systemctl start lite-plus-agent
```

### 3. 老节点从只读 `/usr/local/bin/lite-agent` 迁移
执行一次官方升级脚本即可自动迁移二进制路径与只读 `ExecStartPre` 守卫（保留现有 Token 与数据目录）：
```bash
curl -fsSL https://<panel>/install-agent.sh | sudo bash -s -- --upgrade
```
