import type { BatchUpgradeServersResponse, ServerItem } from '../api/types';

export interface UpgradeBadgeInfo {
  label: string;
  variant: 'primary' | 'success' | 'warning' | 'error' | 'muted';
  title?: string;
}

export function formatVersionLabel(ver?: string): string {
  const clean = (ver || '').trim();
  if (!clean) return '';
  return clean.startsWith('v') || clean.startsWith('V') ? clean : `v${clean}`;
}

export function getUpgradeBadge(s: ServerItem): UpgradeBadgeInfo | null {
  const st = (s.upgrade_status || 'idle').toLowerCase();
  // Always surface terminal/in-progress failure or rollback states even when a node is offline.
  if (st === 'rolled_back') {
    return {
      label: s.upgrade_rolled_back_version
        ? `已回滚 (${formatVersionLabel(s.upgrade_rolled_back_version)})`
        : '已自动回滚',
      variant: 'error',
      title: s.upgrade_error || '新版启动异常，已自动回退到上一稳定版本并触发熔断',
    };
  }
  if (st === 'failed') {
    return {
      label: '升级失败',
      variant: 'error',
      title: s.upgrade_error || '升级校验或下载失败，当前业务未受影响',
    };
  }
  if (st === 'applying' || st === 'verifying') {
    return {
      label: '升级验证中...',
      variant: 'primary',
      title: '正在切换新版并执行健康自检，异常将自动回滚',
    };
  }
  if (!s.online) return null;

  if (st === 'staging') {
    return {
      label: '预下载中...',
      variant: 'primary',
      title: '正在静默下载并校验新版 Agent，不影响当前连接',
    };
  }
  if (st === 'waiting_idle') {
    const conns = s.active_proxy_conns ?? 0;
    return {
      label: conns > 0 ? `待空闲 (${conns} 连接)` : `待空闲 (${s.idle_seconds ?? 0}s)`,
      variant: 'warning',
      title: `已预下载 ${formatVersionLabel(s.upgrade_staged_version)}，等待全部代理与中转连接归零并满足空闲阈值后自动切换`,
    };
  }
  if (st === 'staged' && s.upgrade_staged_version) {
    return {
      label: `已就绪 ${formatVersionLabel(s.upgrade_staged_version)}`,
      variant: 'success',
      title: '新版已完成 SHA256 与离线预检，可随时点击「升级」在 1~3 秒内完成切换',
    };
  }
  if (s.upgrade_available) {
    if (!s.capabilities?.self_upgrade) {
      return {
        label: '旧目录需迁移',
        variant: 'muted',
        title:
          '当前节点仍运行在只读 /usr/local/bin，请在「部署命令」弹窗复制 --upgrade 迁移命令执行一次',
      };
    }
    return {
      label: `可升级 ${formatVersionLabel(s.panel_version)}`,
      variant: 'primary',
      title: `当前 ${formatVersionLabel(s.agent_version)}，主控目标版本 ${formatVersionLabel(s.panel_version)}`,
    };
  }
  return null;
}

/**
 * Selects nodes eligible for a one-click batch pre-download (excludes already staged/busy/rolled-back nodes).
 */
export function filterStageableServers(servers: ServerItem[]): ServerItem[] {
  return servers.filter((s) => {
    if (!s.online || !s.upgrade_available || !s.capabilities?.self_upgrade) {
      return false;
    }
    const st = s.upgrade_status || 'idle';
    return st === 'idle' || st === 'failed';
  });
}

export function summarizeBatchUpgradeResult(
  res: BatchUpgradeServersResponse,
  actionLabel: string,
): { notice: string | null; error: string | null } {
  const total = res.items.length;
  if (total === 0) {
    return { notice: `暂无需要执行「${actionLabel}」的在线节点`, error: null };
  }
  const okItems = res.items.filter((i) => i.ok);
  const failItems = res.items.filter((i) => !i.ok);
  if (failItems.length === 0) {
    return {
      notice: `批量${actionLabel}完成：${okItems.length}/${total} 台节点全部成功`,
      error: null,
    };
  }
  const failDetail = failItems
    .slice(0, 4)
    .map((f) => `${f.server_name || f.server_uuid}: ${f.detail || '失败'}`)
    .join('；');
  const suffix = failItems.length > 4 ? ` 等 ${failItems.length} 台` : '';
  if (okItems.length === 0) {
    return {
      notice: null,
      error: `批量${actionLabel}全部失败（0/${total}）：${failDetail}${suffix}`,
    };
  }
  return {
    notice: null,
    error: `批量${actionLabel}部分失败（成功 ${okItems.length}/${total}，失败 ${failItems.length}）：${failDetail}${suffix}`,
  };
}
