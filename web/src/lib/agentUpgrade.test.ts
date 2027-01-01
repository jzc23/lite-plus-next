import { describe, expect, it } from 'vitest';
import type { ServerItem } from '../api/types';
import {
  filterStageableServers,
  formatVersionLabel,
  getUpgradeBadge,
  summarizeBatchUpgradeResult,
} from './agentUpgrade';

function makeServer(overrides: Partial<ServerItem> = {}): ServerItem {
  return {
    uuid: 'srv-1',
    name: 'jp-node-1',
    tags: '',
    weight: 1,
    region: 'JP',
    region_override: '',
    public_remark: '',
    private_remark: '',
    hidden: false,
    bandwidth_text: '1 Gbps',
    ipv4: '1.2.3.4',
    ipv6: '',
    dial_stack: 'ipv4',
    ssh_port: 22,
    ssh_whitelist_enabled: false,
    traffic_limit_bytes: 0,
    traffic_limit_type: 'sum',
    traffic_reset_day: 1,
    billing_price_micros: 0,
    billing_currency: 'USD',
    billing_cycle_days: 30,
    billing_expired_at: null,
    auto_renewal: false,
    online: true,
    last_seen_at: null,
    agent_version: '3.0.0',
    panel_version: '3.2.0',
    upgrade_available: true,
    upgrade_status: 'idle',
    capabilities: { self_upgrade: true },
    ...overrides,
  };
}

describe('agentUpgrade helpers', () => {
  it('formats version labels consistently', () => {
    expect(formatVersionLabel('3.2.0')).toBe('v3.2.0');
    expect(formatVersionLabel('v3.2.0')).toBe('v3.2.0');
    expect(formatVersionLabel('')).toBe('');
  });

  it('surfaces rolled_back and failed badges even when server is offline', () => {
    const rb = getUpgradeBadge(
      makeServer({
        online: false,
        upgrade_status: 'rolled_back',
        upgrade_rolled_back_version: '3.2.0',
        upgrade_error: 'watchdog timeout',
      }),
    );
    expect(rb?.variant).toBe('error');
    expect(rb?.label).toContain('v3.2.0');

    const fail = getUpgradeBadge(
      makeServer({
        online: false,
        upgrade_status: 'failed',
        upgrade_error: 'sha256 mismatch',
      }),
    );
    expect(fail?.variant).toBe('error');
    expect(fail?.label).toBe('升级失败');
  });

  it('excludes already staged, busy, or rolled_back nodes from batch stageable list', () => {
    const list = [
      makeServer({ uuid: 'a', upgrade_status: 'idle' }),
      makeServer({ uuid: 'b', upgrade_status: 'staged' }),
      makeServer({ uuid: 'c', upgrade_status: 'staging' }),
      makeServer({ uuid: 'd', upgrade_status: 'rolled_back' }),
      makeServer({ uuid: 'e', upgrade_status: 'failed' }),
      makeServer({ uuid: 'f', capabilities: { self_upgrade: false } }),
    ];
    expect(filterStageableServers(list).map((s) => s.uuid)).toEqual(['a', 'e']);
  });

  it('reports partial and full batch failures with per-node details instead of swallowing errors', () => {
    const partial = summarizeBatchUpgradeResult(
      {
        items: [
          { server_uuid: 'a', server_name: 'node-a', ok: true, state: 'staged' },
          { server_uuid: 'b', server_name: 'node-b', ok: false, detail: 'sha256 mismatch' },
        ],
      },
      '静默预下载',
    );
    expect(partial.notice).toBeNull();
    expect(partial.error).toContain('部分失败');
    expect(partial.error).toContain('node-b: sha256 mismatch');

    const allOk = summarizeBatchUpgradeResult(
      {
        items: [{ server_uuid: 'a', server_name: 'node-a', ok: true, state: 'staged' }],
      },
      '静默预下载',
    );
    expect(allOk.error).toBeNull();
    expect(allOk.notice).toContain('1/1');
  });
});
