import { describe, expect, it } from 'vitest';
import {
  buildFirewallSourceOptions,
  formatFirewallRuleSourceDisplay,
  parseFirewallSourceToken,
} from './firewallSources';

describe('firewallSources helpers', () => {
  it('parses GeoIP include/exclude and bare/CIDR IPv4 & IPv6 tokens', () => {
    expect(parseFirewallSourceToken('geoip:cn')).toEqual({
      kind: 'geoip',
      code: 'cn',
      normalized: 'geoip:cn',
    });
    expect(parseFirewallSourceToken('!geoip:CN')).toEqual({
      kind: 'geoip_not',
      code: 'cn',
      normalized: '!geoip:cn',
    });
    expect(parseFirewallSourceToken('203.0.113.10')).toEqual({
      kind: 'cidr',
      cidr: '203.0.113.10/32',
      stack: 'v4',
      normalized: '203.0.113.10/32',
    });
    expect(parseFirewallSourceToken('198.51.100.0/24')).toEqual({
      kind: 'cidr',
      cidr: '198.51.100.0/24',
      stack: 'v4',
      normalized: '198.51.100.0/24',
    });
    expect(parseFirewallSourceToken('2001:db8::1')).toEqual({
      kind: 'cidr',
      cidr: '2001:db8::1/128',
      stack: 'v6',
      normalized: '2001:db8::1/128',
    });
    expect(parseFirewallSourceToken('not-an-ip').kind).toBe('invalid');
  });

  it('builds include and exclude GeoIP dropdown options including China Mainland', () => {
    const opts = buildFirewallSourceOptions([
      { code: 'cn', description: '中国大陆', category: '区域' },
      { code: 'jp', description: '日本', category: '区域' },
    ]);
    expect(opts.some((o) => o.value === 'geoip:cn')).toBe(true);
    expect(opts.some((o) => o.value === '!geoip:cn')).toBe(true);
    expect(opts.some((o) => o.value === 'geoip:jp')).toBe(true);
  });

  it('formats GeoIP rules with empty source string accurately for FirewallPage echo', () => {
    expect(
      formatFirewallRuleSourceDisplay({ source: '', source_kind: 'geoip', source_ref: 'cn' }),
    ).toEqual({
      text: 'geoip:cn',
      badge: '仅放行 中国大陆',
      isGeo: true,
    });
    expect(
      formatFirewallRuleSourceDisplay({ source: '', source_kind: 'geoip_not', source_ref: 'cn' }),
    ).toEqual({
      text: '!geoip:cn',
      badge: '排除 中国大陆',
      isGeo: true,
    });
    expect(formatFirewallRuleSourceDisplay({ source: '' })).toEqual({
      text: '0.0.0.0/0 (全部)',
      isGeo: false,
    });
  });
});
