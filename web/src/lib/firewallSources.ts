import type { ComboboxOption } from '@/components/ui/combobox';

export interface GeoIpCatalogLite {
  code: string;
  description?: string;
  label?: string;
  category?: string;
}

export const BUILTIN_GEOIP_PRESETS: readonly GeoIpCatalogLite[] = [
  { code: 'cn', description: '中国大陆', category: '常用地区' },
  { code: 'hk', description: '香港', category: '常用地区' },
  { code: 'tw', description: '台湾', category: '常用地区' },
  { code: 'jp', description: '日本', category: '常用地区' },
  { code: 'sg', description: '新加坡', category: '常用地区' },
  { code: 'us', description: '美国', category: '常用地区' },
  { code: 'de', description: '德国', category: '常用地区' },
  { code: 'private', description: '内网 / 保留 IP 段', category: '内网' },
];

export type ParsedFirewallSource =
  | { kind: 'geoip'; code: string; normalized: string }
  | { kind: 'geoip_not'; code: string; normalized: string }
  | { kind: 'cidr'; cidr: string; stack: 'v4' | 'v6'; normalized: string }
  | { kind: 'invalid'; raw: string };

const IPV4_SEGMENT = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_RE = new RegExp(`^${IPV4_SEGMENT}(?:\\.${IPV4_SEGMENT}){3}$`);
const IPV4_CIDR_RE = new RegExp(`^${IPV4_SEGMENT}(?:\\.${IPV4_SEGMENT}){3}\\/(?:3[0-2]|[12]?\\d)$`);
const IPV6_CHARS_RE = /^[0-9a-fA-F:]+$/;

export function parseFirewallSourceToken(rawInput: string): ParsedFirewallSource {
  const raw = rawInput.trim();
  if (!raw) return { kind: 'invalid', raw };

  const lower = raw.toLowerCase();
  if (lower.startsWith('geoip:')) {
    const code = lower.slice('geoip:'.length).trim();
    if (/^[a-z0-9_-]{2,32}$/.test(code)) {
      return { kind: 'geoip', code, normalized: `geoip:${code}` };
    }
    return { kind: 'invalid', raw };
  }
  if (lower.startsWith('!geoip:')) {
    const code = lower.slice('!geoip:'.length).trim();
    if (/^[a-z0-9_-]{2,32}$/.test(code)) {
      return { kind: 'geoip_not', code, normalized: `!geoip:${code}` };
    }
    return { kind: 'invalid', raw };
  }

  if (IPV4_RE.test(raw)) {
    const cidr = `${raw}/32`;
    return { kind: 'cidr', cidr, stack: 'v4', normalized: cidr };
  }
  if (IPV4_CIDR_RE.test(raw)) {
    return { kind: 'cidr', cidr: raw, stack: 'v4', normalized: raw };
  }

  if (raw.includes(':')) {
    const parts = raw.split('/');
    if (parts.length === 1 && IPV6_CHARS_RE.test(parts[0]!)) {
      const cidr = `${parts[0]}/128`;
      return { kind: 'cidr', cidr, stack: 'v6', normalized: cidr };
    }
    if (parts.length === 2 && IPV6_CHARS_RE.test(parts[0]!)) {
      const prefix = Number(parts[1]);
      if (Number.isInteger(prefix) && prefix >= 0 && prefix <= 128) {
        return { kind: 'cidr', cidr: raw, stack: 'v6', normalized: raw };
      }
    }
  }

  return { kind: 'invalid', raw };
}

export function buildFirewallSourceOptions(
  geoips?: readonly GeoIpCatalogLite[] | null,
): ComboboxOption[] {
  const merged = new Map<string, GeoIpCatalogLite>();
  for (const preset of BUILTIN_GEOIP_PRESETS) {
    merged.set(preset.code.toLowerCase(), preset);
  }
  for (const g of geoips ?? []) {
    const code = g.code.trim().toLowerCase();
    if (!code) continue;
    merged.set(code, {
      code,
      description: g.description || g.label || merged.get(code)?.description || code.toUpperCase(),
      category: g.category || merged.get(code)?.category,
    });
  }

  const includeOptions: ComboboxOption[] = [];
  const excludeOptions: ComboboxOption[] = [];
  for (const item of merged.values()) {
    const desc = item.description || item.label || item.code.toUpperCase();
    includeOptions.push({
      value: `geoip:${item.code}`,
      label: `仅放行 ${desc} (geoip:${item.code})`,
      description: item.category ? `${item.category} · nftables GeoIP 集合` : 'nftables GeoIP 集合',
      badge: 'GeoIP',
      keywords: `${item.code} ${desc} geoip:${item.code} 仅放行 白名单`,
    });
    excludeOptions.push({
      value: `!geoip:${item.code}`,
      label: `排除 ${desc} (!geoip:${item.code})`,
      description: `放行除 ${desc} 之外的所有 IP`,
      badge: '排除 GeoIP',
      keywords: `!${item.code} ${desc} !geoip:${item.code} 排除 屏蔽`,
    });
  }

  return [...includeOptions, ...excludeOptions];
}

export function formatGeoIpCodeLabel(
  code: string,
  geoips?: readonly GeoIpCatalogLite[] | null,
): string {
  const norm = code.trim().toLowerCase();
  const fromCatalog = (geoips ?? []).find((g) => g.code.toLowerCase() === norm);
  if (fromCatalog?.description || fromCatalog?.label) {
    return fromCatalog.description || fromCatalog.label || norm.toUpperCase();
  }
  const fromPreset = BUILTIN_GEOIP_PRESETS.find((g) => g.code === norm);
  return fromPreset?.description || norm.toUpperCase();
}

export function splitSourceTokens(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function formatFirewallRuleSourceDisplay(
  rule: { source?: string; source_kind?: string; source_ref?: string },
  geoips?: readonly GeoIpCatalogLite[] | null,
): { text: string; badge?: string; isGeo: boolean } {
  const rawSource = (rule.source ?? '').trim();
  const kind = (rule.source_kind ?? '').trim().toLowerCase();
  const ref = (rule.source_ref ?? '').trim().toLowerCase();

  if (kind === 'geoip' && ref) {
    return {
      text: `geoip:${ref}`,
      badge: `仅放行 ${formatGeoIpCodeLabel(ref, geoips)}`,
      isGeo: true,
    };
  }
  if (kind === 'geoip_not' && ref) {
    return {
      text: `!geoip:${ref}`,
      badge: `排除 ${formatGeoIpCodeLabel(ref, geoips)}`,
      isGeo: true,
    };
  }
  if (rawSource.toLowerCase().startsWith('geoip:')) {
    const code = rawSource.slice(6).trim().toLowerCase();
    return {
      text: `geoip:${code}`,
      badge: `仅放行 ${formatGeoIpCodeLabel(code, geoips)}`,
      isGeo: true,
    };
  }
  if (rawSource.toLowerCase().startsWith('!geoip:')) {
    const code = rawSource.slice(7).trim().toLowerCase();
    return {
      text: `!geoip:${code}`,
      badge: `排除 ${formatGeoIpCodeLabel(code, geoips)}`,
      isGeo: true,
    };
  }
  if (!rawSource || rawSource === '0.0.0.0/0' || rawSource === '::/0') {
    return { text: '0.0.0.0/0 (全部)', isGeo: false };
  }
  return { text: rawSource, isGeo: false };
}
