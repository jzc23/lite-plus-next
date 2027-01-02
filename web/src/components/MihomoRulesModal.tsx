import { ArrowDown, ArrowUp, Layers, Plus, RefreshCw, Sparkles, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  useMihomoMetaCatalog,
  useMihomoSubConfig,
  useRefreshMihomoMetaCatalogMutation,
  useSaveMihomoSubConfigMutation,
} from '@/api/endpoints';
import type { MihomoMetaRuleItem, MihomoProxyGroup, MihomoSubConfig } from '@/api/types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { SearchableSelect, type ComboboxOption } from '@/components/ui/combobox';
import { FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, Textarea } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';

const BUILTIN_TARGETS = ['Proxy', 'Auto', 'AI', 'Streaming', 'Crypto', '🐟 漏网之鱼', 'DIRECT', 'REJECT'] as const;

const GROUP_TYPE_OPTIONS: Array<{ value: MihomoProxyGroup['type']; label: string }> = [
  { value: 'select', label: '手动选择 (select)' },
  { value: 'url-test', label: '自动测速 (url-test)' },
  { value: 'fallback', label: '故障转移 (fallback)' },
  { value: 'load-balance', label: '负载均衡 (load-balance)' },
];

const TEST_URL_PRESETS = [
  { label: 'gstatic (默认)', url: 'https://www.gstatic.com/generate_204' },
  { label: 'Cloudflare', url: 'https://cp.cloudflare.com/generate_204' },
  { label: 'Apple', url: 'http://captive.apple.com/hotspot-detect.html' },
] as const;

const CDN_BASE_PRESETS = [
  {
    label: 'testingcf.jsdelivr (国内推荐)',
    url: 'https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta',
  },
  {
    label: 'cdn.jsdelivr',
    url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta',
  },
  {
    label: 'GitHub Raw',
    url: 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta',
  },
] as const;

const RECOMMENDED_PROXY_GROUPS: MihomoProxyGroup[] = [
  { name: '🚀 节点选择', type: 'select', proxies: ['⚡ 自动选择'], include_all_proxies: true },
  { name: '⚡ 自动选择', type: 'url-test', proxies: [], include_all_proxies: true, interval: 300, tolerance: 50 },
  { name: '🤖 AI 服务', type: 'select', proxies: ['🚀 节点选择'], include_all_proxies: true },
  { name: '📺 流媒体', type: 'select', proxies: ['🚀 节点选择'], include_all_proxies: true },
  { name: '💬 电报消息', type: 'select', proxies: ['🚀 节点选择'], include_all_proxies: true },
  { name: '🐟 漏网之鱼', type: 'select', proxies: ['🚀 节点选择', 'DIRECT'], include_all_proxies: true },
];

const RECOMMENDED_META_RULES: MihomoMetaRuleItem[] = [
  { kind: 'geosite', name: 'category-ads-all', target: 'REJECT', enabled: true },
  { kind: 'geosite', name: 'openai', target: '🤖 AI 服务', enabled: true },
  { kind: 'geosite', name: 'anthropic', target: '🤖 AI 服务', enabled: true },
  { kind: 'geosite', name: 'google-gemini', target: '🤖 AI 服务', enabled: true },
  { kind: 'geosite', name: 'youtube', target: '📺 流媒体', enabled: true },
  { kind: 'geosite', name: 'netflix', target: '📺 流媒体', enabled: true },
  { kind: 'geosite', name: 'disney', target: '📺 流媒体', enabled: true },
  { kind: 'geosite', name: 'telegram', target: '💬 电报消息', enabled: true },
  { kind: 'geoip', name: 'telegram', target: '💬 电报消息', no_resolve: true, enabled: true },
  { kind: 'geosite', name: 'private', target: 'DIRECT', enabled: true },
  { kind: 'geosite', name: 'cn', target: 'DIRECT', enabled: true },
  { kind: 'geoip', name: 'private', target: 'DIRECT', no_resolve: true, enabled: true },
  { kind: 'geoip', name: 'cn', target: 'DIRECT', no_resolve: true, enabled: true },
];

const EMPTY_CONFIG: MihomoSubConfig = {
  enabled: false,
  unified_delay: false,
  test_url: 'https://www.gstatic.com/generate_204',
  rules_cdn_base: 'https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta',
  mode: 'prepend',
  proxy_groups: [],
  match_target: '',
  extra_groups: [],
  meta_rules: [],
  custom_rules: '',
};

export function MihomoRulesModal({
  open,
  onClose,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  onSaved?: (msg: string) => void;
}) {
  const cfgQuery = useMihomoSubConfig(open);
  const catalogQuery = useMihomoMetaCatalog(open);
  const refreshCatalogMut = useRefreshMihomoMetaCatalogMutation();
  const saveMut = useSaveMihomoSubConfigMutation();

  const [draft, setDraft] = useState<MihomoSubConfig>(EMPTY_CONFIG);
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupType, setNewGroupType] = useState<MihomoProxyGroup['type']>('select');
  const [pickerKind, setPickerKind] = useState<'geosite' | 'geoip'>('geosite');
  const [pickerName, setPickerName] = useState('');
  const [pickerTarget, setPickerTarget] = useState('DIRECT');
  const [localError, setLocalError] = useState<unknown>(null);
  const hydratedRef = useRef(false);

  useEffect(() => {
    if (!open) {
      hydratedRef.current = false;
      return;
    }
    if (hydratedRef.current || !cfgQuery.data) return;
    hydratedRef.current = true;
    const loaded: MihomoSubConfig = {
      ...EMPTY_CONFIG,
      ...cfgQuery.data,
      proxy_groups: cfgQuery.data.proxy_groups ?? [],
      extra_groups: cfgQuery.data.extra_groups ?? [],
      meta_rules: cfgQuery.data.meta_rules ?? [],
    };
    setDraft(loaded);
    const firstTarget =
      loaded.proxy_groups.length > 0
        ? (loaded.proxy_groups[0]?.name ?? 'DIRECT')
        : 'Proxy';
    setPickerTarget(firstTarget);
    setLocalError(null);
  }, [open, cfgQuery.data]);

  const customGroupNames = useMemo(
    () => draft.proxy_groups.map((g) => g.name.trim()).filter(Boolean),
    [draft.proxy_groups],
  );
  const hasCustomGroups = draft.proxy_groups.length > 0;

  // When custom proxy_groups exist, ONLY show user's custom groups + DIRECT + REJECT.
  const targetOptions = useMemo(() => {
    const base = hasCustomGroups
      ? [...customGroupNames, 'DIRECT', 'REJECT']
      : [...BUILTIN_TARGETS, ...(draft.extra_groups ?? [])];
    const seen = new Set<string>();
    const out: Array<{ value: string; label: string }> = [];
    for (const t of base) {
      if (!t || seen.has(t)) continue;
      seen.add(t);
      out.push({ value: t, label: t });
    }
    return out;
  }, [hasCustomGroups, customGroupNames, draft.extra_groups]);

  // Keep pickerTarget valid whenever targetOptions changes.
  useEffect(() => {
    if (targetOptions.length === 0) return;
    if (!targetOptions.some((o) => o.value === pickerTarget)) {
      setPickerTarget(targetOptions[0]?.value ?? 'DIRECT');
    }
  }, [targetOptions, pickerTarget]);

  const ruleOptions = useMemo<ComboboxOption[]>(() => {
    const cat = catalogQuery.data;
    const list = pickerKind === 'geosite' ? (cat?.geosite ?? []) : (cat?.geoip ?? []);
    return list.map((name) => ({
      value: name,
      label: `${pickerKind}:${name}`,
      badge: pickerKind === 'geosite' ? 'GeoSite' : 'GeoIP',
      keywords: `${pickerKind} ${name} ${pickerKind}:${name}`,
    }));
  }, [catalogQuery.data, pickerKind]);

  // --- Custom Proxy Group handlers ---
  const handleAddProxyGroup = () => {
    const name = newGroupName.trim();
    if (!name) return;
    const low = name.toLowerCase();
    if (low === 'direct' || low === 'reject') {
      setLocalError(new Error('策略组名称不能为 DIRECT 或 REJECT'));
      return;
    }
    if (draft.proxy_groups.some((g) => g.name.trim().toLowerCase() === low)) {
      setLocalError(new Error(`策略组「${name}」已存在`));
      return;
    }
    setLocalError(null);
    setDraft((prev) => {
      const wasEmpty = prev.proxy_groups.length === 0;
      const nextGroups: MihomoProxyGroup[] = [
        ...prev.proxy_groups,
        {
          name,
          type: newGroupType,
          proxies: [],
          include_all_proxies: true,
          filter: '',
          interval: 300,
          tolerance: 50,
        },
      ];
      const validCustomNames = new Set([...nextGroups.map((g) => g.name), 'DIRECT', 'REJECT']);
      const nextMatch =
        wasEmpty || !prev.match_target || !validCustomNames.has(prev.match_target)
          ? name
          : prev.match_target;
      const nextRules = wasEmpty
        ? prev.meta_rules.map((r) =>
            r.target === 'DIRECT' || r.target === 'REJECT' ? r : { ...r, target: name },
          )
        : prev.meta_rules;
      return {
        ...prev,
        enabled: true,
        mode: 'replace',
        proxy_groups: nextGroups,
        match_target: nextMatch,
        meta_rules: nextRules,
      };
    });
    setPickerTarget(name);
    setNewGroupName('');
  };

  const handleRenameProxyGroup = (idx: number, rawNextName: string) => {
    const nextName = rawNextName.trim();
    const oldName = draft.proxy_groups[idx]?.name ?? '';
    if (!nextName || nextName === oldName) return;
    const low = nextName.toLowerCase();
    if (low === 'direct' || low === 'reject') {
      setLocalError(new Error('策略组名称不能为 DIRECT 或 REJECT'));
      return;
    }
    if (draft.proxy_groups.some((g, i) => i !== idx && g.name.trim().toLowerCase() === low)) {
      setLocalError(new Error(`策略组「${nextName}」已存在`));
      return;
    }
    setLocalError(null);
    setDraft((prev) => {
      const prevOld = prev.proxy_groups[idx]?.name ?? '';
      const nextGroups = prev.proxy_groups.map((g, i) => {
        if (i === idx) {
          return { ...g, name: nextName };
        }
        if (prevOld && g.proxies?.includes(prevOld)) {
          return {
            ...g,
            proxies: g.proxies.map((p) => (p === prevOld ? nextName : p)),
          };
        }
        return g;
      });
      const nextRules = prevOld
        ? prev.meta_rules.map((r) => (r.target === prevOld ? { ...r, target: nextName } : r))
        : prev.meta_rules;
      const nextMatch = prevOld && prev.match_target === prevOld ? nextName : prev.match_target;
      return {
        ...prev,
        proxy_groups: nextGroups,
        meta_rules: nextRules,
        match_target: nextMatch,
      };
    });
  };

  const handleUpdateProxyGroup = (idx: number, patch: Partial<MihomoProxyGroup>) => {
    setDraft((prev) => ({
      ...prev,
      proxy_groups: prev.proxy_groups.map((g, i) => (i === idx ? { ...g, ...patch } : g)),
    }));
  };

  const handleToggleGroupRef = (idx: number, refName: string) => {
    setDraft((prev) => ({
      ...prev,
      proxy_groups: prev.proxy_groups.map((g, i) => {
        if (i !== idx) return g;
        const cur = g.proxies ?? [];
        const exists = cur.includes(refName);
        return {
          ...g,
          proxies: exists ? cur.filter((p) => p !== refName) : [...cur, refName],
        };
      }),
    }));
  };

  const handleMoveProxyGroup = (idx: number, delta: -1 | 1) => {
    setDraft((prev) => {
      const nextIdx = idx + delta;
      if (nextIdx < 0 || nextIdx >= prev.proxy_groups.length) return prev;
      const next = [...prev.proxy_groups];
      const [item] = next.splice(idx, 1);
      if (!item) return prev;
      next.splice(nextIdx, 0, item);
      return { ...prev, proxy_groups: next };
    });
  };

  const handleRemoveProxyGroup = (idx: number) => {
    setDraft((prev) => {
      const removedName = prev.proxy_groups[idx]?.name ?? '';
      const nextGroups = prev.proxy_groups
        .filter((_, i) => i !== idx)
        .map((g) => ({
          ...g,
          proxies: (g.proxies ?? []).filter((p) => p !== removedName),
        }));
      const revertingToBuiltin = nextGroups.length === 0;
      const fallbackTarget = revertingToBuiltin ? 'Proxy' : (nextGroups[0]?.name ?? 'DIRECT');
      return {
        ...prev,
        mode: revertingToBuiltin ? 'prepend' : prev.mode,
        proxy_groups: nextGroups,
        match_target: prev.match_target === removedName ? (nextGroups[0]?.name ?? '') : prev.match_target,
        meta_rules: prev.meta_rules.map((r) =>
          r.target === removedName ? { ...r, target: fallbackTarget } : r,
        ),
      };
    });
  };

  // --- Meta Rule handlers ---
  const handleAddRule = () => {
    const name = pickerName.trim();
    if (!name) return;
    setDraft((prev) => ({
      ...prev,
      enabled: true,
      meta_rules: [
        ...prev.meta_rules,
        {
          kind: pickerKind,
          name,
          target: pickerTarget || (prev.proxy_groups[0]?.name ?? 'DIRECT'),
          no_resolve: pickerKind === 'geoip',
          enabled: true,
        },
      ],
    }));
    setPickerName('');
  };

  const handleMoveRule = (idx: number, delta: -1 | 1) => {
    setDraft((prev) => {
      const nextIdx = idx + delta;
      if (nextIdx < 0 || nextIdx >= prev.meta_rules.length) return prev;
      const next = [...prev.meta_rules];
      const [item] = next.splice(idx, 1);
      if (!item) return prev;
      next.splice(nextIdx, 0, item);
      return { ...prev, meta_rules: next };
    });
  };

  const handleUpdateRule = (idx: number, patch: Partial<MihomoMetaRuleItem>) => {
    setDraft((prev) => ({
      ...prev,
      meta_rules: prev.meta_rules.map((r, i) => (i === idx ? { ...r, ...patch } : r)),
    }));
  };

  const handleRemoveRule = (idx: number) => {
    setDraft((prev) => ({
      ...prev,
      meta_rules: prev.meta_rules.filter((_, i) => i !== idx),
    }));
  };

  const handleLoadRecommended = () => {
    setDraft((prev) => ({
      ...prev,
      enabled: true,
      mode: 'replace',
      proxy_groups: RECOMMENDED_PROXY_GROUPS.map((g) => ({
        ...g,
        proxies: [...(g.proxies ?? [])],
      })),
      match_target: '🐟 漏网之鱼',
      meta_rules: RECOMMENDED_META_RULES.map((r) => ({ ...r })),
    }));
    setPickerTarget('🚀 节点选择');
  };

  const cat = catalogQuery.data;
  const effectiveMatchTarget =
    draft.match_target ||
    (hasCustomGroups
      ? (customGroupNames.includes('🐟 漏网之鱼') ? '🐟 漏网之鱼' : (customGroupNames[0] ?? 'DIRECT'))
      : '🐟 漏网之鱼');

  const handleSave = async () => {
    setLocalError(null);
    for (const grp of draft.proxy_groups) {
      if (grp.include_all_proxies === false && (grp.proxies?.length ?? 0) === 0) {
        setLocalError(new Error(`策略组「${grp.name}」必须勾选「包含订阅节点」或至少选择一个前置引用策略`));
        return;
      }
    }
    try {
      const usingCustom = draft.proxy_groups.length > 0;
      await saveMut.mutateAsync({
        ...draft,
        // When custom proxy_groups are used, clear legacy extra_groups and use replace mode.
        mode: usingCustom ? 'replace' : draft.mode,
        match_target: usingCustom || draft.mode === 'replace' ? effectiveMatchTarget : draft.match_target,
        extra_groups: usingCustom ? [] : (draft.extra_groups ?? []),
      });
      onSaved?.('Mihomo 订阅规则、策略组与测速配置已保存（若开启了 CF 订阅将自动同步）');
      onClose();
    } catch (err) {
      setLocalError(err);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="Mihomo / FlClash 订阅策略组、规则与测速配置"
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={saveMut.isPending}>
            取消
          </Button>
          <Button onClick={() => void handleSave()} disabled={saveMut.isPending || cfgQuery.isLoading}>
            {saveMut.isPending ? '保存中...' : '保存配置'}
          </Button>
        </>
      }
    >
      <div className="space-y-4 text-xs">
        {cfgQuery.isLoading && <LoadingBar text="加载 Mihomo 订阅配置..." />}
        <FeedbackBanner
          error={localError || cfgQuery.error || refreshCatalogMut.error}
          onDismiss={() => setLocalError(null)}
        />

        {/* Section 1: Unified Delay & Custom Test URL */}
        <div className="rounded-lg border border-border bg-muted/20 p-3.5 space-y-3">
          <div className="font-semibold text-foreground">
            基础测速与延迟设置（独立生效，仅作用于 Mihomo / FlClash 订阅）
          </div>

          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="font-medium text-foreground">开启统一延迟（unified-delay）</div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                开启后在订阅顶层写入 <code className="font-mono">unified-delay: true</code>，更准确反映完整代理链路握手延迟。
              </div>
            </div>
            <Switch
              checked={draft.unified_delay}
              onChange={(next) => setDraft((prev) => ({ ...prev, unified_delay: next }))}
            />
          </div>

          <div className="space-y-1.5 pt-2 border-t border-border">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="font-medium text-foreground">自定义测速链接（url-test）</label>
              <div className="flex flex-wrap gap-1">
                {TEST_URL_PRESETS.map((p) => (
                  <button
                    key={p.url}
                    type="button"
                    onClick={() => setDraft((prev) => ({ ...prev, test_url: p.url }))}
                    className={`px-2 py-0.5 rounded border text-[10.5px] transition ${
                      draft.test_url === p.url
                        ? 'pill-primary font-medium'
                        : 'border-border bg-card text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>
            <Input
              type="url"
              value={draft.test_url}
              onChange={(e) => setDraft((prev) => ({ ...prev, test_url: e.target.value }))}
              placeholder="https://www.gstatic.com/generate_204"
              className="font-mono text-xs bg-card"
            />
          </div>
        </div>

        {/* Section 2: Master switch + Custom Proxy Groups */}
        <div className="rounded-lg border border-border bg-muted/20 p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-semibold text-foreground">
                自定义策略组与分流规则（MetaCubeX/meta-rules-dat）
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                开启后可完全自定义 <code className="font-mono">proxy-groups</code> 与 <code className="font-mono">.mrs</code> 规则集，不再受限于内置的 Proxy / AI / Streaming / Crypto。
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={handleLoadRecommended}
              >
                <Sparkles className="h-3 w-3" />
                <span>一键加载示例（可自由改名）</span>
              </Button>
              <Switch
                checked={draft.enabled}
                onChange={(next) => setDraft((prev) => ({ ...prev, enabled: next }))}
              />
            </div>
          </div>

          {/* Custom Proxy Groups Editor */}
          <div className="space-y-2.5 pt-2 border-t border-border">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <Layers className="h-3.5 w-3.5 text-muted-foreground" />
                <span className="font-medium text-foreground">自定义策略组（proxy-groups）</span>
                <Pill variant={hasCustomGroups ? 'primary' : 'muted'}>
                  {hasCustomGroups
                    ? `已定义 ${draft.proxy_groups.length} 个（完全取代内置策略组）`
                    : '未定义（沿用内置 Proxy/Auto/AI/Streaming/Crypto）'}
                </Pill>
              </div>
              {hasCustomGroups && (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() =>
                    setDraft((prev) => ({
                      ...prev,
                      mode: 'prepend',
                      proxy_groups: [],
                      match_target: '',
                      meta_rules: prev.meta_rules.map((r) =>
                        (BUILTIN_TARGETS as readonly string[]).includes(r.target)
                          ? r
                          : { ...r, target: 'Proxy' },
                      ),
                    }))
                  }
                  className="text-muted-foreground hover:text-rose-500"
                >
                  清空恢复内置
                </Button>
              )}
            </div>

            {/* Add new proxy group row */}
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
              <div className="sm:col-span-6">
                <Input
                  type="text"
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      handleAddProxyGroup();
                    }
                  }}
                  placeholder="输入任意策略组名称，例如：🚀 节点选择 / 日本专线 / Emby"
                  className="bg-card"
                />
              </div>
              <div className="sm:col-span-4">
                <AppSelect
                  value={newGroupType}
                  onValueChange={(v) => setNewGroupType(v as MihomoProxyGroup['type'])}
                  options={GROUP_TYPE_OPTIONS}
                />
              </div>
              <div className="sm:col-span-2">
                <Button
                  type="button"
                  size="sm"
                  className="w-full"
                  disabled={!newGroupName.trim()}
                  onClick={handleAddProxyGroup}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>添加组</span>
                </Button>
              </div>
            </div>

            {/* Proxy groups list */}
            {draft.proxy_groups.length > 0 && (
              <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                {draft.proxy_groups.map((grp, idx) => {
                  const otherRefs = [
                    ...draft.proxy_groups
                      .filter((_, i) => i !== idx)
                      .map((g) => g.name.trim())
                      .filter(Boolean),
                    'DIRECT',
                    'REJECT',
                  ];
                  const includeNodes = grp.include_all_proxies !== false;
                  return (
                    <div
                      key={`${grp.name}-${idx}`}
                      className="rounded-md border border-border bg-card p-2.5 space-y-2"
                    >
                      <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
                        <div className="flex-1 min-w-[140px]">
                          <Input
                            key={`name-${grp.name}`}
                            type="text"
                            defaultValue={grp.name}
                            onBlur={(e) => {
                              const nextVal = e.target.value.trim();
                              if (!nextVal) {
                                e.target.value = grp.name;
                                return;
                              }
                              handleRenameProxyGroup(idx, nextVal);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') {
                                e.preventDefault();
                                (e.target as HTMLInputElement).blur();
                              }
                            }}
                            placeholder="策略组名称（回车或失焦生效）"
                            className="h-8 text-xs font-medium"
                          />
                        </div>
                        <div className="w-40 shrink-0">
                          <AppSelect
                            value={grp.type}
                            onValueChange={(v) =>
                              handleUpdateProxyGroup(idx, {
                                type: v as MihomoProxyGroup['type'],
                              })
                            }
                            options={GROUP_TYPE_OPTIONS}
                          />
                        </div>
                        <div className="flex items-center gap-0.5 shrink-0">
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            disabled={idx === 0}
                            onClick={() => handleMoveProxyGroup(idx, -1)}
                            title="上移"
                          >
                            <ArrowUp className="h-3 w-3" />
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            disabled={idx === draft.proxy_groups.length - 1}
                            onClick={() => handleMoveProxyGroup(idx, 1)}
                            title="下移"
                          >
                            <ArrowDown className="h-3 w-3" />
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            onClick={() => handleRemoveProxyGroup(idx)}
                            title="删除策略组"
                            className="text-muted-foreground hover:text-rose-500"
                          >
                            <Trash2 className="h-3 w-3" />
                          </Button>
                        </div>
                      </div>

                      {/* Node inclusion + regex filter + interval */}
                      <div className="flex flex-wrap items-center gap-2 text-[11px]">
                        <label className="inline-flex items-center gap-1.5 text-muted-foreground cursor-pointer select-none">
                          <Checkbox
                            checked={includeNodes}
                            onCheckedChange={(v) =>
                              handleUpdateProxyGroup(idx, { include_all_proxies: Boolean(v) })
                            }
                          />
                          <span>包含订阅节点</span>
                        </label>
                        {includeNodes && (
                          <Input
                            type="text"
                            value={grp.filter ?? ''}
                            onChange={(e) =>
                              handleUpdateProxyGroup(idx, { filter: e.target.value })
                            }
                            placeholder="节点正则筛选（可选，如 日本|JP）"
                            className="h-7 text-[11px] font-mono w-52"
                          />
                        )}
                        {grp.type !== 'select' && (
                          <div className="inline-flex items-center gap-1 text-muted-foreground">
                            <span>测速间隔(s)</span>
                            <Input
                              type="number"
                              min={30}
                              max={86400}
                              value={grp.interval ?? 300}
                              onChange={(e) =>
                                handleUpdateProxyGroup(idx, {
                                  interval: Number(e.target.value) || 300,
                                })
                              }
                              className="h-7 text-[11px] font-mono w-20"
                            />
                          </div>
                        )}
                      </div>

                      {/* Clickable前置引用策略 pills */}
                      <div className="flex flex-wrap items-center gap-1.5 text-[10.5px]">
                        <span className="text-muted-foreground shrink-0">前置引用：</span>
                        {otherRefs.map((ref) => {
                          const active = (grp.proxies ?? []).includes(ref);
                          return (
                            <button
                              key={ref}
                              type="button"
                              onClick={() => handleToggleGroupRef(idx, ref)}
                              className={`px-2 py-0.5 rounded border transition ${
                                active
                                  ? 'pill-primary font-medium'
                                  : 'border-border bg-muted/30 text-muted-foreground hover:text-foreground'
                              }`}
                            >
                              {active ? '✓ ' : '+ '}
                              {ref}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Mode / Match Target & CDN */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              {!hasCustomGroups ? (
                <div className="space-y-1">
                  <div className="font-medium text-foreground">规则生效模式</div>
                  <AppSelect
                    value={draft.mode}
                    onValueChange={(v) =>
                      setDraft((prev) => ({ ...prev, mode: v as 'prepend' | 'replace' }))
                    }
                    options={[
                      { value: 'prepend', label: '前置追加（插在内置规则最前，保留兜底）' },
                      { value: 'replace', label: '完全替换（仅用下方规则 + 兜底策略）' },
                    ]}
                  />
                </div>
              ) : (
                <div className="space-y-1">
                  <div className="font-medium text-foreground">🐟 漏网之鱼（MATCH 兜底策略）</div>
                  <AppSelect
                    value={effectiveMatchTarget}
                    onValueChange={(v) => setDraft((prev) => ({ ...prev, match_target: v }))}
                    options={targetOptions}
                  />
                </div>
              )}

              {!hasCustomGroups && draft.mode === 'replace' && (
                <div className="space-y-1">
                  <div className="font-medium text-foreground">🐟 漏网之鱼（MATCH 兜底策略）</div>
                  <AppSelect
                    value={effectiveMatchTarget}
                    onValueChange={(v) => setDraft((prev) => ({ ...prev, match_target: v }))}
                    options={targetOptions}
                  />
                </div>
              )}
            </div>
          </div>

          {/* CDN Source */}
          <div className="space-y-1.5 pt-2 border-t border-border">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-foreground">规则集 CDN 下载源</span>
              <div className="flex flex-wrap gap-1">
                {CDN_BASE_PRESETS.map((p) => (
                  <button
                    key={p.url}
                    type="button"
                    onClick={() => setDraft((prev) => ({ ...prev, rules_cdn_base: p.url }))}
                    className={`px-2 py-0.5 rounded border text-[10.5px] transition ${
                      draft.rules_cdn_base === p.url
                        ? 'pill-primary font-medium'
                        : 'border-border bg-card text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>
            <Input
              type="url"
              value={draft.rules_cdn_base}
              onChange={(e) => setDraft((prev) => ({ ...prev, rules_cdn_base: e.target.value }))}
              placeholder="https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta"
              className="font-mono text-xs bg-card"
            />
          </div>

          {/* Rule Picker Toolbar */}
          <div className="space-y-2 pt-2 border-t border-border">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-medium text-foreground">选择官方规则集（RULE-SET）</span>
                {cat && (
                  <Pill variant={cat.source === 'github' ? 'success' : 'muted'}>
                    {cat.source === 'github' ? '官方同步' : '内置目录'} · {cat.geosite.length} GeoSite / {cat.geoip.length} GeoIP
                  </Pill>
                )}
              </div>
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={refreshCatalogMut.isPending}
                onClick={() => void refreshCatalogMut.mutateAsync()}
              >
                <RefreshCw className={`h-3 w-3 ${refreshCatalogMut.isPending ? 'animate-spin' : ''}`} />
                <span>刷新目录</span>
              </Button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
              <div className="sm:col-span-3">
                <AppSelect
                  value={pickerKind}
                  onValueChange={(v) => {
                    setPickerKind(v as 'geosite' | 'geoip');
                    setPickerName('');
                  }}
                  options={[
                    { value: 'geosite', label: 'GeoSite (域名)' },
                    { value: 'geoip', label: 'GeoIP (IP段)' },
                  ]}
                />
              </div>
              <div className="sm:col-span-4">
                <SearchableSelect
                  value={pickerName}
                  onChange={setPickerName}
                  options={ruleOptions}
                  placeholder={`搜索 ${pickerKind} 规则名（如 openai / cn）...`}
                  searchPlaceholder="输入关键词过滤..."
                  emptyText="未找到匹配规则"
                  ariaLabel="选择 MetaCubeX 规则"
                />
              </div>
              <div className="sm:col-span-3">
                <AppSelect
                  value={pickerTarget}
                  onValueChange={setPickerTarget}
                  options={targetOptions}
                />
              </div>
              <div className="sm:col-span-2">
                <Button
                  type="button"
                  className="w-full"
                  size="sm"
                  disabled={!pickerName}
                  onClick={handleAddRule}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>添加</span>
                </Button>
              </div>
            </div>
          </div>

          {/* Selected Meta Rules List */}
          {draft.meta_rules.length === 0 ? (
            <div className="rounded-md border border-dashed border-border py-5 text-center text-[11px] text-muted-foreground">
              尚未添加任何 MetaCubeX 规则；可先在上方添加自己的策略组，再搜索添加规则，或点击「一键加载示例」。
            </div>
          ) : (
            <div className="space-y-1.5 max-h-60 overflow-y-auto pr-1">
              {draft.meta_rules.map((r, idx) => (
                <div
                  key={`${r.kind}-${r.name}-${idx}`}
                  className={`flex flex-wrap sm:flex-nowrap items-center justify-between gap-2 rounded-md border border-border bg-card px-2.5 py-1.5 ${
                    r.enabled ? '' : 'opacity-55'
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    <Checkbox
                      checked={r.enabled}
                      onCheckedChange={(v) => handleUpdateRule(idx, { enabled: Boolean(v) })}
                      aria-label={`启用 ${r.kind}:${r.name}`}
                    />
                    <Pill variant={r.kind === 'geosite' ? 'primary' : 'warning'}>
                      {r.kind === 'geosite' ? 'GeoSite' : 'GeoIP'}
                    </Pill>
                    <span className="font-mono font-medium truncate text-foreground">
                      {r.name}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {r.kind === 'geoip' && (
                      <label className="inline-flex items-center gap-1 text-[10.5px] text-muted-foreground cursor-pointer select-none">
                        <Checkbox
                          checked={r.no_resolve !== false}
                          onCheckedChange={(v) =>
                            handleUpdateRule(idx, { no_resolve: Boolean(v) })
                          }
                        />
                        <span>no-resolve</span>
                      </label>
                    )}
                    <div className="w-36">
                      <AppSelect
                        value={r.target}
                        onValueChange={(v) => handleUpdateRule(idx, { target: v })}
                        options={
                          targetOptions.some((o) => o.value === r.target)
                            ? targetOptions
                            : [...targetOptions, { value: r.target, label: r.target }]
                        }
                      />
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      disabled={idx === 0}
                      onClick={() => handleMoveRule(idx, -1)}
                      title="上移"
                    >
                      <ArrowUp className="h-3 w-3" />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      disabled={idx === draft.meta_rules.length - 1}
                      onClick={() => handleMoveRule(idx, 1)}
                      title="下移"
                    >
                      <ArrowDown className="h-3 w-3" />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => handleRemoveRule(idx)}
                      title="删除"
                      className="text-muted-foreground hover:text-rose-500"
                    >
                      <Trash2 className="h-3 w-3" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Optional raw custom rules */}
          <div className="space-y-1.5 pt-2 border-t border-border">
            <div className="font-medium text-foreground">补充手写规则（可选，每行一条，优先级最高）</div>
            <Textarea
              rows={3}
              value={draft.custom_rules}
              onChange={(e) => setDraft((prev) => ({ ...prev, custom_rules: e.target.value }))}
              placeholder={'# 示例：\nDOMAIN-SUFFIX,my-nas.example.com,DIRECT\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve'}
              className="font-mono text-[11px] bg-card"
            />
          </div>
        </div>
      </div>
    </Modal>
  );
}
