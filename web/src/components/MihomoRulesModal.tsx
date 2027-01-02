import { ArrowDown, ArrowUp, Plus, RefreshCw, Sparkles, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import {
  useMihomoMetaCatalog,
  useMihomoSubConfig,
  useRefreshMihomoMetaCatalogMutation,
  useSaveMihomoSubConfigMutation,
} from '@/api/endpoints';
import type { MihomoMetaRuleItem, MihomoSubConfig } from '@/api/types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { SearchableSelect, type ComboboxOption } from '@/components/ui/combobox';
import { FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, Textarea } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';

const BUILTIN_TARGETS = ['Proxy', 'Auto', 'AI', 'Streaming', 'Crypto', 'DIRECT', 'REJECT'] as const;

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

const RECOMMENDED_META_RULES: MihomoMetaRuleItem[] = [
  { kind: 'geosite', name: 'category-ads-all', target: 'REJECT', enabled: true },
  { kind: 'geosite', name: 'openai', target: 'AI', enabled: true },
  { kind: 'geosite', name: 'anthropic', target: 'AI', enabled: true },
  { kind: 'geosite', name: 'google-gemini', target: 'AI', enabled: true },
  { kind: 'geosite', name: 'youtube', target: 'Streaming', enabled: true },
  { kind: 'geosite', name: 'netflix', target: 'Streaming', enabled: true },
  { kind: 'geosite', name: 'disney', target: 'Streaming', enabled: true },
  { kind: 'geosite', name: 'telegram', target: 'Proxy', enabled: true },
  { kind: 'geoip', name: 'telegram', target: 'Proxy', no_resolve: true, enabled: true },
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
  const [extraGroupsText, setExtraGroupsText] = useState('');
  const [pickerKind, setPickerKind] = useState<'geosite' | 'geoip'>('geosite');
  const [pickerName, setPickerName] = useState('');
  const [pickerTarget, setPickerTarget] = useState('Proxy');
  const [localError, setLocalError] = useState<unknown>(null);

  useEffect(() => {
    if (!open || !cfgQuery.data) return;
    setDraft(cfgQuery.data);
    setExtraGroupsText((cfgQuery.data.extra_groups ?? []).join(', '));
    setLocalError(null);
  }, [open, cfgQuery.data]);

  const parsedExtraGroups = useMemo(() => {
    const seen = new Set<string>(BUILTIN_TARGETS.map((t) => t.toLowerCase()));
    const out: string[] = [];
    for (const part of extraGroupsText.split(/[,，\n]+/)) {
      const name = part.trim();
      if (!name) continue;
      const low = name.toLowerCase();
      if (seen.has(low)) continue;
      seen.add(low);
      out.push(name);
    }
    return out;
  }, [extraGroupsText]);

  const targetOptions = useMemo(() => {
    const all = [...BUILTIN_TARGETS, ...parsedExtraGroups];
    return all.map((t) => ({ value: t, label: t }));
  }, [parsedExtraGroups]);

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
          target: pickerTarget || 'Proxy',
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
      meta_rules: RECOMMENDED_META_RULES.map((r) => ({ ...r })),
    }));
  };

  const handleSave = async () => {
    setLocalError(null);
    try {
      await saveMut.mutateAsync({
        ...draft,
        extra_groups: parsedExtraGroups,
      });
      onSaved?.('Mihomo 订阅规则与测速配置已保存（若开启了 CF 订阅将自动同步）');
      onClose();
    } catch (err) {
      setLocalError(err);
    }
  };

  const cat = catalogQuery.data;

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="Mihomo / FlClash 订阅规则与测速配置"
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
          <div className="font-semibold text-foreground">基础测速与延迟设置（独立生效，仅作用于 Mihomo / FlClash 订阅）</div>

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

        {/* Section 2: MetaCubeX/meta-rules-dat Composer */}
        <div className="rounded-lg border border-border bg-muted/20 p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-semibold text-foreground">
                MetaCubeX/meta-rules-dat 分流规则组合器
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                自动生成 <code className="font-mono">rule-providers</code>（<code className="font-mono">.mrs</code> 原生二进制）与 <code className="font-mono">RULE-SET</code>，按顺序从上到下匹配。
              </div>
            </div>
            <Switch
              checked={draft.enabled}
              onChange={(next) => setDraft((prev) => ({ ...prev, enabled: next }))}
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-border">
            <div className="space-y-1">
              <div className="font-medium text-foreground">生效模式</div>
              <AppSelect
                value={draft.mode}
                onValueChange={(v) =>
                  setDraft((prev) => ({ ...prev, mode: v as 'prepend' | 'replace' }))
                }
                options={[
                  { value: 'prepend', label: '前置追加（插在内置规则最前，保留兜底）' },
                  { value: 'replace', label: '完全替换（仅用下方规则 + 自动 MATCH,Proxy）' },
                ]}
              />
            </div>

            <div className="space-y-1">
              <div className="font-medium text-foreground">自定义策略组名称（可选，逗号分隔）</div>
              <Input
                type="text"
                value={extraGroupsText}
                onChange={(e) => setExtraGroupsText(e.target.value)}
                placeholder="例如：Telegram, Emby, Game"
                className="bg-card"
              />
            </div>
          </div>

          <div className="space-y-1.5">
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
                <span className="font-medium text-foreground">选择官方规则集</span>
                {cat && (
                  <Pill variant={cat.source === 'github' ? 'success' : 'muted'}>
                    {cat.source === 'github' ? '官方同步' : '内置目录'} · {cat.geosite.length} GeoSite / {cat.geoip.length} GeoIP
                  </Pill>
                )}
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={handleLoadRecommended}
                >
                  <Sparkles className="h-3 w-3" />
                  <span>加载推荐组合</span>
                </Button>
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
              <div className="sm:col-span-5">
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
              <div className="sm:col-span-2">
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
              尚未添加任何 MetaCubeX 规则；可从上方搜索添加，或点击「加载推荐组合」一键生成。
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
                          checked={Boolean(r.no_resolve)}
                          onCheckedChange={(v) =>
                            handleUpdateRule(idx, { no_resolve: Boolean(v) })
                          }
                        />
                        <span>no-resolve</span>
                      </label>
                    )}
                    <div className="w-28">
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
