import {
  AlertTriangle,
  BellOff,
  BellRing,
  Bot,
  CalendarClock,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  GitCompareArrows,
  Loader2,
  MessageCircle,
  MessageSquare,
  Plus,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  ServerOff,
  ShieldAlert,
  SlidersHorizontal,
  Square,
  Trash2,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { Input, Label, SecretInput } from '@/components/ui/input';
import { AppSelect } from '@/components/ui/select';
import { SegmentedTabs } from '@/components/ui/tabs';
import {
  useAlertEvents,
  useClearQQBotDiscoverMutation,
  useDeleteNotifyNodeSilenceMutation,
  useNotifyConfig,
  useNotifyNodeSilences,
  useQQBotConfig,
  useQQBotDiscoverStatus,
  useSaveNotifyConfigMutation,
  useSaveQQBotConfigMutation,
  useSaveServerChanConfigMutation,
  useServerChanConfig,
  useServers,
  useStartQQBotDiscoverMutation,
  useStopQQBotDiscoverMutation,
  useTelegramPreview,
  useTestQQBotNotifyMutation,
  useTestServerChanNotifyMutation,
  useTestTelegramNotifyMutation,
  useUpsertNotifyNodeSilenceMutation,
} from '../api/endpoints';
import type {
  NotifyQQBotConfig,
  NotifyServerChanConfig,
  NotifyTelegramConfig,
  QQBotDiscoveredTarget,
} from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Pill } from '../components/ui/Pill';
import { Switch } from '../components/ui/Switch';
import { formatDateTime } from '../lib/format';

type NotifyTab = 'config' | 'history';
type ChannelTab = 'telegram' | 'serverchan' | 'qqbot';
type EventKey = 'login' | 'node_online_offline' | 'renewal_expiry' | 'return_route';

const DEFAULT_TG_CFG: NotifyTelegramConfig = {
  enabled: false,
  bot_token_masked: '',
  has_bot_token: false,
  credential_error: false,
  chat_id: '',
  message_thread_id: '',
  api_base_url: 'https://api.telegram.org',
  event_login: true,
  event_node_online_offline: true,
  event_renewal_expiry: true,
  event_return_route: true,
  enable_inline_actions: true,
  silence_mode: 'off',
  silence_until: null,
};

const DEFAULT_SC_CFG: NotifyServerChanConfig = {
  enabled: false,
  has_send_key: false,
  send_key_masked: '',
  credential_error: false,
  detected_edition: '',
  api_base_url: '',
  channel: '',
  openid: '',
  tags: '',
  noip: false,
};

const DEFAULT_QQ_CFG: NotifyQQBotConfig = {
  enabled: false,
  app_id: '',
  has_client_secret: false,
  client_secret_masked: '',
  credential_error: false,
  target_type: 'c2c',
  target_id: '',
  api_base_url: 'https://api.bot.qq.com',
  token_url: '',
};

const EVENT_META: ReadonlyArray<{
  key: EventKey;
  field: keyof Pick<
    NotifyTelegramConfig,
    'event_login' | 'event_node_online_offline' | 'event_renewal_expiry' | 'event_return_route'
  >;
  title: string;
  previewTag: string;
  desc: string;
  badge: string;
  icon: typeof ShieldAlert;
  accentClass: string;
}> = [
  {
    key: 'login',
    field: 'event_login',
    title: '管理员登录安全',
    previewTag: '登录安全通知',
    desc: '登录成功或 3 分钟内连续 5 次失败锁定时即时推送，永不受静默拦截',
    badge: '安全必达',
    icon: ShieldAlert,
    accentClass: 'bg-sky-500/12 text-sky-600 dark:text-sky-400',
  },
  {
    key: 'node_online_offline',
    field: 'event_node_online_offline',
    title: '节点上线 / 下线',
    previewTag: '节点上下线通知',
    desc: '180s 宽限防抖后确认离线发 🔴，恢复上线发 🟢 并附精确离线时长',
    badge: '180s 防抖',
    icon: ServerOff,
    accentClass: 'bg-rose-500/12 text-rose-600 dark:text-rose-400',
  },
  {
    key: 'renewal_expiry',
    field: 'event_renewal_expiry',
    title: '续费与到期提醒',
    previewTag: '续费与到期提醒',
    desc: '每日 09:00 CST 汇总 7 天内即将到期节点，以及自动续费完成通知',
    badge: '每日 09:00',
    icon: CalendarClock,
    accentClass: 'bg-amber-500/12 text-amber-600 dark:text-amber-400',
  },
  {
    key: 'return_route',
    field: 'event_return_route',
    title: '回程切线与恢复',
    previewTag: '回程切线 / 恢复',
    desc: '定时探测连续 2 次偏离仅告警 1 次不刷屏，连续 3 次恢复再发恢复通知',
    badge: '单次边沿触发',
    icon: GitCompareArrows,
    accentClass: 'bg-violet-500/12 text-violet-600 dark:text-violet-400',
  },
];

const SILENCE_TIERS: ReadonlyArray<{ mode: NotifyTelegramConfig['silence_mode']; label: string }> = [
  { mode: 'off', label: '关闭' },
  { mode: '24h', label: '24小时' },
  { mode: '3d', label: '3天' },
  { mode: '7d', label: '7天' },
  { mode: 'forever', label: '永久' },
];

const ALERT_KIND_LABELS: Record<string, string> = {
  offline: '节点离线',
  login: '登录安全',
  renewal: '续费/日报',
  return_route: '线路/延迟',
  latency: '延迟告警',
  traffic: '流量报表',
  load: '负载告警',
};

const QQ_TARGET_META: Record<
  NotifyQQBotConfig['target_type'],
  { label: string; idLabel: string; placeholder: string; endpointHint: string }
> = {
  c2c: {
    label: '单聊 (C2C)',
    idLabel: '用户 OpenID *',
    placeholder: '32 位 user_openid',
    endpointHint: 'POST /v2/users/{user_openid}/messages',
  },
  group: {
    label: 'QQ 群聊 (Group)',
    idLabel: '群 OpenID *',
    placeholder: '32 位 group_openid',
    endpointHint: 'POST /v2/groups/{group_openid}/messages',
  },
  channel: {
    label: '频道子频道 (Channel)',
    idLabel: '子频道 Channel ID *',
    placeholder: '数字 channel_id',
    endpointHint: 'POST /channels/{channel_id}/messages',
  },
};

function detectServerChanEditionClient(key: string): 'max' | 'sc3' | 'turbo' | '' {
  const trimmed = key.trim();
  if (!trimmed) return '';
  if (/^scx-\d+-/.test(trimmed)) return 'max';
  if (/^sctp\d+t/.test(trimmed)) return 'sc3';
  return 'turbo';
}

function serverChanEditionLabel(edition: string | undefined): string {
  switch (edition) {
    case 'max':
      return 'Server酱 Max';
    case 'sc3':
      return 'Server酱³ (SC3)';
    case 'turbo':
      return 'Server酱 Turbo';
    default:
      return '';
  }
}

function severityPillVariant(
  severity: string,
): 'error' | 'warning' | 'success' | 'primary' | 'muted' {
  switch (severity) {
    case 'critical':
      return 'error';
    case 'warning':
      return 'warning';
    case 'recovery':
      return 'success';
    case 'info':
      return 'primary';
    default:
      return 'muted';
  }
}

function severityLabel(severity: string): string {
  switch (severity) {
    case 'critical':
      return '严重';
    case 'warning':
      return '告警';
    case 'recovery':
      return '恢复';
    case 'info':
      return '通知';
    default:
      return severity || '事件';
  }
}

export function NotifyPage() {
  const cfgQuery = useNotifyConfig();
  const scQuery = useServerChanConfig();
  const qqQuery = useQQBotConfig();
  const serversQuery = useServers();
  const alertEventsQuery = useAlertEvents(100);
  const nodeSilencesQuery = useNotifyNodeSilences();

  const saveTgMutation = useSaveNotifyConfigMutation();
  const testTgMutation = useTestTelegramNotifyMutation();
  const saveScMutation = useSaveServerChanConfigMutation();
  const testScMutation = useTestServerChanNotifyMutation();
  const saveQqMutation = useSaveQQBotConfigMutation();
  const testQqMutation = useTestQQBotNotifyMutation();
  const startQqDiscoverMutation = useStartQQBotDiscoverMutation();
  const stopQqDiscoverMutation = useStopQQBotDiscoverMutation();
  const clearQqDiscoverMutation = useClearQQBotDiscoverMutation();
  const upsertSilenceMutation = useUpsertNotifyNodeSilenceMutation();
  const deleteSilenceMutation = useDeleteNotifyNodeSilenceMutation();

  const [tab, setTab] = useState<NotifyTab>('config');
  const [channelTab, setChannelTab] = useState<ChannelTab>('telegram');

  // Telegram local draft state
  const [tgDraft, setTgDraft] = useState<NotifyTelegramConfig | null>(null);
  const [newBotToken, setNewBotToken] = useState('');
  const [showTgAdvanced, setShowTgAdvanced] = useState(false);

  // ServerChan local draft state
  const [scDraft, setScDraft] = useState<NotifyServerChanConfig | null>(null);
  const [newSendKey, setNewSendKey] = useState('');
  const [showScAdvanced, setShowScAdvanced] = useState(false);

  // QQBot local draft state
  const [qqDraft, setQqDraft] = useState<NotifyQQBotConfig | null>(null);
  const [newQqSecret, setNewQqSecret] = useState('');
  const [showQqAdvanced, setShowQqAdvanced] = useState(false);
  const [qqDiscoverPanelOpen, setQqDiscoverPanelOpen] = useState(false);
  const [qqDiscoverReplyInQQ, setQqDiscoverReplyInQQ] = useState(true);
  const [qqCopiedKey, setQqCopiedKey] = useState<string | null>(null);
  const [qqDiscoverStartError, setQqDiscoverStartError] = useState<string | null>(null);
  const [qqNowTs, setQqNowTs] = useState(() => Date.now());
  const qqCopyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (qqCopyTimerRef.current !== null) {
        window.clearTimeout(qqCopyTimerRef.current);
      }
    };
  }, []);

  // Inline confirmation state for revoking/clearing stored credentials (no native confirm)
  const [confirmClearChannel, setConfirmClearChannel] = useState<ChannelTab | null>(null);

  const [previewKey, setPreviewKey] = useState<EventKey>('node_online_offline');
  const previewQuery = useTelegramPreview(previewKey);

  // Per-node silence form
  const [silenceNodeUUID, setSilenceNodeUUID] = useState('');
  const [silenceScope, setSilenceScope] = useState<'latency' | 'all'>('latency');
  const [silenceDuration, setSilenceDuration] = useState<
    '1h' | '6h' | '24h' | '3d' | '7d' | 'forever'
  >('24h');

  // History filters
  const [historyKind, setHistoryKind] = useState('all');
  const [historySeverity, setHistorySeverity] = useState('all');
  const [historySearch, setHistorySearch] = useState('');

  const [inlineFeedback, setInlineFeedback] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const isConfigInitialLoading =
    (cfgQuery.isLoading && !cfgQuery.data) ||
    (scQuery.isLoading && !scQuery.data) ||
    (qqQuery.isLoading && !qqQuery.data);

  const persistedTgCfg = cfgQuery.data ?? DEFAULT_TG_CFG;
  const tgCfg = tgDraft ?? persistedTgCfg;
  const scCfg = scDraft ?? scQuery.data ?? DEFAULT_SC_CFG;
  const qqCfg = qqDraft ?? qqQuery.data ?? DEFAULT_QQ_CFG;

  const activePreview = EVENT_META.find((e) => e.key === previewKey) ?? EVENT_META[1]!;
  const servers = useMemo(() => serversQuery.data ?? [], [serversQuery.data]);
  const serverNameMap = useMemo(() => new Map(servers.map((s) => [s.uuid, s.name])), [servers]);
  const alertEvents = useMemo(() => alertEventsQuery.data ?? [], [alertEventsQuery.data]);
  const nodeSilences = useMemo(() => nodeSilencesQuery.data ?? [], [nodeSilencesQuery.data]);
  const inlineActionsEnabled = tgCfg.enable_inline_actions !== false;
  const effectiveSilenceNodeUUID = silenceNodeUUID || servers[0]?.uuid || '';

  const filteredEvents = useMemo(() => {
    const q = historySearch.trim().toLowerCase();
    return alertEvents.filter((ev) => {
      if (historyKind !== 'all' && ev.kind !== historyKind) return false;
      if (historySeverity !== 'all' && ev.severity !== historySeverity) return false;
      if (q) {
        const nodeName = ev.node_uuid ? serverNameMap.get(ev.node_uuid) ?? ev.node_uuid : '';
        const haystack = `${ev.title} ${ev.body} ${nodeName} ${ev.kind}`.toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [alertEvents, historyKind, historySeverity, historySearch, serverNameMap]);

  const enabledEventsCount = EVENT_META.filter((ev) => persistedTgCfg[ev.field]).length;
  const enabledChannelsCount =
    (persistedTgCfg.enabled ? 1 : 0) +
    ((scQuery.data?.enabled ?? scCfg.enabled) ? 1 : 0) +
    ((qqQuery.data?.enabled ?? qqCfg.enabled) ? 1 : 0);

  const tgHasCredentials = Boolean(
    (newBotToken.trim() || (tgCfg.has_bot_token && !tgCfg.credential_error)) &&
      (tgCfg.chat_id ?? '').trim(),
  );
  const tgHasUnsaved = Boolean(tgDraft !== null || newBotToken.trim() !== '');
  const tgIsCustomApi =
    Boolean((tgCfg.api_base_url ?? '').trim()) &&
    (tgCfg.api_base_url ?? '').trim().replace(/\/+$/, '') !== 'https://api.telegram.org';

  const scHasCredentials = Boolean(
    newSendKey.trim() || (scCfg.has_send_key && !scCfg.credential_error),
  );
  const scHasUnsaved = Boolean(scDraft !== null || newSendKey.trim() !== '');
  const scDetectedEdition =
    detectServerChanEditionClient(newSendKey) || scCfg.detected_edition || '';
  const scHasAdvancedValues = Boolean(
    (scCfg.api_base_url ?? '').trim() ||
      (scCfg.channel ?? '').trim() ||
      (scCfg.openid ?? '').trim() ||
      scCfg.noip,
  );

  const qqHasAuthCredentials = Boolean(
    (qqCfg.app_id ?? '').trim() &&
      (newQqSecret.trim() || (qqCfg.has_client_secret && !qqCfg.credential_error)),
  );
  const qqHasCredentials = Boolean(qqHasAuthCredentials && (qqCfg.target_id ?? '').trim());
  const qqDiscoverQuery = useQQBotDiscoverStatus(channelTab === 'qqbot');
  const qqDiscover = qqDiscoverQuery.data;
  const qqDiscoverActive =
    qqDiscover?.state === 'connecting' || qqDiscover?.state === 'listening';

  // Auto-reopen the discovery panel when returning/refreshing while a server session is still active.
  useEffect(() => {
    if (channelTab === 'qqbot' && qqDiscoverActive) {
      setQqDiscoverPanelOpen(true);
    }
  }, [channelTab, qqDiscoverActive]);

  const qqIntentScopeNotice = useMemo(() => {
    const mask = qqDiscover?.active_intents;
    if (!mask) return null;
    const hasC2CGroup = (mask & (1 << 25)) !== 0;
    const hasGuild = (mask & (1 << 30)) !== 0;
    if (hasC2CGroup && !hasGuild) return '当前机器人仅订阅单聊 / 群聊事件（未开通频道权限）';
    if (!hasC2CGroup && hasGuild) return '当前机器人仅订阅频道子频道事件（未开通单聊/群聊权限）';
    return null;
  }, [qqDiscover?.active_intents]);

  useEffect(() => {
    if (!qqDiscoverActive || !qqDiscoverPanelOpen) return;
    setQqNowTs(Date.now());
    const timer = window.setInterval(() => setQqNowTs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [qqDiscoverActive, qqDiscoverPanelOpen]);

  const qqDiscoverRemainingSec = useMemo(() => {
    if (!qqDiscoverActive || !qqDiscover?.expires_at) return null;
    const ms = Date.parse(qqDiscover.expires_at) - qqNowTs;
    if (!Number.isFinite(ms)) return null;
    return Math.max(0, Math.ceil(ms / 1000));
  }, [qqDiscoverActive, qqDiscover?.expires_at, qqNowTs]);
  const qqHasUnsaved = Boolean(qqDraft !== null || newQqSecret.trim() !== '');
  const qqIsCustomEndpoint =
    (Boolean((qqCfg.api_base_url ?? '').trim()) &&
      (qqCfg.api_base_url ?? '').trim().replace(/\/+$/, '') !== 'https://api.bot.qq.com') ||
    Boolean((qqCfg.token_url ?? '').trim());
  const qqTargetMeta = QQ_TARGET_META[qqCfg.target_type] ?? QQ_TARGET_META.c2c;

  const currentSilenceLabel =
    SILENCE_TIERS.find((t) => t.mode === persistedTgCfg.silence_mode)?.label ?? '关闭';

  const updateTgCfg = (patch: Partial<NotifyTelegramConfig>) => {
    setTgDraft({ ...tgCfg, ...patch });
  };
  const updateScCfg = (patch: Partial<NotifyServerChanConfig>) => {
    setScDraft({ ...scCfg, ...patch });
  };
  const updateQqCfg = (patch: Partial<NotifyQQBotConfig>) => {
    setQqDraft({ ...qqCfg, ...patch });
  };

  // Global event rules & silence persist against persisted Telegram config only,
  // completely decoupled from unsaved Telegram local form drafts.
  const applyGlobalPolicyPatch = async (
    patch: Partial<
      Pick<
        NotifyTelegramConfig,
        | 'event_login'
        | 'event_node_online_offline'
        | 'event_renewal_expiry'
        | 'event_return_route'
        | 'silence_mode'
      >
    >,
    label: string,
  ) => {
    setErrorState(null);
    setNotice(null);
    try {
      const saved = await saveTgMutation.mutateAsync({
        ...persistedTgCfg,
        ...patch,
      });
      if (tgDraft) {
        setTgDraft({
          ...tgDraft,
          event_login: saved.event_login,
          event_node_online_offline: saved.event_node_online_offline,
          event_renewal_expiry: saved.event_renewal_expiry,
          event_return_route: saved.event_return_route,
          silence_mode: saved.silence_mode,
          silence_until: saved.silence_until,
        });
      }
      setInlineFeedback(`✓ ${label}已保存并立即生效`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const applyTelegramTogglePatch = async (
    patch: Partial<Pick<NotifyTelegramConfig, 'enabled' | 'enable_inline_actions'>>,
    label: string,
  ) => {
    const nextCfg: NotifyTelegramConfig = { ...tgCfg, ...patch };
    setTgDraft(nextCfg);
    const canAutoSave =
      !nextCfg.enabled ||
      Boolean(
        (newBotToken.trim() || (nextCfg.has_bot_token && !nextCfg.credential_error)) &&
          (nextCfg.chat_id ?? '').trim(),
      );
    if (!canAutoSave) {
      setInlineFeedback('请先填写 Bot Token 与 Chat ID，再点击「保存配置」启用 Telegram 推送');
      return;
    }
    setErrorState(null);
    setNotice(null);
    try {
      await saveTgMutation.mutateAsync({
        ...nextCfg,
        ...(newBotToken.trim() ? { bot_token: newBotToken.trim() } : {}),
      });
      if (newBotToken.trim()) {
        setNewBotToken('');
      }
      setTgDraft(null);
      setInlineFeedback(`✓ ${label}已保存并立即生效`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveTelegram = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    const tok = newBotToken.trim();
    const chatId = (tgCfg.chat_id ?? '').trim();
    const shouldAutoEnable = !tgCfg.has_bot_token && !tgCfg.enabled && Boolean(tok && chatId);
    const payload: NotifyTelegramConfig & { bot_token?: string } = {
      ...tgCfg,
      enabled: shouldAutoEnable ? true : tgCfg.enabled,
      ...(tok ? { bot_token: tok } : {}),
    };
    try {
      await saveTgMutation.mutateAsync(payload);
      setNewBotToken('');
      setTgDraft(null);
      setConfirmClearChannel(null);
      setInlineFeedback('✓ Telegram 配置已保存');
      setNotice(
        shouldAutoEnable
          ? 'Telegram Bot 配置已保存，并已自动开启推送'
          : payload.enabled
            ? 'Telegram Bot 通知配置已保存并生效'
            : 'Telegram 配置已保存（当前该渠道开关为关闭状态）',
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleClearTelegramToken = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    try {
      await saveTgMutation.mutateAsync({
        ...persistedTgCfg,
        enabled: false,
        bot_token: '',
      });
      setNewBotToken('');
      setTgDraft(null);
      setConfirmClearChannel(null);
      setInlineFeedback('✓ 已清除 Telegram Bot Token');
      setNotice('已清除已保存的 Telegram Bot Token 并关闭 Telegram 推送');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleTestTelegram = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    const tok = newBotToken.trim();
    const chatId = (tgCfg.chat_id ?? '').trim();
    const threadId = (tgCfg.message_thread_id ?? '').trim();
    const apiBase = (tgCfg.api_base_url ?? '').trim();
    try {
      const res = await testTgMutation.mutateAsync({
        ...(tok ? { bot_token: tok } : {}),
        ...(chatId ? { chat_id: chatId } : {}),
        message_thread_id: threadId,
        api_base_url: apiBase,
      });
      setInlineFeedback('✓ Telegram 测试消息已发送');
      setNotice(
        tgCfg.enabled
          ? res.message || '测试消息已发送至 Telegram 会话'
          : `${res.message || '测试消息已发送至 Telegram 会话'}（提示：当前 Telegram 开关未开启，需启用后才会接收正式告警）`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleToggleServerChan = async (next: boolean) => {
    const nextCfg: NotifyServerChanConfig = { ...scCfg, enabled: next };
    setScDraft(nextCfg);
    if (next && !scHasCredentials) {
      setInlineFeedback('请先填写 SendKey，再点击「保存配置」启用 Server酱 推送');
      return;
    }
    setErrorState(null);
    setNotice(null);
    try {
      await saveScMutation.mutateAsync({
        ...nextCfg,
        ...(newSendKey.trim() ? { send_key: newSendKey.trim() } : {}),
      });
      if (newSendKey.trim()) {
        setNewSendKey('');
      }
      setScDraft(null);
      setInlineFeedback(next ? '✓ Server酱 推送已启用' : '✓ Server酱 推送已关闭');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveServerChan = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    const key = newSendKey.trim();
    const shouldAutoEnable = !scCfg.has_send_key && !scCfg.enabled && Boolean(key);
    const payload: NotifyServerChanConfig & { send_key?: string } = {
      ...scCfg,
      enabled: shouldAutoEnable ? true : scCfg.enabled,
      ...(key ? { send_key: key } : {}),
    };
    try {
      await saveScMutation.mutateAsync(payload);
      setNewSendKey('');
      setScDraft(null);
      setConfirmClearChannel(null);
      setInlineFeedback('✓ Server酱 配置已保存');
      setNotice(
        shouldAutoEnable
          ? 'Server酱 配置已保存，并已自动开启推送'
          : payload.enabled
            ? 'Server酱 通知配置已保存并生效'
            : 'Server酱 配置已保存（当前该渠道开关为关闭状态）',
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleClearServerChanKey = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    try {
      await saveScMutation.mutateAsync({
        ...(scQuery.data ?? DEFAULT_SC_CFG),
        enabled: false,
        send_key: '',
      });
      setNewSendKey('');
      setScDraft(null);
      setConfirmClearChannel(null);
      setInlineFeedback('✓ 已清除 Server酱 SendKey');
      setNotice('已清除已保存的 Server酱 SendKey 并关闭 Server酱 推送');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleTestServerChan = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    const key = newSendKey.trim();
    try {
      const res = await testScMutation.mutateAsync({
        ...(key ? { send_key: key } : {}),
        api_base_url: (scCfg.api_base_url ?? '').trim(),
        channel: (scCfg.channel ?? '').trim(),
        openid: (scCfg.openid ?? '').trim(),
        tags: (scCfg.tags ?? '').trim(),
        noip: scCfg.noip,
      });
      setInlineFeedback('✓ Server酱 测试消息已发送');
      setNotice(
        scCfg.enabled
          ? res.message || '测试消息已通过 Server酱 发送成功'
          : `${res.message || '测试消息已通过 Server酱 发送成功'}（提示：当前 Server酱 开关未开启，需启用后才会接收正式告警）`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleToggleQQBot = async (next: boolean) => {
    const nextCfg: NotifyQQBotConfig = { ...qqCfg, enabled: next };
    setQqDraft(nextCfg);
    if (next && !qqHasCredentials) {
      setInlineFeedback('请先填写 AppID、ClientSecret 与目标 ID，再点击「保存配置」启用 QQ 机器人');
      return;
    }
    setErrorState(null);
    setNotice(null);
    try {
      await saveQqMutation.mutateAsync({
        ...nextCfg,
        ...(newQqSecret.trim() ? { client_secret: newQqSecret.trim() } : {}),
      });
      if (newQqSecret.trim()) {
        setNewQqSecret('');
      }
      setQqDraft(null);
      setInlineFeedback(next ? '✓ QQ 机器人推送已启用' : '✓ QQ 机器人推送已关闭');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleSaveQQBot = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    const sec = newQqSecret.trim();
    const appId = (qqCfg.app_id ?? '').trim();
    const targetId = (qqCfg.target_id ?? '').trim();
    const shouldAutoEnable =
      !qqCfg.has_client_secret && !qqCfg.enabled && Boolean(appId && sec && targetId);
    const payload: NotifyQQBotConfig & { client_secret?: string } = {
      ...qqCfg,
      enabled: shouldAutoEnable ? true : qqCfg.enabled,
      ...(sec ? { client_secret: sec } : {}),
    };
    try {
      await saveQqMutation.mutateAsync(payload);
      setNewQqSecret('');
      setQqDraft(null);
      setConfirmClearChannel(null);
      setInlineFeedback('✓ QQ 机器人配置已保存');
      setNotice(
        shouldAutoEnable
          ? 'QQ 机器人配置已保存，并已自动开启推送'
          : payload.enabled
            ? 'QQ 机器人通知配置已保存并生效'
            : 'QQ 机器人配置已保存（当前该渠道开关为关闭状态）',
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleClearQQBotSecret = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    try {
      await saveQqMutation.mutateAsync({
        ...(qqQuery.data ?? DEFAULT_QQ_CFG),
        enabled: false,
        client_secret: '',
      });
      setNewQqSecret('');
      setQqDraft(null);
      setConfirmClearChannel(null);
      setInlineFeedback('✓ 已清除 QQ 机器人 ClientSecret');
      setNotice('已清除已保存的 QQ 机器人 ClientSecret 并关闭 QQ 机器人推送');
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleTestQQBot = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    const sec = newQqSecret.trim();
    const appId = (qqCfg.app_id ?? '').trim();
    const targetId = (qqCfg.target_id ?? '').trim();
    try {
      const res = await testQqMutation.mutateAsync({
        ...(appId ? { app_id: appId } : {}),
        ...(sec ? { client_secret: sec } : {}),
        target_type: qqCfg.target_type,
        ...(targetId ? { target_id: targetId } : {}),
        api_base_url: (qqCfg.api_base_url ?? '').trim(),
        token_url: (qqCfg.token_url ?? '').trim(),
      });
      setInlineFeedback('✓ QQ 机器人测试消息已发送');
      setNotice(
        qqCfg.enabled
          ? res.message || '测试消息已通过 QQ 机器人 OpenAPI 发送成功'
          : `${res.message || '测试消息已通过 QQ 机器人 OpenAPI 发送成功'}（提示：当前 QQ 机器人开关未开启，需启用后才会接收正式告警）`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleStartQQBotDiscover = async () => {
    setErrorState(null);
    setNotice(null);
    setInlineFeedback(null);
    setQqDiscoverStartError(null);
    setQqDiscoverPanelOpen(true);
    const appId = (qqCfg.app_id ?? '').trim();
    const sec = newQqSecret.trim();
    try {
      await startQqDiscoverMutation.mutateAsync({
        ...(appId ? { app_id: appId } : {}),
        ...(sec ? { client_secret: sec } : {}),
        target_type: qqCfg.target_type,
        api_base_url: (qqCfg.api_base_url ?? '').trim(),
        token_url: (qqCfg.token_url ?? '').trim(),
        reply_in_qq: qqDiscoverReplyInQQ,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : '启动监听失败，请检查配置后重试';
      setQqDiscoverStartError(msg);
      setErrorState(err);
    }
  };

  const handleStopQQBotDiscover = async () => {
    setQqDiscoverStartError(null);
    try {
      await stopQqDiscoverMutation.mutateAsync();
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleClearQQBotDiscover = async () => {
    setQqDiscoverStartError(null);
    try {
      await clearQqDiscoverMutation.mutateAsync();
      setQqDiscoverPanelOpen(false);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleApplyDiscoveredTarget = (item: QQBotDiscoveredTarget) => {
    updateQqCfg({
      target_type: item.target_type,
      target_id: item.target_id,
    });
    if (qqDiscoverActive) {
      void stopQqDiscoverMutation.mutateAsync().catch(() => undefined);
    }
    const label = QQ_TARGET_META[item.target_type]?.label ?? item.target_type;
    setInlineFeedback(`✓ 已填入 ${label}，请保存`);
  };

  const handleCopyDiscoveredId = async (itemKey: string, targetId: string) => {
    let copied = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(targetId);
        copied = true;
      }
    } catch {
      copied = false;
    }
    if (!copied) {
      // Fallback for non-HTTPS origins where navigator.clipboard is unavailable.
      const ta = document.createElement('textarea');
      try {
        ta.value = targetId;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        ta.style.opacity = '0';
        ta.style.pointerEvents = 'none';
        document.body.appendChild(ta);
        ta.select();
        ta.setSelectionRange(0, targetId.length);
        copied = document.execCommand('copy');
      } catch {
        copied = false;
      } finally {
        ta.remove();
      }
    }
    if (!copied) {
      setErrorState(new Error('复制失败（请手动选中 ID 复制）'));
      return;
    }
    setQqCopiedKey(itemKey);
    setInlineFeedback('✓ 已复制目标 ID');
    if (qqCopyTimerRef.current !== null) {
      window.clearTimeout(qqCopyTimerRef.current);
    }
    qqCopyTimerRef.current = window.setTimeout(() => {
      setQqCopiedKey((prev) => (prev === itemKey ? null : prev));
      qqCopyTimerRef.current = null;
    }, 2000);
  };

  const handleDiscardActiveDraft = () => {
    setInlineFeedback(null);
    setConfirmClearChannel(null);
    if (channelTab === 'telegram') {
      setTgDraft(null);
      setNewBotToken('');
    } else if (channelTab === 'serverchan') {
      setScDraft(null);
      setNewSendKey('');
    } else {
      setQqDraft(null);
      setNewQqSecret('');
    }
  };

  const handleAddNodeSilence = async () => {
    if (!effectiveSilenceNodeUUID) return;
    setErrorState(null);
    setNotice(null);
    try {
      const created = await upsertSilenceMutation.mutateAsync({
        node_uuid: effectiveSilenceNodeUUID,
        scope: silenceScope,
        duration: silenceDuration,
        reason: '面板手动设置',
      });
      setNotice(
        `已为节点「${created.node_name}」开启${created.scope === 'latency' ? '延迟告警' : '全部告警'}静默`,
      );
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRemoveNodeSilence = async (
    node_uuid: string,
    scope: 'all' | 'latency',
    name: string,
  ) => {
    setErrorState(null);
    setNotice(null);
    try {
      await deleteSilenceMutation.mutateAsync({ node_uuid, scope });
      setNotice(`已取消节点「${name}」的${scope === 'latency' ? '延迟告警' : '全部告警'}静默`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const activeChannelUnsaved =
    channelTab === 'telegram'
      ? tgHasUnsaved
      : channelTab === 'serverchan'
        ? scHasUnsaved
        : qqHasUnsaved;

  const activeChannelTitle =
    channelTab === 'telegram'
      ? 'Telegram Bot'
      : channelTab === 'serverchan'
        ? 'Server酱 (Turbo / SC3 / Max)'
        : 'QQ 机器人 (官方 OpenAPI)';

  const activeChannelSubtitle =
    channelTab === 'telegram'
      ? 'Token 加密存库 · 支持快捷按钮与运维指令'
      : channelTab === 'serverchan'
        ? 'SendKey 加密存库 · 自动识别 Max / SC3 / Turbo'
        : 'AppSecret 加密存库 · 自动缓存 Token';

  return (
    <section className="space-y-4 text-xs">
      <PageTabs
        tabs={[
          { key: 'config', label: '通知渠道与规则' },
          { key: 'history', label: `最近告警记录 (${alertEvents.length})` },
        ]}
        active={tab}
        onChange={setTab}
        right={
          <div className="flex flex-wrap items-center gap-1.5">
            <Pill variant={enabledChannelsCount > 0 ? 'success' : 'warning'}>
              已启用 {enabledChannelsCount} / 3 渠道
            </Pill>
            {persistedTgCfg.enabled && <Pill variant="primary">Telegram</Pill>}
            {(scQuery.data?.enabled ?? false) && <Pill variant="primary">Server酱</Pill>}
            {(qqQuery.data?.enabled ?? false) && <Pill variant="primary">QQBot</Pill>}
          </div>
        }
      />

      {/* Unmissable banner when zero notification channels are enabled */}
      {!isConfigInitialLoading && enabledChannelsCount === 0 && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl bg-amber-500/8 border border-amber-500/25 px-4 py-3">
          <div className="flex items-start sm:items-center gap-2.5 text-xs text-amber-800 dark:text-amber-200 min-w-0">
            <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5 sm:mt-0" />
            <span className="leading-relaxed">
              当前未启用任何通知渠道（Telegram / Server酱 / QQ 机器人均处于关闭状态）——系统离线、登录安全与回程告警仅记录在历史列表中，不会主动推送。
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {tgHasCredentials && (
              <Button
                size="sm"
                disabled={saveTgMutation.isPending}
                onClick={() =>
                  void applyTelegramTogglePatch({ enabled: true }, 'Telegram 推送（已启用）')
                }
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>启用 Telegram</span>
              </Button>
            )}
            {scHasCredentials && (
              <Button
                size="sm"
                variant="outline"
                disabled={saveScMutation.isPending}
                onClick={() => void handleToggleServerChan(true)}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>启用 Server酱</span>
              </Button>
            )}
            {qqHasCredentials && (
              <Button
                size="sm"
                variant="outline"
                disabled={saveQqMutation.isPending}
                onClick={() => void handleToggleQQBot(true)}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>启用 QQBot</span>
              </Button>
            )}
          </div>
        </div>
      )}

      <FeedbackBanner
        error={errorState || cfgQuery.error || scQuery.error || qqQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Multi-Channel Configuration Layout */}
      {tab === 'config' && isConfigInitialLoading && (
        <LoadingBar text="正在加载通知渠道与告警规则配置..." />
      )}

      {tab === 'config' && !isConfigInitialLoading && (
        <div className="space-y-4">
          {/* Stacked 2-column grid (Left 5: Channel + Silence, Right 7: Rules + Preview) stays balanced when discovery expands */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            {/* Left 5 Cols: Multi-Channel Credentials + Global Silence Control */}
            <div className="xl:col-span-5 flex flex-col gap-4 min-w-0">
            <Card className="flex flex-col overflow-hidden">
              <div className="px-4 py-3.5 border-b border-border space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="w-8 h-8 rounded-lg pill-primary inline-flex items-center justify-center shrink-0">
                      {channelTab === 'telegram' ? (
                        <Bot className="h-4 w-4" />
                      ) : channelTab === 'serverchan' ? (
                        <Radio className="h-4 w-4" />
                      ) : (
                        <MessageCircle className="h-4 w-4" />
                      )}
                    </span>
                    <div className="min-w-0">
                      <div className="font-semibold text-foreground leading-snug">
                        {activeChannelTitle}
                      </div>
                      <div className="text-[11px] text-muted-foreground leading-snug">
                        {activeChannelSubtitle}
                      </div>
                    </div>
                  </div>
                  {activeChannelUnsaved && (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <Pill variant="warning">未保存</Pill>
                      <Button
                        variant="ghost"
                        size="xs"
                        onClick={handleDiscardActiveDraft}
                        title="放弃当前渠道未保存更改"
                      >
                        <RotateCcw className="h-3 w-3" />
                        <span>还原</span>
                      </Button>
                    </div>
                  )}
                </div>

                {/* 3-Channel Selector with ARIA tablist semantics */}
                <div
                  role="tablist"
                  aria-label="选择通知渠道"
                  className="grid grid-cols-3 gap-1.5 rounded-xl bg-muted/50 p-1 border border-border/70"
                >
                  {(
                    [
                      {
                        key: 'telegram',
                        label: 'Telegram',
                        on: persistedTgCfg.enabled,
                        dirty: tgHasUnsaved,
                        err: Boolean(tgCfg.credential_error),
                      },
                      {
                        key: 'serverchan',
                        label: 'Server酱',
                        on: scQuery.data?.enabled ?? scCfg.enabled,
                        dirty: scHasUnsaved,
                        err: Boolean(scCfg.credential_error),
                      },
                      {
                        key: 'qqbot',
                        label: 'QQ 机器人',
                        on: qqQuery.data?.enabled ?? qqCfg.enabled,
                        dirty: qqHasUnsaved,
                        err: Boolean(qqCfg.credential_error),
                      },
                    ] as const
                  ).map((item) => {
                    const active = channelTab === item.key;
                    return (
                      <button
                        key={item.key}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => {
                          setChannelTab(item.key);
                          setInlineFeedback(null);
                          setConfirmClearChannel(null);
                        }}
                        className={`flex items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 text-[11px] font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50 ${
                          active
                            ? 'bg-card text-foreground shadow-xs border border-border'
                            : 'text-muted-foreground hover:text-foreground'
                        }`}
                      >
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            item.err
                              ? 'bg-destructive'
                              : item.on
                                ? 'bg-emerald-500'
                                : 'bg-slate-400/75 dark:bg-slate-500/75'
                          }`}
                        />
                        <span className="truncate">{item.label}</span>
                        {item.dirty && !active && (
                          <span
                            className="w-1.5 h-1.5 rounded-full bg-amber-500 shrink-0"
                            title="存在未保存修改"
                          />
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* CHANNEL 1: TELEGRAM */}
              {channelTab === 'telegram' && (
                <>
                  <div className="p-4 space-y-3.5 flex-1">
                    {tgCfg.credential_error && (
                      <div className="rounded-xl bg-destructive/10 border border-destructive/30 px-3 py-2.5 text-[11px] text-destructive space-y-1.5">
                        <div className="font-semibold">已保存的 Bot Token 无法解密（主密钥变更或密文损坏）</div>
                        <div>请清除损坏凭据并重新录入有效的 Bot Token，否则 Telegram 推送将持续失败。</div>
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-3 rounded-xl bg-muted/35 border border-border/70 px-3 py-2.5">
                      <div className="min-w-0">
                        <div className="font-medium text-foreground">启用 Telegram 渠道</div>
                        <div className="text-[11px] text-muted-foreground">
                          与其他已启用渠道并行派发，失败自动重试 3 次
                        </div>
                      </div>
                      <Switch
                        checked={tgCfg.enabled}
                        disabled={saveTgMutation.isPending}
                        onChange={(next) =>
                          void applyTelegramTogglePatch(
                            { enabled: next },
                            next ? 'Telegram 推送（已启用）' : 'Telegram 推送（已关闭）',
                          )
                        }
                        ariaLabel="启用 Telegram 推送渠道"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <Label className="text-foreground">Bot Token</Label>
                        <div className="flex items-center gap-2">
                          {tgCfg.has_bot_token ? (
                            tgCfg.credential_error ? (
                              <span className="text-[11px] text-destructive font-medium">
                                凭据损坏
                              </span>
                            ) : (
                              <span className="text-[11px] text-emerald-600 dark:text-emerald-400 font-mono">
                                {newBotToken.trim()
                                  ? '将替换旧 Token'
                                  : `已配置 ${tgCfg.bot_token_masked || '***'}`}
                              </span>
                            )
                          ) : (
                            <span className="text-[11px] text-muted-foreground">
                              通过 @BotFather 获取
                            </span>
                          )}
                          {tgCfg.has_bot_token && confirmClearChannel !== 'telegram' && (
                            <button
                              type="button"
                              onClick={() => setConfirmClearChannel('telegram')}
                              className="text-[11px] text-destructive hover:underline font-medium"
                            >
                              清除凭据
                            </button>
                          )}
                        </div>
                      </div>
                      <SecretInput
                        value={newBotToken}
                        onChange={(e) => setNewBotToken(e.target.value)}
                        placeholder={
                          tgCfg.has_bot_token
                            ? '留空保持当前加密 Token 不变'
                            : '123456789:AAH...'
                        }
                        className="font-mono"
                      />
                      {confirmClearChannel === 'telegram' && (
                        <div className="rounded-lg bg-destructive/8 border border-destructive/25 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <span className="text-destructive">
                            确认清除已保存的 Bot Token？（将同时关闭 Telegram 推送）
                          </span>
                          <div className="flex items-center gap-1.5">
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => setConfirmClearChannel(null)}
                            >
                              取消
                            </Button>
                            <Button
                              variant="destructive"
                              size="xs"
                              disabled={saveTgMutation.isPending}
                              onClick={() => void handleClearTelegramToken()}
                            >
                              确认清除
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1.5">
                        <Label className="text-foreground">Chat ID *</Label>
                        <Input
                          type="text"
                          value={tgCfg.chat_id ?? ''}
                          onChange={(e) => updateTgCfg({ chat_id: e.target.value })}
                          placeholder="个人或群组数字 ID"
                          className="font-mono tabular-nums"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label className="text-foreground">话题 Thread ID（选填）</Label>
                        <Input
                          type="text"
                          value={tgCfg.message_thread_id ?? ''}
                          onChange={(e) => updateTgCfg({ message_thread_id: e.target.value })}
                          placeholder="留空发主会话"
                          className="font-mono tabular-nums"
                        />
                      </div>
                    </div>

                    <div className="pt-1">
                      <button
                        type="button"
                        onClick={() => setShowTgAdvanced((prev) => !prev)}
                        className="inline-flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground hover:text-foreground transition-colors"
                      >
                        <SlidersHorizontal className="h-3 w-3" />
                        <span>
                          {showTgAdvanced || tgIsCustomApi
                            ? '自定义 API 反代端点'
                            : '高级设置：自定义 Telegram API 反代端点'}
                        </span>
                        {tgIsCustomApi && (
                          <Pill variant="primary" className="text-[10px]">
                            已自定义
                          </Pill>
                        )}
                      </button>
                      {(showTgAdvanced || tgIsCustomApi) && (
                        <div className="mt-2 space-y-1.5">
                          <Input
                            type="text"
                            value={tgCfg.api_base_url ?? ''}
                            onChange={(e) => updateTgCfg({ api_base_url: e.target.value })}
                            placeholder="https://api.telegram.org"
                            className="font-mono"
                          />
                          <div className="text-[11px] text-muted-foreground">
                            主控服务器无法直连 Telegram 官方 API 时，可填自建 HTTPS 反代地址
                          </div>
                        </div>
                      )}
                    </div>

                    <div className="pt-2 border-t border-border/60 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-medium text-foreground">TG 消息快捷静默按钮</div>
                        <div className="text-[11px] text-muted-foreground leading-relaxed">
                          在节点告警下方附带「静默 1h / 6h / 24h / 仅静默延迟」按钮（30s 长轮询自动响应）
                        </div>
                      </div>
                      <Switch
                        checked={inlineActionsEnabled}
                        disabled={saveTgMutation.isPending}
                        onChange={(next) =>
                          void applyTelegramTogglePatch(
                            { enable_inline_actions: next },
                            next ? 'TG 快捷静默按钮（已开启）' : 'TG 快捷静默按钮（已关闭）',
                          )
                        }
                        ariaLabel="开启 Telegram 消息下方快捷静默按钮"
                      />
                    </div>
                  </div>

                  <div className="px-4 py-3 bg-muted/25 border-t border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 mt-auto">
                    <div className="min-h-[18px] flex items-center min-w-0">
                      {inlineFeedback ? (
                        <span className="text-[11px] text-[var(--success)] font-medium truncate">
                          {inlineFeedback}
                        </span>
                      ) : (
                        <span className="text-[11px] text-muted-foreground">
                          保存前可直接发送测试消息验证
                        </span>
                      )}
                    </div>
                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 shrink-0">
                      <Button
                        variant="outline"
                        size="sm"
                        className="w-full sm:w-auto"
                        disabled={testTgMutation.isPending || !tgHasCredentials}
                        onClick={() => void handleTestTelegram()}
                      >
                        <Send className="h-3.5 w-3.5" />
                        <span>{testTgMutation.isPending ? '发送中...' : '发送测试'}</span>
                      </Button>
                      <Button
                        size="sm"
                        className="w-full sm:w-auto"
                        disabled={saveTgMutation.isPending}
                        onClick={() => void handleSaveTelegram()}
                      >
                        <Check className="h-3.5 w-3.5" />
                        <span>{saveTgMutation.isPending ? '保存中...' : '保存配置'}</span>
                      </Button>
                    </div>
                  </div>
                </>
              )}

              {/* CHANNEL 2: SERVERCHAN */}
              {channelTab === 'serverchan' && (
                <>
                  <div className="p-4 space-y-3.5 flex-1">
                    {scCfg.credential_error && (
                      <div className="rounded-xl bg-destructive/10 border border-destructive/30 px-3 py-2.5 text-[11px] text-destructive space-y-1.5">
                        <div className="font-semibold">已保存的 SendKey 无法解密（主密钥变更或密文损坏）</div>
                        <div>请清除损坏凭据并重新录入有效的 SendKey，否则 Server酱 推送将持续失败。</div>
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-3 rounded-xl bg-muted/35 border border-border/70 px-3 py-2.5">
                      <div className="min-w-0">
                        <div className="font-medium text-foreground">启用 Server酱 渠道</div>
                        <div className="text-[11px] text-muted-foreground">
                          支持 Markdown 正文，按 SendKey 前缀自动路由官方接口
                        </div>
                      </div>
                      <Switch
                        checked={scCfg.enabled}
                        disabled={saveScMutation.isPending}
                        onChange={(next) => void handleToggleServerChan(next)}
                        ariaLabel="启用 Server酱 推送渠道"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <Label className="text-foreground">SendKey *</Label>
                        <div className="flex items-center gap-1.5">
                          {scDetectedEdition && (
                            <Pill variant="primary" className="text-[10px]">
                              {serverChanEditionLabel(scDetectedEdition)}
                            </Pill>
                          )}
                          {scCfg.has_send_key ? (
                            scCfg.credential_error ? (
                              <span className="text-[11px] text-destructive font-medium">
                                凭据损坏
                              </span>
                            ) : (
                              <span className="text-[11px] text-emerald-600 dark:text-emerald-400 font-mono">
                                {newSendKey.trim()
                                  ? '将替换旧 SendKey'
                                  : scCfg.send_key_masked || '***'}
                              </span>
                            )
                          ) : (
                            <span className="text-[11px] text-muted-foreground">
                              sct.ftqq.com / sc3.ft07.com
                            </span>
                          )}
                          {scCfg.has_send_key && confirmClearChannel !== 'serverchan' && (
                            <button
                              type="button"
                              onClick={() => setConfirmClearChannel('serverchan')}
                              className="text-[11px] text-destructive hover:underline font-medium"
                            >
                              清除凭据
                            </button>
                          )}
                        </div>
                      </div>
                      <SecretInput
                        value={newSendKey}
                        onChange={(e) => setNewSendKey(e.target.value)}
                        placeholder={
                          scCfg.has_send_key
                            ? '留空保持当前加密 SendKey 不变'
                            : 'SCT... / sctp<uid>t... / scx-<uid>-...'
                        }
                        className="font-mono"
                      />
                      {confirmClearChannel === 'serverchan' && (
                        <div className="rounded-lg bg-destructive/8 border border-destructive/25 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <span className="text-destructive">
                            确认清除已保存的 SendKey？（将同时关闭 Server酱 推送）
                          </span>
                          <div className="flex items-center gap-1.5">
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => setConfirmClearChannel(null)}
                            >
                              取消
                            </Button>
                            <Button
                              variant="destructive"
                              size="xs"
                              disabled={saveScMutation.isPending}
                              onClick={() => void handleClearServerChanKey()}
                            >
                              确认清除
                            </Button>
                          </div>
                        </div>
                      )}
                      <div className="text-[11px] text-muted-foreground leading-relaxed">
                        自动识别：<code>scx-&#123;uid&#125;-</code> → Max（Bearer Header 鉴权）、
                        <code>sctp&#123;uid&#125;t</code> → Server酱³、其余 → Turbo
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <Label className="text-foreground">消息标签 Tags（选填，Server酱³ / Max）</Label>
                      <Input
                        type="text"
                        value={scCfg.tags ?? ''}
                        onChange={(e) => updateScCfg({ tags: e.target.value })}
                        placeholder="如：运维|告警（多个标签用 | 分隔）"
                      />
                    </div>

                    <div className="pt-1">
                      <button
                        type="button"
                        onClick={() => setShowScAdvanced((prev) => !prev)}
                        className="inline-flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground hover:text-foreground transition-colors"
                      >
                        <SlidersHorizontal className="h-3 w-3" />
                        <span>
                          {showScAdvanced || scHasAdvancedValues
                            ? '高级参数（Turbo 通道 / OpenID / 反代）'
                            : '高级设置：Turbo 通道、OpenID、隐藏 IP 与自定义反代'}
                        </span>
                        {scHasAdvancedValues && (
                          <Pill variant="primary" className="text-[10px]">
                            已配置
                          </Pill>
                        )}
                      </button>
                      {(showScAdvanced || scHasAdvancedValues) && (
                        <div className="mt-2.5 space-y-3 rounded-xl bg-muted/30 border border-border/70 p-3">
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                            <div className="space-y-1">
                              <Label className="text-foreground">Turbo 通道号 channel</Label>
                              <Input
                                type="text"
                                value={scCfg.channel ?? ''}
                                onChange={(e) => updateScCfg({ channel: e.target.value })}
                                placeholder="留空用默认，如 9|66"
                                className="font-mono"
                              />
                            </div>
                            <div className="space-y-1">
                              <Label className="text-foreground">Turbo 抄送 openid</Label>
                              <Input
                                type="text"
                                value={scCfg.openid ?? ''}
                                onChange={(e) => updateScCfg({ openid: e.target.value })}
                                placeholder="选填，多个用逗号分隔"
                                className="font-mono"
                              />
                            </div>
                          </div>

                          <div className="flex items-center justify-between gap-2">
                            <div className="min-w-0">
                              <div className="font-medium text-foreground">隐藏调用 IP（noip）</div>
                              <div className="text-[11px] text-muted-foreground">
                                Turbo 版开启后不在推送日志中记录调用方来源 IP
                              </div>
                            </div>
                            <Switch
                              checked={Boolean(scCfg.noip)}
                              onChange={(next) => updateScCfg({ noip: next })}
                              ariaLabel="隐藏 Server酱 调用 IP"
                            />
                          </div>

                          <div className="space-y-1">
                            <Label className="text-foreground">自定义反代域名（选填）</Label>
                            <Input
                              type="text"
                              value={scCfg.api_base_url ?? ''}
                              onChange={(e) => updateScCfg({ api_base_url: e.target.value })}
                              placeholder="留空自动使用官方网关（ftqq.com / ft07.com）"
                              className="font-mono"
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="px-4 py-3 bg-muted/25 border-t border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 mt-auto">
                    <div className="min-h-[18px] flex items-center min-w-0">
                      {inlineFeedback ? (
                        <span className="text-[11px] text-[var(--success)] font-medium truncate">
                          {inlineFeedback}
                        </span>
                      ) : (
                        <span className="text-[11px] text-muted-foreground">
                          保存前可直接发送测试消息验证
                        </span>
                      )}
                    </div>
                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 shrink-0">
                      <Button
                        variant="outline"
                        size="sm"
                        className="w-full sm:w-auto"
                        disabled={testScMutation.isPending || !scHasCredentials}
                        onClick={() => void handleTestServerChan()}
                      >
                        <Send className="h-3.5 w-3.5" />
                        <span>{testScMutation.isPending ? '发送中...' : '发送测试'}</span>
                      </Button>
                      <Button
                        size="sm"
                        className="w-full sm:w-auto"
                        disabled={saveScMutation.isPending}
                        onClick={() => void handleSaveServerChan()}
                      >
                        <Check className="h-3.5 w-3.5" />
                        <span>{saveScMutation.isPending ? '保存中...' : '保存配置'}</span>
                      </Button>
                    </div>
                  </div>
                </>
              )}

              {/* CHANNEL 3: QQBOT */}
              {channelTab === 'qqbot' && (
                <>
                  <div className="p-4 space-y-3.5 flex-1">
                    {qqCfg.credential_error && (
                      <div className="rounded-xl bg-destructive/10 border border-destructive/30 px-3 py-2.5 text-[11px] text-destructive space-y-1.5">
                        <div className="font-semibold">
                          已保存的 ClientSecret 无法解密（主密钥变更或密文损坏）
                        </div>
                        <div>请清除损坏凭据并重新录入有效的 ClientSecret，否则 QQ 机器人推送将持续失败。</div>
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-3 rounded-xl bg-muted/35 border border-border/70 px-3 py-2.5">
                      <div className="min-w-0">
                        <div className="font-medium text-foreground">启用 QQ 机器人渠道</div>
                        <div className="text-[11px] text-muted-foreground">
                          基于 QQ 开放平台官方 OpenAPI（AccessToken 鉴权 + 主动消息）
                        </div>
                      </div>
                      <Switch
                        checked={qqCfg.enabled}
                        disabled={saveQqMutation.isPending}
                        onChange={(next) => void handleToggleQQBot(next)}
                        ariaLabel="启用 QQ 机器人推送渠道"
                      />
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1.5">
                        <Label className="text-foreground">AppID *</Label>
                        <Input
                          type="text"
                          value={qqCfg.app_id ?? ''}
                          onChange={(e) => updateQqCfg({ app_id: e.target.value })}
                          placeholder="QQ 开放平台机器人 AppID"
                          className="font-mono tabular-nums"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label className="text-foreground">推送目标类型 *</Label>
                        <AppSelect
                          value={qqCfg.target_type}
                          onValueChange={(v) =>
                            updateQqCfg({
                              target_type: v === 'group' || v === 'channel' ? v : 'c2c',
                            })
                          }
                          ariaLabel="选择 QQ 机器人推送目标类型"
                          options={[
                            { value: 'c2c', label: '单聊 (C2C)' },
                            { value: 'group', label: 'QQ 群聊 (Group)' },
                            { value: 'channel', label: '频道子频道 (Channel)' },
                          ]}
                        />
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <Label className="text-foreground">ClientSecret *</Label>
                        <div className="flex items-center gap-2">
                          {qqCfg.has_client_secret ? (
                            qqCfg.credential_error ? (
                              <span className="text-[11px] text-destructive font-medium">
                                凭据损坏
                              </span>
                            ) : (
                              <span className="text-[11px] text-emerald-600 dark:text-emerald-400 font-mono">
                                {newQqSecret.trim()
                                  ? '将替换旧 Secret'
                                  : `已配置 ${qqCfg.client_secret_masked || '***'}`}
                              </span>
                            )
                          ) : (
                            <span className="text-[11px] text-muted-foreground">
                              QQ 开放平台 AppSecret
                            </span>
                          )}
                          {qqCfg.has_client_secret && confirmClearChannel !== 'qqbot' && (
                            <button
                              type="button"
                              onClick={() => setConfirmClearChannel('qqbot')}
                              className="text-[11px] text-destructive hover:underline font-medium"
                            >
                              清除凭据
                            </button>
                          )}
                        </div>
                      </div>
                      <SecretInput
                        value={newQqSecret}
                        onChange={(e) => setNewQqSecret(e.target.value)}
                        placeholder={
                          qqCfg.has_client_secret
                            ? '留空保持当前加密 ClientSecret 不变'
                            : '机器人 ClientSecret (AppSecret)'
                        }
                        className="font-mono"
                      />
                      {confirmClearChannel === 'qqbot' && (
                        <div className="rounded-lg bg-destructive/8 border border-destructive/25 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <span className="text-destructive">
                            确认清除已保存的 ClientSecret？（将同时关闭 QQ 机器人推送）
                          </span>
                          <div className="flex items-center gap-1.5">
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() => setConfirmClearChannel(null)}
                            >
                              取消
                            </Button>
                            <Button
                              variant="destructive"
                              size="xs"
                              disabled={saveQqMutation.isPending}
                              onClick={() => void handleClearQQBotSecret()}
                            >
                              确认清除
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Full-width Target ID so 32-char OpenIDs are never truncated */}
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <Label className="text-foreground">{qqTargetMeta.idLabel}</Label>
                        <button
                          type="button"
                          title={
                            !qqHasAuthCredentials
                              ? '请先填写 AppID 与 ClientSecret（无需先保存）'
                              : undefined
                          }
                          disabled={
                            !qqHasAuthCredentials ||
                            startQqDiscoverMutation.isPending ||
                            stopQqDiscoverMutation.isPending
                          }
                          onClick={() => {
                            if (qqDiscoverActive) {
                              void handleStopQQBotDiscover();
                            } else {
                              void handleStartQQBotDiscover();
                            }
                          }}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline disabled:opacity-50 disabled:no-underline disabled:cursor-not-allowed"
                        >
                          {qqDiscoverActive ? (
                            <>
                              <Square className="h-3 w-3 fill-current" />
                              <span>
                                停止监听
                                {qqDiscoverRemainingSec !== null
                                  ? ` (${qqDiscoverRemainingSec}s)`
                                  : ''}
                              </span>
                            </>
                          ) : startQqDiscoverMutation.isPending ? (
                            <>
                              <Loader2 className="h-3 w-3 animate-spin" />
                              <span>连接网关中...</span>
                            </>
                          ) : (
                            <>
                              <Radio className="h-3 w-3" />
                              <span>自动获取聊天 ID</span>
                            </>
                          )}
                        </button>
                      </div>
                      <Input
                        type="text"
                        value={qqCfg.target_id ?? ''}
                        onChange={(e) => updateQqCfg({ target_id: e.target.value })}
                        placeholder={qqTargetMeta.placeholder}
                        className="font-mono"
                      />

                      {qqDiscoverPanelOpen && (
                        <div className="rounded-xl border border-primary/25 bg-primary/[0.03] p-3 space-y-2.5 text-[11px]">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div
                              className="flex items-center gap-1.5 font-medium text-foreground"
                              role="status"
                              aria-live="polite"
                            >
                              {startQqDiscoverMutation.isPending || qqDiscoverActive ? (
                                <Loader2 className="h-3.5 w-3.5 text-primary animate-spin shrink-0" />
                              ) : qqDiscoverStartError ||
                                qqDiscoverQuery.isError ||
                                qqDiscover?.state === 'error' ? (
                                <AlertTriangle className="h-3.5 w-3.5 text-destructive shrink-0" />
                              ) : (
                                <Radio className="h-3.5 w-3.5 text-primary shrink-0" />
                              )}
                              <span>
                                {startQqDiscoverMutation.isPending ||
                                qqDiscover?.state === 'connecting'
                                  ? '正在连接 QQ 机器人 WebSocket 网关...'
                                  : qqDiscoverStartError
                                    ? '启动监听失败'
                                    : qqDiscoverQuery.isError
                                      ? '获取监听状态失败'
                                      : qqDiscover?.state === 'listening'
                                        ? `监听中${qqDiscover.bot_name ? `（${qqDiscover.bot_name}）` : ''}，等待接收消息`
                                        : qqDiscover?.state === 'error'
                                          ? '监听失败'
                                          : qqDiscover?.targets?.length
                                            ? `已捕获 ${qqDiscover.targets.length} 个聊天目标`
                                            : qqDiscover?.state === 'completed'
                                              ? '监听已结束'
                                              : '尚未开始监听'}
                              </span>
                              {qqDiscoverRemainingSec !== null && (
                                <span className="font-mono tabular-nums text-muted-foreground">
                                  {qqDiscoverRemainingSec}s
                                </span>
                              )}
                            </div>
                            <div className="flex items-center gap-2">
                              {qqDiscoverQuery.isError && (
                                <button
                                  type="button"
                                  onClick={() => void qqDiscoverQuery.refetch()}
                                  className="text-primary hover:underline font-medium"
                                >
                                  重试查询状态
                                </button>
                              )}
                              {!qqDiscoverActive && (
                                <button
                                  type="button"
                                  disabled={
                                    !qqHasAuthCredentials || startQqDiscoverMutation.isPending
                                  }
                                  onClick={() => void handleStartQQBotDiscover()}
                                  className="text-primary hover:underline font-medium disabled:opacity-50"
                                >
                                  重新监听
                                </button>
                              )}
                              {!qqDiscoverActive &&
                                qqDiscover &&
                                qqDiscover.targets.length > 0 && (
                                  <button
                                    type="button"
                                    disabled={clearQqDiscoverMutation.isPending}
                                    onClick={() => void handleClearQQBotDiscover()}
                                    className="text-muted-foreground hover:text-destructive"
                                  >
                                    清空结果
                                  </button>
                                )}
                              <button
                                type="button"
                                onClick={() => {
                                  if (qqDiscoverActive) {
                                    void handleStopQQBotDiscover();
                                  }
                                  setQqDiscoverStartError(null);
                                  setQqDiscoverPanelOpen(false);
                                }}
                                className="text-muted-foreground hover:text-foreground"
                              >
                                收起
                              </button>
                            </div>
                          </div>

                          <label className="inline-flex items-center gap-1.5 text-muted-foreground cursor-pointer has-[:disabled]:cursor-not-allowed select-none">
                            <input
                              type="checkbox"
                              checked={qqDiscoverReplyInQQ}
                              disabled={qqDiscoverActive || startQqDiscoverMutation.isPending}
                              onChange={(e) => setQqDiscoverReplyInQQ(e.target.checked)}
                              className="rounded border-border accent-primary"
                            />
                            <span>收到消息时在 QQ 内同步回复获取到的 ID（被动回复，不占主动额度）</span>
                          </label>

                          {qqIntentScopeNotice && (
                            <div className="rounded-lg bg-amber-500/10 border border-amber-500/30 px-2.5 py-1.5 text-amber-700 dark:text-amber-300 leading-relaxed">
                              {qqIntentScopeNotice}
                            </div>
                          )}

                          {qqDiscoverActive && (
                            <div className="rounded-lg bg-background/70 border border-border/70 px-2.5 py-2 text-muted-foreground leading-relaxed">
                              {qqDiscover?.active_intents === 1 << 30 ? (
                                <>
                                  请打开目标 <strong>QQ 频道子频道</strong>，发送{' '}
                                  <code className="text-foreground">@机器人 你好</code>{' '}
                                  ，此处将自动显示 <code>channel_id</code>。
                                </>
                              ) : qqDiscover?.active_intents === 1 << 25 ? (
                                qqCfg.target_type === 'group' ? (
                                  <>
                                    请打开目标 <strong>QQ 群聊</strong>，发送{' '}
                                    <code className="text-foreground">@机器人 你好</code>{' '}
                                    （或将机器人拉入群聊），此处将自动显示 <code>group_openid</code>。
                                  </>
                                ) : (
                                  <>
                                    请打开 QQ 给该机器人<strong>私聊发送任意消息</strong>{' '}
                                    （如「测试」），此处将自动显示 <code>user_openid</code>。
                                  </>
                                )
                              ) : qqCfg.target_type === 'group' ? (
                                <>
                                  请打开目标 <strong>QQ 群聊</strong>，发送{' '}
                                  <code className="text-foreground">@机器人 你好</code>{' '}
                                  （或将机器人拉入群聊），此处将自动显示 <code>group_openid</code>。
                                </>
                              ) : qqCfg.target_type === 'channel' ? (
                                <>
                                  请打开目标 <strong>QQ 频道子频道</strong>，发送{' '}
                                  <code className="text-foreground">@机器人 你好</code>{' '}
                                  ，此处将自动显示 <code>channel_id</code>。
                                </>
                              ) : (
                                <>
                                  请打开 QQ 给该机器人<strong>私聊发送任意消息</strong>{' '}
                                  （如「测试」），此处将自动显示 <code>user_openid</code>。
                                </>
                              )}
                            </div>
                          )}

                          {(qqDiscoverStartError ||
                            (qqDiscoverQuery.isError && qqDiscoverQuery.error instanceof Error) ||
                            (qqDiscover?.state === 'error' && qqDiscover.error)) && (
                            <div
                              role="alert"
                              className="rounded-lg bg-destructive/10 border border-destructive/25 px-2.5 py-2 text-destructive leading-relaxed break-words"
                            >
                              {qqDiscoverStartError ||
                                (qqDiscoverQuery.isError && qqDiscoverQuery.error instanceof Error
                                  ? `状态轮询失败：${qqDiscoverQuery.error.message}（请点击「重试查询状态」恢复）`
                                  : qqDiscover?.error)}
                            </div>
                          )}

                          {qqDiscover && qqDiscover.targets.length > 0 && (
                            <div className="space-y-1.5 max-h-56 overflow-y-auto pr-0.5">
                              {qqDiscover.targets.map((item) => {
                                const itemKey = `${item.target_type}:${item.target_id}`;
                                const typeLabel =
                                  QQ_TARGET_META[item.target_type]?.label ?? item.target_type;
                                const isSelected =
                                  qqCfg.target_type === item.target_type &&
                                  (qqCfg.target_id ?? '').trim() === item.target_id;
                                return (
                                  <div
                                    key={itemKey}
                                    className="rounded-lg bg-card border border-border/80 px-2.5 py-2 flex flex-col gap-1.5"
                                  >
                                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                                      <div className="flex items-center gap-1.5 min-w-0">
                                        <Pill variant="primary" className="text-[10px] shrink-0">
                                          {typeLabel}
                                        </Pill>
                                        {item.replied && (
                                          <span className="text-[10px] text-emerald-600 dark:text-emerald-400 shrink-0">
                                            已在 QQ 回复
                                          </span>
                                        )}
                                      </div>
                                      <span className="text-[10px] text-muted-foreground font-mono shrink-0">
                                        {formatDateTime(item.seen_at)}
                                      </span>
                                    </div>
                                    <div className="font-mono text-[11px] text-foreground break-all select-all">
                                      {item.target_id}
                                    </div>
                                    <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                                      <div className="text-[10px] text-muted-foreground truncate min-w-0 flex-1">
                                        {item.sender_name ? `${item.sender_name}: ` : ''}
                                        {item.message_preview || item.event_type}
                                      </div>
                                      <div className="flex items-center gap-1.5 shrink-0">
                                        <Button
                                          variant="ghost"
                                          size="xs"
                                          onClick={() =>
                                            void handleCopyDiscoveredId(itemKey, item.target_id)
                                          }
                                        >
                                          {qqCopiedKey === itemKey ? (
                                            <>
                                              <Check className="h-3 w-3" />
                                              <span>已复制</span>
                                            </>
                                          ) : (
                                            <>
                                              <Copy className="h-3 w-3" />
                                              <span>复制</span>
                                            </>
                                          )}
                                        </Button>
                                        <Button
                                          variant={isSelected ? 'outline' : 'default'}
                                          size="xs"
                                          onClick={() => handleApplyDiscoveredTarget(item)}
                                        >
                                          <Check className="h-3 w-3" />
                                          <span>{isSelected ? '已填入' : '填入此 ID'}</span>
                                        </Button>
                                      </div>
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      )}
                    </div>

                    <div className="rounded-xl bg-muted/35 border border-border/70 px-3 py-2 text-[11px] text-muted-foreground leading-relaxed space-y-1">
                      <div>
                        调用接口：<code className="text-foreground">{qqTargetMeta.endpointHint}</code>
                      </div>
                      <div>
                        提示：填写 AppID 与 ClientSecret 后（无需先保存）可点上方「自动获取聊天 ID」，给机器人发一条消息即可一键填入；主控需直连 QQ OpenAPI / WSS 网关（不支持 HTTP 代理），并请在 QQ 开放平台配置出站 IP 白名单。
                      </div>
                    </div>

                    <div className="pt-1">
                      <button
                        type="button"
                        onClick={() => setShowQqAdvanced((prev) => !prev)}
                        className="inline-flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground hover:text-foreground transition-colors"
                      >
                        <SlidersHorizontal className="h-3 w-3" />
                        <span>
                          {showQqAdvanced || qqIsCustomEndpoint
                            ? '高级端点配置（OpenAPI / Token 地址）'
                            : '高级设置：自定义 OpenAPI 域名（沙箱 / 旧域名 / 反代）'}
                        </span>
                        {qqIsCustomEndpoint && (
                          <Pill variant="primary" className="text-[10px]">
                            已自定义
                          </Pill>
                        )}
                      </button>
                      {(showQqAdvanced || qqIsCustomEndpoint) && (
                        <div className="mt-2.5 space-y-2.5 rounded-xl bg-muted/30 border border-border/70 p-3">
                          <div className="space-y-1">
                            <Label className="text-foreground">OpenAPI 基础域名</Label>
                            <Input
                              type="text"
                              value={qqCfg.api_base_url ?? ''}
                              onChange={(e) => updateQqCfg({ api_base_url: e.target.value })}
                              placeholder="https://api.bot.qq.com"
                              className="font-mono"
                            />
                            <div className="text-[11px] text-muted-foreground">
                              官方统一域名 <code>https://api.bot.qq.com</code>，沙箱可用{' '}
                              <code>https://sandbox.api.sgroup.qq.com</code>
                            </div>
                          </div>
                          <div className="space-y-1">
                            <Label className="text-foreground">自定义 Token 获取地址（选填）</Label>
                            <Input
                              type="text"
                              value={qqCfg.token_url ?? ''}
                              onChange={(e) => updateQqCfg({ token_url: e.target.value })}
                              placeholder="https://api.bot.qq.com/app/getAppAccessToken"
                              className="font-mono"
                            />
                            <div className="text-[11px] text-muted-foreground break-all">
                              留空自动使用 <code>{'{api_base_url}'}/app/getAppAccessToken</code>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="px-4 py-3 bg-muted/25 border-t border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 mt-auto">
                    <div className="min-h-[18px] flex items-center min-w-0">
                      {inlineFeedback ? (
                        <span className="text-[11px] text-[var(--success)] font-medium truncate">
                          {inlineFeedback}
                        </span>
                      ) : (
                        <span className="text-[11px] text-muted-foreground">
                          保存前可直接发送测试消息验证
                        </span>
                      )}
                    </div>
                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 shrink-0">
                      <Button
                        variant="outline"
                        size="sm"
                        className="w-full sm:w-auto"
                        disabled={testQqMutation.isPending || !qqHasCredentials}
                        onClick={() => void handleTestQQBot()}
                      >
                        <Send className="h-3.5 w-3.5" />
                        <span>{testQqMutation.isPending ? '发送中...' : '发送测试'}</span>
                      </Button>
                      <Button
                        size="sm"
                        className="w-full sm:w-auto"
                        disabled={saveQqMutation.isPending}
                        onClick={() => void handleSaveQQBot()}
                      >
                        <Check className="h-3.5 w-3.5" />
                        <span>{saveQqMutation.isPending ? '保存中...' : '保存配置'}</span>
                      </Button>
                    </div>
                  </div>
                </>
              )}
            </Card>

            {/* Left Column Card 2: 5-Tier Silence Control */}
            <Card className="p-4 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span
                      className={`w-8 h-8 rounded-lg inline-flex items-center justify-center shrink-0 ${
                        persistedTgCfg.silence_mode === 'off'
                          ? 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400'
                          : 'bg-amber-500/12 text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      {persistedTgCfg.silence_mode === 'off' ? (
                        <BellRing className="h-4 w-4" />
                      ) : (
                        <BellOff className="h-4 w-4" />
                      )}
                    </span>
                    <div className="min-w-0">
                      <div className="font-semibold text-foreground">全局静默窗口</div>
                      <div className="text-[11px] text-muted-foreground">
                        临时屏蔽所有渠道的普通异常告警，防止维护期间刷屏
                      </div>
                    </div>
                  </div>
                  <Pill
                    variant={persistedTgCfg.silence_mode === 'off' ? 'muted' : 'warning'}
                    className="shrink-0"
                  >
                    {persistedTgCfg.silence_mode === 'off' ? '未静默' : currentSilenceLabel}
                  </Pill>
                </div>

                <SegmentedTabs
                  value={persistedTgCfg.silence_mode}
                  onValueChange={(nextMode) => {
                    const found = SILENCE_TIERS.find((t) => t.mode === nextMode);
                    void applyGlobalPolicyPatch(
                      { silence_mode: nextMode },
                      `静默模式（${found?.label ?? nextMode}）`,
                    );
                  }}
                  className="w-full"
                  listClassName="grid grid-cols-5 w-full"
                  triggerClassName="px-1.5 sm:px-2 text-[11px] sm:text-xs"
                  tabs={SILENCE_TIERS.map((tier) => ({ key: tier.mode, label: tier.label }))}
                />
              </div>

              <div className="rounded-xl bg-muted/40 border border-border/70 px-3.5 py-3 space-y-1.5 text-[11px] text-muted-foreground leading-relaxed">
                <div className="font-medium text-foreground">静默放行策略</div>
                <div>
                  {persistedTgCfg.silence_mode === 'off'
                    ? '当前未开启静默，所有已启用的告警与恢复通知均正常推送至已开启渠道。'
                    : persistedTgCfg.silence_mode === 'forever'
                      ? '当前处于永久静默状态：普通异常告警已屏蔽，仅放行管理员登录安全与故障恢复通知。'
                      : persistedTgCfg.silence_until
                        ? `静默生效至 ${formatDateTime(persistedTgCfg.silence_until)}（到期后自动恢复）；静默期间仍强制放行登录安全与故障恢复通知。`
                        : '静默生效中，仅放行管理员登录安全与故障恢复通知。'}
                </div>
              </div>
            </Card>
            </div>

            {/* Right 7 Cols: 4 Core Event Rules + Channel-Aware Live Message Preview */}
            <div className="xl:col-span-7 flex flex-col gap-4 min-w-0">
            <Card className="flex flex-col overflow-hidden">
              <div className="px-4 py-3.5 border-b border-border flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-foreground">推送事件规则（全局多渠道生效）</div>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    开关变更即时自动保存并作用于所有已启用渠道；点击任意卡片可在下方预览消息模板
                  </div>
                </div>
                <Pill variant="primary">{enabledEventsCount} / 4 已开启</Pill>
              </div>

              <div className="p-3.5 sm:p-4 grid grid-cols-1 sm:grid-cols-2 gap-3 flex-1">
                {EVENT_META.map((ev) => {
                  const Icon = ev.icon;
                  const active = persistedTgCfg[ev.field];
                  const selected = previewKey === ev.key;
                  return (
                    <div
                      key={ev.key}
                      role="button"
                      tabIndex={0}
                      onClick={() => setPreviewKey(ev.key)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setPreviewKey(ev.key);
                        }
                      }}
                      className={`group rounded-xl border p-3.5 transition-all cursor-pointer flex flex-col justify-between gap-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50 ${
                        selected
                          ? 'border-primary/60 bg-primary/[0.04] ring-1 ring-primary/20'
                          : 'border-border bg-card hover:border-foreground/20 hover:bg-muted/30'
                      }`}
                    >
                      <div className="space-y-2">
                        <div className="flex items-start justify-between gap-2.5">
                          <div className="flex items-start gap-2.5 min-w-0">
                            <span
                              className={`w-8 h-8 rounded-lg inline-flex items-center justify-center shrink-0 ${ev.accentClass}`}
                            >
                              <Icon className="h-4 w-4" />
                            </span>
                            <div className="min-w-0 space-y-1">
                              <div className="font-semibold text-foreground leading-snug">
                                {ev.title}
                              </div>
                              <Pill variant="muted" className="text-[10px]">
                                {ev.badge}
                              </Pill>
                            </div>
                          </div>
                          <div
                            className="shrink-0 pt-0.5"
                            onClick={(e) => e.stopPropagation()}
                            onKeyDown={(e) => e.stopPropagation()}
                          >
                            <Switch
                              checked={active}
                              disabled={saveTgMutation.isPending}
                              onChange={(next) =>
                                void applyGlobalPolicyPatch({ [ev.field]: next }, ev.title)
                              }
                              ariaLabel={ev.title}
                            />
                          </div>
                        </div>
                        <div className="text-[11px] text-muted-foreground leading-relaxed">
                          {ev.desc}
                        </div>
                      </div>

                      <div className="pt-2 border-t border-border/60 flex items-center justify-between gap-2 text-[11px]">
                        <span
                          className={`inline-flex items-center gap-1.5 font-medium ${
                            active
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-muted-foreground'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              active ? 'bg-emerald-500' : 'bg-muted-foreground/40'
                            }`}
                          />
                          {active ? '已开启' : '已暂停'}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 transition-colors ${
                            selected
                              ? 'text-primary font-medium'
                              : 'text-muted-foreground group-hover:text-foreground'
                          }`}
                        >
                          <Eye className="h-3 w-3" />
                          <span>{selected ? '预览中' : '预览消息'}</span>
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>

            {/* Right Column Card 2: Channel-Aware Live Message Preview */}
            <Card className="flex flex-col overflow-hidden">
              <div className="px-4 py-3 border-b border-border flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <MessageSquare className="h-4 w-4 text-muted-foreground shrink-0" />
                  <span className="font-semibold text-foreground">
                    {channelTab === 'telegram'
                      ? 'Telegram 推送消息预览'
                      : channelTab === 'serverchan'
                        ? 'Server酱 Markdown 原文预览'
                        : 'QQ 机器人推送消息预览'}
                  </span>
                </div>
                <div className="flex flex-wrap gap-1">
                  {EVENT_META.map((ev) => (
                    <Button
                      key={ev.key}
                      variant={previewKey === ev.key ? 'secondary' : 'ghost'}
                      size="xs"
                      onClick={() => setPreviewKey(ev.key)}
                    >
                      {ev.title}
                    </Button>
                  ))}
                </div>
              </div>

              <div className="p-4 flex-1 flex flex-col justify-center">
                <div className="rounded-2xl bg-muted/35 border border-border/80 p-3.5 sm:p-4">
                  <div className="flex items-start gap-2.5">
                    <div className="w-8 h-8 rounded-full bg-primary/15 text-primary inline-flex items-center justify-center shrink-0 mt-0.5">
                      {channelTab === 'telegram' ? (
                        <Bot className="h-4 w-4" />
                      ) : channelTab === 'serverchan' ? (
                        <Radio className="h-4 w-4" />
                      ) : (
                        <MessageCircle className="h-4 w-4" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1 rounded-2xl rounded-tl-sm bg-card border border-border shadow-xs p-3.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-foreground text-xs">
                          {channelTab === 'telegram'
                            ? 'Lite-Plus Bot'
                            : channelTab === 'serverchan'
                              ? previewQuery.data?.serverchan_title || 'Server酱 推送卡片'
                              : `QQ 机器人 · ${qqTargetMeta.label}`}
                        </span>
                        <div className="flex items-center gap-1.5">
                          {channelTab === 'serverchan' && scDetectedEdition && (
                            <Pill variant="muted" className="text-[10px]">
                              {serverChanEditionLabel(scDetectedEdition)}
                            </Pill>
                          )}
                          <Pill variant="primary" className="text-[10px]">
                            {activePreview.previewTag}
                          </Pill>
                        </div>
                      </div>
                      <pre className="font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-words text-foreground">
                        {previewQuery.isLoading
                          ? '正在渲染真实推送文案...'
                          : previewQuery.error
                            ? '无法获取服务端预览文案，请稍后重试'
                            : channelTab === 'serverchan'
                              ? previewQuery.data?.serverchan_desp ||
                                previewQuery.data?.text ||
                                '暂无预览文案'
                              : previewQuery.data?.text || '暂无预览文案'}
                      </pre>
                      {channelTab === 'serverchan' &&
                        scDetectedEdition !== 'turbo' &&
                        (scCfg.tags ?? '').trim() && (
                          <div className="pt-1.5 border-t border-border/60 flex flex-wrap gap-1">
                            {(scCfg.tags ?? '')
                              .split('|')
                              .map((t) => t.trim())
                              .filter(Boolean)
                              .map((tag) => (
                                <Pill key={tag} variant="muted" className="text-[10px]">
                                  #{tag}
                                </Pill>
                              ))}
                          </div>
                        )}
                      {channelTab === 'telegram' &&
                        inlineActionsEnabled &&
                        previewKey !== 'login' && (
                          <div className="pt-2 border-t border-border/60 space-y-1.5">
                            <div className="grid grid-cols-3 gap-1.5">
                              {['🔕 静默此节点 1h', '🔕 6h', '🔕 24h'].map((label) => (
                                <div
                                  key={label}
                                  className="rounded-lg bg-muted/65 border border-border/80 px-2 py-1 text-center text-[10px] font-medium text-foreground/90"
                                >
                                  {label}
                                </div>
                              ))}
                            </div>
                            {previewKey === 'return_route' && (
                              <div className="grid grid-cols-2 gap-1.5">
                                {['🔇 仅静默延迟 24h', '🚫 永久静默延迟'].map((label) => (
                                  <div
                                    key={label}
                                    className="rounded-lg bg-muted/65 border border-border/80 px-2 py-1 text-center text-[10px] font-medium text-foreground/90"
                                  >
                                    {label}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                    </div>
                  </div>
                </div>
              </div>
            </Card>
            </div>
          </div>

          {/* Row 3: Per-Node Targeted Silence Rules (Synced across all channels & Telegram Inline Buttons) */}
          <Card className="overflow-hidden">
            <div className="px-4 py-3.5 border-b border-border flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="w-8 h-8 rounded-lg bg-amber-500/12 text-amber-600 dark:text-amber-400 inline-flex items-center justify-center shrink-0">
                  <BellOff className="h-4 w-4" />
                </span>
                <div className="min-w-0">
                  <div className="font-semibold text-foreground flex items-center gap-2">
                    <span>单节点定向静默</span>
                    <Pill variant={nodeSilences.length > 0 ? 'warning' : 'muted'}>
                      {nodeSilences.length} 条生效中
                    </Pill>
                  </div>
                  <div className="text-[11px] text-muted-foreground mt-0.5">
                    对全部通知渠道生效；支持在面板或直接在 Telegram 告警消息下方点击按钮静默单个节点
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <div className="w-[155px]">
                  <AppSelect
                    value={effectiveSilenceNodeUUID}
                    onValueChange={setSilenceNodeUUID}
                    ariaLabel="选择静默节点"
                    options={
                      servers.length > 0
                        ? servers.map((s) => ({ value: s.uuid, label: s.name }))
                        : [{ value: '', label: '暂无可用节点' }]
                    }
                  />
                </div>
                <div className="w-[135px]">
                  <AppSelect
                    value={silenceScope}
                    onValueChange={(v) => setSilenceScope(v === 'all' ? 'all' : 'latency')}
                    ariaLabel="选择静默范围"
                    options={[
                      { value: 'latency', label: '仅静默延迟告警' },
                      { value: 'all', label: '静默全部告警' },
                    ]}
                  />
                </div>
                <div className="w-[100px]">
                  <AppSelect
                    value={silenceDuration}
                    onValueChange={(v) =>
                      setSilenceDuration(
                        v as '1h' | '6h' | '24h' | '3d' | '7d' | 'forever',
                      )
                    }
                    ariaLabel="选择静默时长"
                    options={[
                      { value: '1h', label: '1 小时' },
                      { value: '6h', label: '6 小时' },
                      { value: '24h', label: '24 小时' },
                      { value: '3d', label: '3 天' },
                      { value: '7d', label: '7 天' },
                      { value: 'forever', label: '永久静默' },
                    ]}
                  />
                </div>
                <Button
                  size="sm"
                  disabled={!effectiveSilenceNodeUUID || upsertSilenceMutation.isPending}
                  onClick={() => void handleAddNodeSilence()}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{upsertSilenceMutation.isPending ? '保存中...' : '添加静默'}</span>
                </Button>
              </div>
            </div>

            {nodeSilences.length === 0 ? (
              <div className="px-4 py-6 text-center text-muted-foreground">
                当前没有单节点静默规则，所有在线节点均正常推送告警；收到 TG 告警时也可直接点消息下方按钮一键静默。
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>节点</TableHead>
                      <TableHead>静默范围</TableHead>
                      <TableHead>到期时间</TableHead>
                      <TableHead>来源</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {nodeSilences.map((item) => (
                      <TableRow key={`${item.node_uuid}:${item.scope}`}>
                        <TableCell className="font-medium text-foreground">
                          {item.node_name || serverNameMap.get(item.node_uuid) || item.node_uuid}
                        </TableCell>
                        <TableCell>
                          <Pill variant={item.scope === 'latency' ? 'primary' : 'warning'}>
                            {item.scope === 'latency' ? '仅静默延迟告警' : '静默全部告警'}
                          </Pill>
                        </TableCell>
                        <TableCell className="font-mono text-[11px] tabular-nums text-muted-foreground">
                          {item.until_at ? formatDateTime(item.until_at) : '永久静默（需手动解除）'}
                        </TableCell>
                        <TableCell>
                          <Pill variant="muted">
                            {item.created_by === 'telegram' ? 'Telegram 按钮' : '面板设置'}
                          </Pill>
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="xs"
                            disabled={deleteSilenceMutation.isPending}
                            onClick={() =>
                              void handleRemoveNodeSilence(
                                item.node_uuid,
                                item.scope,
                                item.node_name || item.node_uuid,
                              )
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5 text-destructive" />
                            <span>取消静默</span>
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 2: Full-Width Alert History View */}
      {tab === 'history' && (
        <div className="space-y-3">
          {/* Toolbar */}
          <Card className="p-3 sm:p-3.5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="flex flex-wrap items-center gap-2 flex-1">
                <div className="relative flex-1 min-w-[180px] sm:max-w-[260px]">
                  <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <Input
                    value={historySearch}
                    onChange={(e) => setHistorySearch(e.target.value)}
                    placeholder="搜索节点 / 标题 / 详情..."
                    className="pl-8"
                  />
                </div>
                <div className="w-[130px]">
                  <AppSelect
                    value={historyKind}
                    onValueChange={setHistoryKind}
                    ariaLabel="按事件类型筛选"
                    options={[
                      { value: 'all', label: '全部类型' },
                      { value: 'offline', label: '节点离线' },
                      { value: 'login', label: '登录安全' },
                      { value: 'return_route', label: '线路/延迟' },
                      { value: 'latency', label: '延迟告警' },
                      { value: 'renewal', label: '续费/日报' },
                      { value: 'traffic', label: '流量报表' },
                    ]}
                  />
                </div>
                <div className="w-[115px]">
                  <AppSelect
                    value={historySeverity}
                    onValueChange={setHistorySeverity}
                    ariaLabel="按告警级别筛选"
                    options={[
                      { value: 'all', label: '全部级别' },
                      { value: 'critical', label: '严重' },
                      { value: 'warning', label: '告警' },
                      { value: 'recovery', label: '恢复' },
                      { value: 'info', label: '通知' },
                    ]}
                  />
                </div>
              </div>

              <div className="flex items-center justify-between sm:justify-end gap-2 shrink-0">
                <span className="text-[11px] text-muted-foreground tabular-nums">
                  共 {filteredEvents.length} 条记录
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={alertEventsQuery.isFetching}
                  onClick={() => void alertEventsQuery.refetch()}
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${alertEventsQuery.isFetching ? 'animate-spin' : ''}`}
                  />
                  <span>刷新</span>
                </Button>
              </div>
            </div>
          </Card>

          {alertEventsQuery.isLoading ? (
            <LoadingBar text="正在加载最近告警记录..." />
          ) : filteredEvents.length === 0 ? (
            <EmptyState
              title="暂无匹配的告警记录"
              description={
                alertEvents.length > 0
                  ? '请调整上方类型、级别或关键字筛选条件'
                  : '系统尚未产生离线、登录或线路波动告警记录'
              }
            />
          ) : (
            <>
              {/* Desktop Full-Width Table */}
              <Card className="hidden md:block overflow-hidden">
                <Table className="min-w-[780px]">
                  <TableHeader>
                    <TableRow>
                      <TableHead className="px-4 w-[155px]">触发时间</TableHead>
                      <TableHead className="px-3 w-[80px]">级别</TableHead>
                      <TableHead className="px-3 w-[105px]">事件类型</TableHead>
                      <TableHead className="px-3 w-[120px]">关联节点</TableHead>
                      <TableHead className="px-4">标题与详情</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredEvents.map((ev) => {
                      const nodeName = ev.node_uuid
                        ? serverNameMap.get(ev.node_uuid) || ev.node_uuid.slice(0, 8)
                        : '—';
                      return (
                        <TableRow key={ev.id}>
                          <TableCell className="px-4 tabular-nums text-muted-foreground whitespace-nowrap align-top">
                            {formatDateTime(ev.created_at)}
                          </TableCell>
                          <TableCell className="px-3 whitespace-nowrap align-top">
                            <Pill variant={severityPillVariant(ev.severity)}>
                              {severityLabel(ev.severity)}
                            </Pill>
                          </TableCell>
                          <TableCell className="px-3 whitespace-nowrap align-top">
                            <Pill variant="muted">{ALERT_KIND_LABELS[ev.kind] || ev.kind}</Pill>
                          </TableCell>
                          <TableCell className="px-3 font-mono whitespace-nowrap align-top">
                            {nodeName}
                          </TableCell>
                          <TableCell className="px-4 align-top">
                            <div className="font-semibold text-foreground">{ev.title}</div>
                            {ev.body && (
                              <div className="text-[11px] text-muted-foreground mt-0.5 whitespace-pre-line leading-relaxed break-words">
                                {ev.body}
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Card>

              {/* Mobile Full-Width Cards */}
              <div className="md:hidden space-y-2.5">
                {filteredEvents.map((ev) => {
                  const nodeName = ev.node_uuid
                    ? serverNameMap.get(ev.node_uuid) || ev.node_uuid.slice(0, 8)
                    : null;
                  return (
                    <Card key={ev.id} className="p-3.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Pill variant={severityPillVariant(ev.severity)}>
                            {severityLabel(ev.severity)}
                          </Pill>
                          <Pill variant="muted">{ALERT_KIND_LABELS[ev.kind] || ev.kind}</Pill>
                          {nodeName && (
                            <span className="font-mono text-[11px] font-medium text-foreground">
                              {nodeName}
                            </span>
                          )}
                        </div>
                        <span className="text-[10px] text-muted-foreground tabular-nums">
                          {formatDateTime(ev.created_at)}
                        </span>
                      </div>
                      <div className="font-semibold text-foreground">{ev.title}</div>
                      {ev.body && (
                        <div className="text-[11px] text-muted-foreground whitespace-pre-line leading-relaxed break-words">
                          {ev.body}
                        </div>
                      )}
                    </Card>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}
    </section>
  );
}
