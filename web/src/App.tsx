import { useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Loader2, RefreshCw } from 'lucide-react';
import { lazy, Suspense, useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Toaster } from 'sonner';
import { authKeys, clearAuthenticatedQueryCache, useInstallStatus, useMe } from './api/auth';
import { ApiClientError, setUnauthorizedHandler } from './api/client';
import { Button } from './components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './components/ui/card';
import { ConfirmDialogHost } from './components/ui/confirm-dialog';
import { LoadingBar } from './components/ui/Feedback';
import { TooltipProvider } from './components/ui/overlays';
import { AppShell } from './layouts/AppShell';
import { InstallPage } from './pages/InstallPage';
import { LoginPage } from './pages/LoginPage';

// Route-level code splitting for all 15 management SPA views
const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const ServersPage = lazy(() =>
  import('./pages/ServersPage').then((m) => ({ default: m.ServersPage })),
);
const TopologyPage = lazy(() =>
  import('./pages/TopologyPage').then((m) => ({ default: m.TopologyPage })),
);
const InboundsPage = lazy(() =>
  import('./pages/InboundsPage').then((m) => ({ default: m.InboundsPage })),
);
const OutboundsPage = lazy(() =>
  import('./pages/OutboundsPage').then((m) => ({ default: m.OutboundsPage })),
);
const RoutesPage = lazy(() =>
  import('./pages/RoutesPage').then((m) => ({ default: m.RoutesPage })),
);
const UsersPage = lazy(() =>
  import('./pages/UsersPage').then((m) => ({ default: m.UsersPage })),
);
const DecoyPage = lazy(() =>
  import('./pages/DecoyPage').then((m) => ({ default: m.DecoyPage })),
);
const StatsPage = lazy(() =>
  import('./pages/StatsPage').then((m) => ({ default: m.StatsPage })),
);
const MonitorPage = lazy(() =>
  import('./pages/MonitorPage').then((m) => ({ default: m.MonitorPage })),
);
const NotifyPage = lazy(() =>
  import('./pages/NotifyPage').then((m) => ({ default: m.NotifyPage })),
);
const BillingPage = lazy(() =>
  import('./pages/BillingPage').then((m) => ({ default: m.BillingPage })),
);
const FirewallPage = lazy(() =>
  import('./pages/FirewallPage').then((m) => ({ default: m.FirewallPage })),
);
const AiControlPage = lazy(() =>
  import('./pages/AiControlPage').then((m) => ({ default: m.AiControlPage })),
);
const SettingsCfPage = lazy(() =>
  import('./pages/SettingsCfPage').then((m) => ({ default: m.SettingsCfPage })),
);
const CfEdgePreviewPage = lazy(() =>
  import('./pages/CfEdgePreviewPage').then((m) => ({ default: m.CfEdgePreviewPage })),
);

export type RootGateState =
  | 'loading'
  | 'install_error'
  | 'me_network_error'
  | 'install_required'
  | 'unauthenticated'
  | 'authenticated';

export interface RootGateInput {
  installLoading: boolean;
  installError: boolean;
  installed: boolean | undefined;
  meLoading: boolean;
  meError: boolean;
  meErrorStatus?: number;
  hasMe: boolean;
}

export function getRootGateState(input: RootGateInput): RootGateState {
  if (input.installLoading) return 'loading';
  if (input.installError) return 'install_error';
  if (input.installed === false) return 'install_required';
  if (input.installed !== true) return 'install_error';
  if (input.meLoading) return 'loading';
  if (input.meError) {
    return input.meErrorStatus === 401 ? 'unauthenticated' : 'me_network_error';
  }
  return input.hasMe ? 'authenticated' : 'unauthenticated';
}

function RootGate() {
  const qc = useQueryClient();
  const installQuery = useInstallStatus();
  const installed = installQuery.data?.installed;
  const meQuery = useMe(installed === true);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearAuthenticatedQueryCache(qc);
      qc.setQueryData(authKeys.me, null);
    });
    return () => setUnauthorizedHandler(null);
  }, [qc]);

  const meErrorStatus =
    meQuery.error instanceof ApiClientError ? meQuery.error.status : undefined;

  const gateState = getRootGateState({
    installLoading: installQuery.isLoading,
    installError: installQuery.isError,
    installed,
    meLoading: meQuery.isLoading,
    meError: meQuery.isError,
    meErrorStatus,
    hasMe: Boolean(meQuery.data),
  });

  if (gateState === 'loading') {
    return (
      <div className="min-h-screen flex items-center justify-center gap-2 bg-background text-muted-foreground text-xs">
        <Loader2 className="h-4 w-4 animate-spin" />
        <span>正在加载控制面状态...</span>
      </div>
    );
  }

  if (gateState === 'install_error' || gateState === 'me_network_error') {
    const isInstallErr = gateState === 'install_error';
    const isRetrying = isInstallErr ? installQuery.isFetching : meQuery.isFetching;
    const rawError = isInstallErr ? installQuery.error : meQuery.error;
    const detail =
      rawError instanceof ApiClientError
        ? rawError.message
        : rawError instanceof Error
          ? rawError.message
          : '无法连接到后端控制面服务';

    return (
      <div className="min-h-[100dvh] auth-backdrop flex items-center justify-center px-4 py-6">
        <Card className="w-full max-w-[400px] shadow-lg">
          <CardHeader className="items-center text-center space-y-2 pb-3">
            <div className="h-10 w-10 rounded-lg bg-[color-mix(in_srgb,var(--error)_12%,transparent)] text-[var(--error)] flex items-center justify-center">
              <AlertTriangle className="h-5 w-5" />
            </div>
            <div className="space-y-1">
              <CardTitle className="text-base">
                {isInstallErr ? '无法获取初始化状态' : '无法验证当前会话状态'}
              </CardTitle>
              <CardDescription>
                {isInstallErr
                  ? '请求控制面初始化状态失败，请检查网络或后端服务后重试。'
                  : '请求当前登录会话信息失败，为避免误导已暂停跳转登录页。'}
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="px-3 py-2 rounded-md border border-border bg-muted/50 text-[11px] text-muted-foreground text-center break-words">
              {detail}
            </div>
            <Button
              type="button"
              size="lg"
              className="w-full h-10 sm:h-9 gap-1.5"
              disabled={isRetrying}
              onClick={() => {
                void (isInstallErr ? installQuery.refetch() : meQuery.refetch());
              }}
            >
              {isRetrying ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              <span>{isRetrying ? '正在重试...' : '重试'}</span>
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (gateState === 'install_required') {
    return (
      <Routes>
        <Route path="/install" element={<InstallPage />} />
        <Route path="*" element={<Navigate to="/install" replace />} />
      </Routes>
    );
  }

  const me = meQuery.data;
  if (gateState === 'unauthenticated' || !me) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  return (
    <Routes>
      <Route path="/login" element={<Navigate to="/dashboard" replace />} />
      <Route path="/admin" element={<Navigate to="/dashboard" replace />} />
      <Route path="/admin/*" element={<Navigate to="/dashboard" replace />} />
      <Route
        path="*"
        element={
          <AppShell me={me}>
            <Suspense fallback={<LoadingBar text="正在加载视图..." />}>
              <Routes>
                <Route path="/dashboard" element={<DashboardPage />} />
                <Route path="/servers" element={<ServersPage />} />
                <Route path="/topology" element={<TopologyPage />} />
                <Route path="/inbounds" element={<InboundsPage />} />
                <Route path="/outbounds" element={<OutboundsPage />} />
                <Route path="/routes" element={<RoutesPage />} />
                <Route path="/users" element={<UsersPage />} />
                <Route path="/decoy" element={<DecoyPage />} />
                <Route path="/stats" element={<StatsPage />} />
                <Route path="/monitor" element={<MonitorPage />} />
                <Route path="/notify" element={<NotifyPage />} />
                <Route path="/billing" element={<BillingPage />} />
                <Route path="/firewall" element={<FirewallPage />} />
                <Route path="/ai" element={<AiControlPage />} />
                <Route path="/settings-cf" element={<SettingsCfPage />} />
                <Route path="/cf-edge" element={<CfEdgePreviewPage />} />
                <Route path="*" element={<Navigate to="/dashboard" replace />} />
              </Routes>
            </Suspense>
          </AppShell>
        }
      />
    </Routes>
  );
}

export function App() {
  const routerBasename = import.meta.env.BASE_URL.replace(/\/+$/, '') || '/';
  return (
    <TooltipProvider delayDuration={200}>
      <BrowserRouter basename={routerBasename}>
        <RootGate />
        <ConfirmDialogHost />
        <Toaster
          position="top-right"
          offset={{ top: 84, right: 24 }}
          mobileOffset={{ top: 'calc(env(safe-area-inset-top) + 64px)', left: 16, right: 16 }}
          richColors
          closeButton
          toastOptions={{
            className: 'text-xs font-sans',
          }}
        />
      </BrowserRouter>
    </TooltipProvider>
  );
}
