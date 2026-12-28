import { QueryClient } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { authKeys, clearAuthenticatedQueryCache } from '../api/auth';
import { ApiClientError, apiRequest, setUnauthorizedHandler } from '../api/client';
import {
  ChangePasswordSchema,
  ChangeUsernameSchema,
  generateInitialAdminUsername,
  InstallSetupSchema,
  LOGIN_PASSWORD_DEFAULT_VALUES,
  LoginPasswordSchema,
  validateAdminUsername,
} from '../api/schemas';
import { getRootGateState } from '../App';
import { resolveAdminDisplayName } from '../layouts/AppShell';
import installPageSource from '../pages/InstallPage.tsx?raw';
import loginPageSource from '../pages/LoginPage.tsx?raw';
import settingsCfPageSource from '../pages/SettingsCfPage.tsx?raw';
import { billingCycleDaysToMonths, convertMicros, mergeFxRatesWithFallback, MICROS_PER_UNIT } from './billing';

describe('Domain 1 auth 401 redirect, offline FX fallback, and short billing cycles', () => {
  afterEach(() => {
    setUnauthorizedHandler(null);
    vi.restoreAllMocks();
  });

  it('invokes global unauthorized handler on 401 for authenticated endpoints but ignores /auth/login', async () => {
    const onUnauth = vi.fn();
    setUnauthorizedHandler(onUnauth);

    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(() =>
        Promise.resolve(
          new Response(JSON.stringify({ code: 'AUTH_REQUIRED', message: 'expired' }), {
            status: 401,
            headers: { 'Content-Type': 'application/json' },
          }),
        ),
      ),
    );

    await expect(apiRequest('/api/v1/auth/login', { method: 'POST', body: {} })).rejects.toThrow();
    expect(onUnauth).not.toHaveBeenCalled();

    await expect(apiRequest('/api/v1/auth/session/touch', { method: 'POST' })).rejects.toThrow();
    expect(onUnauth).toHaveBeenCalledTimes(1);
  });

  it('never renders $10 USD as ¥10.00 when offline FX snapshot only has USD:1', () => {
    const merged = mergeFxRatesWithFallback({ USD: 1 });
    expect(merged['CNY']).toBe(7.25);

    const cnyMicros = convertMicros(10 * MICROS_PER_UNIT, 'USD', 'CNY', { USD: 1 });
    expect(cnyMicros).toBe(72_500_000);
  });

  it('clears stale protected queries on 401/re-login while preserving public install/health/auth keys', () => {
    const qc = new QueryClient();
    qc.setQueryData(authKeys.installStatus, { installed: true });
    qc.setQueryData(authKeys.health, { status: 'ok' });
    qc.setQueryData(authKeys.me, null);
    qc.setQueryData(authKeys.sessions, { items: [{ id: 'sess-1' }] });
    qc.setQueryData(['auth', 'passkeys'], { items: [{ id: 'pk-1' }] });
    qc.setQueryData(['servers'], [{ uuid: 's1' }]);
    qc.setQueryData(['dashboard', 'summary'], { total: 1 });

    clearAuthenticatedQueryCache(qc);

    expect(qc.getQueryData(authKeys.installStatus)).toEqual({ installed: true });
    expect(qc.getQueryData(authKeys.health)).toEqual({ status: 'ok' });
    expect(qc.getQueryData(authKeys.me)).toBeNull();
    expect(qc.getQueryData(authKeys.sessions)).toBeUndefined();
    expect(qc.getQueryData(['auth', 'passkeys'])).toBeUndefined();
    expect(qc.getQueryData(['servers'])).toBeUndefined();
    expect(qc.getQueryData(['dashboard', 'summary'])).toBeUndefined();
  });

  it('returns 0 months for non-monthly short billing cycles so day-based renewal runs', () => {
    expect(billingCycleDaysToMonths(7)).toBe(0);
    expect(billingCycleDaysToMonths(14)).toBe(0);
    expect(billingCycleDaysToMonths(45)).toBe(0);
    expect(billingCycleDaysToMonths(30)).toBe(1);
    expect(billingCycleDaysToMonths(90)).toBe(3);
    expect(billingCycleDaysToMonths(365)).toBe(12);
  });

  it('defines empty login password default values and validates username trimming', () => {
    expect(LOGIN_PASSWORD_DEFAULT_VALUES).toEqual({ username: '', password: '' });

    const emptyResult = LoginPasswordSchema.safeParse(LOGIN_PASSWORD_DEFAULT_VALUES);
    expect(emptyResult.success).toBe(false);
    if (!emptyResult.success) {
      const usernameIssue = emptyResult.error.issues.find((issue) => issue.path[0] === 'username');
      expect(usernameIssue?.message).toBe('请输入管理员账号');
    }

    const whitespaceResult = LoginPasswordSchema.safeParse({
      username: '   ',
      password: 'Password123',
    });
    expect(whitespaceResult.success).toBe(false);

    const trimmedResult = LoginPasswordSchema.safeParse({
      username: ' custom-admin ',
      password: 'Password123',
    });
    expect(trimmedResult.success).toBe(true);
    if (trimmedResult.success) {
      expect(trimmedResult.data.username).toBe('custom-admin');
    }
  });

  it('ensures LoginPage uses empty defaults without hardcoded admin username or web storage', () => {
    expect(loginPageSource).toContain('defaultValues: LOGIN_PASSWORD_DEFAULT_VALUES');
    expect(loginPageSource).not.toContain("username: 'admin'");
    expect(loginPageSource).not.toContain('username: "admin"');
    expect(loginPageSource).toContain('autoComplete="username"');
    expect(loginPageSource).toContain('placeholder="请输入管理员账号"');
    expect(loginPageSource).not.toContain('localStorage');
    expect(loginPageSource).not.toContain('sessionStorage');
  });

  it('generates random initial admin usernames matching schema rules and clamping bounds', () => {
    const samples = Array.from({ length: 10 }, () => generateInitialAdminUsername());
    for (const sample of samples) {
      expect(sample).toMatch(/^admin-[a-z2-7]{6}$/);
      const parsed = InstallSetupSchema.safeParse({
        username: sample,
        password: 'Password1',
        confirmPassword: 'Password1',
      });
      expect(parsed.success).toBe(true);
    }
    expect(new Set(samples).size).toBeGreaterThanOrEqual(8);

    const minSample = generateInitialAdminUsername(2);
    expect(minSample).toMatch(/^admin-[a-z2-7]{4}$/);
    expect(
      InstallSetupSchema.safeParse({
        username: minSample,
        password: 'Password1',
        confirmPassword: 'Password1',
      }).success,
    ).toBe(true);

    const maxSample = generateInitialAdminUsername(99);
    expect(maxSample).toMatch(/^admin-[a-z2-7]{24}$/);
    expect(
      InstallSetupSchema.safeParse({
        username: maxSample,
        password: 'Password1',
        confirmPassword: 'Password1',
      }).success,
    ).toBe(true);
  });

  it('returns empty string without calling Math.random when Web Crypto is unavailable', () => {
    const mathRandomSpy = vi.spyOn(Math, 'random');
    vi.stubGlobal('crypto', undefined);
    try {
      expect(generateInitialAdminUsername()).toBe('');
      expect(mathRandomSpy).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('ensures InstallPage uses randomized initial username without hardcoded admin or storage', () => {
    expect(installPageSource).toContain('generateInitialAdminUsername()');
    expect(installPageSource).not.toContain("username: 'admin'");
    expect(installPageSource).not.toContain('username: "admin"');
    expect(installPageSource).not.toContain('Math.random');
    expect(installPageSource).toContain('autoComplete="username"');
    expect(installPageSource).toContain('placeholder="请输入管理员账号"');
    expect(installPageSource).not.toContain('localStorage');
    expect(installPageSource).not.toContain('sessionStorage');
  });

  it('validates admin usernames with UTF-8 3..64B bounds and rejects whitespace/Cc/Cf chars', () => {
    expect(validateAdminUsername('  admin-ab2345  ')).toBeNull();
    expect(validateAdminUsername('ops-node-1')).toBeNull();
    expect(validateAdminUsername('管理员')).toBeNull(); // 9 UTF-8 bytes
    expect(validateAdminUsername('ab')).not.toBeNull();
    expect(validateAdminUsername('a'.repeat(64))).toBeNull();
    expect(validateAdminUsername('a'.repeat(65))).not.toBeNull();
    expect(validateAdminUsername('中'.repeat(21))).toBeNull(); // 63 bytes
    expect(validateAdminUsername('中'.repeat(22))).not.toBeNull(); // 66 bytes
    expect(validateAdminUsername('bad name')).not.toBeNull();
    expect(validateAdminUsername('bad\nname')).not.toBeNull();
    expect(validateAdminUsername('bad\u200Bname')).not.toBeNull(); // Cf zero-width space
    expect(validateAdminUsername('bad\u202Ename')).not.toBeNull(); // Cf bidi override
    expect(validateAdminUsername('bad\u0007name')).not.toBeNull(); // Cc control char

    const trimmedInstall = InstallSetupSchema.safeParse({
      username: '  admin-abc234  ',
      password: 'Password1',
      confirmPassword: 'Password1',
    });
    expect(trimmedInstall.success).toBe(true);
    if (trimmedInstall.success) {
      expect(trimmedInstall.data.username).toBe('admin-abc234');
    }

    const changeUserOk = ChangeUsernameSchema.safeParse({ new_username: '  运维-01  ' });
    expect(changeUserOk.success).toBe(true);
    if (changeUserOk.success) {
      expect(changeUserOk.data.new_username).toBe('运维-01');
    }
    expect(ChangeUsernameSchema.safeParse({ new_username: 'ab' }).success).toBe(false);
    expect(ChangeUsernameSchema.safeParse({ new_username: 'foo\u200Bbar' }).success).toBe(false);
  });

  it('validates ChangePasswordSchema policy, 128B UTF-8 limit, confirmation, optional current_password, and revoke_all', () => {
    const parsedFalse = ChangePasswordSchema.safeParse({
      new_password: 'Password1',
      confirmPassword: 'Password1',
      revoke_all: false,
    });
    expect(parsedFalse.success).toBe(true); // password_enabled=false omits current_password
    if (parsedFalse.success) {
      expect(parsedFalse.data.revoke_all).toBe(false);
    }

    const parsedTrue = ChangePasswordSchema.safeParse({
      current_password: 'OldPassword1',
      new_password: 'NewPassword2',
      confirmPassword: 'NewPassword2',
      revoke_all: true,
    });
    expect(parsedTrue.success).toBe(true);
    if (parsedTrue.success) {
      expect(parsedTrue.data.revoke_all).toBe(true);
    }

    // 4 policy rules
    expect(
      ChangePasswordSchema.safeParse({ new_password: 'Ab1', confirmPassword: 'Ab1' }).success,
    ).toBe(false);
    expect(
      ChangePasswordSchema.safeParse({ new_password: 'password1', confirmPassword: 'password1' })
        .success,
    ).toBe(false);
    expect(
      ChangePasswordSchema.safeParse({ new_password: 'PASSWORD1', confirmPassword: 'PASSWORD1' })
        .success,
    ).toBe(false);
    expect(
      ChangePasswordSchema.safeParse({ new_password: 'PasswordA', confirmPassword: 'PasswordA' })
        .success,
    ).toBe(false);

    // mismatch
    expect(
      ChangePasswordSchema.safeParse({ new_password: 'Password1', confirmPassword: 'Password2' })
        .success,
    ).toBe(false);

    // UTF-8 128B ceiling
    const exactly128 = `Aa1${'x'.repeat(125)}`;
    const over128Ascii = `Aa1${'x'.repeat(126)}`;
    const over128Utf8 = `Aa1${'密'.repeat(42)}`; // 3 + 126 = 129 bytes
    expect(
      ChangePasswordSchema.safeParse({ new_password: exactly128, confirmPassword: exactly128 })
        .success,
    ).toBe(true);
    expect(
      ChangePasswordSchema.safeParse({ new_password: over128Ascii, confirmPassword: over128Ascii })
        .success,
    ).toBe(false);
    expect(
      ChangePasswordSchema.safeParse({ new_password: over128Utf8, confirmPassword: over128Utf8 })
        .success,
    ).toBe(false);
  });

  it('does not trigger global unauthorized handler for AUTH_STEP_UP_REQUIRED (403) or AUTH_INVALID_CREDENTIALS (401)', async () => {
    const onUnauth = vi.fn();
    setUnauthorizedHandler(onUnauth);

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ code: 'AUTH_STEP_UP_REQUIRED', message: 'step-up' }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ code: 'AUTH_INVALID_CREDENTIALS', message: 'bad pwd' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ code: 'AUTH_REQUIRED', message: 'expired' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    vi.stubGlobal('fetch', fetchMock);

    await expect(apiRequest('/api/v1/auth/username', { method: 'PUT', body: {} })).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof ApiClientError &&
        err.status === 403 &&
        err.code === 'AUTH_STEP_UP_REQUIRED',
    );
    expect(onUnauth).not.toHaveBeenCalled();

    await expect(apiRequest('/api/v1/auth/password', { method: 'PUT', body: {} })).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof ApiClientError &&
        err.status === 401 &&
        err.code === 'AUTH_INVALID_CREDENTIALS',
    );
    expect(onUnauth).not.toHaveBeenCalled();

    await expect(apiRequest('/api/v1/auth/me')).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof ApiClientError && err.status === 401 && err.code === 'AUTH_REQUIRED',
    );
    expect(onUnauth).toHaveBeenCalledTimes(1);
  });

  it('computes root gate states accurately across loading, errors, install, and auth transitions', () => {
    expect(
      getRootGateState({
        installLoading: true,
        installError: false,
        installed: undefined,
        meLoading: false,
        meError: false,
        hasMe: false,
      }),
    ).toBe('loading');
    expect(
      getRootGateState({
        installLoading: false,
        installError: true,
        installed: undefined,
        meLoading: false,
        meError: false,
        hasMe: false,
      }),
    ).toBe('install_error');
    expect(
      getRootGateState({
        installLoading: false,
        installError: false,
        installed: false,
        meLoading: false,
        meError: false,
        hasMe: false,
      }),
    ).toBe('install_required');
    expect(
      getRootGateState({
        installLoading: false,
        installError: false,
        installed: true,
        meLoading: true,
        meError: false,
        hasMe: false,
      }),
    ).toBe('loading');
    expect(
      getRootGateState({
        installLoading: false,
        installError: false,
        installed: true,
        meLoading: false,
        meError: true,
        meErrorStatus: 503,
        hasMe: false,
      }),
    ).toBe('me_network_error');
    expect(
      getRootGateState({
        installLoading: false,
        installError: false,
        installed: true,
        meLoading: false,
        meError: true,
        meErrorStatus: 401,
        hasMe: false,
      }),
    ).toBe('unauthenticated');
    expect(
      getRootGateState({
        installLoading: false,
        installError: false,
        installed: true,
        meLoading: false,
        meError: false,
        hasMe: true,
      }),
    ).toBe('authenticated');
  });

  it('never falls back to hardcoded "admin" in resolveAdminDisplayName', () => {
    expect(
      resolveAdminDisplayName({
        admin: {
          id: '1',
          username: '  ops-master  ',
          password_enabled: true,
          totp_enabled: false,
          passkey_count: 0,
        },
        token_name: 'ci-token',
      }),
    ).toBe('ops-master');

    expect(
      resolveAdminDisplayName({
        admin: {
          id: '1',
          username: '   ',
          password_enabled: true,
          totp_enabled: false,
          passkey_count: 0,
        },
        token_name: '  ci-token  ',
      }),
    ).toBe('ci-token');

    expect(
      resolveAdminDisplayName({
        admin: {
          id: '1',
          username: '   ',
          password_enabled: true,
          totp_enabled: false,
          passkey_count: 0,
        },
        token_name: '   ',
      }),
    ).toBe('管理员');

    expect(resolveAdminDisplayName({ admin: undefined, token_name: undefined })).toBe('管理员');
  });

  it('enforces static security & UX invariants across LoginPage, InstallPage, and SettingsCfPage', () => {
    // LoginPage invariants
    expect(loginPageSource).toContain('aria-label="6 位两步验证动态码"');
    expect(loginPageSource).toContain('lite-panel admin --help');
    expect(loginPageSource).toContain('不提供邮件找回');
    expect(loginPageSource).not.toContain('发送重置邮件');
    expect(loginPageSource).not.toContain('邮箱找回');
    expect(loginPageSource).not.toContain('localStorage');
    expect(loginPageSource).not.toContain('sessionStorage');

    // InstallPage invariants
    expect(installPageSource).toContain('copyText');
    expect(installPageSource).toMatch(/换一个|重新生成/);
    expect(installPageSource).not.toContain('Math.random');

    // SettingsCfPage invariants
    expect(settingsCfPageSource).toContain('autoComplete="current-password"');
    expect(settingsCfPageSource).toContain('autoComplete="new-password"');
    expect(settingsCfPageSource).toContain('stepUpWithPasskey');
    expect(settingsCfPageSource).toContain('lite-panel admin --help');
    expect(settingsCfPageSource).toContain('confirmAction');
    // Collapse whitespace so assertions stay resilient to JSX indentation
    const compactSettings = settingsCfPageSource.replace(/\s+/g, ' ');
    expect(compactSettings).toMatch(/确认删除 Passkey[\s\S]{0,260}deletePasskeyMutation/);
    expect(compactSettings).toMatch(/确认撤销该设备会话[\s\S]{0,260}revokeSessionByIdMutation/);
    expect(compactSettings).toMatch(/确认下线其他设备[\s\S]{0,260}revokeSessionsMutation/);
    expect(compactSettings).toMatch(/确认下线全部设备[\s\S]{0,260}revokeSessionsMutation/);

    // Ensure no <SecretInput> is ever used for admin password fields
    const secretInputBlocks = settingsCfPageSource.match(/<SecretInput[\s\S]*?\/>/g) ?? [];
    for (const block of secretInputBlocks) {
      expect(block).not.toMatch(/password|pwd|current_password|new_password/i);
    }

    // No native browser dialogs (bare or window-qualified)
    expect(settingsCfPageSource).not.toMatch(/(?:\bwindow\.|(?<![\w.$]))(?:alert|confirm|prompt)\s*\(/);
  });
});
