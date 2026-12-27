import { QueryClient } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { authKeys, clearAuthenticatedQueryCache } from '../api/auth';
import { apiRequest, setUnauthorizedHandler } from '../api/client';
import {
  generateInitialAdminUsername,
  InstallSetupSchema,
  LOGIN_PASSWORD_DEFAULT_VALUES,
  LoginPasswordSchema,
} from '../api/schemas';
import installPageSource from '../pages/InstallPage.tsx?raw';
import loginPageSource from '../pages/LoginPage.tsx?raw';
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
});
