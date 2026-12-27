import { z } from 'zod';

export const ApiErrorSchema = z.object({
  code: z.string(),
  field: z.string().optional(),
  message: z.string(),
  suggestion: z.string().optional(),
  allowed_values: z.array(z.string()).optional(),
});

export type ApiErrorPayload = z.infer<typeof ApiErrorSchema>;

export const InstallSetupSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(3, '管理员账号至少 3 个字符')
      .max(64, '管理员账号最多 64 个字符'),
    password: z
      .string()
      .min(8, '密码至少 8 位')
      .regex(/[A-Z]/, '需包含至少 1 个大写字母')
      .regex(/[a-z]/, '需包含至少 1 个小写字母')
      .regex(/[0-9]/, '需包含至少 1 个数字'),
    confirmPassword: z.string(),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: '两次输入的密码不一致',
    path: ['confirmPassword'],
  });

export type InstallSetupInput = z.infer<typeof InstallSetupSchema>;

const INITIAL_ADMIN_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

/**
 * Generates a random initial admin username (e.g. "admin-xxxxxx") using Web Crypto
 * with a 32-character alphabet (zero modulo bias). Returns empty string if Web Crypto
 * is unavailable rather than falling back to weak Math.random().
 */
export function generateInitialAdminUsername(randomLen = 6): string {
  const len = Math.max(4, Math.min(24, Math.floor(randomLen)));
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    return '';
  }
  const bytes = new Uint8Array(len);
  cryptoObj.getRandomValues(bytes);
  let suffix = '';
  for (let i = 0; i < len; i += 1) {
    const byte = bytes[i] ?? 0;
    suffix += INITIAL_ADMIN_ALPHABET[byte & 31] ?? '';
  }
  return `admin-${suffix}`;
}

export const LoginPasswordSchema = z.object({
  username: z.string().trim().min(1, '请输入管理员账号'),
  password: z.string().min(1, '请输入登录密码'),
});

export type LoginPasswordInput = z.infer<typeof LoginPasswordSchema>;

export const LOGIN_PASSWORD_DEFAULT_VALUES: Readonly<LoginPasswordInput> = {
  username: '',
  password: '',
};

export const LoginTotpSchema = z.object({
  code: z
    .string()
    .trim()
    .regex(/^\d{6}$/, '请输入 6 位数字验证码'),
});

export type LoginTotpInput = z.infer<typeof LoginTotpSchema>;

export const CreateTokenSchema = z.object({
  name: z.string().trim().min(1, '请输入 Token 名称').max(80, '名称最多 80 个字符'),
  scope: z.enum(['ai:read', 'ai:operate', 'ai:admin', 'site:api']),
  expires_at: z.string().datetime().optional(),
});

export type CreateTokenInput = z.infer<typeof CreateTokenSchema>;
