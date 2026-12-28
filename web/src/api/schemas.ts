import { z } from 'zod';

export const ApiErrorSchema = z.object({
  code: z.string(),
  field: z.string().optional(),
  message: z.string(),
  suggestion: z.string().optional(),
  allowed_values: z.array(z.string()).optional(),
});

export type ApiErrorPayload = z.infer<typeof ApiErrorSchema>;

const textEncoder = new TextEncoder();
const FORBIDDEN_USERNAME_CHARS_RE = /[\p{Cc}\p{Cf}\s]/u;

export const MAX_PASSWORD_BYTES = 128;

/**
 * Validates an admin username against the backend ValidateUsername policy:
 * trimmed UTF-8 length 3..64 bytes, rejecting whitespace, control (Cc), and format (Cf) characters.
 * Returns a Chinese error message when invalid, or null when valid.
 */
export function validateAdminUsername(raw: string): string | null {
  const trimmed = raw.trim();
  const byteLen = textEncoder.encode(trimmed).length;
  if (byteLen < 3 || byteLen > 64) {
    return '管理员账号长度需为 3–64 字节（UTF-8）';
  }
  if (FORBIDDEN_USERNAME_CHARS_RE.test(trimmed)) {
    return '管理员账号不能包含空白或控制字符';
  }
  return null;
}

export const AdminUsernameSchema = z
  .string()
  .trim()
  .superRefine((val, ctx) => {
    const error = validateAdminUsername(val);
    if (error) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: error,
      });
    }
  });

/**
 * Validates a newly set admin password against the backend policy:
 * >= 8 characters, uppercase, lowercase, digit, and UTF-8 byte length <= 128.
 * Returns a Chinese error message when invalid, or null when valid.
 */
export function validateAdminPassword(password: string): string | null {
  if (password.length < 8) {
    return '密码至少 8 位';
  }
  if (!/[A-Z]/.test(password)) {
    return '需包含至少 1 个大写字母';
  }
  if (!/[a-z]/.test(password)) {
    return '需包含至少 1 个小写字母';
  }
  if (!/[0-9]/.test(password)) {
    return '需包含至少 1 个数字';
  }
  if (textEncoder.encode(password).length > MAX_PASSWORD_BYTES) {
    return `密码长度不能超过 ${MAX_PASSWORD_BYTES} 字节（UTF-8）`;
  }
  return null;
}

export const AdminPasswordSchema = z.string().superRefine((val, ctx) => {
  const error = validateAdminPassword(val);
  if (error) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: error,
    });
  }
});

export const InstallSetupSchema = z
  .object({
    username: AdminUsernameSchema,
    password: AdminPasswordSchema,
    confirmPassword: z.string(),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: '两次输入的密码不一致',
    path: ['confirmPassword'],
  });

export type InstallSetupInput = z.infer<typeof InstallSetupSchema>;

export const ChangeUsernameSchema = z.object({
  new_username: AdminUsernameSchema,
  current_password: z.string().optional(),
});

export type ChangeUsernameInput = z.infer<typeof ChangeUsernameSchema>;

export const ChangePasswordSchema = z
  .object({
    current_password: z.string().optional(),
    new_password: AdminPasswordSchema,
    confirmPassword: z.string(),
    revoke_all: z.boolean().optional(),
  })
  .refine((data) => data.new_password === data.confirmPassword, {
    message: '两次输入的密码不一致',
    path: ['confirmPassword'],
  });

export type ChangePasswordInput = z.infer<typeof ChangePasswordSchema>;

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
