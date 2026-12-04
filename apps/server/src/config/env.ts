import { z } from 'zod';

const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    APP_MODE: z.enum(['local-demo', 'hosted-demo']).default('local-demo'),
    HOST: z.string().min(1).default('0.0.0.0'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    APP_ORIGIN: z
      .string()
      .url()
      .refine((u) => u.startsWith('https://') && !u.endsWith('/'), {
        message: 'APP_ORIGIN must be an HTTPS origin with no trailing slash',
      })
      .default('https://hassp.localhost:8443'),
    WEBAUTHN_RP_ID: z
      .string()
      .min(1)
      .refine((v) => !v.includes('://') && !v.includes(':'), {
        message: 'WEBAUTHN_RP_ID must be a hostname without scheme or port',
      })
      .default('hassp.localhost'),
    WEBAUTHN_RP_NAME: z.string().min(1).max(120).default('HASSP Educational Demo'),
    DATABASE_URL: z.string().min(1),
    DB_TLS_MODE: z
      .enum(['disable-local-only', 'verify-full', 'require'])
      .default('disable-local-only'),
    DB_POOL_MAX: z.coerce.number().int().min(1).max(20).default(5),
    TRUST_PROXY_MODE: z.enum(['local-caddy', 'render-proxy', 'none']).default('local-caddy'),
    RISK_SIGNAL_SECRET: z.string().min(16),
    IDLE_TIMEOUT_SECONDS: z.coerce.number().int().min(5).max(3600).default(60),
    ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(5).max(3600).default(120),
    RECOVERY_WINDOW_SECONDS: z.coerce.number().int().min(10).max(3600).default(300),
    ABSOLUTE_SESSION_TTL_SECONDS: z.coerce.number().int().min(30).max(86400).default(900),
    LOGIN_TRANSACTION_TTL_SECONDS: z.coerce.number().int().min(30).max(600).default(180),
    CHALLENGE_TTL_SECONDS: z.coerce.number().int().min(10).max(300).default(30),
    REQUEST_PROOF_TTL_SECONDS: z.coerce.number().int().min(5).max(120).default(15),
    CLOCK_SKEW_SECONDS: z.coerce.number().int().min(0).max(30).default(5),
    REPLAY_RETENTION_SECONDS: z.coerce.number().int().min(60).max(3600).default(60),
    TRANSFER_INTENT_TTL_SECONDS: z.coerce.number().int().min(15).max(600).default(120),
    STEP_UP_GRANT_TTL_SECONDS: z.coerce.number().int().min(10).max(300).default(60),
    WORKSPACE_TTL_SECONDS: z.coerce.number().int().min(60).max(604800).default(86400),
    JOIN_GRANT_TTL_SECONDS: z.coerce.number().int().min(30).max(1800).default(300),
    MAX_ACTIVE_WORKSPACES: z.coerce.number().int().min(1).max(500).default(20),
    MAX_EVENTS_PER_WORKSPACE: z.coerce.number().int().min(100).max(50000).default(5000),
    SSE_MAX_SECONDS: z.coerce.number().int().min(10).max(300).default(60),
    DEMO_LAB_ENABLED: z
      .enum(['true', 'false'])
      .default('true')
      .transform((v) => v === 'true'),
    DEMO_LAB_MODE: z.enum(['restricted', 'disabled']).default('restricted'),
    ARGON2_MEMORY_KIB: z.coerce.number().int().min(16384).max(262144).default(65536),
    ARGON2_TIME_COST: z.coerce.number().int().min(1).max(10).default(3),
    ARGON2_PARALLELISM: z.coerce.number().int().min(1).max(4).default(1),
    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  })
  .superRefine((cfg, ctx) => {
    const originUrl = new URL(cfg.APP_ORIGIN);
    if (
      originUrl.hostname !== cfg.WEBAUTHN_RP_ID &&
      !originUrl.hostname.endsWith(`.${cfg.WEBAUTHN_RP_ID}`)
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'APP_ORIGIN hostname must match or be a subdomain of WEBAUTHN_RP_ID',
        path: ['WEBAUTHN_RP_ID'],
      });
    }
    if (cfg.REPLAY_RETENTION_SECONDS < cfg.REQUEST_PROOF_TTL_SECONDS + cfg.CLOCK_SKEW_SECONDS) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'REPLAY_RETENTION_SECONDS must be >= REQUEST_PROOF_TTL_SECONDS + CLOCK_SKEW_SECONDS',
        path: ['REPLAY_RETENTION_SECONDS'],
      });
    }
    if (cfg.IDLE_TIMEOUT_SECONDS > cfg.ABSOLUTE_SESSION_TTL_SECONDS) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'IDLE_TIMEOUT_SECONDS cannot exceed ABSOLUTE_SESSION_TTL_SECONDS',
        path: ['IDLE_TIMEOUT_SECONDS'],
      });
    }
    if (cfg.APP_MODE === 'hosted-demo') {
      if (cfg.DB_TLS_MODE === 'disable-local-only') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Hosted demo cannot disable database TLS',
          path: ['DB_TLS_MODE'],
        });
      }
      if (cfg.DEMO_LAB_ENABLED) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Hosted demo must disable DEMO_LAB_ENABLED by default',
          path: ['DEMO_LAB_ENABLED'],
        });
      }
      if (cfg.RISK_SIGNAL_SECRET.includes('CHANGE_')) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Hosted demo requires a non-placeholder RISK_SIGNAL_SECRET',
          path: ['RISK_SIGNAL_SECRET'],
        });
      }
    }
  });

export type AppConfig = z.infer<typeof envSchema>;

export function loadConfig(source: Record<string, string | undefined> = process.env): AppConfig {
  return envSchema.parse(source);
}

export interface Clock {
  now(): Date;
  nowSeconds(): number;
}

export const systemClock: Clock = {
  now: () => new Date(),
  nowSeconds: () => Math.floor(Date.now() / 1000),
};
