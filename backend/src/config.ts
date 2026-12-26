import 'dotenv/config'
import { z } from 'zod'

const EnvSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().positive().default(3001),
    DATABASE_URL: z.string().min(1),
    REDIS_URL: z.string().min(1).default('redis://localhost:6379'),
    GEMINI_API_KEY: z.string().optional(),
    GEMINI_MODEL: z.string().min(1).default('gemini-3.5-flash-lite'),
    ALLOWED_ORIGINS: z.string().default(''),
    IP_HASH_SALT: z.string().optional(),
  })
  .refine((env) => env.NODE_ENV !== 'production' || !!env.IP_HASH_SALT, {
    path: ['IP_HASH_SALT'],
    message: 'IP_HASH_SALT must be set in production, or reporter IP hashes can be reversed',
  })

const parsed = EnvSchema.safeParse(process.env)
if (!parsed.success) {
  const problems = parsed.error.issues.map((i) => `  ${i.path.join('.')}: ${i.message}`)
  throw new Error(`Invalid environment:\n${problems.join('\n')}`)
}

export const config = {
  ...parsed.data,
  ipHashSalt: parsed.data.IP_HASH_SALT || 'development-only-salt',
  allowedOrigins: parsed.data.ALLOWED_ORIGINS.split(',').map((o) => o.trim()).filter(Boolean),
}
