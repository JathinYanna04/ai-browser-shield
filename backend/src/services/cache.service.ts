import crypto from 'crypto'
import Redis from 'ioredis'
import { config } from '../config'

let redis: Redis | null = null

function getRedis(): Redis {
  if (!redis) {
    redis = new Redis(config.REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1, connectTimeout: 2000 })
    redis.on('error', (err) => console.error('[Redis]', err.message))
  }
  return redis
}

// The cache is optional: if Redis is down, reads miss and writes are dropped.

export async function cacheGet<T>(key: string): Promise<T | null> {
  try {
    const raw = await getRedis().get(key)
    return raw ? (JSON.parse(raw) as T) : null
  } catch {
    return null
  }
}

export async function cacheSet(key: string, value: unknown, ttlSeconds: number): Promise<void> {
  try {
    await getRedis().setex(key, ttlSeconds, JSON.stringify(value))
  } catch {}
}

export async function cacheDel(...keysToDelete: string[]): Promise<void> {
  try {
    await getRedis().del(...keysToDelete)
  } catch {}
}

export async function pingRedis(): Promise<void> {
  await getRedis().ping()
}

export async function closeRedis(): Promise<void> {
  if (redis) redis.disconnect()
  redis = null
}

export const keys = {
  // Hash the whole URL: truncating it made long URLs on one host share a verdict.
  urlScan: (url: string) => `url_scan:${crypto.createHash('sha256').update(url).digest('hex')}`,
  domainScore: (domain: string) => `domain_score:${domain}`,
  threatFeed: () => 'threat_feed:recent',
}
