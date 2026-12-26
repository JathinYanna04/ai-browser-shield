import { Router } from 'express'
import { config } from '../config'
import { prisma } from '../db/client'
import { pingRedis } from '../services/cache.service'

const router = Router()

const check = (probe: PromiseLike<unknown>) => probe.then(() => 'connected', () => 'error')

router.get('/', async (_req, res) => {
  const [database, redis] = await Promise.all([check(prisma.$queryRaw`SELECT 1`), check(pingRedis())])
  // Redis and Gemini are optional, so only the database decides the status.
  const healthy = database === 'connected'
  res.status(healthy ? 200 : 503).json({
    status: healthy ? 'healthy' : 'degraded',
    timestamp: new Date().toISOString(),
    services: { database, redis, ai: config.GEMINI_API_KEY ? 'configured' : 'missing_key' },
  })
})

export default router
