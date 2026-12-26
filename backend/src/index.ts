import app from './app'
import { config } from './config'
import { prisma } from './db/client'
import { closeRedis } from './services/cache.service'

async function start() {
  await prisma.$queryRaw`SELECT 1`
  console.log('Database connected')

  const server = app.listen(config.PORT, () => {
    console.log(`AI Browser Shield API listening on http://localhost:${config.PORT} (${config.NODE_ENV})`)
  })

  const shutdown = () => {
    server.close(async () => {
      await Promise.allSettled([prisma.$disconnect(), closeRedis()])
      process.exit(0)
    })
  }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

start().catch((err) => {
  console.error('Failed to start server:', err)
  process.exit(1)
})
