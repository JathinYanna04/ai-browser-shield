import crypto from 'crypto'
import { Prisma, type ThreatReport } from '@prisma/client'
import { config } from '../config'
import { prisma } from '../db/client'
import type { ReportInput } from '../schemas'
import { cacheDel, cacheGet, cacheSet, keys } from './cache.service'

const DAY_MS = 24 * 60 * 60 * 1000
const FEED_TTL_SECONDS = 300
const FEED_MAX = 100
const NEW_DOMAIN_RISK = 50
const RISK_PER_REPORT = 3

export interface FeedItem {
  domain: string
  category: string
  reports: number
  riskScore: number
  lastSeen: string
}

export function hashIp(ip: string): string {
  return crypto.createHmac('sha256', config.ipHashSalt).update(ip).digest('hex').slice(0, 16)
}

export async function createReport(data: ReportInput, ip: string, userAgent?: string): Promise<ThreatReport> {
  const domain = new URL(data.url).hostname
  const ipHash = hashIp(ip)

  // One person repeating the same report in a day must not push a domain's score up.
  const duplicate = await prisma.threatReport.findFirst({
    where: { ipHash, domain, category: data.category, deletedAt: null, createdAt: { gte: new Date(Date.now() - DAY_MS) } },
  })
  if (duplicate) return duplicate

  const report = await prisma.$transaction(async (tx) => {
    const created = await tx.threatReport.create({
      data: {
        url: data.url,
        domain,
        category: data.category,
        description: data.description,
        signals: data.signals as Prisma.InputJsonValue | undefined,
        ipHash,
        userAgent,
      },
    })
    await tx.domainScore.upsert({
      where: { domain },
      create: { domain, riskScore: NEW_DOMAIN_RISK, reportCount: 1, categories: [data.category] },
      update: { reportCount: { increment: 1 }, riskScore: { increment: RISK_PER_REPORT } },
    })
    await tx.domainScore.updateMany({ where: { domain, riskScore: { gt: 100 } }, data: { riskScore: 100 } })
    await tx.domainScore.updateMany({
      where: { domain, NOT: { categories: { has: data.category } } },
      data: { categories: { push: data.category } },
    })
    return created
  })

  await cacheDel(keys.domainScore(domain), keys.threatFeed())
  return report
}

/** Domains reported in the last 24 hours, most reported first. */
export async function getRecentFeed(limit = 20): Promise<FeedItem[]> {
  const cached = await cacheGet<FeedItem[]>(keys.threatFeed())
  if (cached) return cached.slice(0, limit)

  const groups = await prisma.threatReport.groupBy({
    by: ['domain', 'category'],
    _count: { id: true },
    _max: { createdAt: true },
    orderBy: { _count: { id: 'desc' } },
    take: FEED_MAX,
    where: { deletedAt: null, createdAt: { gte: new Date(Date.now() - DAY_MS) } },
  })
  const scores = await prisma.domainScore.findMany({ where: { domain: { in: groups.map((g) => g.domain) } } })
  const scoreByDomain = new Map(scores.map((s) => [s.domain, s.riskScore]))

  const feed = groups.map((g) => ({
    domain: g.domain,
    category: g.category,
    reports: g._count.id,
    riskScore: scoreByDomain.get(g.domain) ?? NEW_DOMAIN_RISK,
    lastSeen: (g._max.createdAt ?? new Date()).toISOString(),
  }))

  await cacheSet(keys.threatFeed(), feed, FEED_TTL_SECONDS)
  return feed.slice(0, limit)
}
