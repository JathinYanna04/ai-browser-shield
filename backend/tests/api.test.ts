import { readFileSync } from 'node:fs'
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

const generateContent = vi.hoisted(() => vi.fn())
vi.mock('@google/genai', () => ({
  GoogleGenAI: class {
    models = { generateContent }
  },
}))

import request from 'supertest'
import app from '../src/app'
import { prisma } from '../src/db/client'
import { cacheDel, closeRedis, keys } from '../src/services/cache.service'
import { createReport, getRecentFeed } from '../src/services/report.service'

const signals = {
  typosquatScore: 45, suspiciousTLD: 15, ipAsHostname: 0, longSubdomains: 0,
  suspiciousKeywords: 5, encodedChars: 0, pathEntropy: 0, portAnomaly: 0,
}
const aiAnswer = { explanation: 'Imitates PayPal.', riskLevel: 'CRITICAL', recommendedAction: 'block', confidence: 0.9, keyIndicators: ['fake brand'] }

// Runs against a real, disposable database: every table in it is wiped.
describe.skipIf(!process.env.TEST_DATABASE_URL || !process.env.TEST_REDIS_URL)('API', () => {
  beforeAll(async () => {
    await prisma.$executeRawUnsafe('DROP SCHEMA public CASCADE')
    await prisma.$executeRawUnsafe('CREATE SCHEMA public')
    const sql = readFileSync('prisma/migrations/20261226000000_init/migration.sql', 'utf8').replace(/^--.*$/gm, '')
    for (const statement of sql.split(';').map((s) => s.trim()).filter(Boolean)) {
      await prisma.$executeRawUnsafe(statement)
    }
  })
  beforeEach(async () => {
    generateContent.mockReset()
    await prisma.threatReport.deleteMany()
    await prisma.domainScore.deleteMany()
    await cacheDel(keys.threatFeed(), keys.domainScore('bad.test'), keys.urlScan('https://paypa1-login.tk/'))
  })
  afterAll(async () => {
    await prisma.$disconnect()
    await closeRedis()
  })

  it('reports healthy', async () => {
    const res = await request(app).get('/api/v1/health').expect(200)
    expect(res.body.services).toEqual({ database: 'connected', redis: 'connected', ai: 'configured' })
  })

  it('sends CORS headers only to the configured origin', async () => {
    const ok = await request(app).get('/api/v1/health').set('Origin', 'chrome-extension://allowed')
    expect(ok.headers['access-control-allow-origin']).toBe('chrome-extension://allowed')
    const lookalike = await request(app).get('/api/v1/health').set('Origin', 'chrome-extension://allowed.evil')
    expect(lookalike.headers['access-control-allow-origin']).toBeUndefined()
  })

  it('returns 400 for broken JSON and 422 for bad input', async () => {
    await request(app).post('/api/v1/reports').set('Content-Type', 'application/json').send('{oops').expect(400)
    await request(app).post('/api/v1/reports').send({ url: 'nope', category: 'scam' }).expect(422)
  })

  it('stores a report, scores the domain and shows it in the feed', async () => {
    await request(app).post('/api/v1/reports').send({ url: 'https://bad.test/a', category: 'phishing' }).expect(201)
    const feed = await request(app).get('/api/v1/reports/recent').expect(200)
    expect(feed.body).toMatchObject([{ domain: 'bad.test', category: 'phishing', reports: 1, riskScore: 50 }])
    const score = await request(app).get('/api/v1/scan/domain/bad.test/score').expect(200)
    expect(score.body).toMatchObject({ riskScore: 50, reportCount: 1, categories: ['phishing'] })
  })

  it('ignores the same person repeating a report', async () => {
    const report = { url: 'https://bad.test/', category: 'phishing' as const }
    const first = await createReport(report, '1.1.1.1')
    expect((await createReport(report, '1.1.1.1')).id).toBe(first.id)
    expect((await prisma.domainScore.findUnique({ where: { domain: 'bad.test' } }))?.reportCount).toBe(1)
  })

  it('counts simultaneous reports correctly and caps the score at 100', async () => {
    await Promise.all(Array.from({ length: 25 }, (_, i) =>
      createReport({ url: 'https://bad.test/', category: i % 2 ? 'scam' : 'phishing' }, `10.0.0.${i}`)))
    const score = await prisma.domainScore.findUnique({ where: { domain: 'bad.test' } })
    expect(score).toMatchObject({ reportCount: 25, riskScore: 100 })
    expect([...score!.categories].sort()).toEqual(['phishing', 'scam'])
  })

  it('respects each caller\'s feed limit even when the feed is cached', async () => {
    for (const host of ['a.test', 'b.test', 'c.test']) await createReport({ url: `https://${host}/`, category: 'scam' }, '2.2.2.2')
    expect(await getRecentFeed(1)).toHaveLength(1)
    expect(await getRecentFeed(20)).toHaveLength(3)
  })

  it('caches Gemini answers', async () => {
    generateContent.mockResolvedValue({ text: JSON.stringify(aiAnswer) })
    const body = { url: 'https://paypa1-login.tk/', signals }
    expect((await request(app).post('/api/v1/scan/url').send(body).expect(200)).body).toMatchObject({ ...aiAnswer, cached: false })
    expect((await request(app).post('/api/v1/scan/url').send(body).expect(200)).body.cached).toBe(true)
    expect(generateContent).toHaveBeenCalledTimes(1)
  })

  it('falls back when Gemini fails, and does not cache the fallback', async () => {
    generateContent.mockRejectedValueOnce(new Error('quota')).mockResolvedValueOnce({ text: JSON.stringify(aiAnswer) })
    const body = { url: 'https://paypa1-login.tk/', signals }
    expect((await request(app).post('/api/v1/scan/url').send(body)).body).toMatchObject({ riskLevel: 'HIGH', cached: false })
    expect((await request(app).post('/api/v1/scan/url').send(body)).body).toMatchObject({ riskLevel: 'CRITICAL', cached: false })
  })

  it('scans a file and saves the result', async () => {
    generateContent.mockResolvedValue({ text: JSON.stringify({ verdict: 'SAFE', confidence: 0.8, explanation: 'A PDF.', recommendedAction: 'keep', indicators: [] }) })
    const file = { filename: 'notes.pdf', extension: '.pdf', mimeType: 'application/pdf', sizeBytes: 5_000_000_000, sourceUrl: 'https://a.test/notes.pdf' }
    expect((await request(app).post('/api/v1/scan/file').send(file).expect(200)).body.verdict).toBe('SAFE')
    expect((await prisma.fileScan.findFirst({ where: { filename: 'notes.pdf' } }))?.sizeBytes).toBe(5_000_000_000n)
  })
})
