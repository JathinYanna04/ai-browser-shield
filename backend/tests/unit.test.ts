import { describe, expect, it } from 'vitest'
import { fallbackUrlAnalysis, parseModelJson } from '../src/ai/client'
import { FileScanSchema, ReportSchema, UrlAnalysisSchema } from '../src/schemas'
import { keys } from '../src/services/cache.service'

describe('cache keys', () => {
  it('gives different long URLs on one host different keys', () => {
    const base = 'https://a-rather-long-hostname.example.com/some/long/path/'
    expect(keys.urlScan(base + 'safe')).not.toBe(keys.urlScan(base + 'phishing'))
  })
})

describe('parseModelJson', () => {
  const good = { explanation: 'x', riskLevel: 'HIGH', recommendedAction: 'warn', confidence: 0.5, keyIndicators: [] }
  it('accepts plain and fenced JSON', () => {
    expect(parseModelJson(JSON.stringify(good), UrlAnalysisSchema)).toEqual(good)
    expect(parseModelJson('```json\n' + JSON.stringify(good) + '\n```', UrlAnalysisSchema)).toEqual(good)
  })
  it('rejects values outside the contract', () => {
    expect(() => parseModelJson(JSON.stringify({ ...good, riskLevel: 'EXTREME' }), UrlAnalysisSchema)).toThrow()
    expect(() => parseModelJson('sorry, no', UrlAnalysisSchema)).toThrow()
  })
})

describe('fallback rules', () => {
  it.each([[90, 'CRITICAL', 'block'], [65, 'HIGH', 'warn'], [30, 'MEDIUM', 'warn'], [10, 'LOW', 'allow']])(
    'score %i gives %s / %s',
    (score, level, action) => {
      const r = fallbackUrlAnalysis(score as number)
      expect([r.riskLevel, r.recommendedAction]).toEqual([level, action])
    },
  )
})

describe('schemas', () => {
  it('only accepts reports about web pages', () => {
    expect(ReportSchema.safeParse({ url: 'chrome-extension://abc/popup.html', category: 'scam' }).success).toBe(false)
    expect(ReportSchema.safeParse({ url: 'https://bad.test/', category: 'scam' }).success).toBe(true)
  })
  it('accepts files with an unknown (zero) size', () => {
    const file = { filename: 'a.pdf', extension: '.pdf', mimeType: 'application/pdf', sizeBytes: 0, sourceUrl: 'blob:https://a.test/1' }
    expect(FileScanSchema.safeParse(file).success).toBe(true)
  })
})
