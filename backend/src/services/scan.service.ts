import type { DomainScore } from '@prisma/client'
import { analyzeFile, analyzeUrl } from '../ai/client'
import { prisma } from '../db/client'
import type { FileAnalysis, FileScanInput, UrlAnalysis, UrlScanInput } from '../schemas'
import { cacheGet, cacheSet, keys } from './cache.service'

const URL_TTL_SECONDS = 3600
const DOMAIN_TTL_SECONDS = 600

/** History rows are useful but not worth failing a scan over. */
const logFailure = (what: string) => (err: Error) => console.error(`[DB] Could not save ${what}:`, err.message)

function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname || 'unknown'
  } catch {
    return 'unknown'
  }
}

export async function scanUrl({ url, signals }: UrlScanInput): Promise<UrlAnalysis & { cached: boolean }> {
  const cacheKey = keys.urlScan(url)
  const cached = await cacheGet<UrlAnalysis>(cacheKey)
  if (cached) return { ...cached, cached: true }

  const riskScore = Math.min(100, Object.values(signals).reduce((a, b) => a + b, 0))
  const { result, fromAI } = await analyzeUrl(url, signals, riskScore)

  // Caching a fallback would keep serving it for an hour after Gemini recovers.
  if (fromAI) await cacheSet(cacheKey, result, URL_TTL_SECONDS)

  await prisma.detectionEvent
    .create({
      data: {
        eventType: 'url_threat',
        domain: hostnameOf(url),
        url,
        riskScore: Math.round(riskScore),
        riskLevel: result.riskLevel,
        signals,
        aiExplanation: result.explanation,
      },
    })
    .catch(logFailure('URL scan'))

  return { ...result, cached: false }
}

export async function scanFile(file: FileScanInput): Promise<FileAnalysis> {
  const { result } = await analyzeFile(file)

  await prisma.fileScan
    .create({
      data: {
        filename: file.filename,
        extension: file.extension,
        mimeType: file.mimeType,
        sizeBytes: BigInt(file.sizeBytes),
        sourceUrl: file.sourceUrl,
        verdict: result.verdict,
        confidence: result.confidence,
        aiExplanation: result.explanation,
        indicators: result.indicators,
        action: result.recommendedAction,
      },
    })
    .catch(logFailure('file scan'))

  return result
}

export async function getDomainScore(domain: string): Promise<DomainScore | null> {
  const cacheKey = keys.domainScore(domain)
  const cached = await cacheGet<DomainScore>(cacheKey)
  if (cached) return cached

  const score = await prisma.domainScore.findUnique({ where: { domain } })
  if (score) await cacheSet(cacheKey, score, DOMAIN_TTL_SECONDS)
  return score
}
