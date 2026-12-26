import type { CommunityReport, FileScanResult, SignalMap, ThreatReport, UrlScanResult } from '../types'

const BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:3001/api/v1'
const TIMEOUT_MS = 12_000

/** Returns null on any failure. The extension keeps working on its local rules. */
async function call<T>(path: string, body?: unknown): Promise<T | null> {
  try {
    const res = await fetch(BASE_URL + path, {
      method: body ? 'POST' : 'GET',
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
    return res.ok ? ((await res.json()) as T) : null
  } catch {
    return null
  }
}

export const scanUrl = (url: string, signals: SignalMap) => call<UrlScanResult>('/scan/url', { url, signals })

export const scanFile = (file: {
  filename: string
  extension: string
  mimeType: string
  sizeBytes: number
  sourceUrl: string
}) => call<FileScanResult>('/scan/file', file)

export const submitReport = (report: ThreatReport) => call<{ status: string }>('/reports', report)

export const getRecentFeed = () => call<CommunityReport[]>('/reports/recent')

export const getCommunityScore = async (domain: string) =>
  (await call<{ riskScore: number }>(`/scan/domain/${encodeURIComponent(domain)}/score`))?.riskScore ?? null
