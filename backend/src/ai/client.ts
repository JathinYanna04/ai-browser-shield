import { GoogleGenAI } from '@google/genai'
import type { ZodType } from 'zod'
import { config } from '../config'
import { buildFileScanPrompt, buildUrlScanPrompt } from './prompts'
import {
  FileAnalysisSchema,
  UrlAnalysisSchema,
  type FileAnalysis,
  type FileScanInput,
  type Signals,
  type UrlAnalysis,
} from '../schemas'

const TIMEOUT_MS = 10_000

/** `fromAI` is false when the result came from the local rules, so callers know not to cache it. */
export type Analysis<T> = { result: T; fromAI: boolean }

let client: GoogleGenAI | null = null

async function askGemini<T>(prompt: string, schema: ZodType<T>): Promise<T> {
  if (!config.GEMINI_API_KEY) throw new Error('GEMINI_API_KEY is not set')
  client ??= new GoogleGenAI({ apiKey: config.GEMINI_API_KEY })
  const response = await client.models.generateContent({
    model: config.GEMINI_MODEL,
    contents: prompt,
    config: { responseMimeType: 'application/json', abortSignal: AbortSignal.timeout(TIMEOUT_MS) },
  })
  return parseModelJson(response.text ?? '', schema)
}

export function parseModelJson<T>(raw: string, schema: ZodType<T>): T {
  const json = raw.replace(/^\s*```(?:json)?\s*/i, '').replace(/\s*```\s*$/, '')
  return schema.parse(JSON.parse(json))
}

export async function analyzeUrl(url: string, signals: Signals, riskScore: number): Promise<Analysis<UrlAnalysis>> {
  try {
    return { result: await askGemini(buildUrlScanPrompt(url, signals, riskScore), UrlAnalysisSchema), fromAI: true }
  } catch (err) {
    console.error('[AI] URL analysis failed:', (err as Error).message)
    return { result: fallbackUrlAnalysis(riskScore), fromAI: false }
  }
}

export async function analyzeFile(file: FileScanInput): Promise<Analysis<FileAnalysis>> {
  try {
    return { result: await askGemini(buildFileScanPrompt(file), FileAnalysisSchema), fromAI: true }
  } catch (err) {
    console.error('[AI] File analysis failed:', (err as Error).message)
    return { result: FALLBACK_FILE_ANALYSIS, fromAI: false }
  }
}

export function fallbackUrlAnalysis(score: number): UrlAnalysis {
  if (score >= 80) {
    return {
      explanation:
        'This website triggered several high-risk signals that are typical of phishing or malware sites. Leave this page and do not enter any personal information.',
      riskLevel: 'CRITICAL',
      recommendedAction: 'block',
      confidence: 0.7,
      keyIndicators: ['Multiple high-risk signals', 'Possible phishing attempt'],
    }
  }
  if (score >= 60) {
    return {
      explanation:
        'This website has several suspicious characteristics and may not be legitimate. Be very careful about entering passwords, payment details or personal information.',
      riskLevel: 'HIGH',
      recommendedAction: 'warn',
      confidence: 0.6,
      keyIndicators: ['Suspicious URL structure'],
    }
  }
  return {
    explanation:
      'This website has some unusual patterns. It may well be legitimate, but check the address before sharing sensitive information.',
    riskLevel: score >= 30 ? 'MEDIUM' : 'LOW',
    recommendedAction: score >= 30 ? 'warn' : 'allow',
    confidence: 0.5,
    keyIndicators: ['Minor signals only'],
  }
}

const FALLBACK_FILE_ANALYSIS: FileAnalysis = {
  verdict: 'SUSPICIOUS',
  confidence: 0.4,
  explanation:
    'AI analysis is unavailable, so this file could not be fully checked. Only open it if you trust where it came from.',
  recommendedAction: 'quarantine',
  indicators: ['Analysis unavailable'],
}
