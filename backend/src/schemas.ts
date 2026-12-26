import { z } from 'zod'

const httpUrl = z
  .string()
  .url()
  .max(2048)
  .refine((u) => /^https?:\/\//i.test(u), 'Only http and https URLs are supported')

export const ReportSchema = z.object({
  url: httpUrl,
  category: z.enum(['phishing', 'scam', 'malware', 'redirect', 'popup_abuse', 'other']),
  description: z.string().trim().max(500).optional(),
  signals: z.record(z.string(), z.number()).optional(),
})

// Maximums mirror WEIGHTS in extension/src/detection/urlScorer.ts.
export const SignalsSchema = z.object({
  typosquatScore: z.number().min(0).max(45),
  suspiciousTLD: z.number().min(0).max(15),
  ipAsHostname: z.number().min(0).max(30),
  longSubdomains: z.number().min(0).max(10),
  suspiciousKeywords: z.number().min(0).max(15),
  encodedChars: z.number().min(0).max(10),
  pathEntropy: z.number().min(0).max(10),
  portAnomaly: z.number().min(0).max(10),
})

export const UrlScanSchema = z.object({ url: httpUrl, signals: SignalsSchema })

export const FileScanSchema = z.object({
  filename: z.string().min(1).max(255),
  extension: z.string().max(20),
  mimeType: z.string().max(100),
  sizeBytes: z.number().int().nonnegative(),
  sourceUrl: z.string().max(2048),
  contentSnippet: z.string().max(2000).optional(),
})

const riskLevel = z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'])

// What Gemini must return. Anything else falls back to the local rules.
export const UrlAnalysisSchema = z.object({
  explanation: z.string().min(1),
  riskLevel,
  recommendedAction: z.enum(['allow', 'warn', 'block']),
  confidence: z.number().min(0).max(1),
  keyIndicators: z.array(z.string()).default([]),
})

export const FileAnalysisSchema = z.object({
  verdict: z.enum(['SAFE', 'SUSPICIOUS', 'MALICIOUS']),
  confidence: z.number().min(0).max(1),
  explanation: z.string().min(1),
  recommendedAction: z.enum(['keep', 'quarantine', 'delete']),
  indicators: z.array(z.string()).default([]),
})

export type ReportInput = z.infer<typeof ReportSchema>
export type Signals = z.infer<typeof SignalsSchema>
export type UrlScanInput = z.infer<typeof UrlScanSchema>
export type FileScanInput = z.infer<typeof FileScanSchema>
export type UrlAnalysis = z.infer<typeof UrlAnalysisSchema>
export type FileAnalysis = z.infer<typeof FileAnalysisSchema>
