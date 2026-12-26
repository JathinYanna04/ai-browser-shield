export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type FileVerdict = 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS'
export type RecommendedAction = 'allow' | 'warn' | 'block'
export type ThreatCategory = 'phishing' | 'scam' | 'malware' | 'redirect' | 'popup_abuse' | 'other'
export type EventType = 'url_threat' | 'redirect_chain' | 'popup_abuse' | 'download_intercept' | 'file_scan'

export interface SignalMap {
  typosquatScore: number
  suspiciousTLD: number
  ipAsHostname: number
  longSubdomains: number
  suspiciousKeywords: number
  encodedChars: number
  pathEntropy: number
  portAnomaly: number
}

export interface ThreatEvent {
  id: string
  eventType: EventType
  domain: string
  url: string
  riskScore: number
  riskLevel: RiskLevel
  aiExplanation?: string
  timestamp: number
}

export interface UrlScanResult {
  explanation: string
  riskLevel: RiskLevel
  recommendedAction: RecommendedAction
  confidence: number
}

export interface FileScanResult {
  verdict: FileVerdict
  explanation: string
}

export interface ThreatReport {
  url: string
  category: ThreatCategory
  description?: string
}

export interface CommunityReport {
  domain: string
  category: string
  reports: number
  riskScore: number
  lastSeen: string
}

/** What the page overlay shows. */
export interface PageVerdict {
  url: string
  score: number
  riskLevel: RiskLevel
  explanation: string
  recommendedAction: RecommendedAction
}

export interface DownloadWarning {
  downloadId: number
  filename: string
  reason: string
  blocked: boolean
}

/** Content script -> background. The comment gives the reply. */
export type ToBackground =
  | { type: 'PAGE_READY' } // { verdict: PageVerdict | null, redirects: number | null }
  | { type: 'GET_AI_VERDICT' } // PageVerdict | null
  | { type: 'TRUST_SITE' }
  | { type: 'POPUP_ABUSE'; count: number }
  | { type: 'OPEN_REPORT_FORM'; url: string }
  | { type: 'RESOLVE_DOWNLOAD'; downloadId: number; keep: boolean }

/** Background -> content script. Replies true once shown. */
export type ToContent = { type: 'DOWNLOAD_WARNING'; warning: DownloadWarning }
