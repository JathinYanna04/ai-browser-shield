import type { RiskLevel, SignalMap } from '../types'

/** Most points each signal can add. Mirrored by SignalsSchema in backend/src/schemas.ts. */
export const WEIGHTS: SignalMap = {
  typosquatScore: 45,
  suspiciousTLD: 15,
  ipAsHostname: 30,
  longSubdomains: 10,
  suspiciousKeywords: 15,
  encodedChars: 10,
  pathEntropy: 10,
  portAnomaly: 10,
}

const BRANDS = ['google', 'facebook', 'amazon', 'apple', 'microsoft', 'paypal', 'netflix', 'instagram', 'twitter', 'linkedin']
const SUSPICIOUS_TLDS = new Set(['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'loan', 'work', 'party', 'review', 'accountant'])
const PHISHING_KEYWORDS = ['login', 'signin', 'verify', 'secure', 'account', 'update', 'banking', 'password', 'credential', 'suspend', 'confirm', 'wallet', 'crypto']
const COMMON_PORTS = new Set(['', '80', '443', '3000', '8000', '8080', '8443'])
/** Second-level labels that act as part of the suffix, as in google.co.in. */
const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'ac', 'gov', 'edu'])

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/
const PRIVATE_IP = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/

function shannonEntropy(text: string): number {
  const counts = new Map<string, number>()
  for (const c of text) counts.set(c, (counts.get(c) ?? 0) + 1)
  let bits = 0
  for (const n of counts.values()) bits -= (n / text.length) * Math.log2(n / text.length)
  return bits
}

/** Edit distance where swapping two neighbouring letters counts as one edit. */
export function editDistance(a: string, b: string): number {
  const d = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  )
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1)
    }
  }
  return d[a.length][b.length]
}

/** Undo common look-alike swaps. "1" can stand for "l" or "i", so both are tried. */
function unmask(word: string): string[] {
  const base = word
    .replace(/0/g, 'o').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's')
    .replace(/rn/g, 'm').replace(/vv/g, 'w')
  return [base.replace(/1/g, 'l'), base.replace(/1/g, 'i')]
}

function imitates(word: string, brand: string): boolean {
  if (word === brand) return false
  if (unmask(word).includes(brand)) return true
  // Short brands sit one letter away from ordinary words (apple / apply), so skip them here.
  const allowed = brand.length >= 8 ? 2 : brand.length >= 6 ? 1 : 0
  return allowed > 0 && editDistance(word, brand) <= allowed
}

/** "mail.google.co.in" -> { name: "google", tld: "in", subdomain: "mail" } */
function splitHost(hostname: string) {
  const labels = hostname.toLowerCase().split('.')
  const tld = labels.at(-1) ?? ''
  const suffix = labels.length > 2 && tld.length === 2 && SECOND_LEVEL.has(labels.at(-2)!) ? 2 : 1
  return { name: labels.at(-1 - suffix) ?? '', tld, subdomain: labels.slice(0, -1 - suffix).join('.') }
}

function imitatesBrand(hostname: string): boolean {
  const { name, tld, subdomain } = splitHost(hostname)
  return BRANDS.some((brand) => {
    if (name === brand) return SUSPICIOUS_TLDS.has(tld) // paypal.tk
    if (imitates(name, brand)) return true // gooogle.com
    if (name.split('-').some((part, _, parts) => parts.length > 1 && (part === brand || imitates(part, brand)))) return true // paypa1-login.com
    return new RegExp(`(^|\\.)${brand}\\.(com|net|org)(\\.|$)`).test(subdomain) // paypal.com.evil.net
  })
}

export const riskLevelOf = (score: number): RiskLevel =>
  score >= 80 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 30 ? 'MEDIUM' : 'LOW'

export interface ScoreResult {
  score: number
  signals: SignalMap
  riskLevel: RiskLevel
}

export function scoreUrl(rawUrl: string): ScoreResult {
  const signals: SignalMap = {
    typosquatScore: 0, suspiciousTLD: 0, ipAsHostname: 0, longSubdomains: 0,
    suspiciousKeywords: 0, encodedChars: 0, pathEntropy: 0, portAnomaly: 0,
  }
  let u: URL
  try {
    u = new URL(rawUrl)
  } catch {
    return { score: 0, signals, riskLevel: 'LOW' }
  }

  const isIp = IPV4.test(u.hostname)
  const isLocal = u.hostname === 'localhost' || (isIp && PRIVATE_IP.test(u.hostname))
  if (isIp) {
    if (!isLocal) signals.ipAsHostname = WEIGHTS.ipAsHostname
  } else {
    if (imitatesBrand(u.hostname)) signals.typosquatScore = WEIGHTS.typosquatScore
    if (SUSPICIOUS_TLDS.has(splitHost(u.hostname).tld)) signals.suspiciousTLD = WEIGHTS.suspiciousTLD
    if (u.hostname.split('.').length > 4) signals.longSubdomains = WEIGHTS.longSubdomains
  }

  const address = (u.hostname + u.pathname).toLowerCase()
  const keywords = PHISHING_KEYWORDS.filter((k) => address.includes(k)).length
  signals.suspiciousKeywords = Math.min(WEIGHTS.suspiciousKeywords, keywords * 5)
  if ((u.hostname + u.pathname).split(/%[0-9a-f]{2}/i).length > 4) signals.encodedChars = WEIGHTS.encodedChars
  if (shannonEntropy(u.pathname) > 4.5) signals.pathEntropy = WEIGHTS.pathEntropy
  if (!isLocal && !COMMON_PORTS.has(u.port)) signals.portAnomaly = WEIGHTS.portAnomaly

  const score = Math.min(100, Object.values(signals).reduce((a, b) => a + b, 0))
  return { score, signals, riskLevel: riskLevelOf(score) }
}
