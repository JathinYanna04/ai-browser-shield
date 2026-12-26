import { scanUrl } from '../api/client'
import { addServerRedirect, abandonNavigation, commitNavigation, forgetTab, REDIRECT_THRESHOLD } from '../detection/redirectTracker'
import { scoreUrl } from '../detection/urlScorer'
import { hostnameOf, isWebUrl } from '../shared/url'
import type { PageVerdict, RiskLevel, ThreatEvent } from '../types'
import { saveEvent } from './storage'

const LOG_SCORE = 30
export const WARN_SCORE = 60
const TRUSTED_KEY = 'trustedSites'
const BADGE_COLORS: Record<RiskLevel, string> = { LOW: '#166534', MEDIUM: '#B45309', HIGH: '#DC2626', CRITICAL: '#7F1D1D' }

const redirectNotices = new Map<number, number>()

export const newEvent = (event: Omit<ThreatEvent, 'id' | 'domain' | 'timestamp'>): ThreatEvent => ({
  ...event,
  id: crypto.randomUUID(),
  domain: hostnameOf(event.url),
  timestamp: Date.now(),
})

function localVerdict(url: string): PageVerdict {
  const { score, riskLevel } = scoreUrl(url)
  const explanation =
    score >= 80
      ? 'This website shows several high-risk signs. We strongly recommend leaving now.'
      : score >= WARN_SCORE
        ? 'This website has several suspicious characteristics. Be very careful with any personal information.'
        : 'This website has some unusual patterns. Check the address before you continue.'
  return { url, score, riskLevel, explanation, recommendedAction: score >= 80 ? 'block' : 'warn' }
}

async function trustedSites(): Promise<string[]> {
  return (await chrome.storage.session.get(TRUSTED_KEY))[TRUSTED_KEY] ?? []
}

/** "Proceed anyway" lasts until the browser closes. */
export async function trustSite(url: string): Promise<void> {
  await chrome.storage.session.set({ [TRUSTED_KEY]: [...new Set([...(await trustedSites()), hostnameOf(url)])] })
}

export async function pageReady(tabId: number, url: string) {
  const redirects = redirectNotices.get(tabId) ?? null
  redirectNotices.delete(tabId)
  const verdict = localVerdict(url)
  const warn = verdict.score >= WARN_SCORE && !(await trustedSites()).includes(hostnameOf(url))
  return { verdict: warn ? verdict : null, redirects }
}

/** Records the page, then asks Gemini for a second opinion and adds its explanation. */
export async function aiVerdict(url: string): Promise<PageVerdict | null> {
  const local = localVerdict(url)
  const event = newEvent({
    eventType: 'url_threat',
    url,
    riskScore: local.score,
    riskLevel: local.riskLevel,
    aiExplanation: local.explanation,
  })
  await saveEvent(event)

  const ai = await scanUrl(url, scoreUrl(url).signals)
  if (!ai) return null
  // The model reads attacker-written text, so it can't wave through a critical page.
  const recommendedAction = local.riskLevel === 'CRITICAL' && ai.recommendedAction === 'allow' ? 'warn' : ai.recommendedAction
  await saveEvent({ ...event, aiExplanation: ai.explanation })
  return { ...local, explanation: ai.explanation, recommendedAction }
}

export function watchPages(): void {
  const mainFrame = { urls: ['http://*/*', 'https://*/*'], types: ['main_frame' as const] }

  chrome.webRequest.onBeforeRedirect.addListener(({ tabId, url }) => {
    if (tabId >= 0) addServerRedirect(tabId, url)
  }, mainFrame)
  chrome.webRequest.onErrorOccurred.addListener(({ tabId }) => {
    if (tabId >= 0) abandonNavigation(tabId)
  }, mainFrame)

  chrome.webNavigation.onCommitted.addListener(({ tabId, url, frameId, transitionQualifiers }) => {
    if (frameId !== 0 || !isWebUrl(url)) return

    const verdict = localVerdict(url)
    void chrome.action.setBadgeBackgroundColor({ color: BADGE_COLORS[verdict.riskLevel], tabId }).catch(() => {})
    void chrome.action.setBadgeText({ text: verdict.score >= LOG_SCORE ? String(verdict.score) : '', tabId }).catch(() => {})
    // Pages at or above WARN_SCORE are recorded by aiVerdict when their warning opens.
    if (verdict.score >= LOG_SCORE && verdict.score < WARN_SCORE) {
      void saveEvent(newEvent({ eventType: 'url_threat', url, riskScore: verdict.score, riskLevel: verdict.riskLevel, aiExplanation: verdict.explanation }))
    }

    const siteChanges = commitNavigation(tabId, url, transitionQualifiers.includes('client_redirect'))
    if (siteChanges > REDIRECT_THRESHOLD) {
      redirectNotices.set(tabId, siteChanges)
      void saveEvent(
        newEvent({
          eventType: 'redirect_chain',
          url,
          riskScore: 70,
          riskLevel: 'HIGH',
          aiExplanation: `This link bounced through ${siteChanges} websites. Attackers use redirect chains to hide where a link really goes.`,
        }),
      )
    }
  })

  chrome.tabs.onRemoved.addListener((tabId) => {
    forgetTab(tabId)
    redirectNotices.delete(tabId)
  })
}
