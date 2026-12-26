import { create } from 'zustand'
import { getCommunityScore, getRecentFeed, submitReport } from '../api/client'
import { clearHistory, getHistory } from '../background/storage'
import { scoreUrl } from '../detection/urlScorer'
import { hostnameOf, isWebUrl } from '../shared/url'
import type { CommunityReport, ThreatCategory, ThreatEvent } from '../types'

export type Tab = 'score' | 'history' | 'feed' | 'report'

interface StoreState {
  history: ThreatEvent[]
  feed: CommunityReport[]
  currentScore: number | null
  currentUrl: string
  currentDomain: string
  activeTab: Tab
  isLoading: boolean
  reportStatus: 'idle' | 'sending' | 'sent' | 'failed'
  loadAll: () => Promise<void>
  setTab: (tab: Tab) => void
  submitUserReport: (data: { category: ThreatCategory; description: string }) => Promise<void>
  clearAll: () => Promise<void>
}

/** The site being looked at. The overlay's report button passes it in, since this then opens as its own tab. */
async function targetUrl(): Promise<string> {
  const passed = new URLSearchParams(location.search).get('url')
  if (passed) return passed
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  return tab?.url ?? ''
}

export const useStore = create<StoreState>((set, get) => ({
  history: [],
  feed: [],
  currentScore: null,
  currentUrl: '',
  currentDomain: '',
  activeTab: new URLSearchParams(location.search).get('tab') === 'report' ? 'report' : 'score',
  isLoading: true,
  reportStatus: 'idle',

  loadAll: async () => {
    const [url, history] = await Promise.all([targetUrl(), getHistory()])
    if (!isWebUrl(url)) {
      set({ history, isLoading: false, feed: (await getRecentFeed()) ?? [] })
      return
    }
    // Show the local score straight away. The backend may be slow or offline.
    const local = scoreUrl(url).score
    set({ history, currentUrl: url, currentDomain: hostnameOf(url), currentScore: local, isLoading: false })
    const [community, feed] = await Promise.all([getCommunityScore(hostnameOf(url)), getRecentFeed()])
    set({ currentScore: Math.max(local, community ?? 0), feed: feed ?? [] })
  },

  setTab: (activeTab) => set({ activeTab, reportStatus: 'idle' }),

  submitUserReport: async ({ category, description }) => {
    set({ reportStatus: 'sending' })
    const accepted = await submitReport({ url: get().currentUrl, category, description: description || undefined })
    set({ reportStatus: accepted ? 'sent' : 'failed' })
  },

  clearAll: async () => {
    await clearHistory()
    set({ history: [] })
  },
}))
