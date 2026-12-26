import { hostnameOf, isWebUrl } from '../shared/url'
import type { ToBackground } from '../types'
import { resolveDownload, watchDownloads } from './downloads'
import { aiVerdict, newEvent, pageReady, trustSite, watchPages } from './pages'
import { saveEvent } from './storage'

watchPages()
watchDownloads()

async function handle(message: ToBackground, tabId: number, url: string): Promise<unknown> {
  switch (message.type) {
    case 'PAGE_READY':
      return pageReady(tabId, url)
    case 'GET_AI_VERDICT':
      return aiVerdict(url)
    case 'TRUST_SITE':
      return trustSite(url)
    case 'POPUP_ABUSE':
      return saveEvent(
        newEvent({
          eventType: 'popup_abuse',
          url,
          riskScore: 55,
          riskLevel: 'MEDIUM',
          aiExplanation: `${hostnameOf(url)} tried to open ${message.count} popups in a few seconds. Scam sites often do this.`,
        }),
      )
    case 'OPEN_REPORT_FORM': {
      const query = new URLSearchParams({ tab: 'report', url: message.url })
      return void (await chrome.tabs.create({ url: chrome.runtime.getURL(`popup/index.html?${query}`) }))
    }
    case 'RESOLVE_DOWNLOAD':
      return resolveDownload(message.downloadId, message.keep)
  }
}

chrome.runtime.onMessage.addListener((message: ToBackground, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !sender.tab?.id || !isWebUrl(sender.url)) return
  handle(message, sender.tab.id, sender.url).then(
    (reply) => sendResponse(reply ?? null),
    (err) => {
      console.error(`${message.type} failed`, err)
      sendResponse(null)
    },
  )
  return true // the reply is asynchronous
})
