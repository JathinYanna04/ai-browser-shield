import { scanFile } from '../api/client'
import { checkDownload, extensionOf } from '../detection/downloadChecker'
import type { ToContent } from '../types'
import { newEvent } from './pages'
import { saveEvent } from './storage'

const basename = (path: string) => path.split(/[\\/]/).pop() || path

async function warnInActiveTab(message: ToContent): Promise<boolean> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true })
  if (!tab?.id) return false
  return chrome.tabs.sendMessage(tab.id, message).then((shown) => shown === true, () => false)
}

function notify(title: string, message: string): void {
  chrome.notifications.create({ type: 'basic', iconUrl: chrome.runtime.getURL('icon128.png'), title, message: message.slice(0, 200) })
}

async function handleRiskyDownload(item: chrome.downloads.DownloadItem, blocked: boolean, reason: string): Promise<void> {
  // High risk is cancelled. Medium risk is held until the user answers the overlay.
  await (blocked ? chrome.downloads.cancel(item.id) : chrome.downloads.pause(item.id)).catch(() => {})

  const filename = basename(item.filename)
  const shown = await warnInActiveTab({ type: 'DOWNLOAD_WARNING', warning: { downloadId: item.id, filename, reason, blocked } })
  if (!shown) {
    notify(blocked ? 'Download blocked' : 'Check this download', `${filename}: ${reason}`)
    // Nobody can answer the overlay, so don't leave the download paused forever.
    if (!blocked) await resolveDownload(item.id, true)
  }

  await saveEvent(
    newEvent({
      eventType: 'download_intercept',
      url: item.finalUrl || item.url,
      riskScore: blocked ? 85 : 50,
      riskLevel: blocked ? 'HIGH' : 'MEDIUM',
      aiExplanation: reason,
    }),
  )
}

export async function resolveDownload(downloadId: number, keep: boolean): Promise<void> {
  const [item] = await chrome.downloads.search({ id: downloadId })
  if (!item) return
  if (keep) {
    if (item.paused) await chrome.downloads.resume(downloadId)
    return
  }
  // A small file can finish before the user answers, and then cancel does nothing.
  if (item.state === 'complete') await chrome.downloads.removeFile(downloadId)
  else await chrome.downloads.cancel(downloadId)
}

async function scanFinishedDownload(downloadId: number): Promise<void> {
  const [item] = await chrome.downloads.search({ id: downloadId })
  if (!item?.filename || item.byExtensionId) return

  const result = await scanFile({
    filename: basename(item.filename).slice(0, 255),
    extension: `.${extensionOf(item.filename)}`,
    mimeType: item.mime || 'application/octet-stream',
    sizeBytes: Math.max(0, item.fileSize),
    sourceUrl: (item.finalUrl || item.url).slice(0, 2048),
  })
  if (!result || result.verdict === 'SAFE') return

  const malicious = result.verdict === 'MALICIOUS'
  await saveEvent(
    newEvent({
      eventType: 'file_scan',
      url: item.finalUrl || item.url,
      riskScore: malicious ? 95 : 60,
      riskLevel: malicious ? 'CRITICAL' : 'HIGH',
      aiExplanation: result.explanation,
    }),
  )
  notify(malicious ? 'Malicious file detected' : 'Suspicious download', result.explanation)
}

export function watchDownloads(): void {
  chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
    suggest()
    const risk = checkDownload(basename(item.filename), item.mime ?? '', item.finalUrl || item.url)
    if (risk.level !== 'safe') void handleRiskyDownload(item, risk.level === 'high', risk.reason)
  })
  chrome.downloads.onChanged.addListener(({ id, state }) => {
    if (state?.current === 'complete') void scanFinishedDownload(id)
  })
}
