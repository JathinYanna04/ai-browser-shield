import type { ThreatEvent } from '../types'

const HISTORY_KEY = 'threatHistory'
const MAX_HISTORY = 100

export async function getHistory(): Promise<ThreatEvent[]> {
  return (await chrome.storage.local.get(HISTORY_KEY))[HISTORY_KEY] ?? []
}

// Saving is read-then-write, so saves run one at a time or they overwrite each other.
let queue: Promise<unknown> = Promise.resolve()

/** Adds an event, or replaces the one with the same id. */
export function saveEvent(event: ThreatEvent): Promise<void> {
  const save = queue.then(async () => {
    const history = await getHistory()
    const existing = history.findIndex((e) => e.id === event.id)
    if (existing >= 0) history[existing] = event
    else history.unshift(event)
    await chrome.storage.local.set({ [HISTORY_KEY]: history.slice(0, MAX_HISTORY) })
  })
  queue = save.catch((err) => console.error('Could not save history', err))
  return save
}

export const clearHistory = () => chrome.storage.local.remove(HISTORY_KEY)
