// Runs in the page's own JavaScript world, because an extension's isolated world
// has a separate window.open and never sees the page calling it.
import { GUARD_MESSAGE, MAX_POPUPS, POPUP_WINDOW_MS } from './popupProtocol'

const originalOpen = window.open
let attempts: number[] = []

window.open = function (this: unknown, ...args: Parameters<typeof window.open>) {
  const now = Date.now()
  attempts = [...attempts.filter((t) => now - t < POPUP_WINDOW_MS), now]
  if (attempts.length <= MAX_POPUPS) return originalOpen.apply(window, args)
  window.postMessage({ type: GUARD_MESSAGE, count: attempts.length }, '*')
  return null
}
