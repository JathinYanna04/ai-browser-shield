import type { ToBackground } from '../types'
import { showBanner } from './overlay'
import { GUARD_MESSAGE, MAX_POPUPS } from './popupProtocol'

export function initPopupMonitor(send: (message: ToBackground) => void): void {
  let reported = false
  window.addEventListener('message', (event) => {
    if (event.source !== window || event.data?.type !== GUARD_MESSAGE) return
    const count = Number(event.data.count)
    if (!Number.isInteger(count) || count <= MAX_POPUPS) return

    const blocked = count - MAX_POPUPS
    showBanner(`${blocked} popup${blocked === 1 ? '' : 's'} blocked`, 'This page keeps trying to open new windows.')
    if (!reported) send({ type: 'POPUP_ABUSE', count })
    reported = true
  })
}
