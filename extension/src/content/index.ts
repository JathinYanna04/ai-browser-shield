import type { PageVerdict, ToBackground, ToContent } from '../types'
import { initHoverPreview } from './hoverPreview'
import { goBack, hide, isOpen, showBanner, showDownloadWarning, showPageWarning } from './overlay'
import { initPopupMonitor } from './popupMonitor'

const send = <T = unknown>(message: ToBackground): Promise<T | null> => chrome.runtime.sendMessage(message).catch(() => null)

async function checkPage(): Promise<void> {
  const reply = await send<{ verdict: PageVerdict | null; redirects: number | null }>({ type: 'PAGE_READY' })
  if (reply?.redirects) {
    showBanner('Redirect chain detected', `This link bounced through ${reply.redirects} websites before landing here.`, {
      label: 'Go back',
      run: goBack,
    })
  }
  if (!reply?.verdict) return

  const show = (verdict: PageVerdict) =>
    showPageWarning(verdict, {
      report: () => void send({ type: 'OPEN_REPORT_FORM', url: verdict.url }),
      proceed: () => {
        hide('dialog')
        void send({ type: 'TRUST_SITE' })
      },
    })

  // Warn at once with the local rules, then refine the text when Gemini answers.
  show(reply.verdict)
  const ai = await send<PageVerdict>({ type: 'GET_AI_VERDICT' })
  if (!ai || !isOpen('dialog')) return
  if (ai.recommendedAction === 'allow') hide('dialog')
  else show(ai)
}

chrome.runtime.onMessage.addListener((message: ToContent, _sender, sendResponse) => {
  if (message.type !== 'DOWNLOAD_WARNING') return
  const { warning } = message
  showDownloadWarning(warning, (keep) => void send({ type: 'RESOLVE_DOWNLOAD', downloadId: warning.downloadId, keep }))
  sendResponse(true)
})

initPopupMonitor(send)
initHoverPreview()
void checkPage()
