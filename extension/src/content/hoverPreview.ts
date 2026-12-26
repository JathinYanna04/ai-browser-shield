import { scoreUrl } from '../detection/urlScorer'
import { isWebUrl } from '../shared/url'
import { hide, showTooltip } from './overlay'

const HOVER_DELAY_MS = 300
const MIN_SCORE = 30

/** Shows a risk tooltip before the user clicks a suspicious link to another site. */
export function initHoverPreview(): void {
  let timer: ReturnType<typeof setTimeout> | undefined
  const cancel = () => {
    clearTimeout(timer)
    hide('tooltip')
  }

  document.addEventListener('mouseover', (event) => {
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>('a[href]') : null
    if (!link || !isWebUrl(link.href) || new URL(link.href).origin === location.origin) return
    clearTimeout(timer)
    timer = setTimeout(() => {
      const { score, riskLevel } = scoreUrl(link.href)
      if (score < MIN_SCORE) return
      const shown = link.href.length > 80 ? `${link.href.slice(0, 80)}…` : link.href
      showTooltip(event.clientX, event.clientY, `${riskLevel} RISK: ${score}/100`, shown)
    }, HOVER_DELAY_MS)
  })
  document.addEventListener('mouseout', cancel)
  document.addEventListener('click', cancel)
  document.addEventListener('scroll', cancel, { passive: true })
}
