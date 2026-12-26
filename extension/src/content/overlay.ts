import type { DownloadWarning, PageVerdict } from '../types'

// Everything is built with textContent inside a shadow root. URLs, filenames and AI
// text are attacker-controlled, so they must never be parsed as HTML.

const CSS = `
  :host { all: initial; }
  * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; margin: 0; }
  .backdrop { position: fixed; inset: 0; z-index: 2147483647; background: rgba(10,10,20,.94); display: flex; align-items: center; justify-content: center; padding: 16px; }
  .card { background: #0F172A; border: 2px solid var(--risk); border-radius: 16px; padding: 32px; max-width: 520px; width: 100%; max-height: 100%; overflow: auto; }
  .pill { display: inline-block; background: var(--risk); color: #fff; padding: 5px 14px; border-radius: 100px; font-size: 12px; font-weight: 700; margin-bottom: 14px; }
  h2 { color: #fff; font-size: 22px; line-height: 1.3; margin-bottom: 10px; }
  p { color: #CBD5E1; font-size: 14px; line-height: 1.6; margin-bottom: 20px; }
  .detail { background: #1E293B; color: #E2E8F0; border-radius: 10px; padding: 14px; font-size: 13px; word-break: break-all; margin-bottom: 20px; }
  .actions { display: flex; gap: 10px; flex-wrap: wrap; }
  button { flex: 1 0 auto; white-space: nowrap; border: 0; border-radius: 10px; padding: 12px 18px; font-size: 14px; font-weight: 600; color: #fff; background: #334155; cursor: pointer; }
  button.primary { background: #166534; }
  button.danger { background: #991B1B; }
  button:focus-visible { outline: 3px solid #60A5FA; outline-offset: 2px; }
  .banner { position: fixed; top: 16px; right: 16px; z-index: 2147483647; max-width: 380px; background: #7C2D12; color: #fff; border-radius: 12px; padding: 14px 16px; box-shadow: 0 4px 20px rgba(0,0,0,.5); display: flex; gap: 14px; align-items: center; }
  .banner b { display: block; font-size: 14px; margin-bottom: 2px; }
  .banner span { font-size: 13px; }
  .banner button { flex: none; min-width: 0; padding: 8px 12px; background: rgba(255,255,255,.2); }
  .tooltip { position: fixed; z-index: 2147483647; pointer-events: none; max-width: 300px; background: #1C1917; color: #FEF3C7; border: 1px solid #B45309; border-radius: 10px; padding: 8px 12px; font-size: 12px; word-break: break-all; }
  .tooltip b { display: block; margin-bottom: 3px; }
`
const COLORS: Record<string, string> = { CRITICAL: '#991B1B', HIGH: '#B91C1C', MEDIUM: '#B45309' }

type Kind = 'dialog' | 'banner' | 'tooltip'
const hosts: Partial<Record<Kind, HTMLElement>> = {}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className = '', ...children: (Node | string)[]) {
  const node = document.createElement(tag)
  node.className = className
  node.append(...children)
  return node
}

function button(label: string, className: string, onClick: () => void) {
  const node = el('button', className, label)
  node.addEventListener('click', onClick)
  return node
}

function mount(kind: Kind, content: HTMLElement): void {
  hide(kind)
  const host = document.createElement('ai-browser-shield')
  host.dataset.kind = kind
  host.attachShadow({ mode: 'open' }).append(el('style', '', CSS), content)
  document.documentElement.append(host)
  hosts[kind] = host
}

export function hide(kind: Kind): void {
  hosts[kind]?.remove()
  delete hosts[kind]
}

export const isOpen = (kind: Kind): boolean => !!hosts[kind]?.isConnected

function showDialog(color: string, parts: HTMLElement[], actions: HTMLButtonElement[]): void {
  const card = el('div', 'card', ...parts, el('div', 'actions', ...actions))
  card.setAttribute('role', 'alertdialog')
  card.setAttribute('aria-modal', 'true')
  const backdrop = el('div', 'backdrop', card)
  backdrop.style.setProperty('--risk', color)
  mount('dialog', backdrop)
  actions[0]?.focus()
}

export function goBack(): void {
  // A link opened in a new tab has nothing to go back to.
  if (history.length > 1) history.back()
  else location.replace('about:blank')
}

export function showPageWarning(verdict: PageVerdict, on: { report: () => void; proceed: () => void }): void {
  const blocked = verdict.recommendedAction === 'block'
  const actions = [button('Go back', 'primary', goBack), button('Report site', '', on.report)]
  if (!blocked) actions.push(button('Proceed anyway', '', on.proceed))
  showDialog(
    COLORS[verdict.riskLevel] ?? COLORS.MEDIUM,
    [
      el('div', 'pill', `${verdict.riskLevel} RISK: ${verdict.score}/100`),
      el('h2', '', blocked ? 'This page has been blocked' : 'This website looks suspicious'),
      el('p', '', verdict.explanation),
      el('div', 'detail', verdict.url),
    ],
    actions,
  )
}

export function showDownloadWarning(warning: DownloadWarning, resolve: (keep: boolean) => void): void {
  const answer = (keep: boolean) => () => {
    hide('dialog')
    resolve(keep)
  }
  showDialog(
    warning.blocked ? COLORS.CRITICAL : COLORS.MEDIUM,
    [
      el('h2', '', warning.blocked ? 'Download blocked' : 'Check this download'),
      el('p', '', warning.reason),
      el('div', 'detail', warning.filename),
    ],
    warning.blocked
      ? [button('OK', 'primary', () => hide('dialog'))]
      : [button('Cancel download', 'danger', answer(false)), button('Download anyway', '', answer(true))],
  )
}

export function showBanner(title: string, text: string, action?: { label: string; run: () => void }): void {
  const banner = el('div', 'banner', el('div', '', el('b', '', title), el('span', '', text)))
  banner.setAttribute('role', 'alert')
  if (action) banner.append(button(action.label, '', action.run))
  banner.append(button('Dismiss', '', () => hide('banner')))
  mount('banner', banner)
}

export function showTooltip(x: number, y: number, title: string, text: string): void {
  const tooltip = el('div', 'tooltip', el('b', '', title), text)
  tooltip.style.left = `${Math.max(8, Math.min(x + 12, innerWidth - 310))}px`
  tooltip.style.top = `${Math.max(8, y - 60)}px`
  mount('tooltip', tooltip)
}
