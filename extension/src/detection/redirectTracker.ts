/** More site changes than this in one chain is treated as suspicious. */
export const REDIRECT_THRESHOLD = 3
/** A script redirect this long after the page loaded is the user moving on, not a chain. */
const CHAIN_WINDOW_MS = 10_000

interface Chain {
  hosts: string[]
  pending: string[]
  committedAt: number
}

const chains = new Map<number, Chain>()
const hostOf = (url: string) => new URL(url).hostname.replace(/^www\./, '')

function chainFor(tabId: number): Chain {
  let chain = chains.get(tabId)
  if (!chain) chains.set(tabId, (chain = { hosts: [], pending: [], committedAt: 0 }))
  return chain
}

/** The server answered a page request with a 3xx. */
export function addServerRedirect(tabId: number, fromUrl: string): void {
  chainFor(tabId).pending.push(hostOf(fromUrl))
}

/**
 * The tab landed on a page. Returns how many times the chain that led here moved
 * to a different site. Hops within one site (http to https, sign-in paths) don't count.
 */
export function commitNavigation(tabId: number, url: string, isClientRedirect: boolean, now = Date.now()): number {
  const chain = chainFor(tabId)
  const continues = isClientRedirect && now - chain.committedAt < CHAIN_WINDOW_MS
  chain.hosts = [...(continues ? chain.hosts : []), ...chain.pending, hostOf(url)].filter((h, i, all) => h !== all[i - 1])
  chain.pending = []
  chain.committedAt = now
  return chain.hosts.length - 1
}

export function forgetTab(tabId: number): void {
  chains.delete(tabId)
}

export function abandonNavigation(tabId: number): void {
  chainFor(tabId).pending = []
}
