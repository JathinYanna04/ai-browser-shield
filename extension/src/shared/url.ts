export function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname || 'unknown'
  } catch {
    return 'unknown'
  }
}

export const isWebUrl = (url: string | undefined): url is string => !!url && /^https?:\/\//i.test(url)
