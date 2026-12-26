import { beforeEach, describe, expect, it } from 'vitest'
import { checkDownload } from '../src/detection/downloadChecker'
import { addServerRedirect, commitNavigation, forgetTab, REDIRECT_THRESHOLD } from '../src/detection/redirectTracker'
import { editDistance, scoreUrl, WEIGHTS } from '../src/detection/urlScorer'

describe('scoreUrl', () => {
  it.each([
    'http://paypa1-login.tk',
    'https://paypal-update-now.ml/login',
    'https://amazon-secure-verify.com/account',
    'https://gooogle.tk/signin',
    'https://paypal.com.account-check.xyz/verify',
  ])('warns about %s', (url) => expect(scoreUrl(url).score).toBeGreaterThanOrEqual(60))

  it.each([
    'https://accounts.google.com/signin/v2/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F&service=mail',
    'https://www.google.co.in/',
    'https://www.paypal.com/signin',
    'https://www.amazon.in/gp/css/account',
    'https://apply.com/',
    'https://maple.com/',
    'https://google.github.io/styleguide/',
    'https://apple.stackexchange.com/questions/1',
    'http://localhost:5173/login',
    'http://192.168.1.1/login',
    'https://vnrvjiet.ac.in/',
  ])('leaves %s alone', (url) => expect(scoreUrl(url).riskLevel).toBe('LOW'))

  it('flags public IP addresses but not private ones', () => {
    expect(scoreUrl('http://45.12.3.4/').signals.ipAsHostname).toBe(WEIGHTS.ipAsHostname)
    expect(scoreUrl('http://10.0.0.4/').signals.ipAsHostname).toBe(0)
  })
  it('spots look-alike characters', () => {
    for (const host of ['paypa1.com', 'l1nkedin.com', 'g00gle.com', 'arnazon.com', 'rnicrosoft.com', 'netfilx.com'])
      expect(scoreUrl(`https://${host}/`).signals.typosquatScore, host).toBe(WEIGHTS.typosquatScore)
  })
  it('never exceeds a signal weight, and handles bad input', () => {
    const { signals } = scoreUrl('http://login.verify.secure.account.paypa1-wallet.tk:4444/confirm%20%20%20%20%20/password')
    for (const [k, v] of Object.entries(signals)) expect(v).toBeLessThanOrEqual(WEIGHTS[k as keyof typeof WEIGHTS])
    expect(scoreUrl('not a url').score).toBe(0)
  })
  it('counts a swap as one edit', () => expect(editDistance('googel', 'google')).toBe(1))
})

describe('checkDownload', () => {
  it.each([
    ['setup.exe', 'application/octet-stream', 'high'],
    ['invoice.pdf.exe', 'application/pdf', 'high'],
    ['report.pdf', 'application/x-msdownload', 'high'],
    ['photos.zip', 'application/x-zip-compressed', 'medium'],
    ['lecture.pdf', 'application/octet-stream', 'safe'],
    ['data.gz', 'application/x-gzip', 'safe'],
    ['README', 'application/octet-stream', 'safe'],
  ])('%s (%s) is %s', (name, mime, level) => expect(checkDownload(name, mime, 'https://a.test/x').level).toBe(level))

  it('explains disguised programs', () => expect(checkDownload('cv.pdf.exe', '', 'https://a.test').reason).toContain('look like a document'))
  it('is careful with bare IP addresses', () => expect(checkDownload('a.pdf', 'application/pdf', 'http://45.1.2.3/a.pdf').level).toBe('medium'))
})

describe('redirect tracking', () => {
  beforeEach(() => forgetTab(1))

  it('counts server redirects across sites', () => {
    for (const h of ['a', 'b', 'c', 'd']) addServerRedirect(1, `https://${h}.test/`)
    expect(commitNavigation(1, 'https://e.test/', false, 0)).toBe(4)
    expect(4).toBeGreaterThan(REDIRECT_THRESHOLD)
  })
  it('ignores hops within one site', () => {
    addServerRedirect(1, 'http://a.test/')
    addServerRedirect(1, 'https://a.test/')
    expect(commitNavigation(1, 'https://www.a.test/home', false, 0)).toBe(0)
  })
  it('follows script redirects, but not ones long after the page loaded', () => {
    commitNavigation(1, 'https://a.test/', false, 0)
    expect(commitNavigation(1, 'https://b.test/', true, 1000)).toBe(1)
    expect(commitNavigation(1, 'https://c.test/', true, 2000)).toBe(2)
    expect(commitNavigation(1, 'https://d.test/', true, 60_000)).toBe(0)
  })
  it('starts again when the user clicks a link', () => {
    commitNavigation(1, 'https://a.test/', false, 0)
    expect(commitNavigation(1, 'https://b.test/', false, 100)).toBe(0)
  })
})
