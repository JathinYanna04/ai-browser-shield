// Loads dist/ into Chrome and checks each protection against local fake sites.
// Needs port 3001 free (it stands in for the backend). CHROME_PATH picks a Chrome
// for Testing or Chromium build; branded Chrome no longer accepts --load-extension.
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const EXTENSION = fileURLToPath(new URL('../dist', import.meta.url))
const XSS = '<img src=x onerror="document.title=`pwned`">'
let ai = null
const reports = []

const listen = (handler, port) => new Promise((resolve) => {
  const server = http.createServer(handler).listen(port, '127.0.0.1', () => resolve(server))
})

const api = await listen((req, res) => {
  let body = ''
  req.on('data', (c) => (body += c)).on('end', () => {
    const headers = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'content-type': 'application/json' }
    if (req.method === 'OPTIONS') return res.writeHead(204, headers).end()
    if (req.url.endsWith('/scan/url')) return ai ? res.writeHead(200, headers).end(JSON.stringify(ai)) : res.writeHead(500, headers).end()
    if (req.url.endsWith('/reports')) return reports.push(JSON.parse(body)), res.writeHead(201, headers).end('{"status":"accepted"}')
    if (req.url.endsWith('/recent')) return res.writeHead(200, headers).end('[]')
    res.writeHead(404, headers).end('{}')
  })
}, 3001)

const sites = await listen((req, res) => {
  const host = req.headers.host.split(':')[0]
  const hop = /^hop(\d)\.test$/.exec(host)
  if (hop && req.url === '/chain') {
    const next = Number(hop[1]) + 1
    return res.writeHead(302, { location: next > 5 ? `http://landing.test:${port}/` : `http://hop${next}.test:${port}/chain` }).end()
  }
  if (req.url === '/setup.exe' || req.url === '/photos.zip') {
    return res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="${req.url.slice(1)}"` }).end('x'.repeat(5000))
  }
  res.writeHead(200, { 'content-type': 'text/html', 'content-security-policy': "script-src 'unsafe-inline'" })
  res.end(`<title>ok</title><h1>${host}</h1><a id="bad" href="http://paypa1-login.tk/x">link</a>
    <a id="exe" href="/setup.exe">exe</a><a id="zip" href="/photos.zip">zip</a>
    <button id="spam" onclick="window.results=[1,2,3,4,5,6].map(()=>window.open('about:blank'))">spam</button>`)
}, 0)
const { port } = sites.address()

const profile = await mkdtemp(join(tmpdir(), 'abs-'))
const context = await chromium.launchPersistentContext(profile, {
  executablePath: process.env.CHROME_PATH,
  headless: true,
  channel: process.env.CHROME_PATH ? undefined : 'chromium',
  args: [
    `--disable-extensions-except=${EXTENSION}`, `--load-extension=${EXTENSION}`, '--no-sandbox', '--no-proxy-server', '--disable-popup-blocking',
    '--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable', `--host-resolver-rules=MAP *.test 127.0.0.1, MAP *.tk 127.0.0.1`,
  ],
})
// Playwright takes over downloads, which hides them from extensions. Hand them back to Chrome.
const cdp = await context.browser()?.newBrowserCDPSession() ?? (await context.newCDPSession(context.pages()[0]))
await cdp.send('Browser.setDownloadBehavior', { behavior: 'default' })
const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'))
const id = worker.url().split('/')[2]
const history = () => worker.evaluate(async () => (await chrome.storage.local.get('threatHistory')).threatHistory ?? [])
const downloads = () => worker.evaluate(() => chrome.downloads.search({}))
const site = (host, path = '/') => `http://${host}:${port}${path}`
const until = async (check, what) => {
  for (let i = 0; i < 60; i++) {
    if (await check()) return
    await new Promise((r) => setTimeout(r, 100))
  }
  assert.fail(`Timed out: ${what}`)
}

let failed = 0
async function test(name, run) {
  const page = await context.newPage()
  try {
    await run(page)
    console.log(`ok    ${name}`)
  } catch (err) {
    failed++
    console.log(`FAIL  ${name}\n      ${err.message.split('\n').slice(0, 4).join('\n      ')}`)
    if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, `${name.replace(/\W+/g, '-')}.png`) }).catch(() => {})
  }
  for (const p of context.pages().slice(1)) await p.close()
}
const dialog = (page) => page.locator('ai-browser-shield[data-kind=dialog]')

await test('ordinary page is left alone', async (page) => {
  await page.goto(site('hello.test'))
  await page.waitForTimeout(500)
  assert.equal(await page.locator('ai-browser-shield').count(), 0)
})

await test('phishing page is covered even when the backend is down', async (page) => {
  ai = null
  await page.goto(site('paypa1-login.tk'))
  await dialog(page).getByText('This website looks suspicious').waitFor()
  await until(async () => (await history()).some((e) => e.domain === 'paypa1-login.tk'), 'history entry')
  if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, 'warning.png') })
})

await test('AI text is shown as text, never as HTML', async (page) => {
  ai = { explanation: `Fake PayPal ${XSS}`, riskLevel: 'CRITICAL', recommendedAction: 'block', confidence: 0.9 }
  await page.goto(site('paypa1-login.tk', `/?q=${XSS}`))
  await dialog(page).getByText('Fake PayPal').waitFor()
  assert.equal(await dialog(page).getByText('Proceed anyway').count(), 0)
  assert.equal(await page.title(), 'ok')
  assert.equal(await dialog(page).locator('img').count(), 0)
})

await test('"Report site" opens a form for that site and sends it', async (page) => {
  await page.goto(site('paypa1-login.tk'))
  const [form] = await Promise.all([context.waitForEvent('page'), dialog(page).getByText('Report site').click()])
  await form.getByText('paypa1-login.tk').waitFor()
  await form.getByText('Phishing', { exact: true }).click()
  await form.getByText('Submit Report').click()
  await form.getByText('Report Submitted!').waitFor()
  assert.equal(new URL(reports.at(-1).url).hostname, 'paypa1-login.tk')
})

await test('"Proceed anyway" is remembered for that site', async (page) => {
  ai = null
  await page.goto(site('paypa1-login.tk'))
  await dialog(page).getByText('Proceed anyway').click()
  await until(() => worker.evaluate(async () => !!(await chrome.storage.session.get('trustedSites')).trustedSites), 'trusted site saved')
  await page.reload()
  await page.waitForTimeout(500)
  assert.equal(await dialog(page).count(), 0)
  await worker.evaluate(() => chrome.storage.session.clear())
})

await test('risky links get a tooltip on hover', async (page) => {
  await page.goto(site('hello.test'))
  await page.hover('#bad')
  await page.locator('ai-browser-shield[data-kind=tooltip]').getByText('HIGH RISK').waitFor()
})

await test('popup storm is cut off after three', async (page) => {
  await page.goto(site('hello.test'))
  await page.click('#spam')
  await page.locator('ai-browser-shield[data-kind=banner]').getByText('popups blocked').waitFor()
  assert.equal(await page.evaluate(() => window.results.filter(Boolean).length), 3)
  await until(async () => (await history()).some((e) => e.eventType === 'popup_abuse'), 'history entry')
})

await test('redirect chain across sites is reported', async (page) => {
  await page.goto(site('hop1.test', '/chain'))
  await page.locator('ai-browser-shield[data-kind=banner]').getByText('bounced through 5 websites').waitFor()
})

await test('program download is cancelled', async (page) => {
  await page.goto(site('hello.test'))
  await page.click('#exe')
  await dialog(page).getByText('Download blocked').waitFor()
  await until(async () => (await downloads()).some((d) => d.url.endsWith('/setup.exe') && d.state === 'interrupted'), 'cancelled download')
})

await test('archive download waits for an answer, and Cancel removes it', async (page) => {
  await page.goto(site('hello.test'))
  await page.click('#zip')
  await dialog(page).getByText('Cancel download').click()
  await until(async () => (await downloads()).some((d) => d.url.endsWith('/photos.zip') && (d.state === 'interrupted' || !d.exists)), 'removed download')
})

await test('popup renders every tab', async (page) => {
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  await page.goto(`chrome-extension://${id}/popup/index.html?url=${encodeURIComponent(site('paypa1-login.tk'))}`)
  await page.getByText('HIGH RISK').waitFor()
  if (process.env.SHOTS) await page.setViewportSize({ width: 400, height: 600 }), await page.waitForTimeout(1000), await page.screenshot({ path: join(process.env.SHOTS, 'popup.png') })
  for (const tab of ['History', 'Feed', 'Report', 'Shield']) await page.getByRole('button', { name: tab }).first().click()
  assert.deepEqual(errors, [])
})

await context.close()
api.close()
sites.close()
await rm(profile, { recursive: true, force: true })
console.log(failed ? `${failed} failed` : 'All end-to-end checks passed')
process.exit(failed ? 1 : 0)
