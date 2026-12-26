// Builds dist/, ready for "Load unpacked". The popup is a normal Vite page. The
// background and content scripts are single files, as Chrome requires.
import { cp, rm } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import * as esbuild from 'esbuild'
import { build as viteBuild, loadEnv } from 'vite'

const root = fileURLToPath(new URL('..', import.meta.url))
const dist = `${root}dist`
const watch = process.argv.includes('--watch')
const env = loadEnv('production', root, 'VITE_')

await rm(dist, { recursive: true, force: true })

await viteBuild({
  root: `${root}src`,
  envDir: root,
  configFile: false,
  base: './',
  logLevel: 'warn',
  plugins: [react()],
  build: {
    outDir: dist,
    emptyOutDir: false,
    rollupOptions: { input: { popup: `${root}src/popup/index.html` } },
    watch: watch ? {} : null,
  },
})

const scripts = await esbuild.context({
  entryPoints: {
    background: `${root}src/background/index.ts`,
    content: `${root}src/content/index.ts`,
    'popup-guard': `${root}src/content/popupGuard.ts`,
  },
  outdir: dist,
  bundle: true,
  format: 'iife',
  target: 'chrome116',
  charset: 'utf8',
  define: { 'import.meta.env.VITE_API_BASE_URL': JSON.stringify(env.VITE_API_BASE_URL ?? '') },
})

for (const [from, to] of [['manifest.json', 'manifest.json'], ['public', ''], ['rules', 'rules']]) {
  await cp(root + from, `${dist}/${to}`, { recursive: true })
}

if (watch) {
  await scripts.watch()
  console.log('Watching. Reload the extension in Chrome after each change.')
} else {
  await scripts.rebuild()
  await scripts.dispose()
  console.log('Built extension/dist')
}
