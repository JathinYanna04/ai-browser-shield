import type { ThreatCategory } from '@prisma/client'
import { prisma } from './client'

const DOMAINS = [
  { domain: 'evil-phish-login.tk', riskScore: 92, reportCount: 14, categories: ['phishing'] },
  { domain: 'free-crypto-wallet.xyz', riskScore: 88, reportCount: 9, categories: ['scam'] },
  { domain: 'amazon-secure-verify.com', riskScore: 85, reportCount: 7, categories: ['phishing'] },
  { domain: 'paypal-update-now.ml', riskScore: 91, reportCount: 11, categories: ['phishing'] },
  { domain: 'download-free-vpn.top', riskScore: 74, reportCount: 5, categories: ['malware'] },
]

// Fixed ids so that seeding twice does not duplicate the feed.
const REPORTS: { id: string; url: string; domain: string; category: ThreatCategory; description: string }[] = [
  { id: 'seed-1', url: 'https://evil-phish-login.tk/signin', domain: 'evil-phish-login.tk', category: 'phishing', description: 'Fake Google login page' },
  { id: 'seed-2', url: 'https://free-crypto-wallet.xyz/', domain: 'free-crypto-wallet.xyz', category: 'scam', description: 'Asks for a wallet seed phrase' },
  { id: 'seed-3', url: 'https://amazon-secure-verify.com/account', domain: 'amazon-secure-verify.com', category: 'phishing', description: 'Fake Amazon account verification' },
]

async function main() {
  for (const d of DOMAINS) {
    await prisma.domainScore.upsert({ where: { domain: d.domain }, update: d, create: d })
  }
  for (const r of REPORTS) {
    const data = { ...r, ipHash: 'seed', createdAt: new Date() }
    await prisma.threatReport.upsert({ where: { id: r.id }, update: data, create: data })
  }
  console.log(`Seeded ${DOMAINS.length} domains and ${REPORTS.length} reports`)
}

main()
  .catch((err) => {
    console.error(err)
    process.exitCode = 1
  })
  .finally(() => prisma.$disconnect())
