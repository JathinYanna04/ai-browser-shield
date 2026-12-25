# AI Browser Shield

A Chrome extension that warns you about phishing pages, risky downloads, suspicious redirects and popup abuse while you browse.

**2nd runner-up, Cybersecurity, Design-A-thon '26** at VNR VJIET. Built by a team of three.

## How it works

1. The extension scores each URL locally. It looks for lookalike domains, suspicious endings, raw IP addresses, unusual ports and phishing keywords.
2. The backend sends risky URLs and files to Gemini, which returns a risk level and a plain explanation. URL results are cached in Redis for an hour.
3. The extension shows a warning banner, a download warning or a full block screen, depending on the risk.
4. Users can report threats, and recent reports appear in a community feed.

## Built with

| Part | Tools |
|:--|:--|
| Extension | TypeScript, React, Vite, Chrome Manifest V3 |
| Backend | Node.js, Express, Prisma, Zod |
| Data | PostgreSQL, Redis |
| AI | Google Gemini |

## Repository

| Folder | Contents |
|:--|:--|
| [`extension`](ai-browser-shield/extension) | Background worker, content scripts, detection rules, popup |
| [`backend`](ai-browser-shield/backend) | API routes, services, Gemini client, database schema |

## Set up

You need Node.js 20+, Docker, Chrome and a Gemini API key. The full steps are in the [setup guide](ai-browser-shield/README.md).

## API

| Method | Path | Purpose |
|:--|:--|:--|
| POST | `/api/v1/scan/url` | Analyze a URL |
| POST | `/api/v1/scan/file` | Analyze a download |
| POST | `/api/v1/reports` | Submit a threat report |
| GET | `/api/v1/reports/recent` | List recent community reports |
| GET | `/api/v1/health` | Check the service |
