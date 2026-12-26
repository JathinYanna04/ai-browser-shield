# AI Browser Shield

A Chrome extension that warns you about phishing pages, risky downloads, suspicious redirects and popup abuse while you browse.

**2nd runner-up, Cybersecurity, Design-A-thon '26** at VNR VJIET. Built by a team of three.

## How it works

1. The extension scores each address locally. It looks for lookalike brand names (`paypa1-login.tk`), often-abused domain endings, public IP addresses, unusual ports and phishing keywords.
2. A page scoring 60 or more is covered with a warning immediately. The backend then asks Gemini for a second opinion, and its explanation replaces the first one.
3. Program downloads are cancelled. Archives are paused until you choose. Finished files get a metadata check by Gemini.
4. It flags links that bounce through more than three websites, and stops pages that open popups over and over.
5. Users can report a site. Reports from the last 24 hours appear in a community feed and raise the site's score.

The extension still works without the backend, using only its local rules.

## Built with

| Part | Tools |
|:--|:--|
| Extension | TypeScript, React, Vite, esbuild, Chrome Manifest V3 |
| Backend | Node.js, Express, Prisma, Zod |
| Data | PostgreSQL, Redis (optional cache) |
| AI | Google Gemini |

## Run it

You need Node.js 22.12+, Docker and Chrome 116+. A [Gemini API key](https://aistudio.google.com/apikey) is optional.

**Backend**

```bash
docker compose up -d
cd backend
cp .env.example .env        # add GEMINI_API_KEY here
npm install
npm run db:generate
npm run db:migrate
npm run db:seed             # optional demo data
npm run dev                 # http://localhost:3001/api/v1/health
```

**Extension**

```bash
cd extension
npm install
npm run build
```

Open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and select `extension/dist`.

For a deployed backend, set `VITE_API_BASE_URL` in `extension/.env` before building. On the server, set `NODE_ENV=production`, `IP_HASH_SALT` and `ALLOWED_ORIGINS=chrome-extension://<your extension id>`.

## Tests

```bash
cd extension && npm test             # detection rules
npx playwright install chromium      # once
npm run test:e2e                     # the built extension in real Chrome

cd backend && npm test               # rules and validation
# API tests need a throwaway database, which they wipe:
TEST_DATABASE_URL=postgresql://... TEST_REDIS_URL=redis://... npm test
```

## Repository

| Folder | Contents |
|:--|:--|
| [`extension/src/detection`](extension/src/detection) | URL scoring, download checks, redirect tracking |
| [`extension/src/background`](extension/src/background) | Service worker: pages, downloads, history |
| [`extension/src/content`](extension/src/content) | Warnings shown on the page, link previews, popup guard |
| [`extension/src/popup`](extension/src/popup) | Toolbar popup |
| [`backend/src`](backend/src) | API routes, services, Gemini client |

## API

| Method | Path | Purpose |
|:--|:--|:--|
| POST | `/api/v1/scan/url` | Analyze a URL |
| POST | `/api/v1/scan/file` | Analyze a download's metadata |
| GET | `/api/v1/scan/domain/:domain/score` | Community score of a domain |
| POST | `/api/v1/reports` | Submit a threat report |
| GET | `/api/v1/reports/recent` | List recent community reports |
| GET | `/api/v1/health` | Check the service |
