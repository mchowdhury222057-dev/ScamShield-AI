# ScamShield AI — Intelligent Scam & Fraud Detection Assistant

ScamShield AI tells people whether a message, link or screenshot is a scam, **explains why**, and walks them through what to do next.
Personal data (OTPs, phone numbers, bank/card accounts, national IDs, emails) is redacted **before** any analysis, raw input is
stored only AES-256-GCM encrypted, and a SOC team moderates a community threat feed and tunes the scoring policy.

| Scanner → Verdict | Screenshot OCR | SOC console |
|---|---|---|
| Text / SMS / Email, URLs and screenshots; redaction preview; 0–100 risk gauge with weighted, explainable red flags; safety checklist; AI Risk Advisor | Forensic image viewer with risk bounding boxes; raw vs. redacted transcript per line | Telemetry KPIs + 7-day chart, moderation queue, threshold sliders, PII toggles, domain allow/blocklists, audit trail |

---

## Architecture

```
 Browser ──► frontend (React + Vite, :5173 dev / nginx :8080 docker)
                 │  same-origin /api  (JWT in memory + httpOnly refresh cookie)
                 ▼
            backend (Express + Prisma, :4000) ── AES-256-GCM, RBAC, Zod, audit log
              │                     │
              │ X-Internal-Service-Key
              ▼                     ▼
      ai-service (FastAPI, :8000)   Supabase (hosted)
      redact · score · OCR · advisor   ├─ Postgres (public schema, RLS on, no policies)
                                        └─ Storage: private bucket `scan-screenshots` (15-min signed URLs)
```

- The **frontend never talks to Supabase or the AI service directly**; only the backend holds credentials.
- The **AI service is stateless**: the backend sends the active `SecurityPolicy` (thresholds, PII toggles, domain lists) with every call.
- Analysis runs on **sanitized text only**, so red-flag excerpts can never leak personal data.

| Service | Stack | Docs |
|---|---|---|
| [`frontend/`](frontend/) | React 18, TypeScript, Vite, Tailwind CSS 3, lucide-react | 7 screens + login |
| [`backend/`](backend/) | Node 20+, Express 4, Prisma 6, `@supabase/supabase-js`, Zod, Vitest | REST API, auth, RBAC, encryption |
| [`ai-service/`](ai-service/) | Python 3.11+, FastAPI, Pydantic v2, Pillow/OpenCV, pytesseract, pytest | redaction, scoring, OCR, advisor |

---

## Quick start (local development)

### Prerequisites
- Node.js 20+ and npm
- Python 3.11+ (3.14 works for local dev)
- A Supabase project
- Optional: [Tesseract OCR](https://github.com/UB-Mannheim/tesseract/wiki) for screenshot scans (Windows: install it, then set `TESSERACT_CMD` in `ai-service/.env`)

### 1. Configure environment

```bash
cp backend/.env.example backend/.env
cp ai-service/.env.example ai-service/.env
cp frontend/.env.example frontend/.env   # optional
```

Fill in `backend/.env`:

| Variable | Where to find it |
|---|---|
| `DATABASE_URL` | Supabase → **Connect** → *Transaction pooler* (port **6543**), append `?pgbouncer=true&connection_limit=1` |
| `DIRECT_URL` | Supabase → **Connect** → *Session pooler* (port **5432**) — used for migrations |
| `SUPABASE_URL` | `https://<project-ref>.supabase.co` |
| `SUPABASE_SERVICE_ROLE_KEY` | **Settings → API Keys** → *Secret key* (`sb_secret_…`) or legacy `service_role` — **never** the publishable key |
| `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET` | `node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"` (two different values) |
| `FIELD_ENCRYPTION_KEY` | `node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"` — **back it up**; losing it makes stored raw input unreadable |
| `INTERNAL_SERVICE_KEY` | any long random string — must be **identical** in `ai-service/.env` |

Optional: `ADVISOR_LLM_API_KEY` in `ai-service/.env` lets the Risk Advisor phrase answers with Claude (`claude-haiku-5-5` by default). Without it the advisor uses offline incident playbooks.

### 2. Install, migrate, seed

```bash
cd backend && npm install
npm run check:db             # verifies DATABASE_URL
npm run check:storage        # verifies the secret key (rejects publishable keys)
npx prisma migrate deploy    # creates tables, enables RLS on every table
npm run seed                 # demo accounts + sample scans, radar reports, policy, audit logs

cd ../ai-service
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt -r requirements-dev.txt     # Windows
# source .venv/bin/activate && pip install -r requirements.txt -r requirements-dev.txt   # macOS/Linux

cd ../frontend && npm install
```

### 3. Run (three terminals)

```bash
cd ai-service && .venv/Scripts/uvicorn app.main:app --port 8000 --reload
cd backend    && npm run dev
cd frontend   && npm run dev
```

Open **http://localhost:5173**. The backend creates the private `scan-screenshots` bucket on first start.

### Demo accounts (from `npm run seed`)

| Email | Password | Role |
|---|---|---|
| `user@scamshield.ai` | `User@ScamShield1` | `USER` |
| `admin@scamshield.ai` | `Admin@ScamShield1` | `SOC_ADMIN` (telemetry, moderation, policies) |

Override with `SEED_ADMIN_PASSWORD` / `SEED_USER_PASSWORD`. Hide the login quick-fill buttons with `VITE_SHOW_DEMO_ACCOUNTS=false`.

---

## Docker

Supabase stays hosted; Compose runs the three services. The AI image includes Tesseract, so screenshot OCR works out of the box.

```bash
docker compose --profile tools run --rm migrate               # prisma migrate deploy
docker compose --profile tools run --rm migrate npm run seed  # optional demo data
docker compose up -d --build
```

Open **http://localhost:8080**. nginx serves the SPA and proxies `/api` to the backend (same origin, so the `SameSite=Strict` refresh cookie works).
Build with `--build-arg WITH_EASYOCR=1` (service `ai-service`) to bundle the EasyOCR fallback (~2 GB).

> In production (`NODE_ENV=production`) the refresh cookie is `Secure`: serve the app over **HTTPS** (browsers only exempt `localhost`).

---

## Screens

| # | Route | What it does |
|---|---|---|
| 1 | `/` | Multi-modal scanner: Text/SMS/Email, Suspicious URL, Screenshot upload; demo scam chips; recent scans |
| 2 | `/scan/preview` | Split view: original with PII highlighted vs. sanitized text with `[OTP_REDACTED]`-style tokens |
| 3 | `/scan/:id/verdict` | Verdict banner, SVG risk gauge with policy bands, ranked red flags with excerpts, safety checklist, AI Risk Advisor drawer, report to radar |
| 4 | `/scan/:id/ocr` | Signed-URL image viewer with toggleable risk boxes + zoom; per-line raw vs. redacted transcript with flags and confidence |
| 5 | `/radar` | Community Scam Radar: search/filter/sort, “Confirm sighting” votes, report modal with live redaction preview |
| 6 | `/admin/telemetry` | KPIs, 7-day scans vs. threats chart (hover + table view), verdict mix, moderation queue (Approve & Publish / Flag / Reject) |
| 7 | `/admin/policies` | Dual-handle threshold slider, PII redaction toggles, domain allow/blocklists, versioned save, audit trail |

## API overview

Backend (`/api`, JSON; errors are `{ "error": { "code", "message", "details?" } }`):

| Area | Endpoints |
|---|---|
| Auth | `POST /auth/register` · `POST /auth/login` · `POST /auth/refresh` (rotating cookie, reuse detection) · `POST /auth/logout` · `GET /auth/me` |
| Scans | `POST /scans/redact-preview` · `POST /scans/text` · `POST /scans/url` · `POST /scans/screenshot` (multipart `file`) · `GET /scans` · `GET /scans/:id` · `GET /scans/:id/screenshot-url` · `POST /scans/:id/advisor` |
| Radar | `GET /radar` · `POST /radar` · `POST /radar/:id/vote` |
| Admin (`SOC_ADMIN`) | `GET /admin/telemetry` · `GET/PATCH /admin/moderation[/:id]` · `GET/PUT /admin/policies` · `GET /admin/audit-logs` |
| Health | `GET /health` |

AI service (`X-Internal-Service-Key` required): `POST /api/v1/redact`, `/api/v1/analyze/text`, `/api/v1/analyze/url`,
`/api/v1/analyze/screenshot`, `/api/v1/advisor/chat`; public `GET /health`. With `ENABLE_DOCS=true`, OpenAPI docs are at `http://localhost:8000/docs`.

### How scoring works
Each detected signal has a weight *w* (e.g. OTP request 0.45, typosquatted brand domain 0.50, urgency 0.25). The score is a
noisy-OR: `score = round(100 × (1 − Π(1 − wᵢ)))`. Verdicts follow the policy thresholds (defaults: SAFE ≤ 29, HIGH_RISK_SCAM ≥ 70).
A blocklisted domain forces 100; an allowlisted URL is capped at the SAFE ceiling. URL checks include Punycode/homoglyphs,
Levenshtein typosquatting against 27 brands, malformed links with no valid domain (e.g. `https://bkash/8app`), high-entropy
labels, risky TLDs, IP hosts, `@` tricks, shorteners and missing HTTPS.

Bangladesh mobile-money fraud gets a dedicated detector: fake bKash/Nagad/Rocket/Upay receipts (`Cash In`, `TrxID`,
`Balance Tk` …) are flagged as `FINANCIAL_WALLET_FRAUD`. A truncated template (`TrxID … at.`), or a personal 01X source
number backed by a malformed brand link or "return the money" pressure, scores the full weight 0.75. A personal source
number alone scores 0.40 (SUSPICIOUS), because genuine Cash In receipts also show the agent's number.
Dark-mode screenshots are auto-inverted before OCR.

A lightweight scikit-learn classifier (TF-IDF word + character n-grams → calibrated logistic regression, trained on a
built-in set of international and Bangladeshi scam vs. legitimate messages) adds an `ml_spam_pattern` flag when
P(scam) ≥ 0.55, weighted 0.15–0.35 by confidence. On its own it can make a message SUSPICIOUS but never HIGH_RISK_SCAM,
and it never decides the threat category. Retrain after editing `app/ml/dataset.py`: `python -m app.ml.train`.

---

## Testing

```bash
cd backend    && npm run build && npm test           # Vitest + supertest (Prisma, Supabase, AI mocked)
cd ai-service && .venv/Scripts/python -m pytest -q   # redactor, analyzers, OCR endpoint, advisor
cd frontend   && npx tsc --noEmit && npm run build
```

## Security model

- **PII:** redacted before analysis (two-pass regex + keyword context); raw text, URLs, OCR lines and report content are stored only as AES-256-GCM ciphertext bound to their row (`v1:iv:tag:ct`, AAD `scan:<id>:<field>`). Only the scan owner can see the decrypted original.
- **Auth:** 15-minute access JWT held in memory; 7-day refresh token in an `httpOnly`, `SameSite=Strict` cookie scoped to `/api/auth`, rotated on every use, with replay detection that revokes all sessions.
- **Authorization:** `USER` / `SOC_ADMIN` roles; other users' scans return 404 (no ID enumeration).
- **Database:** Prisma uses only the `public` schema; every table (including `_prisma_migrations`) has RLS enabled with no policies, so Supabase's public Data API can't read anything.
- **Storage:** private bucket; only object paths are stored; images are served via 15-minute signed URLs; uploads are checked by magic bytes (PNG/JPG/WEBP, ≤ 10 MB) in both services.
- **Abuse controls:** Zod validation everywhere, rate limits on auth/scan/report endpoints, Helmet + CSP headers, audit log of security-relevant events (no raw content, hashed IPs).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `npm run check:storage` says *publishable key* | Use the **Secret** key (`sb_secret_…`) for `SUPABASE_SERVICE_ROLE_KEY` |
| Screenshot scan → “OCR engine is not available” | Install Tesseract (or use Docker) and set `TESSERACT_CMD` on Windows |
| Logged out when opening many tabs | Refreshes are serialized with the Web Locks API; update to a current browser |
| `prisma migrate` hangs on port 6543 | Migrations use `DIRECT_URL` (port 5432); keep `DATABASE_URL` on the transaction pooler |
| AI calls fail with 401 | `INTERNAL_SERVICE_KEY` differs between `backend/.env` and `ai-service/.env` |

## Project layout

```
backend/     src/{config,lib,middleware,routes,schemas,services}  prisma/{schema.prisma,migrations,seed.ts}  scripts/  tests/
ai-service/  app/{redaction,analyzers,ocr,advisor,routers}  tests/
frontend/    src/{api,components,context,lib,pages,data}  nginx.conf
PLAN.md      phase checklist · CLAUDE.md  contributor/agent guide · docker-compose.yml
```
