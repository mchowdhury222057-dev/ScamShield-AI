# ScamShield AI — Execution Plan

Each phase ends with its verification commands passing, boxes ticked, and a **stop for review**.

## Phase 0 — Plan & docs
- [x] `CLAUDE.md` (< 60 lines), `.claudeignore`, `.gitignore`, root `.env.example`
- [x] `PLAN.md` (this file)
- [x] File tree, Prisma schema, API contracts approved
- [x] `git init`

## Phase 1 — Backend & Supabase integration (`backend/`)
- [x] Scaffold: `package.json`, `tsconfig.json`, `vitest.config.ts`, `.env.example`
- [x] `prisma/schema.prisma` (6 models, `schemas = ["public"]`, pooler `url` + `directUrl`)
- [x] `prisma/migrations/20261130000000_init/migration.sql` generated + RLS lock-down appended
- [x] `prisma/seed.ts` — demo accounts, SAFE/SUSPICIOUS/HIGH_RISK scans, radar entries, default policy, audit logs
- [x] `lib/`: env, prisma, crypto (AES-256-GCM), jwt, password, storage (Supabase signed URLs), aiClient, audit, imageType
- [x] `middleware/`: authenticate + requireRole, validate (Zod), upload (10MB), rateLimit, errorHandler
- [x] Routes: auth, scans, radar, admin (telemetry, moderation, policies, audit-logs), health
- [x] Tests: crypto, auth, rbac, scans, radar, policies — 65 passing (Prisma / AI / Storage mocked)
- [x] Live Supabase: `prisma migrate deploy` (init + `_prisma_migrations` RLS lock-down) + `npm run seed`; Supabase security advisor clean (INFO-only); live E2E login → scan → admin verified
- Checks: `npx tsx scripts/check-db.ts` (DB) · `npx tsx scripts/check-storage.ts` (service key + bucket)

**Verify**
```
cd backend
npx prisma validate
npx prisma generate
npm run build
npm test
```

## Phase 2 — FastAPI AI & OCR microservice (`ai-service/`)
- [x] Config, `X-Internal-Service-Key` guard (constant-time), Pydantic schemas
- [x] `/api/v1/redact` — two-pass regex + context redactor, right-to-left replacement, spans
- [x] `/api/v1/analyze/text` — weighted heuristics (OTP, urgency, impersonation, advance-fee, credentials, links)
- [x] `/api/v1/analyze/url` — punycode, Levenshtein typosquat, entropy, TLD/IP/@ checks, allow/blocklist
- [x] `/api/v1/analyze/screenshot` — magic bytes, 10MB, Pillow/CLAHE, pytesseract + optional easyocr, normalized bboxes ↔ flags
- [x] `/api/v1/advisor/chat` — offline playbooks + optional Anthropic LLM (`claude-haiku-5-5`, redacted context only)
- [x] Tests: `test_redactor.py`, `test_analyzers.py`, `test_ocr_endpoint.py`, `test_advisor.py` — 115 passed, 1 skipped (real-Tesseract test; binary not installed locally)
- [x] Contract check: backend `aiClient.ts` → live ai-service (redact / text / url / screenshot multipart / advisor)
- [x] Real Tesseract 5.4 installed locally: 116/116 tests (incl. real OCR); live screenshot scan verified (upload → Storage → OCR → signed URL)

**Verify**
```
cd ai-service
python -m venv .venv && .venv\Scripts\pip install -r requirements.txt -r requirements-dev.txt
.venv\Scripts\python -m pytest -q
```

## Phase 3 — React + Tailwind frontend (`frontend/`)
- [x] Vite + TS + Tailwind config (tokens, fonts), API client with refresh retry (single-flight + Web Locks), AuthContext, layout
- [x] Login (+ register, demo-account quick fill)
- [x] Screen 1 — Multi-modal scanner (`/`)
- [x] Screen 2 — Redaction preview (`/scan/preview`)
- [x] Screen 3 — Explainable verdict + gauge + advisor drawer (`/scan/:id/verdict`)
- [x] Screen 4 — Screenshot OCR breakdown (`/scan/:id/ocr`)
- [x] Screen 5 — Community Scam Radar (`/radar`)
- [x] Screen 6 — SOC telemetry (`/admin/telemetry`)
- [x] Screen 7 — Policy management (`/admin/policies`)
- [x] Rendered check: all screens driven in headless Chrome (desktop 1440 + mobile 390) against a mock API backed by the live ai-service — 0 console errors

**Verify**
```
cd frontend
npx tsc --noEmit && npm run build
```

## Phase 4 — Integration & final verification
- [x] Dockerfiles (backend multi-stage, ai-service w/ Tesseract, frontend nginx + CSP) + `docker-compose.yml` (`migrate` tools profile)
- [x] `README.md` — architecture, setup, Supabase migrate/seed, demo accounts, env reference, API, security model, troubleshooting
- [x] Re-run checks: backend validate/tsc/compile + 65 tests + live DB/storage checks; ai-service 115 passed / 1 skipped; frontend tsc + build
- [x] Not verifiable on this machine: `docker compose build/up` (Docker not installed) and real Tesseract OCR (binary not installed; covered by mocked tests, runs in the Docker image)
