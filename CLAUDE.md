# ScamShield AI — Claude guide

Intelligent scam & fraud detection assistant. Monorepo with three services; Supabase (hosted Postgres + Storage) is external.

## Services & ports
| Dir | Port | Stack |
|---|---|---|
| `frontend/` | 5173 | React 18 + TS + Vite + Tailwind 3 + lucide-react (light mode only) |
| `backend/` | 4000 | Express 4 + TS + Prisma 6 + `@supabase/supabase-js` — API gateway, auth, RBAC, encryption |
| `ai-service/` | 8000 | Python 3.11+ FastAPI — stateless redaction / scoring / OCR / advisor |

Flow: frontend → backend `/api/*` → ai-service `/api/v1/*` (header `X-Internal-Service-Key`). The frontend never calls ai-service or Supabase directly.

## Commands
- Backend: `cd backend && npm run dev | npm run build | npm test | npm run seed | npx prisma validate`
- AI: `cd ai-service && .venv\Scripts\python -m pytest -q` · run: `.venv\Scripts\uvicorn app.main:app --port 8000 --reload`
- Frontend: `cd frontend && npm run dev | npx tsc --noEmit && npm run build`
- Progress is tracked in `PLAN.md` — tick boxes only after the phase's verification commands pass.

## Conventions
- TypeScript strict everywhere; Zod validates every backend request body/query (`middleware/validate.ts`).
- Backend errors: `{ error: { code, message, details? } }` via `AppError` + `errorHandler`.
- Routes stay thin → logic lives in `backend/src/services/*`.
- Python: Pydantic v2 models in `app/schemas.py`; routers in `app/routers/`; pure logic in `redaction/`, `analyzers/`, `ocr/`, `advisor/`, `ml/`.
- ML: retrain with `python -m app.ml.train` after editing `app/ml/dataset.py`; the ML flag never sets the threat category.
- Verdicts: `SAFE` / `SUSPICIOUS` / `HIGH_RISK_SCAM`. Thresholds come from the active `SecurityPolicy` (sent with each AI call).
- Design tokens are in `frontend/tailwind.config.ts` (canvas #F8FAFC, navy #0F172A, primary #2563EB, safe/suspicious/danger).
  Fonts: `font-heading` Plus Jakarta Sans, `font-sans` Inter, `font-mono` JetBrains Mono (scores, URLs, PII tokens, IDs).

## Security rules (do not break)
- Raw user input (text, URLs, OCR lines, report content) is stored **only** AES-256-GCM encrypted (`lib/crypto.ts`); store sanitized copies in clear.
- Analyzers run on redacted text only; never log raw input or put it in `AuditLog.metadata`.
- Prisma touches only the `public` schema. All tables have RLS enabled with no policies (backend-only access).
- Screenshots: private bucket `scan-screenshots`; store object path only; serve via 15-min signed URLs.
- Access JWT 15 min (memory only on the client); refresh token in httpOnly cookie `ss_refresh` (path `/api/auth`), rotated with reuse detection.
- Admin routes require `SOC_ADMIN` (`requireRole`). Ownership checks for every `/api/scans/:id*` route.
- Never commit `.env` files; templates live in `.env.example`.

## Testing
- Backend: Vitest + supertest; Prisma mocked with `vitest-mock-extended`, ai-service + Supabase mocked.
- AI: pytest; tesseract is mocked when the binary is missing; easyocr is an optional extra.

## Known environment limits
- Live Supabase is connected (`npm run check:db`, `npm run check:storage`); migrations go through `DIRECT_URL` (:5432).
- Tesseract 5.4 is installed (`TESSERACT_CMD` in `ai-service/.env`); real OCR is tested.
- No local Docker on the dev machine — say so instead of claiming Docker builds were verified.
