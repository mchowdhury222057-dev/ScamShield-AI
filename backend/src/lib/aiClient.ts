import { env } from '../config/env';
import { AppError } from './errors';

// ---------- Wire types (snake_case, mirrors ai-service/app/schemas.py) ----------

export type PiiType = 'OTP' | 'PHONE' | 'FINANCIAL_ACCOUNT' | 'NATIONAL_ID' | 'EMAIL';
export type AiVerdict = 'SAFE' | 'SUSPICIOUS' | 'HIGH_RISK_SCAM';

export interface AiPolicy {
  safe_max_score: number;
  high_risk_min_score: number;
  allowlist: string[];
  blocklist: string[];
  redaction: Record<PiiType, boolean>;
}

export interface AiRedactionSpan {
  type: PiiType;
  start: number;
  end: number;
  replacement: string;
}

export interface AiRedactResponse {
  sanitized_text: string;
  counts_by_type: Partial<Record<PiiType, number>>;
  spans: AiRedactionSpan[];
}

export interface AiRedFlag {
  id: string;
  label: string;
  category: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  weight: number;
  matched_excerpt: string | null;
  explanation: string;
}

export interface AiAnalysisResult {
  risk_score: number;
  verdict: AiVerdict;
  threat_category: string;
  sanitized_text: string;
  redaction: { counts_by_type: Partial<Record<PiiType, number>> };
  red_flags: AiRedFlag[];
  recommendations: string[];
  engine_version: string;
  url_features?: Record<string, unknown> | null;
}

export interface AiBBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface AiOcrLine {
  index: number;
  raw_text: string;
  sanitized_text: string;
  confidence: number;
  bbox: AiBBox;
  flag_ids: string[];
}

export interface AiScreenshotResult extends AiAnalysisResult {
  ocr: {
    engine: string;
    mean_confidence: number;
    width: number;
    height: number;
    lines: AiOcrLine[];
  };
}

export interface AiChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface AiAdvisorRequest {
  scan_context: {
    verdict: AiVerdict;
    risk_score: number;
    threat_category: string;
    red_flags: { id: string; label: string }[];
  };
  messages: AiChatMessage[];
}

export interface AiAdvisorResponse {
  reply: string;
  playbook_id: string;
  actions: string[];
  source: 'playbook' | 'llm';
}

// ---------- Transport ----------

async function call<T>(path: string, init: { method?: string; json?: unknown; form?: FormData; timeoutMs?: number } = {}): Promise<T> {
  const headers: Record<string, string> = { 'X-Internal-Service-Key': env.INTERNAL_SERVICE_KEY, Accept: 'application/json' };
  let body: string | FormData | undefined;
  if (init.json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(init.json);
  } else if (init.form) {
    body = init.form;
  }

  let res: Response;
  try {
    res = await fetch(`${env.AI_SERVICE_URL}${path}`, {
      method: init.method ?? 'POST',
      headers,
      body,
      signal: AbortSignal.timeout(init.timeoutMs ?? env.AI_TIMEOUT_MS),
    });
  } catch (err) {
    console.error(`[ai] ${path} unreachable:`, (err as Error).message);
    throw new AppError(502, 'AI_SERVICE_UNAVAILABLE', 'The analysis engine is unavailable. Please try again shortly.');
  }

  if (!res.ok) {
    let detail: unknown;
    try {
      detail = await res.json();
    } catch {
      detail = undefined;
    }
    const message = extractDetail(detail) ?? `Analysis engine error (${res.status})`;
    if (res.status === 413) throw new AppError(413, 'PAYLOAD_TOO_LARGE', message);
    if (res.status === 415) throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', message);
    if (res.status === 400 || res.status === 422) throw new AppError(400, 'ANALYSIS_REJECTED', message);
    if (res.status === 503) throw new AppError(503, 'AI_CAPABILITY_UNAVAILABLE', message); // e.g. no OCR engine installed
    console.error(`[ai] ${path} failed with ${res.status}`);
    throw new AppError(502, 'AI_SERVICE_ERROR', 'The analysis engine failed to process this request.');
  }
  return (await res.json()) as T;
}

function extractDetail(body: unknown): string | undefined {
  if (body && typeof body === 'object' && 'detail' in body) {
    const d = (body as { detail: unknown }).detail;
    if (typeof d === 'string') return d;
  }
  return undefined;
}

// ---------- Endpoints ----------

export function redact(text: string, policy: AiPolicy): Promise<AiRedactResponse> {
  return call('/api/v1/redact', { json: { text, policy } });
}

export function analyzeText(text: string, channel: string | undefined, policy: AiPolicy): Promise<AiAnalysisResult> {
  return call('/api/v1/analyze/text', { json: { text, channel, policy } });
}

export function analyzeUrl(url: string, policy: AiPolicy): Promise<AiAnalysisResult> {
  return call('/api/v1/analyze/url', { json: { url, policy } });
}

export function analyzeScreenshot(file: Buffer, filename: string, mime: string, policy: AiPolicy): Promise<AiScreenshotResult> {
  const form = new FormData();
  form.append('file', new Blob([new Uint8Array(file)], { type: mime }), filename);
  form.append('policy', JSON.stringify(policy));
  return call('/api/v1/analyze/screenshot', { form });
}

export function advisorChat(request: AiAdvisorRequest): Promise<AiAdvisorResponse> {
  return call('/api/v1/advisor/chat', { json: request });
}

export async function health(): Promise<boolean> {
  try {
    const res = await fetch(`${env.AI_SERVICE_URL}/health`, { signal: AbortSignal.timeout(2000) });
    return res.ok;
  } catch {
    return false;
  }
}
