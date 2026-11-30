import { api } from './client';
import type {
  AdvisorMessage,
  AdvisorReply,
  AuditLog,
  Channel,
  Paged,
  Policy,
  PolicyInput,
  RedactPreview,
  Report,
  ReportStatus,
  Scan,
  ScanSummary,
  SessionResponse,
  Telemetry,
  User,
  Verdict,
} from './types';

function qs(params: Record<string, string | number | undefined>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') sp.set(k, String(v));
  const s = sp.toString();
  return s ? `?${s}` : '';
}

export const authApi = {
  login: (email: string, password: string) => api<SessionResponse>('/auth/login', { body: { email, password } }),
  register: (email: string, password: string, displayName: string) =>
    api<SessionResponse>('/auth/register', { body: { email, password, displayName } }),
  logout: () => api<void>('/auth/logout', { method: 'POST' }),
  me: () => api<{ user: User }>('/auth/me'),
};

export const scanApi = {
  redactPreview: (type: 'TEXT' | 'URL', content: string, signal?: AbortSignal) =>
    api<RedactPreview>('/scans/redact-preview', { body: { type, content }, signal }),
  text: (content: string, channel?: Channel) => api<Scan>('/scans/text', { body: { content, channel } }),
  url: (url: string) => api<Scan>('/scans/url', { body: { url } }),
  screenshot: (file: File) => {
    const form = new FormData();
    form.append('file', file);
    return api<Scan>('/scans/screenshot', { form });
  },
  get: (id: string) => api<Scan>(`/scans/${id}`),
  list: (params: { page?: number; limit?: number; verdict?: Verdict } = {}) =>
    api<Paged<ScanSummary>>(`/scans${qs(params)}`),
  screenshotUrl: (id: string) => api<{ signedUrl: string; expiresAt: string }>(`/scans/${id}/screenshot-url`),
  advisor: (id: string, messages: AdvisorMessage[]) => api<AdvisorReply>(`/scans/${id}/advisor`, { body: { messages } }),
};

export interface RadarQuery {
  q?: string;
  channel?: Channel;
  category?: string;
  sort?: 'recent' | 'upvotes';
  page?: number;
  limit?: number;
}

export interface NewReport {
  title: string;
  channel: Channel;
  threatCategory: string;
  content: string;
  indicator?: string;
  scanId?: string;
}

export const radarApi = {
  list: (q: RadarQuery) => api<Paged<Report>>(`/radar${qs({ ...q })}`),
  create: (report: NewReport) => api<Report>('/radar', { body: report }),
  vote: (id: string) => api<{ upvoteCount: number; hasVoted: boolean }>(`/radar/${id}/vote`, { method: 'POST' }),
};

export const adminApi = {
  telemetry: () => api<Telemetry>('/admin/telemetry'),
  moderation: (status: ReportStatus = 'PENDING') => api<{ items: Report[] }>(`/admin/moderation${qs({ status })}`),
  moderate: (id: string, action: 'APPROVE' | 'FLAG' | 'REJECT', note?: string) =>
    api<Report>(`/admin/moderation/${id}`, { method: 'PATCH', body: { action, note: note || undefined } }),
  policy: () => api<Policy>('/admin/policies'),
  updatePolicy: (input: PolicyInput) => api<Policy>('/admin/policies', { method: 'PUT', body: input }),
  auditLogs: (params: { page?: number; limit?: number; action?: string } = {}) =>
    api<Paged<AuditLog>>(`/admin/audit-logs${qs(params)}`),
};
