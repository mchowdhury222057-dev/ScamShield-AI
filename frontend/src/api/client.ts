import type { SessionResponse, User } from './types';

const BASE = (import.meta.env.VITE_API_URL ?? '').replace(/\/$/, '');

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = 'ApiError';
  }

  /** Field-level messages from Zod validation errors, keyed by path. */
  fieldErrors(): Record<string, string> {
    if (!Array.isArray(this.details)) return {};
    const out: Record<string, string> = {};
    for (const d of this.details as { path?: string; message?: string }[]) {
      if (d.path && d.message && !out[d.path]) out[d.path] = d.message;
    }
    return out;
  }
}

// ---------- Session state (access token lives in memory only, never in storage) ----------

let accessToken: string | null = null;
type SessionListener = (user: User | null) => void;
let sessionListener: SessionListener | null = null;

export function onSessionChange(listener: SessionListener) {
  sessionListener = listener;
}

export function setSession(session: SessionResponse | null) {
  accessToken = session?.accessToken ?? null;
  sessionListener?.(session?.user ?? null);
}

let refreshInFlight: Promise<SessionResponse | null> | null = null;

async function doRefresh(): Promise<SessionResponse | null> {
  const res = await fetch(`${BASE}/api/auth/refresh`, { method: 'POST', credentials: 'include' });
  if (!res.ok) return null;
  return (await res.json()) as SessionResponse;
}

/**
 * Refresh tokens rotate and replaying an old one revokes the session, so refreshes must never overlap:
 * - within a tab, concurrent callers share one in-flight promise;
 * - across tabs, the Web Locks API serializes requests (the cookie jar is shared, so the next tab
 *   sends the freshly rotated cookie).
 */
export function refreshSession(): Promise<SessionResponse | null> {
  if (!refreshInFlight) {
    const run = async () => {
      const locks = (navigator as Navigator & { locks?: LockManager }).locks;
      const session = locks ? await locks.request('scamshield-refresh', doRefresh) : await doRefresh();
      setSession(session);
      return session;
    };
    refreshInFlight = run()
      .catch(() => {
        setSession(null);
        return null;
      })
      .finally(() => {
        refreshInFlight = null;
      });
  }
  return refreshInFlight;
}

// ---------- Request helper ----------

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  form?: FormData;
  signal?: AbortSignal;
  /** internal: prevents infinite refresh loops */
  retried?: boolean;
}

export async function api<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  let body: BodyInit | undefined;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }

  let res: Response;
  try {
    res = await fetch(`${BASE}/api${path}`, {
      method: opts.method ?? (body ? 'POST' : 'GET'),
      headers,
      body,
      credentials: 'include',
      signal: opts.signal,
    });
  } catch (err) {
    if ((err as Error).name === 'AbortError') throw err;
    throw new ApiError(0, 'NETWORK_ERROR', 'Cannot reach ScamShield servers. Check your connection and try again.');
  }

  if (res.status === 401 && !opts.retried && !path.startsWith('/auth/')) {
    const session = await refreshSession();
    if (session) return api<T>(path, { ...opts, retried: true });
  }

  if (!res.ok) {
    let payload: { error?: { code?: string; message?: string; details?: unknown } } = {};
    try {
      payload = await res.json();
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(
      res.status,
      payload.error?.code ?? 'HTTP_ERROR',
      payload.error?.message ?? `Request failed (${res.status})`,
      payload.error?.details,
    );
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return 'Something went wrong';
}
