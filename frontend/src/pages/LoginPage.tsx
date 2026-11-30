import { useState, type FormEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { Eye, Fingerprint, Lock, ShieldCheck, Sparkles } from 'lucide-react';
import { ApiError } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { Button } from '../components/ui/Button';
import { ErrorBanner } from '../components/ui/primitives';

const SHOW_DEMO = (import.meta.env.VITE_SHOW_DEMO_ACCOUNTS ?? 'true') !== 'false';
const DEMO_ACCOUNTS = [
  { label: 'Demo user', email: 'user@scamshield.ai', password: 'User@ScamShield1' },
  { label: 'SOC admin', email: 'admin@scamshield.ai', password: 'Admin@ScamShield1' },
];

export default function LoginPage() {
  const { status, login, register } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from ?? '/';

  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  if (status === 'authenticated') return <Navigate to={from} replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFieldErrors({});
    try {
      if (mode === 'login') await login(email, password);
      else await register(email, password, displayName);
      navigate(from, { replace: true });
    } catch (err) {
      setError(err);
      if (err instanceof ApiError) setFieldErrors(err.fieldErrors());
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      <aside className="relative hidden flex-col justify-between overflow-hidden bg-navy p-12 text-white lg:flex">
        <div className="flex items-center gap-2 font-heading text-xl font-bold">
          <span className="grid h-9 w-9 place-items-center rounded-lg bg-primary">
            <ShieldCheck className="h-5 w-5" aria-hidden />
          </span>
          ScamShield AI
        </div>
        <div className="max-w-md">
          <h1 className="font-heading text-4xl font-bold leading-tight text-white">Know if it’s a scam — before you click, pay or share a code.</h1>
          <ul className="mt-8 space-y-4 text-slate-300">
            {[
              { icon: Fingerprint, text: 'OTPs, phone numbers, IDs and accounts are redacted before any analysis.' },
              { icon: Eye, text: 'Explainable verdicts: see exactly which words and links triggered each red flag.' },
              { icon: Sparkles, text: 'An incident-response advisor tells you what to do next if you already engaged.' },
            ].map(({ icon: Icon, text }) => (
              <li key={text} className="flex gap-3">
                <Icon className="mt-0.5 h-5 w-5 shrink-0 text-primary-ring" aria-hidden />
                {text}
              </li>
            ))}
          </ul>
        </div>
        <p className="font-mono text-xs text-slate-500">AES-256-GCM at rest · RBAC · audit-logged</p>
      </aside>

      <section className="flex items-center justify-center px-4 py-12 sm:px-8">
        <div className="w-full max-w-sm">
          <div className="mb-8 lg:hidden">
            <span className="inline-flex items-center gap-2 font-heading text-xl font-bold">
              <ShieldCheck className="h-6 w-6 text-primary" aria-hidden /> ScamShield AI
            </span>
          </div>
          <h2 className="text-2xl font-bold">{mode === 'login' ? 'Sign in' : 'Create your account'}</h2>
          <p className="mt-1 text-sm text-slate-500">
            {mode === 'login' ? 'Welcome back. Scan anything suspicious in seconds.' : 'Free, private, and built to keep your data out of the analysis.'}
          </p>

          <form onSubmit={submit} className="mt-6 space-y-4" noValidate>
            {mode === 'register' && (
              <div>
                <label className="label" htmlFor="displayName">Name</label>
                <input id="displayName" className="input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} autoComplete="name" required />
                {fieldErrors.displayName && <p className="mt-1 text-xs text-danger-ink">{fieldErrors.displayName}</p>}
              </div>
            )}
            <div>
              <label className="label" htmlFor="email">Email</label>
              <input id="email" type="email" className="input" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" required />
              {fieldErrors.email && <p className="mt-1 text-xs text-danger-ink">{fieldErrors.email}</p>}
            </div>
            <div>
              <label className="label" htmlFor="password">Password</label>
              <input
                id="password"
                type="password"
                className="input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                required
              />
              {fieldErrors.password ? (
                <p className="mt-1 text-xs text-danger-ink">{fieldErrors.password}</p>
              ) : (
                mode === 'register' && <p className="mt-1 text-xs text-slate-500">At least 10 characters with letters and numbers.</p>
              )}
            </div>
            {error && Object.keys(fieldErrors).length === 0 ? <ErrorBanner error={error} /> : null}
            <Button type="submit" size="lg" className="w-full" loading={busy} icon={<Lock className="h-4 w-4" />}>
              {mode === 'login' ? 'Sign in' : 'Create account'}
            </Button>
          </form>

          <p className="mt-6 text-center text-sm text-slate-500">
            {mode === 'login' ? 'New to ScamShield?' : 'Already have an account?'}{' '}
            <button className="font-semibold text-primary hover:underline" onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setError(null); setFieldErrors({}); }}>
              {mode === 'login' ? 'Create an account' : 'Sign in'}
            </button>
          </p>

          {SHOW_DEMO && mode === 'login' && (
            <div className="mt-8 rounded-xl border border-dashed border-line bg-white p-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Demo accounts (seed data)</p>
              <div className="mt-3 grid grid-cols-2 gap-2">
                {DEMO_ACCOUNTS.map((a) => (
                  <button
                    key={a.email}
                    type="button"
                    onClick={() => { setEmail(a.email); setPassword(a.password); }}
                    className="rounded-lg border border-line px-3 py-2 text-left text-sm hover:border-primary hover:bg-primary-soft"
                  >
                    <span className="block font-medium text-navy">{a.label}</span>
                    <span className="block truncate font-mono text-[11px] text-slate-500">{a.email}</span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
