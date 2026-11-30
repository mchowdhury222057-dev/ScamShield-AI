import { useEffect, useMemo, useState, type KeyboardEvent, type ReactNode } from 'react';
import { Ban, CircleCheck, Fingerprint, Gauge, History, Plus, RotateCcw, Save, X } from 'lucide-react';
import { ApiError } from '../api/client';
import { adminApi } from '../api/endpoints';
import type { Policy, PolicyInput, PiiType } from '../api/types';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, EmptyState, ErrorBanner, PageHeader, Spinner, Toggle, VerdictBadge } from '../components/ui/primitives';
import { useToast } from '../components/ui/Toast';
import { cn, isoStamp, shortId, timeAgo } from '../lib/format';
import { useAsync } from '../lib/hooks';
import { PII_META } from '../lib/meta';

function toInput(p: Policy): PolicyInput {
  const { id: _id, version: _v, updatedAt: _u, ...rest } = p;
  return rest;
}

export default function PoliciesPage() {
  const policy = useAsync(() => adminApi.policy(), []);
  const [auditKey, setAuditKey] = useState(0);

  return (
    <div>
      <PageHeader
        eyebrow="Security operations"
        title="Policy management"
        description="Scoring thresholds, PII redaction rules and domain lists applied to every scan. Every change is versioned and audit-logged."
      />
      {policy.loading ? (
        <Card><Spinner label="Loading policy…" /></Card>
      ) : policy.error || !policy.data ? (
        <ErrorBanner error={policy.error} onRetry={policy.reload} />
      ) : (
        <PolicyEditor
          policy={policy.data}
          onSaved={(p) => {
            policy.setData(p);
            setAuditKey((k) => k + 1);
          }}
        />
      )}
      <AuditTrail refreshKey={auditKey} />
    </div>
  );
}

// ---------------------------------------------------------------------------

function PolicyEditor({ policy, onSaved }: { policy: Policy; onSaved: (p: Policy) => void }) {
  const toast = useToast();
  const [draft, setDraft] = useState<PolicyInput>(() => toInput(policy));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => setDraft(toInput(policy)), [policy]);

  const dirty = useMemo(() => JSON.stringify(draft) !== JSON.stringify(toInput(policy)), [draft, policy]);
  const set = <K extends keyof PolicyInput>(key: K, value: PolicyInput[K]) => setDraft((d) => ({ ...d, [key]: value }));

  async function save() {
    setSaving(true);
    setError(null);
    try {
      const updated = await adminApi.updatePolicy(draft);
      onSaved(updated);
      toast(`Policy saved — now at version ${updated.version}.`);
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  }

  const fieldErrors = error instanceof ApiError ? error.fieldErrors() : {};

  return (
    <div className="space-y-6 pb-24">
      <Card>
        <CardHeader
          title="Verdict thresholds"
          subtitle="Scores are 0–100. Drag the handles to set where SUSPICIOUS and HIGH_RISK_SCAM begin."
          icon={<Gauge className="h-5 w-5" />}
          action={<span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-600">v{policy.version}</span>}
        />
        <div className="p-5">
          <ThresholdEditor
            safeMax={draft.safeMaxScore}
            highMin={draft.highRiskMinScore}
            onChange={(safeMax, highMin) => setDraft((d) => ({ ...d, safeMaxScore: safeMax, highRiskMinScore: highMin }))}
          />
          {fieldErrors.safeMaxScore && <p className="mt-3 text-sm text-danger-ink">{fieldErrors.safeMaxScore}</p>}
        </div>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="PII redaction" subtitle="Values masked before analysis, storage of sanitized text, and sharing" icon={<Fingerprint className="h-5 w-5" />} />
          <div className="divide-y divide-line">
            {(
              [
                ['redactOtp', 'OTP'],
                ['redactPhone', 'PHONE'],
                ['redactAccount', 'FINANCIAL_ACCOUNT'],
                ['redactNationalId', 'NATIONAL_ID'],
                ['redactEmail', 'EMAIL'],
              ] as [keyof PolicyInput, PiiType][]
            ).map(([key, type]) => {
              const Icon = PII_META[type].icon;
              return (
                <div key={key} className="px-5 py-3.5">
                  <Toggle
                    checked={draft[key] as boolean}
                    onChange={(v) => set(key, v as never)}
                    label={
                      <span className="flex items-center gap-2">
                        <Icon className="h-4 w-4 text-slate-400" aria-hidden /> {PII_META[type].label}
                      </span>
                    }
                    description={<span className="font-mono text-xs">→ {PII_META[type].token}</span>}
                  />
                </div>
              );
            })}
          </div>
          {!draft.redactOtp && (
            <p className="border-t border-line bg-suspicious-soft px-5 py-3 text-sm text-suspicious-ink">
              Disabling OTP redaction means one-time codes can appear in stored sanitized text and community reports.
            </p>
          )}
        </Card>

        <div className="space-y-6">
          <DomainListEditor
            title="Domain allowlist"
            subtitle="Trusted domains (and their subdomains) are capped at SAFE for URL scans."
            icon={<CircleCheck className="h-5 w-5 text-safe-ink" />}
            tone="safe"
            values={draft.allowlistDomains}
            other={draft.blocklistDomains}
            otherLabel="blocklist"
            onChange={(v) => set('allowlistDomains', v)}
            error={fieldErrors.allowlistDomains}
          />
          <DomainListEditor
            title="Domain blocklist"
            subtitle="Known-malicious domains force a score of 100 wherever they appear."
            icon={<Ban className="h-5 w-5 text-danger-ink" />}
            tone="danger"
            values={draft.blocklistDomains}
            other={draft.allowlistDomains}
            otherLabel="allowlist"
            onChange={(v) => set('blocklistDomains', v)}
            error={fieldErrors.blocklistDomains}
          />
        </div>
      </div>

      {error && Object.keys(fieldErrors).length === 0 ? <ErrorBanner error={error} /> : null}

      <div
        className={cn(
          'fixed inset-x-0 bottom-0 z-30 border-t border-line bg-white/95 backdrop-blur transition-transform',
          dirty ? 'translate-y-0' : 'translate-y-full',
        )}
        aria-hidden={!dirty}
      >
        <div className="mx-auto flex max-w-7xl items-center gap-3 px-4 py-3 sm:px-6">
          <p className="flex-1 text-sm text-navy-700">
            <span className="font-semibold">Unsaved changes.</span> <span className="hidden text-slate-500 sm:inline">Saving creates policy v{policy.version + 1} and applies to new scans immediately.</span>
          </p>
          <Button variant="ghost" onClick={() => { setDraft(toInput(policy)); setError(null); }} icon={<RotateCcw className="h-4 w-4" />} tabIndex={dirty ? 0 : -1}>
            Discard
          </Button>
          <Button onClick={save} loading={saving} icon={<Save className="h-4 w-4" />} tabIndex={dirty ? 0 : -1}>
            Save policy
          </Button>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------

function ThresholdEditor({ safeMax, highMin, onChange }: { safeMax: number; highMin: number; onChange: (safeMax: number, highMin: number) => void }) {
  const setSafe = (v: number) => onChange(Math.min(Math.max(0, v), highMin - 2), highMin);
  const setHigh = (v: number) => onChange(safeMax, Math.max(Math.min(100, v), safeMax + 2));

  const bands: { verdict: 'SAFE' | 'SUSPICIOUS' | 'HIGH_RISK_SCAM'; range: string; control: ReactNode }[] = [
    {
      verdict: 'SAFE',
      range: `0 – ${safeMax}`,
      control: <NumberField label="SAFE ceiling" value={safeMax} onChange={setSafe} min={0} max={highMin - 2} />,
    },
    {
      verdict: 'SUSPICIOUS',
      range: `${safeMax + 1} – ${highMin - 1}`,
      control: <p className="text-xs text-slate-500">Everything between the two thresholds ({highMin - 1 - safeMax} points wide).</p>,
    },
    {
      verdict: 'HIGH_RISK_SCAM',
      range: `${highMin} – 100`,
      control: <NumberField label="HIGH_RISK floor" value={highMin} onChange={setHigh} min={safeMax + 2} max={100} />,
    },
  ];

  return (
    <div>
      <div className="relative h-12 select-none">
        <div className="absolute inset-x-0 top-1/2 flex h-3 -translate-y-1/2 gap-[2px] overflow-hidden rounded-full">
          <div className="bg-safe" style={{ width: `${safeMax + 0.5}%` }} />
          <div className="bg-suspicious" style={{ width: `${highMin - safeMax - 1}%` }} />
          <div className="flex-1 bg-danger" />
        </div>
        <input
          type="range"
          min={0}
          max={100}
          value={safeMax}
          onChange={(e) => setSafe(Number(e.target.value))}
          className="dual-range"
          aria-label="SAFE ceiling"
          aria-valuetext={`SAFE up to ${safeMax}`}
        />
        <input
          type="range"
          min={0}
          max={100}
          value={highMin}
          onChange={(e) => setHigh(Number(e.target.value))}
          className="dual-range"
          aria-label="HIGH_RISK_SCAM floor"
          aria-valuetext={`High risk from ${highMin}`}
        />
      </div>
      <div className="tabular flex justify-between font-mono text-[11px] text-slate-400">
        {[0, 25, 50, 75, 100].map((t) => <span key={t}>{t}</span>)}
      </div>

      <div className="mt-5 grid gap-3 md:grid-cols-3">
        {bands.map((b) => (
          <div key={b.verdict} className="rounded-xl border border-line p-4">
            <div className="flex items-center justify-between gap-2">
              <VerdictBadge verdict={b.verdict} />
              <span className="tabular font-mono text-sm font-semibold text-navy">{b.range}</span>
            </div>
            <div className="mt-3">{b.control}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

function NumberField({ label, value, onChange, min, max }: { label: string; value: number; onChange: (v: number) => void; min: number; max: number }) {
  return (
    <label className="flex items-center justify-between gap-3 text-xs text-slate-500">
      {label}
      <input
        type="number"
        className="input tabular w-20 py-1 text-right font-mono"
        value={value}
        min={min}
        max={max}
        onChange={(e) => {
          const n = Number(e.target.value);
          if (Number.isFinite(n)) onChange(Math.round(n));
        }}
      />
    </label>
  );
}

// ---------------------------------------------------------------------------

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

function normalizeDomain(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
    .replace(/^[^@/]*@/, '')
    .split(/[/?#]/)[0]
    .replace(/:\d+$/, '')
    .replace(/^\*\./, '')
    .replace(/\.$/, '');
}

function DomainListEditor({
  title,
  subtitle,
  icon,
  tone,
  values,
  other,
  otherLabel,
  onChange,
  error,
}: {
  title: string;
  subtitle: string;
  icon: ReactNode;
  tone: 'safe' | 'danger';
  values: string[];
  other: string[];
  otherLabel: string;
  onChange: (v: string[]) => void;
  error?: string;
}) {
  const [input, setInput] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  function add() {
    const entries = input.split(/[\s,]+/).map(normalizeDomain).filter(Boolean);
    if (!entries.length) return;
    const invalid = entries.find((d) => !DOMAIN_RE.test(d));
    if (invalid) return setLocalError(`“${invalid}” is not a valid domain`);
    const conflict = entries.find((d) => other.includes(d));
    if (conflict) return setLocalError(`“${conflict}” is already on the ${otherLabel}`);
    onChange(Array.from(new Set([...values, ...entries])).sort());
    setInput('');
    setLocalError(null);
  }

  function onKey(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      add();
    }
  }

  return (
    <Card>
      <CardHeader title={title} subtitle={subtitle} icon={icon} action={<span className="tabular font-mono text-xs text-slate-500">{values.length}</span>} />
      <div className="p-5">
        <div className="flex gap-2">
          <input
            className="input font-mono text-[13px]"
            placeholder="example.com"
            value={input}
            onChange={(e) => { setInput(e.target.value); setLocalError(null); }}
            onKeyDown={onKey}
            aria-label={`Add to ${title}`}
            spellCheck={false}
          />
          <Button variant="secondary" onClick={add} disabled={!input.trim()} icon={<Plus className="h-4 w-4" />}>Add</Button>
        </div>
        {(localError || error) && <p className="mt-2 text-xs text-danger-ink">{localError ?? error}</p>}
        {values.length ? (
          <ul className="mt-4 flex max-h-48 flex-wrap gap-2 overflow-y-auto">
            {values.map((d) => (
              <li
                key={d}
                className={cn(
                  'inline-flex items-center gap-1 rounded-md py-1 pl-2.5 pr-1 font-mono text-[13px] ring-1 ring-inset',
                  tone === 'safe' ? 'bg-safe-soft text-safe-ink ring-safe-line' : 'bg-danger-soft text-danger-ink ring-danger-line',
                )}
              >
                {d}
                <button onClick={() => onChange(values.filter((v) => v !== d))} className="rounded p-0.5 hover:bg-black/5" aria-label={`Remove ${d}`}>
                  <X className="h-3.5 w-3.5" />
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-4 text-sm text-slate-400">No domains yet.</p>
        )}
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------------------

const AUDIT_ACTIONS = [
  'POLICY_UPDATED',
  'REPORT_APPROVED',
  'REPORT_FLAGGED',
  'REPORT_REJECTED',
  'REPORT_SUBMITTED',
  'SCAN_CREATED',
  'SCREENSHOT_URL_ISSUED',
  'AUTH_LOGIN',
  'AUTH_LOGIN_FAILED',
  'AUTH_REFRESH_REUSE_DETECTED',
];

function actionTone(action: string): string {
  if (action.includes('FAILED') || action.includes('REUSE') || action.includes('REJECTED')) return 'text-danger-ink bg-danger-soft';
  if (action.startsWith('POLICY') || action.includes('FLAGGED')) return 'text-suspicious-ink bg-suspicious-soft';
  if (action.includes('APPROVED')) return 'text-safe-ink bg-safe-soft';
  return 'text-slate-600 bg-slate-100';
}

function AuditTrail({ refreshKey }: { refreshKey: number }) {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState('');
  const limit = 15;
  const logs = useAsync(() => adminApi.auditLogs({ page, limit, action: action || undefined }), [page, action, refreshKey]);
  const pages = logs.data ? Math.max(1, Math.ceil(logs.data.total / limit)) : 1;

  return (
    <Card className="mt-6">
      <CardHeader
        title="Audit trail"
        subtitle="Immutable record of security-relevant events (no raw user content)"
        icon={<History className="h-5 w-5" />}
        action={
          <select className="input w-auto py-1.5 font-mono text-xs" value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} aria-label="Filter by action">
            <option value="">ALL_ACTIONS</option>
            {AUDIT_ACTIONS.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
        }
      />
      {logs.loading ? (
        <Spinner />
      ) : logs.error ? (
        <div className="p-5"><ErrorBanner error={logs.error} onRetry={logs.reload} /></div>
      ) : !logs.data?.items.length ? (
        <EmptyState title="No audit events" />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] font-mono text-[12.5px]">
            <thead>
              <tr className="border-b border-line bg-slate-50 text-left text-[11px] uppercase tracking-wider text-slate-500">
                <th className="px-5 py-2 font-medium">Timestamp (UTC)</th>
                <th className="px-3 py-2 font-medium">Action</th>
                <th className="px-3 py-2 font-medium">Actor</th>
                <th className="px-3 py-2 font-medium">Target</th>
                <th className="px-5 py-2 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {logs.data.items.map((log) => (
                <tr key={log.id} className="align-top hover:bg-slate-50/70">
                  <td className="whitespace-nowrap px-5 py-2.5 text-slate-600" title={timeAgo(log.createdAt)}>{isoStamp(log.createdAt)}</td>
                  <td className="px-3 py-2.5"><span className={cn('rounded px-1.5 py-0.5 text-[11px] font-semibold', actionTone(log.action))}>{log.action}</span></td>
                  <td className="px-3 py-2.5 text-navy-700">{log.actorEmail ?? <span className="text-slate-400">anonymous</span>}</td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-slate-600">
                    {log.targetType ? <>{log.targetType}<span className="text-slate-400">#{log.targetId ? shortId(log.targetId) : '—'}</span></> : '—'}
                  </td>
                  <td className="max-w-[360px] px-5 py-2.5 text-slate-500">
                    {Object.keys(log.metadata ?? {}).length ? (
                      <details>
                        <summary className="cursor-pointer truncate hover:text-navy">{JSON.stringify(log.metadata)}</summary>
                        <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded bg-navy p-3 text-[11px] text-slate-100">{JSON.stringify(log.metadata, null, 2)}</pre>
                      </details>
                    ) : (
                      '—'
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {logs.data && logs.data.total > limit && (
        <div className="flex items-center justify-between border-t border-line px-5 py-3 text-sm">
          <span className="tabular font-mono text-xs text-slate-500">page {page}/{pages} · {logs.data.total} events</span>
          <div className="flex gap-2">
            <Button variant="secondary" size="sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Previous</Button>
            <Button variant="secondary" size="sm" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>Next</Button>
          </div>
        </div>
      )}
    </Card>
  );
}
