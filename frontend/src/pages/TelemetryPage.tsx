import { useState } from 'react';
import { Activity, CircleCheck, Flag, Inbox, RefreshCw, ScanSearch, ShieldX, TriangleExclamationPoint, CircleX } from 'lucide-react';
import { errorMessage } from '../api/client';
import { adminApi } from '../api/endpoints';
import type { Report, ReportStatus } from '../api/types';
import { KpiCard, ScanThreatChart, VerdictMixBar } from '../components/charts';
import { RedactedText, RedactionSummary } from '../components/Redacted';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, Chip, EmptyState, ErrorBanner, PageHeader, Spinner } from '../components/ui/primitives';
import { useToast } from '../components/ui/Toast';
import { cn, timeAgo } from '../lib/format';
import { useAsync } from '../lib/hooks';
import { CHANNEL_META, categoryLabel } from '../lib/meta';

const QUEUE_TABS: { value: ReportStatus; label: string }[] = [
  { value: 'PENDING', label: 'Pending review' },
  { value: 'FLAGGED', label: 'Flagged' },
  { value: 'REJECTED', label: 'Rejected' },
];

export default function TelemetryPage() {
  const telemetry = useAsync(() => adminApi.telemetry(), []);
  const t = telemetry.data;

  return (
    <div>
      <PageHeader
        eyebrow="Security operations"
        title="SOC Threat Telemetry"
        description="Scan volume, detection outcomes and the community moderation queue for the last 7 days."
        actions={<Button variant="secondary" onClick={telemetry.reload} loading={telemetry.loading} icon={<RefreshCw className="h-4 w-4" />}>Refresh</Button>}
      />

      {telemetry.error ? <ErrorBanner className="mb-6" error={telemetry.error} onRetry={telemetry.reload} /> : null}

      <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard label="Scans (7 days)" value={t ? t.kpis.totalScans7d.toLocaleString() : '—'} caption="Text, URL and screenshot scans" icon={<ScanSearch className="h-5 w-5" />} />
        <KpiCard label="Threats detected" value={t ? t.kpis.threatsDetected7d.toLocaleString() : '—'} caption="Suspicious + high-risk verdicts" icon={<TriangleExclamationPoint className="h-5 w-5" />} tone="warning" />
        <KpiCard label="High-risk rate" value={t ? `${t.kpis.highRiskRate}%` : '—'} caption="Share of scans rated HIGH_RISK_SCAM" icon={<ShieldX className="h-5 w-5" />} tone="danger" />
        <KpiCard label="Pending reports" value={t ? t.kpis.pendingReports.toLocaleString() : '—'} caption={<a href="#moderation" className="text-primary hover:underline">Review the queue ↓</a>} icon={<Inbox className="h-5 w-5" />} />
      </div>

      <div className="mb-6 grid gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader title="Scans vs. threats" subtitle="Daily counts, last 7 days (UTC)" icon={<Activity className="h-5 w-5" />} />
          <div className="p-5">{t ? <ScanThreatChart data={t.daily} /> : telemetry.loading ? <Spinner /> : null}</div>
        </Card>
        <Card>
          <CardHeader title="Verdict mix" subtitle="All scans, last 7 days" />
          <div className="p-5">{t ? <VerdictMixBar mix={t.verdictMix} /> : telemetry.loading ? <Spinner /> : null}</div>
        </Card>
      </div>

      <ModerationQueue onChanged={telemetry.reload} />
    </div>
  );
}

function ModerationQueue({ onChanged }: { onChanged: () => void }) {
  const toast = useToast();
  const [status, setStatus] = useState<ReportStatus>('PENDING');
  const queue = useAsync(() => adminApi.moderation(status), [status]);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);

  async function act(report: Report, action: 'APPROVE' | 'FLAG' | 'REJECT') {
    setBusy(`${report.id}:${action}`);
    try {
      await adminApi.moderate(report.id, action, notes[report.id]);
      queue.setData((prev) => ({ items: (prev?.items ?? []).filter((r) => r.id !== report.id) }));
      toast(action === 'APPROVE' ? 'Published to the Community Scam Radar.' : action === 'FLAG' ? 'Report flagged for follow-up.' : 'Report rejected.');
      onChanged();
    } catch (err) {
      toast(errorMessage(err), 'error');
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card>
      <div id="moderation" className="scroll-mt-24" />
      <CardHeader
        title="Moderation queue"
        subtitle="Community reports are published only after SOC review. Content is already redacted."
        icon={<Inbox className="h-5 w-5" />}
        action={
          <div className="hidden rounded-lg bg-slate-100 p-0.5 sm:flex" role="tablist" aria-label="Queue">
            {QUEUE_TABS.map((tab) => (
              <button
                key={tab.value}
                role="tab"
                aria-selected={status === tab.value}
                onClick={() => setStatus(tab.value)}
                className={cn('rounded-md px-3 py-1 text-xs font-medium', status === tab.value ? 'bg-white text-navy shadow-sm' : 'text-slate-500')}
              >
                {tab.label}
              </button>
            ))}
          </div>
        }
      />
      <div className="border-b border-line px-5 py-2 sm:hidden">
        <select className="input" aria-label="Queue" value={status} onChange={(e) => setStatus(e.target.value as ReportStatus)}>
          {QUEUE_TABS.map((tab) => <option key={tab.value} value={tab.value}>{tab.label}</option>)}
        </select>
      </div>

      {queue.loading ? (
        <Spinner />
      ) : queue.error ? (
        <div className="p-5"><ErrorBanner error={queue.error} onRetry={queue.reload} /></div>
      ) : !queue.data?.items.length ? (
        <EmptyState icon={<CircleCheck className="h-6 w-6 text-safe-ink" />} title="Queue is clear" description={status === 'PENDING' ? 'No reports are waiting for review.' : 'Nothing here.'} />
      ) : (
        <ul className="divide-y divide-line">
          {queue.data.items.map((r) => {
            const ChannelIcon = CHANNEL_META[r.channel].icon;
            return (
              <li key={r.id} className="grid gap-4 px-5 py-5 lg:grid-cols-[minmax(0,1fr)_300px]">
                <div className="min-w-0">
                  <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                    <Chip><ChannelIcon className="h-3.5 w-3.5" aria-hidden />{CHANNEL_META[r.channel].label}</Chip>
                    <Chip className="bg-danger-soft text-danger-ink">{categoryLabel(r.threatCategory)}</Chip>
                    <span>by {r.reporterName ?? 'deleted user'} · {timeAgo(r.createdAt)}</span>
                    <span className="font-mono text-[11px] text-slate-400">#{r.id.slice(0, 8)}</span>
                  </div>
                  <h3 className="font-sans text-base font-semibold text-navy"><RedactedText text={r.title} compact /></h3>
                  <p className="mt-1.5 text-sm leading-6 text-navy-700"><RedactedText text={r.sanitizedContent} compact /></p>
                  {r.indicator && (
                    <p className="mt-2 font-mono text-[13px] text-danger-ink">IOC: <RedactedText text={r.indicator} compact /></p>
                  )}
                  <div className="mt-3"><RedactionSummary counts={r.redactionCounts} emptyLabel="No personal data was redacted" /></div>
                  {r.moderationNote && <p className="mt-3 text-sm italic text-slate-500">Note: {r.moderationNote}</p>}
                </div>
                <div className="space-y-2">
                  <label className="sr-only" htmlFor={`note-${r.id}`}>Moderation note</label>
                  <input
                    id={`note-${r.id}`}
                    className="input"
                    placeholder="Optional note (audit-logged)"
                    maxLength={500}
                    value={notes[r.id] ?? ''}
                    onChange={(e) => setNotes((n) => ({ ...n, [r.id]: e.target.value }))}
                  />
                  <Button variant="success" className="w-full" loading={busy === `${r.id}:APPROVE`} disabled={Boolean(busy)} onClick={() => act(r, 'APPROVE')} icon={<CircleCheck className="h-4 w-4" />}>
                    Approve & Publish
                  </Button>
                  <div className="grid grid-cols-2 gap-2">
                    {r.status !== 'FLAGGED' && (
                      <Button variant="warning" loading={busy === `${r.id}:FLAG`} disabled={Boolean(busy)} onClick={() => act(r, 'FLAG')} icon={<Flag className="h-4 w-4" />}>
                        Flag
                      </Button>
                    )}
                    {r.status !== 'REJECTED' && (
                      <Button variant="secondary" className="text-danger-ink" loading={busy === `${r.id}:REJECT`} disabled={Boolean(busy)} onClick={() => act(r, 'REJECT')} icon={<CircleX className="h-4 w-4" />}>
                        Reject
                      </Button>
                    )}
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}
