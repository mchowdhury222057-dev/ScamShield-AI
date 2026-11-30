import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Bot, Eye, EyeOff, FileText, Gauge, ListChecks, Megaphone, ScanSearch, ScanText, ShieldCheck, TriangleExclamationPoint } from 'lucide-react';
import { scanApi } from '../api/endpoints';
import type { Scan } from '../api/types';
import { AdvisorDrawer } from '../components/AdvisorDrawer';
import { RedFlagList } from '../components/RedFlagList';
import { RedactedText, RedactionSummary } from '../components/Redacted';
import { ReportScamModal } from '../components/ReportScamModal';
import { RiskGauge } from '../components/RiskGauge';
import { SafetyChecklist } from '../components/SafetyChecklist';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, EmptyState, ErrorBanner, Spinner } from '../components/ui/primitives';
import { cn, formatDateTime, shortId } from '../lib/format';
import { useAsync } from '../lib/hooks';
import { CHANNEL_META, VERDICT_META, categoryLabel } from '../lib/meta';

export default function VerdictPage() {
  const { id = '' } = useParams();
  const scan = useAsync(() => scanApi.get(id), [id]);

  if (scan.loading) return <Spinner label="Loading verdict…" className="min-h-[40vh]" />;
  if (scan.error || !scan.data) return <ErrorBanner error={scan.error ?? new Error('Scan not found')} onRetry={scan.reload} />;
  return <Verdict scan={scan.data} />;
}

function VerdictBanner({ scan }: { scan: Scan }) {
  const meta = VERDICT_META[scan.verdict];
  const Icon = meta.icon;
  const top = scan.redFlags[0];
  return (
    <section className={cn('mb-6 overflow-hidden rounded-2xl border', meta.banner)} aria-label="Verdict">
      <div className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:p-6">
        <span className="grid h-14 w-14 shrink-0 place-items-center rounded-2xl bg-white shadow-sm" style={{ color: meta.hex }}>
          <Icon className="h-8 w-8" aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <p className={cn('text-xs font-semibold uppercase tracking-wider', meta.ink)}>Verdict · {meta.label}</p>
          <h1 className="mt-0.5 text-2xl font-bold tracking-tight sm:text-3xl">{meta.headline}</h1>
          <p className="mt-1 text-sm text-navy-700">
            {scan.verdict === 'SAFE'
              ? 'We did not find strong scam indicators, but stay alert for unexpected requests.'
              : <>Primary threat: <strong>{categoryLabel(scan.threatCategory)}</strong>{top ? <> — {top.label.toLowerCase()}.</> : '.'}</>}
          </p>
        </div>
        <dl className="grid shrink-0 grid-cols-3 gap-4 rounded-xl bg-white/70 px-4 py-3 text-center sm:grid-cols-1 sm:text-right">
          <div>
            <dt className="text-[11px] uppercase tracking-wider text-slate-500">Risk score</dt>
            <dd className="tabular font-mono text-2xl font-semibold text-navy">{scan.riskScore}<span className="text-sm text-slate-400">/100</span></dd>
          </div>
          <div className="sm:hidden">
            <dt className="text-[11px] uppercase tracking-wider text-slate-500">Red flags</dt>
            <dd className="tabular font-mono text-2xl font-semibold text-navy">{scan.redFlags.length}</dd>
          </div>
          <div className="sm:hidden">
            <dt className="text-[11px] uppercase tracking-wider text-slate-500">Redacted</dt>
            <dd className="tabular font-mono text-2xl font-semibold text-navy">
              {Object.values(scan.redactionCounts).reduce((a, b) => a + (b ?? 0), 0)}
            </dd>
          </div>
        </dl>
      </div>
    </section>
  );
}

function Verdict({ scan }: { scan: Scan }) {
  const [advisorOpen, setAdvisorOpen] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const [showRaw, setShowRaw] = useState(false);
  const isUrl = scan.scanType === 'URL';
  const features = scan.urlFeatures as Record<string, unknown> | null;

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-500">
        <Link to="/" className="font-medium text-primary hover:underline">Scanner</Link>
        <span aria-hidden>/</span>
        <span>Scan <span className="font-mono text-xs">{shortId(scan.id)}</span></span>
        <span className="hidden sm:inline" aria-hidden>·</span>
        <span>{scan.scanType === 'URL' ? 'URL' : scan.scanType === 'SCREENSHOT' ? 'Screenshot' : CHANNEL_META[scan.channel ?? 'OTHER'].label} · {formatDateTime(scan.createdAt)}</span>
      </div>

      <VerdictBanner scan={scan} />

      <div className="mb-6 flex flex-wrap gap-2">
        <Button onClick={() => setAdvisorOpen(true)} icon={<Bot className="h-4 w-4" />}>Ask the AI Risk Advisor</Button>
        {scan.verdict !== 'SAFE' && scan.isOwner && (
          <Button variant="secondary" onClick={() => setReportOpen(true)} icon={<Megaphone className="h-4 w-4" />}>Report to Scam Radar</Button>
        )}
        {scan.scanType === 'SCREENSHOT' && (
          <Link to={`/scan/${scan.id}/ocr`} className="inline-flex h-10 items-center gap-2 rounded-lg border border-line bg-white px-4 text-sm font-medium text-navy hover:bg-slate-50">
            <ScanText className="h-4 w-4" /> Screenshot breakdown
          </Link>
        )}
        <Link to="/" className="inline-flex h-10 items-center gap-2 rounded-lg px-4 text-sm font-medium text-navy-700 hover:bg-slate-100">
          <ScanSearch className="h-4 w-4" /> New scan
        </Link>
      </div>

      <div className="grid gap-6 lg:grid-cols-[360px_minmax(0,1fr)]">
        <div className="space-y-6">
          <Card>
            <CardHeader title="Risk gauge" subtitle={`Policy v${scan.policyVersion} thresholds`} icon={<Gauge className="h-5 w-5" />} />
            <div className="px-5 py-6">
              <RiskGauge score={scan.riskScore} verdict={scan.verdict} safeMax={scan.thresholds.safeMaxScore} highRiskMin={scan.thresholds.highRiskMinScore} />
            </div>
          </Card>

          <Card>
            <CardHeader title="Safety checklist" subtitle="Tick off each step as you go" icon={<ListChecks className="h-5 w-5" />} />
            <SafetyChecklist scanId={scan.id} items={scan.recommendations} />
          </Card>
        </div>

        <div className="min-w-0 space-y-6">
          <Card>
            <CardHeader
              title="Why we flagged this"
              subtitle={scan.redFlags.length ? 'Signals ranked by their weight in the risk score' : undefined}
              icon={<TriangleExclamationPoint className="h-5 w-5" />}
              action={scan.redFlags.length ? <span className="tabular rounded-md bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-600">{scan.redFlags.length} signals</span> : undefined}
            />
            {scan.redFlags.length ? (
              <RedFlagList flags={scan.redFlags} />
            ) : (
              <EmptyState icon={<ShieldCheck className="h-6 w-6 text-safe-ink" />} title="No red flags raised" description="None of our scam signals matched this content." />
            )}
          </Card>

          <Card>
            <CardHeader
              title={isUrl ? 'Analyzed link' : 'Analyzed content'}
              subtitle="Personal data was replaced before analysis"
              icon={<FileText className="h-5 w-5" />}
              action={
                scan.isOwner && scan.rawInput ? (
                  <Button variant="ghost" size="sm" onClick={() => setShowRaw((v) => !v)} icon={showRaw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}>
                    {showRaw ? 'Hide original' : 'Show original'}
                  </Button>
                ) : undefined
              }
            />
            <div className="space-y-4 p-5">
              <p className={cn('rounded-lg bg-slate-50 p-4 text-[15px] leading-7 text-navy-700 ring-1 ring-inset ring-line', isUrl && 'break-all font-mono text-sm')}>
                {showRaw && scan.rawInput ? <span className="whitespace-pre-wrap">{scan.rawInput}</span> : <RedactedText text={scan.sanitizedInput} />}
              </p>
              {showRaw && <p className="text-xs text-suspicious-ink">Original shown only to you. It is stored encrypted and never shared.</p>}
              <RedactionSummary counts={scan.redactionCounts} />
              {isUrl && features && <UrlFacts features={features} />}
            </div>
          </Card>
        </div>
      </div>

      <AdvisorDrawer scan={scan} open={advisorOpen} onClose={() => setAdvisorOpen(false)} />
      <ReportScamModal
        open={reportOpen}
        onClose={() => setReportOpen(false)}
        prefill={{
          title: `${categoryLabel(scan.threatCategory)} ${scan.scanType === 'URL' ? 'link' : 'message'}`,
          channel: scan.channel ?? 'OTHER',
          threatCategory: scan.threatCategory,
          content: scan.sanitizedInput,
          indicator: typeof features?.registered_domain === 'string' ? features.registered_domain : undefined,
          scanId: scan.id,
        }}
      />
    </div>
  );
}

function UrlFacts({ features }: { features: Record<string, unknown> }) {
  const rows: [string, unknown][] = [
    ['Hostname', features.hostname],
    ['Decoded (Unicode)', features.decoded_hostname],
    ['Registered domain', features.registered_domain],
    ['Imitates', features.typosquat_target],
    ['Edit distance', features.levenshtein_distance],
    ['HTTPS', features.uses_https === undefined ? undefined : features.uses_https ? 'yes' : 'no'],
    ['Max label entropy', features.subdomain_entropy],
    ['Policy list', features.blocklisted ? 'BLOCKLISTED' : features.allowlisted ? 'allowlisted' : undefined],
  ];
  return (
    <dl className="grid gap-x-6 gap-y-2 rounded-lg border border-line p-4 text-sm sm:grid-cols-2">
      {rows
        .filter(([, v]) => v !== undefined && v !== null && v !== '')
        .map(([k, v]) => (
          <div key={k} className="flex justify-between gap-3 border-b border-dashed border-line pb-1.5 last:border-0">
            <dt className="text-slate-500">{k}</dt>
            <dd className="truncate text-right font-mono text-[13px] text-navy">{String(v)}</dd>
          </div>
        ))}
    </dl>
  );
}
