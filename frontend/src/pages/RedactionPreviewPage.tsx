import { useState } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { ArrowLeft, EyeOff, Fingerprint, Lock, ScanSearch, ShieldCheck } from 'lucide-react';
import { scanApi } from '../api/endpoints';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, ErrorBanner, PageHeader, Spinner } from '../components/ui/primitives';
import { HighlightedRaw, RedactedText, RedactionSummary } from '../components/Redacted';
import { useAsync } from '../lib/hooks';
import { CHANNEL_META } from '../lib/meta';
import type { PreviewState } from './ScannerPage';

export default function RedactionPreviewPage() {
  const location = useLocation();
  const state = location.state as PreviewState | null;
  // Raw input is passed via router state only (never persisted in browser storage).
  if (!state?.content) return <Navigate to="/" replace />;
  return <Preview state={state} />;
}

function Preview({ state }: { state: PreviewState }) {
  const navigate = useNavigate();
  const preview = useAsync((signal) => scanApi.redactPreview(state.type, state.content, signal), [state.type, state.content]);
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<unknown>(null);

  async function analyze() {
    setAnalyzing(true);
    setAnalyzeError(null);
    try {
      const scan = state.type === 'URL' ? await scanApi.url(state.content) : await scanApi.text(state.content, state.channel);
      navigate(`/scan/${scan.id}/verdict`, { replace: true });
    } catch (err) {
      setAnalyzeError(err);
      setAnalyzing(false);
    }
  }

  const total = preview.data ? Object.values(preview.data.countsByType).reduce((a, b) => a + (b ?? 0), 0) : 0;

  return (
    <div>
      <PageHeader
        eyebrow="Step 2 of 3 · Redaction preview"
        title="Review what our engine will see"
        description="Sensitive values are replaced with tokens before analysis. The original is encrypted at rest and only visible to you."
        actions={
          <Link to="/" state={{ restore: state }} className="inline-flex h-10 items-center gap-2 rounded-lg border border-line bg-white px-4 text-sm font-medium text-navy hover:bg-slate-50">
            <ArrowLeft className="h-4 w-4" /> Edit input
          </Link>
        }
      />

      {preview.loading ? (
        <Card><Spinner label="Detecting personal data…" /></Card>
      ) : preview.error ? (
        <ErrorBanner error={preview.error} onRetry={preview.reload} />
      ) : preview.data ? (
        <>
          <Card className="mb-6 p-4 sm:p-5">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-3">
                <span className={total ? 'rounded-full bg-primary-soft p-2 text-primary' : 'rounded-full bg-safe-soft p-2 text-safe-ink'}>
                  {total ? <Fingerprint className="h-5 w-5" aria-hidden /> : <ShieldCheck className="h-5 w-5" aria-hidden />}
                </span>
                <div>
                  <p className="font-heading font-semibold text-navy">
                    {total ? `${total} sensitive value${total === 1 ? '' : 's'} will be redacted` : 'No personal data detected'}
                  </p>
                  <p className="text-sm text-slate-500">
                    {state.type === 'URL' ? 'Suspicious URL' : `${CHANNEL_META[state.channel ?? 'OTHER'].label} message`} · {state.content.length.toLocaleString()} characters
                  </p>
                </div>
              </div>
              <RedactionSummary counts={preview.data.countsByType} emptyLabel="" />
            </div>
          </Card>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card className="flex flex-col">
              <CardHeader
                title="Original input"
                subtitle="Highlighted values are removed before analysis"
                icon={<Lock className="h-5 w-5" />}
                action={<span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-500">AES-256-GCM</span>}
              />
              <div className="flex-1 p-5 text-[15px] leading-7 text-navy-700">
                <HighlightedRaw text={state.content} spans={preview.data.spans} className={state.type === 'URL' ? 'break-all font-mono text-sm' : ''} />
              </div>
            </Card>

            <Card className="flex flex-col border-primary-ring ring-1 ring-primary-ring">
              <CardHeader title="Sanitized for analysis" subtitle="Exactly what the AI engine reads and what can ever be shared" icon={<EyeOff className="h-5 w-5" />} />
              <div className="flex-1 p-5 text-[15px] leading-7 text-navy-700">
                <RedactedText text={preview.data.sanitizedText} className={state.type === 'URL' ? 'break-all font-mono text-sm' : ''} />
              </div>
            </Card>
          </div>

          {analyzeError ? <ErrorBanner className="mt-6" error={analyzeError} /> : null}

          <div className="mt-6 flex flex-col-reverse items-stretch justify-end gap-3 sm:flex-row sm:items-center">
            <p className="text-xs text-slate-500 sm:mr-auto">Redaction rules are set by your organization’s security policy.</p>
            <Button size="lg" onClick={analyze} loading={analyzing} icon={<ScanSearch className="h-5 w-5" />}>
              {analyzing ? 'Analyzing…' : 'Run risk analysis'}
            </Button>
          </div>
        </>
      ) : null}
    </div>
  );
}
