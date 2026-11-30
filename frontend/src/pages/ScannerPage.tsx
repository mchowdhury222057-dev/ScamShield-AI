import { useRef, useState, type DragEvent } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ChevronRight,
  Fingerprint,
  ImageUp,
  Link2,
  ListChecks,
  MessageSquareText,
  ScanSearch,
  ScanText,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import { scanApi } from '../api/endpoints';
import type { Channel } from '../api/types';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, EmptyState, ErrorBanner, Notice, SegmentedControl, Spinner, VerdictBadge } from '../components/ui/primitives';
import { RedactedText } from '../components/Redacted';
import { DEMO_TEXTS, DEMO_URLS } from '../data/demoScams';
import { cn, timeAgo } from '../lib/format';
import { useAsync } from '../lib/hooks';
import { CHANNEL_META, categoryLabel } from '../lib/meta';

type Mode = 'TEXT' | 'URL' | 'SCREENSHOT';
const MAX_TEXT = 20_000;
const MAX_FILE = 10 * 1024 * 1024;
const ACCEPTED = ['image/png', 'image/jpeg', 'image/webp'];
const TEXT_CHANNELS: Channel[] = ['SMS', 'EMAIL', 'MESSAGING_APP', 'SOCIAL_MEDIA', 'OTHER'];

export interface PreviewState {
  type: 'TEXT' | 'URL';
  content: string;
  channel?: Channel;
}

export default function ScannerPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const restored = (location.state as { restore?: PreviewState } | null)?.restore;

  const [mode, setMode] = useState<Mode>(restored?.type ?? 'TEXT');
  const [text, setText] = useState(restored?.type === 'TEXT' ? restored.content : '');
  const [channel, setChannel] = useState<Channel>(restored?.channel ?? 'SMS');
  const [url, setUrl] = useState(restored?.type === 'URL' ? restored.content : '');
  const [file, setFile] = useState<File | null>(null);
  const [filePreview, setFilePreview] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<unknown>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const recent = useAsync(() => scanApi.list({ limit: 5 }), []);

  function acceptFile(f: File | undefined) {
    setFileError(null);
    setUploadError(null);
    if (!f) return;
    if (!ACCEPTED.includes(f.type)) return setFileError('Only PNG, JPG or WEBP screenshots are supported.');
    if (f.size > MAX_FILE) return setFileError('Screenshot must be 10 MB or smaller.');
    if (filePreview) URL.revokeObjectURL(filePreview);
    setFile(f);
    setFilePreview(URL.createObjectURL(f));
  }

  function clearFile() {
    if (filePreview) URL.revokeObjectURL(filePreview);
    setFile(null);
    setFilePreview(null);
    if (fileInput.current) fileInput.current.value = '';
  }

  function onDrop(e: DragEvent) {
    e.preventDefault();
    setDragging(false);
    acceptFile(e.dataTransfer.files?.[0]);
  }

  function goPreview() {
    const state: PreviewState = mode === 'URL' ? { type: 'URL', content: url.trim() } : { type: 'TEXT', content: text, channel };
    navigate('/scan/preview', { state });
  }

  async function analyzeScreenshot() {
    if (!file) return;
    setUploading(true);
    setUploadError(null);
    try {
      const scan = await scanApi.screenshot(file);
      clearFile();
      navigate(`/scan/${scan.id}/ocr`);
    } catch (err) {
      setUploadError(err);
    } finally {
      setUploading(false);
    }
  }

  const canContinue = mode === 'TEXT' ? text.trim().length > 0 && text.length <= MAX_TEXT : mode === 'URL' ? url.trim().length >= 3 : Boolean(file);

  return (
    <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_340px]">
      <div className="min-w-0">
        <div className="mb-6">
          <p className="mb-1 text-xs font-semibold uppercase tracking-wider text-primary">Multi-modal scanner</p>
          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">Is this a scam?</h1>
          <p className="mt-2 max-w-2xl text-slate-500">
            Paste a message, drop in a link or upload a screenshot. Personal data is stripped out before our engine reads anything.
          </p>
        </div>

        <Card className="overflow-hidden">
          <div className="border-b border-line bg-slate-50/60 p-3 sm:p-4">
            <SegmentedControl<Mode>
              ariaLabel="Scan type"
              value={mode}
              onChange={setMode}
              options={[
                { value: 'TEXT', label: 'Text / SMS / Email', icon: <MessageSquareText className="h-4 w-4" /> },
                { value: 'URL', label: 'Suspicious URL', icon: <Link2 className="h-4 w-4" /> },
                { value: 'SCREENSHOT', label: 'Screenshot', icon: <ImageUp className="h-4 w-4" /> },
              ]}
            />
          </div>

          <div className="space-y-5 p-4 sm:p-6">
            {mode === 'TEXT' && (
              <>
                <div className="flex flex-wrap items-end gap-3">
                  <div className="w-full sm:w-56">
                    <label className="label" htmlFor="channel">Where did you get it?</label>
                    <select id="channel" className="input" value={channel} onChange={(e) => setChannel(e.target.value as Channel)}>
                      {TEXT_CHANNELS.map((c) => (
                        <option key={c} value={c}>{CHANNEL_META[c].label}</option>
                      ))}
                    </select>
                  </div>
                </div>
                <div>
                  <label className="label" htmlFor="message">Message</label>
                  <textarea
                    id="message"
                    className="input min-h-[180px] resize-y font-sans leading-relaxed"
                    placeholder="Paste the full SMS, email or chat message here…"
                    value={text}
                    onChange={(e) => setText(e.target.value)}
                    maxLength={MAX_TEXT}
                  />
                  <p className={cn('tabular mt-1 text-right text-xs', text.length > MAX_TEXT * 0.9 ? 'text-suspicious-ink' : 'text-slate-400')}>
                    {text.length.toLocaleString()} / {MAX_TEXT.toLocaleString()}
                  </p>
                </div>
                <DemoChips
                  items={DEMO_TEXTS.map((d) => ({ label: d.label, onClick: () => { setText(d.content); setChannel(d.channel); } }))}
                />
              </>
            )}

            {mode === 'URL' && (
              <>
                <div>
                  <label className="label" htmlFor="url">Link</label>
                  <input
                    id="url"
                    className="input font-mono text-[13px]"
                    placeholder="https://example.com/login"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    spellCheck={false}
                    autoComplete="off"
                    inputMode="url"
                  />
                  <p className="mt-1.5 text-xs text-slate-500">We never open the link — it is inspected for look-alike domains, hidden destinations and other tricks.</p>
                </div>
                <DemoChips items={DEMO_URLS.map((d) => ({ label: d.label, onClick: () => setUrl(d.url) }))} />
              </>
            )}

            {mode === 'SCREENSHOT' && (
              <div>
                {!file ? (
                  <div
                    onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
                    onDragLeave={() => setDragging(false)}
                    onDrop={onDrop}
                    className={cn(
                      'flex flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-12 text-center transition',
                      dragging ? 'border-primary bg-primary-soft' : 'border-line bg-slate-50/60',
                    )}
                  >
                    <div className="mb-3 rounded-full bg-white p-3 shadow-sm ring-1 ring-line">
                      <Upload className="h-6 w-6 text-primary" aria-hidden />
                    </div>
                    <p className="font-medium text-navy">Drop a screenshot here</p>
                    <p className="mt-1 text-sm text-slate-500">PNG, JPG or WEBP · up to 10 MB</p>
                    <Button variant="secondary" className="mt-4" onClick={() => fileInput.current?.click()}>
                      Choose file
                    </Button>
                    <input ref={fileInput} type="file" accept={ACCEPTED.join(',')} className="sr-only" onChange={(e) => acceptFile(e.target.files?.[0])} />
                  </div>
                ) : (
                  <div className="flex flex-col gap-4 rounded-xl border border-line p-4 sm:flex-row sm:items-center">
                    {filePreview && <img src={filePreview} alt="Selected screenshot" className="h-40 w-full rounded-lg border border-line object-contain sm:h-28 sm:w-28" />}
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-medium text-navy">{file.name}</p>
                      <p className="tabular text-sm text-slate-500">{(file.size / 1024).toFixed(0)} KB · {file.type.replace('image/', '').toUpperCase()}</p>
                      <p className="mt-2 text-xs text-slate-500">Text is extracted with OCR, personal data is redacted line by line, and the image is stored privately.</p>
                    </div>
                    <Button variant="ghost" size="sm" onClick={clearFile} icon={<X className="h-4 w-4" />}>
                      Remove
                    </Button>
                  </div>
                )}
                {fileError && <p className="mt-2 text-sm text-danger-ink" role="alert">{fileError}</p>}
                {uploadError ? <ErrorBanner className="mt-3" error={uploadError} /> : null}
              </div>
            )}

            <div className="flex flex-col-reverse gap-3 border-t border-line pt-5 sm:flex-row sm:items-center sm:justify-between">
              <p className="flex items-center gap-1.5 text-xs text-slate-500">
                <Fingerprint className="h-3.5 w-3.5 text-primary" aria-hidden />
                OTPs, phone numbers, accounts, IDs and emails are masked automatically.
              </p>
              {mode === 'SCREENSHOT' ? (
                <Button size="lg" disabled={!canContinue} loading={uploading} onClick={analyzeScreenshot} icon={<ScanText className="h-5 w-5" />}>
                  {uploading ? 'Reading screenshot…' : 'Analyze screenshot'}
                </Button>
              ) : (
                <Button size="lg" disabled={!canContinue} onClick={goPreview} icon={<ScanSearch className="h-5 w-5" />}>
                  Preview redaction <ArrowRight className="h-4 w-4" />
                </Button>
              )}
            </div>
          </div>
        </Card>
      </div>

      <aside className="space-y-6">
        <Card>
          <CardHeader title="Recent scans" icon={<ListChecks className="h-5 w-5" />} />
          {recent.loading ? (
            <Spinner />
          ) : recent.error ? (
            <div className="p-4"><ErrorBanner error={recent.error} onRetry={recent.reload} /></div>
          ) : !recent.data?.items.length ? (
            <EmptyState title="No scans yet" description="Your scan history will appear here." />
          ) : (
            <ul className="divide-y divide-line">
              {recent.data.items.map((s) => (
                <li key={s.id}>
                  <Link to={s.scanType === 'SCREENSHOT' ? `/scan/${s.id}/ocr` : `/scan/${s.id}/verdict`} className="group flex items-start gap-3 px-5 py-3 hover:bg-slate-50">
                    <div className="min-w-0 flex-1">
                      <div className="mb-1 flex items-center gap-2">
                        <VerdictBadge verdict={s.verdict} size="sm" />
                        <span className="tabular font-mono text-xs text-slate-500">{s.riskScore}/100</span>
                      </div>
                      <p className="line-clamp-2 text-sm text-navy-700">
                        <RedactedText text={s.preview} compact />
                      </p>
                      <p className="mt-1 text-xs text-slate-400">
                        {categoryLabel(s.threatCategory)} · {timeAgo(s.createdAt)}
                      </p>
                    </div>
                    <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-slate-300 group-hover:text-primary" aria-hidden />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card className="p-5">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <Sparkles className="h-4 w-4 text-primary" aria-hidden /> How it works
          </h2>
          <ol className="mt-4 space-y-3 text-sm">
            {[
              ['Redact', 'Personal data is replaced with tokens like [OTP_REDACTED].'],
              ['Analyze', 'Weighted heuristics score urgency, impersonation, lures and link tricks.'],
              ['Act', 'Get a 0–100 risk score, the exact red flags, and next steps.'],
            ].map(([t, d], i) => (
              <li key={t} className="flex gap-3">
                <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-primary-soft font-mono text-xs font-semibold text-primary">{i + 1}</span>
                <span><span className="font-medium text-navy">{t}.</span> <span className="text-slate-500">{d}</span></span>
              </li>
            ))}
          </ol>
          <Notice className="mt-4">Seen this scam before? Check the <Link to="/radar" className="font-semibold underline">Community Scam Radar</Link>.</Notice>
        </Card>
      </aside>
    </div>
  );
}

function DemoChips({ items }: { items: { label: string; onClick: () => void }[] }) {
  return (
    <div>
      <p className="mb-2 text-xs font-medium uppercase tracking-wider text-slate-400">Try an example</p>
      <div className="flex flex-wrap gap-2">
        {items.map((i) => (
          <button key={i.label} type="button" onClick={i.onClick} className="rounded-full border border-line bg-white px-3 py-1 text-sm text-navy-700 transition hover:border-primary hover:bg-primary-soft hover:text-primary">
            {i.label}
          </button>
        ))}
      </div>
    </div>
  );
}
