import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowRight, Eye, ImageOff, Layers, ScanText, ZoomIn, ZoomOut } from 'lucide-react';
import { scanApi } from '../api/endpoints';
import type { OcrLine, RedFlag, Scan, Severity } from '../api/types';
import { RedactedText } from '../components/Redacted';
import { Button } from '../components/ui/Button';
import { Card, CardHeader, EmptyState, ErrorBanner, Notice, Spinner, Toggle, VerdictBadge } from '../components/ui/primitives';
import { cn, formatDateTime, shortId } from '../lib/format';
import { useAsync } from '../lib/hooks';
import { SEVERITY_META, SEVERITY_RANK, VERDICT_META, categoryLabel } from '../lib/meta';

export default function OcrBreakdownPage() {
  const { id = '' } = useParams();
  const scan = useAsync(() => scanApi.get(id), [id]);

  if (scan.loading) return <Spinner label="Loading screenshot analysis…" className="min-h-[40vh]" />;
  if (scan.error || !scan.data) return <ErrorBanner error={scan.error ?? new Error('Scan not found')} onRetry={scan.reload} />;
  if (!scan.data.ocr) {
    return (
      <Card>
        <EmptyState title="No OCR data for this scan" description="This scan was not created from a screenshot." action={<Link className="font-medium text-primary hover:underline" to={`/scan/${id}/verdict`}>Open the verdict</Link>} />
      </Card>
    );
  }
  return <Breakdown scan={scan.data} />;
}

/** Short-lived signed URL (15 min) — refreshed shortly before expiry and once on load error. */
function useSignedUrl(scanId: string, enabled: boolean) {
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const retried = useRef(false);

  const load = useCallback(async () => {
    try {
      const res = await scanApi.screenshotUrl(scanId);
      setUrl(res.signedUrl);
      setError(null);
      return new Date(res.expiresAt).getTime();
    } catch (err) {
      setError(err);
      return null;
    }
  }, [scanId]);

  useEffect(() => {
    if (!enabled) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let cancelled = false;
    const schedule = async () => {
      const expiresAt = await load();
      if (cancelled || !expiresAt) return;
      timer = setTimeout(schedule, Math.max(30_000, expiresAt - Date.now() - 60_000));
    };
    void schedule();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [enabled, load]);

  const onImageError = useCallback(() => {
    if (retried.current) return setError(new Error('Screenshot could not be loaded'));
    retried.current = true;
    void load();
  }, [load]);

  return { url, error, onImageError };
}

function lineSeverity(line: OcrLine, flagsById: Map<string, RedFlag>): Severity | null {
  let best: Severity | null = null;
  for (const id of line.flagIds) {
    const sev = flagsById.get(id)?.severity;
    if (sev && (!best || SEVERITY_RANK[sev] > SEVERITY_RANK[best])) best = sev;
  }
  return best;
}

function Breakdown({ scan }: { scan: Scan }) {
  const ocr = scan.ocr!;
  const flagsById = useMemo(() => new Map(scan.redFlags.map((f) => [f.id, f])), [scan.redFlags]);
  const image = useSignedUrl(scan.id, scan.hasScreenshot);
  const [showOverlays, setShowOverlays] = useState(true);
  const [showAllLines, setShowAllLines] = useState(false);
  const [showRaw, setShowRaw] = useState(scan.isOwner);
  const [zoom, setZoom] = useState(1);
  const [hovered, setHovered] = useState<number | null>(null);
  const lineRefs = useRef<Map<number, HTMLLIElement>>(new Map());

  const flaggedCount = ocr.lines.filter((l) => l.flagIds.length).length;
  const meta = VERDICT_META[scan.verdict];
  const aspect = ocr.width && ocr.height ? `${ocr.width} / ${ocr.height}` : '9 / 16';

  function focusLine(index: number) {
    setHovered(index);
    lineRefs.current.get(index)?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-500">
        <Link to="/" className="font-medium text-primary hover:underline">Scanner</Link>
        <span aria-hidden>/</span>
        <span>Screenshot <span className="font-mono text-xs">{shortId(scan.id)}</span> · {formatDateTime(scan.createdAt)}</span>
      </div>

      <div className={cn('mb-6 flex flex-col gap-4 rounded-2xl border p-5 sm:flex-row sm:items-center', meta.banner)}>
        <div className="flex-1">
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Screenshot OCR · risk breakdown</p>
          <h1 className="mt-1 flex flex-wrap items-center gap-3 text-2xl font-bold tracking-tight">
            {meta.headline} <VerdictBadge verdict={scan.verdict} />
          </h1>
          <p className="mt-1 text-sm text-navy-700">
            <span className="tabular font-mono">{scan.riskScore}/100</span> · {categoryLabel(scan.threatCategory)} · {flaggedCount} of {ocr.lines.length} text lines triggered red flags
          </p>
        </div>
        <Link to={`/scan/${scan.id}/verdict`} className="inline-flex h-10 items-center justify-center gap-2 rounded-lg bg-white px-4 text-sm font-medium text-navy ring-1 ring-line hover:bg-slate-50">
          Full verdict & advisor <ArrowRight className="h-4 w-4" />
        </Link>
      </div>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,1fr)]">
        {/* ---------- Forensic image viewer ---------- */}
        <Card className="flex flex-col">
          <CardHeader
            title="Forensic viewer"
            subtitle="Boxes mark the text lines that triggered red flags"
            icon={<Layers className="h-5 w-5" />}
            action={
              <div className="flex items-center gap-1">
                <Button variant="ghost" size="sm" aria-label="Zoom out" disabled={zoom <= 1} onClick={() => setZoom((z) => Math.max(1, z - 0.5))}><ZoomOut className="h-4 w-4" /></Button>
                <span className="tabular w-10 text-center font-mono text-xs text-slate-500">{zoom.toFixed(1)}×</span>
                <Button variant="ghost" size="sm" aria-label="Zoom in" disabled={zoom >= 3} onClick={() => setZoom((z) => Math.min(3, z + 0.5))}><ZoomIn className="h-4 w-4" /></Button>
              </div>
            }
          />
          <div className="flex flex-wrap gap-x-8 gap-y-3 border-b border-line px-5 py-3">
            <div className="w-full sm:w-auto"><Toggle checked={showOverlays} onChange={setShowOverlays} label="Risk overlays" /></div>
            <div className="w-full sm:w-auto"><Toggle checked={showAllLines} onChange={setShowAllLines} label="All detected lines" /></div>
          </div>

          <div className="max-h-[75vh] flex-1 overflow-auto bg-slate-100 p-4">
            <div className="relative mx-auto" style={{ width: `${zoom * 100}%`, maxWidth: zoom === 1 ? 520 : undefined }}>
              {image.url && !image.error ? (
                <img src={image.url} onError={image.onImageError} alt="Uploaded screenshot" className="block w-full rounded-md shadow-sm" />
              ) : (
                <div className="grid w-full place-items-center rounded-md border-2 border-dashed border-slate-300 bg-white text-center text-sm text-slate-400" style={{ aspectRatio: aspect }}>
                  <span className="flex flex-col items-center gap-2 p-6">
                    <ImageOff className="h-6 w-6" aria-hidden />
                    {scan.hasScreenshot ? (image.error ? 'Screenshot unavailable — showing detected layout' : 'Loading secure image…') : 'No image stored'}
                  </span>
                </div>
              )}

              {ocr.lines.map((line) => {
                const sev = lineSeverity(line, flagsById);
                const visible = (sev && showOverlays) || showAllLines;
                if (!visible) return null;
                const color = sev ? SEVERITY_META[sev].hex : '#64748B';
                const active = hovered === line.index;
                return (
                  <button
                    key={line.index}
                    type="button"
                    onMouseEnter={() => setHovered(line.index)}
                    onMouseLeave={() => setHovered(null)}
                    onFocus={() => focusLine(line.index)}
                    onClick={() => focusLine(line.index)}
                    aria-label={`Line ${line.index + 1}${sev ? `, ${SEVERITY_META[sev].label} risk` : ''}`}
                    className="absolute rounded-[3px] transition-shadow"
                    style={{
                      left: `${line.bbox.x * 100}%`,
                      top: `${line.bbox.y * 100}%`,
                      width: `${line.bbox.w * 100}%`,
                      height: `${line.bbox.h * 100}%`,
                      border: `2px ${sev ? 'solid' : 'dashed'} ${color}`,
                      backgroundColor: `${color}${active ? '38' : sev ? '1f' : '0d'}`,
                      boxShadow: active ? `0 0 0 3px ${color}55` : undefined,
                    }}
                  >
                    {sev && showOverlays && (
                      <span className="absolute -top-2.5 -left-0.5 rounded px-1 font-mono text-[9px] font-semibold leading-4 text-white" style={{ backgroundColor: color }}>
                        {line.index + 1}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line px-5 py-3 text-xs text-slate-500">
            {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as Severity[]).map((s) => (
              <span key={s} className="flex items-center gap-1.5">
                <i className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: SEVERITY_META[s].hex }} /> {SEVERITY_META[s].label}
              </span>
            ))}
            <span className="ml-auto font-mono">{ocr.width}×{ocr.height}px</span>
          </div>
        </Card>

        {/* ---------- Transcript ---------- */}
        <Card className="flex min-w-0 flex-col">
          <CardHeader
            title="OCR transcript"
            subtitle={
              <span className="font-mono text-xs">
                engine={ocr.engine} · mean_conf={ocr.meanConfidence.toFixed(1)}% · lines={ocr.lines.length}
              </span>
            }
            icon={<ScanText className="h-5 w-5" />}
          />
          {scan.isOwner ? (
            <div className="border-b border-line px-5 py-3">
              <Toggle checked={showRaw} onChange={setShowRaw} label="Compare raw vs. redacted" description="Raw text is decrypted for you only." />
            </div>
          ) : (
            <Notice className="mx-5 mt-4">You are viewing the redacted transcript. Raw text is visible to the scan owner only.</Notice>
          )}
          {ocr.meanConfidence < 75 && (
            <Notice tone="warning" className="mx-5 mt-4">Low OCR confidence — some characters may be misread. Verify against the image.</Notice>
          )}

          {ocr.lines.length === 0 ? (
            <EmptyState title="No text detected" description="We could not read any text in this image." />
          ) : (
            <>
              {showRaw && (
                <div className="hidden grid-cols-2 gap-4 border-b border-line bg-slate-50 px-5 py-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500 md:grid md:pl-14">
                  <span className="flex items-center gap-1.5"><Eye className="h-3.5 w-3.5" /> Raw (private)</span>
                  <span>Redacted</span>
                </div>
              )}
              <ol className="max-h-[70vh] divide-y divide-line overflow-y-auto">
                {ocr.lines.map((line) => {
                  const sev = lineSeverity(line, flagsById);
                  return (
                    <li
                      key={line.index}
                      ref={(el) => {
                        if (el) lineRefs.current.set(line.index, el);
                        else lineRefs.current.delete(line.index);
                      }}
                      onMouseEnter={() => setHovered(line.index)}
                      onMouseLeave={() => setHovered(null)}
                      className={cn('flex gap-3 px-5 py-3 transition-colors', hovered === line.index && 'bg-primary-soft/60')}
                      style={{ boxShadow: sev ? `inset 3px 0 0 ${SEVERITY_META[sev].hex}` : undefined }}
                    >
                      <span className="tabular w-6 shrink-0 pt-0.5 text-right font-mono text-xs text-slate-400">{line.index + 1}</span>
                      <div className="min-w-0 flex-1">
                        <div className={cn('grid gap-2 text-sm leading-6', showRaw && 'md:grid-cols-2 md:gap-4')}>
                          {showRaw && <p className="break-words font-mono text-[13px] text-slate-500">{line.rawText ?? '—'}</p>}
                          <p className="break-words font-mono text-[13px] text-navy"><RedactedText text={line.sanitizedText} compact /></p>
                        </div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          {line.flagIds.map((fid) => {
                            const f = flagsById.get(fid);
                            if (!f) return null;
                            return (
                              <span key={fid} className={cn('rounded-md px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset', SEVERITY_META[f.severity].className)}>
                                {f.label}
                              </span>
                            );
                          })}
                          <span className={cn('tabular ml-auto font-mono text-[11px]', line.confidence < 60 ? 'text-suspicious-ink' : 'text-slate-400')}>
                            {line.confidence.toFixed(0)}%
                          </span>
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ol>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
