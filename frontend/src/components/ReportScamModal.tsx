import { useEffect, useState, type FormEvent } from 'react';
import { EyeOff, Megaphone } from 'lucide-react';
import { ApiError } from '../api/client';
import { radarApi, scanApi } from '../api/endpoints';
import type { Channel, RedactPreview } from '../api/types';
import { useDebounced } from '../lib/hooks';
import { CHANNEL_META, THREAT_CATEGORIES } from '../lib/meta';
import { RedactedText, RedactionSummary } from './Redacted';
import { Button } from './ui/Button';
import { ErrorBanner } from './ui/primitives';
import { Modal } from './ui/Modal';
import { useToast } from './ui/Toast';

export interface ReportPrefill {
  title?: string;
  channel?: Channel;
  threatCategory?: string;
  content?: string;
  indicator?: string;
  scanId?: string;
}

const CHANNELS = Object.keys(CHANNEL_META) as Channel[];

export function ReportScamModal({ open, onClose, prefill, onSubmitted }: { open: boolean; onClose: () => void; prefill?: ReportPrefill; onSubmitted?: () => void }) {
  const toast = useToast();
  const [title, setTitle] = useState('');
  const [channel, setChannel] = useState<Channel>('SMS');
  const [category, setCategory] = useState('OTP_HARVESTING');
  const [content, setContent] = useState('');
  const [indicator, setIndicator] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [preview, setPreview] = useState<RedactPreview | null>(null);

  useEffect(() => {
    if (!open) return;
    setTitle(prefill?.title ?? '');
    setChannel(prefill?.channel ?? 'SMS');
    setCategory(prefill?.threatCategory && THREAT_CATEGORIES.some((c) => c.value === prefill.threatCategory) ? prefill.threatCategory : 'OTHER');
    setContent(prefill?.content ?? '');
    setIndicator(prefill?.indicator ?? '');
    setError(null);
    setFieldErrors({});
    setPreview(null);
  }, [open, prefill]);

  // Live redaction preview of everything that will be published
  const combined = useDebounced([title, content, indicator].filter(Boolean).join('\n'), 450);
  useEffect(() => {
    if (!open || combined.trim().length < 3) {
      setPreview(null);
      return;
    }
    const controller = new AbortController();
    scanApi
      .redactPreview('TEXT', combined.slice(0, 20_000), controller.signal)
      .then(setPreview)
      .catch(() => undefined);
    return () => controller.abort();
  }, [combined, open]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFieldErrors({});
    try {
      await radarApi.create({
        title: title.trim(),
        channel,
        threatCategory: category,
        content: content.trim(),
        indicator: indicator.trim() || undefined,
        scanId: prefill?.scanId,
      });
      toast('Thanks! Your report was submitted for SOC review before it appears on the radar.');
      onSubmitted?.();
      onClose();
    } catch (err) {
      setError(err);
      if (err instanceof ApiError) setFieldErrors(err.fieldErrors());
    } finally {
      setBusy(false);
    }
  }

  const tooShort = title.trim().length < 5 || content.trim().length < 10;

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="Report a scam"
      description="Warn the community. Personal data is redacted automatically and every report is reviewed by the SOC team."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" form="report-form" loading={busy} disabled={tooShort} icon={<Megaphone className="h-4 w-4" />}>
            Submit report
          </Button>
        </>
      }
    >
      <form id="report-form" onSubmit={submit} className="grid gap-4 md:grid-cols-2">
        <div className="md:col-span-2">
          <label className="label" htmlFor="r-title">Title</label>
          <input id="r-title" className="input" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={120} placeholder="e.g. Fake bank SMS asking for OTP" />
          {fieldErrors.title && <p className="mt-1 text-xs text-danger-ink">{fieldErrors.title}</p>}
        </div>
        <div>
          <label className="label" htmlFor="r-channel">Channel</label>
          <select id="r-channel" className="input" value={channel} onChange={(e) => setChannel(e.target.value as Channel)}>
            {CHANNELS.map((c) => <option key={c} value={c}>{CHANNEL_META[c].label}</option>)}
          </select>
        </div>
        <div>
          <label className="label" htmlFor="r-category">Scam type</label>
          <select id="r-category" className="input" value={category} onChange={(e) => setCategory(e.target.value)}>
            {THREAT_CATEGORIES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
          </select>
        </div>
        <div className="md:col-span-2">
          <label className="label" htmlFor="r-content">What happened?</label>
          <textarea id="r-content" className="input min-h-[110px]" value={content} onChange={(e) => setContent(e.target.value)} maxLength={5000} placeholder="Paste the message or describe the scam…" />
          {fieldErrors.content && <p className="mt-1 text-xs text-danger-ink">{fieldErrors.content}</p>}
        </div>
        <div className="md:col-span-2">
          <label className="label" htmlFor="r-indicator">Indicator <span className="font-normal text-slate-400">(optional — domain, sender ID)</span></label>
          <input id="r-indicator" className="input font-mono text-[13px]" value={indicator} onChange={(e) => setIndicator(e.target.value)} maxLength={253} placeholder="bkash-verify-secure.xyz" />
        </div>

        <div className="rounded-xl border border-primary-ring bg-primary-soft/50 p-4 md:col-span-2">
          <p className="mb-2 flex items-center gap-1.5 text-sm font-semibold text-navy">
            <EyeOff className="h-4 w-4 text-primary" aria-hidden /> What others will see
          </p>
          {preview ? (
            <>
              <p className="max-h-40 overflow-y-auto rounded-lg bg-white p-3 text-sm leading-6 text-navy-700 ring-1 ring-line">
                <RedactedText text={preview.sanitizedText} compact />
              </p>
              <div className="mt-3">
                <RedactionSummary
                  counts={preview.countsByType}
                  emptyLabel={/\[(OTP|PHONE|ACCOUNT|NID|EMAIL)_REDACTED\]/.test(preview.sanitizedText) ? 'Personal data was already redacted' : 'No personal data detected'}
                />
              </div>
            </>
          ) : (
            <p className="text-sm text-slate-500">Start typing to preview the redacted report.</p>
          )}
        </div>

        {error && Object.keys(fieldErrors).length === 0 ? <ErrorBanner className="md:col-span-2" error={error} /> : null}
      </form>
    </Modal>
  );
}
