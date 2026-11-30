import { Fragment, type ReactNode } from 'react';
import type { PiiType, RedactionSpan } from '../api/types';
import { cn } from '../lib/format';
import { PII_META, TOKEN_TO_PII } from '../lib/meta';

const TOKEN_RE = /\[(OTP|PHONE|ACCOUNT|NID|EMAIL)_REDACTED\]/g;

export function RedactedToken({ type, compact }: { type: PiiType; compact?: boolean }) {
  const meta = PII_META[type];
  return (
    <span
      title={`${meta.label} removed before analysis`}
      className={cn(
        'mx-0.5 inline-flex items-center rounded-md bg-navy px-1.5 font-mono text-[0.8em] font-medium tracking-tight text-white',
        compact ? 'py-0' : 'py-0.5',
      )}
    >
      {meta.token}
    </span>
  );
}

/** Renders sanitized text with redaction tokens shown as badges (JetBrains Mono). */
export function RedactedText({ text, className, compact }: { text: string; className?: string; compact?: boolean }) {
  const parts: ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(TOKEN_RE)) {
    const idx = m.index ?? 0;
    if (idx > last) parts.push(text.slice(last, idx));
    parts.push(<RedactedToken key={`${idx}-${m[1]}`} type={TOKEN_TO_PII[m[1]]} compact={compact} />);
    last = idx + m[0].length;
  }
  if (last < text.length) parts.push(text.slice(last));
  return <span className={cn('whitespace-pre-wrap break-words', className)}>{parts.map((p, i) => <Fragment key={i}>{p}</Fragment>)}</span>;
}

/** Renders raw text with detected PII spans highlighted (what will be removed). */
export function HighlightedRaw({ text, spans, className }: { text: string; spans: RedactionSpan[]; className?: string }) {
  const parts: ReactNode[] = [];
  let last = 0;
  for (const s of [...spans].sort((a, b) => a.start - b.start)) {
    if (s.start > last) parts.push(text.slice(last, s.start));
    parts.push(
      <mark
        key={`${s.start}-${s.type}`}
        title={`Will be replaced with ${s.replacement}`}
        className="rounded bg-danger-soft px-0.5 font-mono text-[0.9em] text-danger-ink underline decoration-danger decoration-wavy decoration-1 underline-offset-4"
      >
        {text.slice(s.start, s.end)}
      </mark>,
    );
    last = s.end;
  }
  if (last < text.length) parts.push(text.slice(last));
  return <span className={cn('whitespace-pre-wrap break-words', className)}>{parts.map((p, i) => <Fragment key={i}>{p}</Fragment>)}</span>;
}

export function RedactionSummary({ counts, emptyLabel = 'No personal data detected' }: { counts: Partial<Record<PiiType, number>>; emptyLabel?: string }) {
  const entries = (Object.entries(counts) as [PiiType, number][]).filter(([, n]) => n > 0);
  if (!entries.length) return <p className="text-sm text-slate-500">{emptyLabel}</p>;
  return (
    <ul className="flex flex-wrap gap-2">
      {entries.map(([type, n]) => {
        const Icon = PII_META[type].icon;
        return (
          <li key={type} className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-white px-2.5 py-1 text-xs font-medium text-navy-700">
            <Icon className="h-3.5 w-3.5 text-primary" aria-hidden />
            {PII_META[type].label}
            <span className="tabular rounded bg-slate-100 px-1.5 font-mono text-[11px] text-navy">{n}</span>
          </li>
        );
      })}
    </ul>
  );
}
