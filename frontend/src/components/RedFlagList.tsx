import { Quote } from 'lucide-react';
import type { RedFlag } from '../api/types';
import { cn } from '../lib/format';
import { SEVERITY_META, categoryLabel } from '../lib/meta';
import { RedactedText } from './Redacted';
import { SeverityPill } from './ui/primitives';

/** Weighted, ranked breakdown of the signals that produced the score. */
export function RedFlagList({ flags, highlightId, onHover }: { flags: RedFlag[]; highlightId?: string | null; onHover?: (id: string | null) => void }) {
  const max = Math.max(...flags.map((f) => f.weight), 0.01);
  return (
    <ol className="divide-y divide-line">
      {flags.map((f, i) => (
        <li
          key={f.id}
          onMouseEnter={() => onHover?.(f.id)}
          onMouseLeave={() => onHover?.(null)}
          className={cn('px-5 py-4 transition-colors', highlightId === f.id && 'bg-primary-soft/60')}
        >
          <div className="flex items-start gap-3">
            <span className="tabular mt-0.5 font-mono text-xs text-slate-400">{String(i + 1).padStart(2, '0')}</span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-sans text-sm font-semibold text-navy">{f.label}</h3>
                <SeverityPill severity={f.severity} />
                <span className="text-xs text-slate-400">{categoryLabel(f.category)}</span>
              </div>

              <div className="mt-2 flex items-center gap-3">
                <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-100" aria-hidden>
                  <div className="h-full rounded-full" style={{ width: `${(f.weight / max) * 100}%`, backgroundColor: SEVERITY_META[f.severity].hex }} />
                </div>
                <span className="tabular w-20 shrink-0 text-right font-mono text-xs text-navy-700" title="Signal weight in the noisy-OR score">
                  w = {f.weight.toFixed(2)}
                </span>
              </div>

              {f.matchedExcerpt && (
                <p className="mt-2.5 flex gap-2 rounded-lg bg-slate-50 px-3 py-2 font-mono text-[13px] leading-6 text-navy-700 ring-1 ring-inset ring-line">
                  <Quote className="mt-1 h-3.5 w-3.5 shrink-0 text-slate-300" aria-hidden />
                  <RedactedText text={f.matchedExcerpt} compact />
                </p>
              )}
              <p className="mt-2 text-sm text-slate-500">{f.explanation}</p>
            </div>
          </div>
        </li>
      ))}
    </ol>
  );
}
