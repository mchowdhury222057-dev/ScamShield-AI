import { Check } from 'lucide-react';
import { cn } from '../lib/format';
import { useLocalState } from '../lib/hooks';

/** Interactive checklist built from the scan's recommendations (progress kept per scan in this browser only). */
export function SafetyChecklist({ scanId, items }: { scanId: string; items: string[] }) {
  const [done, setDone] = useLocalState<number[]>(`ss-checklist:${scanId}`, []);
  const completed = done.filter((i) => i < items.length).length;
  const pct = items.length ? Math.round((completed / items.length) * 100) : 0;

  function toggle(i: number) {
    setDone(done.includes(i) ? done.filter((d) => d !== i) : [...done, i]);
  }

  return (
    <div>
      <div className="flex items-center gap-3 px-5 pt-4">
        <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-100" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Checklist progress">
          <div className="h-full rounded-full bg-safe transition-all" style={{ width: `${pct}%` }} />
        </div>
        <span className="tabular font-mono text-xs text-slate-500">
          {completed}/{items.length}
        </span>
      </div>
      <ul className="space-y-1 p-3">
        {items.map((item, i) => {
          const checked = done.includes(i);
          return (
            <li key={i}>
              <button
                type="button"
                role="checkbox"
                aria-checked={checked}
                onClick={() => toggle(i)}
                className="flex w-full items-start gap-3 rounded-lg px-2 py-2 text-left text-sm hover:bg-slate-50"
              >
                <span
                  className={cn(
                    'mt-0.5 grid h-5 w-5 shrink-0 place-items-center rounded-md border transition',
                    checked ? 'border-safe-ink bg-safe-ink text-white' : 'border-slate-300 bg-white',
                  )}
                >
                  {checked && <Check className="h-3.5 w-3.5" strokeWidth={3} aria-hidden />}
                </span>
                <span className={cn('text-navy-700', checked && 'text-slate-400 line-through')}>{item}</span>
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
