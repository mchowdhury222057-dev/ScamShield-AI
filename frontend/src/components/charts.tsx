import { useState, type ReactNode } from 'react';
import { ChartColumn, Table2 } from 'lucide-react';
import type { Verdict } from '../api/types';
import { cn, shortDay } from '../lib/format';
import { VERDICT_META } from '../lib/meta';

// Validated categorical slots on white (see tailwind.config.ts): CVD ΔE 24.7, normal ΔE 33.6, ≥3:1 contrast.
const SERIES = [
  { key: 'scans', label: 'Scans', color: '#2a78d6' },
  { key: 'threats', label: 'Threats detected', color: '#eb6834' },
] as const;

const INK_MUTED = '#64748B';
const GRID = '#E2E8F0';
const BASELINE = '#CBD5E1';

function niceMax(value: number): { max: number; step: number } {
  if (value <= 0) return { max: 4, step: 1 };
  const rough = value / 4;
  const pow = 10 ** Math.floor(Math.log10(rough));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * pow).find((s) => s >= rough) ?? 10 * pow;
  return { max: Math.ceil(value / step) * step, step };
}

/** Bar with 4px rounded top, square at the baseline. */
function barPath(x: number, y: number, w: number, h: number): string {
  if (h <= 0) return '';
  const r = Math.min(4, w / 2, h);
  return `M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + h} Z`;
}

export interface DailyPoint {
  date: string;
  scans: number;
  threats: number;
}

/** 7-day scans vs. threats — grouped bars on one shared count axis. */
export function ScanThreatChart({ data }: { data: DailyPoint[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const [view, setView] = useState<'chart' | 'table'>('chart');

  const W = 640;
  const H = 240;
  const M = { top: 20, right: 8, bottom: 28, left: 34 };
  const plotW = W - M.left - M.right;
  const plotH = H - M.top - M.bottom;
  const { max, step } = niceMax(Math.max(...data.map((d) => Math.max(d.scans, d.threats)), 0));
  const y = (v: number) => M.top + plotH - (v / max) * plotH;
  const groupW = plotW / Math.max(data.length, 1);
  const barW = Math.min(22, groupW * 0.3);
  const gap = 2;
  const ticks = Array.from({ length: Math.round(max / step) + 1 }, (_, i) => i * step);
  const last = data.length - 1;

  const legend = (
    <div className="flex flex-wrap items-center gap-4 text-xs text-navy-700">
      {SERIES.map((s) => (
        <span key={s.key} className="flex items-center gap-1.5">
          <i className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: s.color }} />
          {s.label}
        </span>
      ))}
    </div>
  );

  return (
    <div>
      <div className="mb-3 flex items-center justify-between gap-3">
        {legend}
        <div className="flex rounded-lg bg-slate-100 p-0.5" role="tablist" aria-label="Chart view">
          {(
            [
              ['chart', <ChartColumn key="c" className="h-3.5 w-3.5" />],
              ['table', <Table2 key="t" className="h-3.5 w-3.5" />],
            ] as [typeof view, ReactNode][]
          ).map(([v, icon]) => (
            <button
              key={v}
              role="tab"
              aria-selected={view === v}
              onClick={() => setView(v)}
              className={cn('flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium capitalize', view === v ? 'bg-white text-navy shadow-sm' : 'text-slate-500')}
            >
              {icon}
              {v}
            </button>
          ))}
        </div>
      </div>

      {view === 'table' ? (
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-line text-left text-xs uppercase tracking-wider text-slate-500">
              <th className="py-2 font-medium">Day</th>
              <th className="py-2 text-right font-medium">Scans</th>
              <th className="py-2 text-right font-medium">Threats</th>
              <th className="py-2 text-right font-medium">Threat rate</th>
            </tr>
          </thead>
          <tbody className="tabular font-mono text-[13px]">
            {data.map((d) => (
              <tr key={d.date} className="border-b border-line last:border-0">
                <td className="py-2 font-sans">{shortDay(d.date)} <span className="text-slate-400">{d.date}</span></td>
                <td className="py-2 text-right">{d.scans}</td>
                <td className="py-2 text-right">{d.threats}</td>
                <td className="py-2 text-right">{d.scans ? `${Math.round((d.threats / d.scans) * 100)}%` : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="relative">
          <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img" aria-label="Scans and threats detected per day over the last 7 days">
            {ticks.map((t) => (
              <g key={t}>
                <line x1={M.left} x2={W - M.right} y1={y(t)} y2={y(t)} stroke={t === 0 ? BASELINE : GRID} strokeWidth={1} />
                <text x={M.left - 8} y={y(t) + 3.5} textAnchor="end" fontSize={10} fill={INK_MUTED} className="tabular font-mono">
                  {t}
                </text>
              </g>
            ))}

            {data.map((d, i) => {
              const gx = M.left + i * groupW;
              const cx = gx + groupW / 2;
              const x1 = cx - barW - gap / 2;
              const x2 = cx + gap / 2;
              return (
                <g key={d.date}>
                  {hover === i && <rect x={gx + 4} y={M.top} width={groupW - 8} height={plotH} fill="#F1F5F9" rx={6} />}
                  <path d={barPath(x1, y(d.scans), barW, M.top + plotH - y(d.scans))} fill={SERIES[0].color} />
                  <path d={barPath(x2, y(d.threats), barW, M.top + plotH - y(d.threats))} fill={SERIES[1].color} />
                  {i === last && (
                    <>
                      <text x={x1 + barW / 2} y={y(d.scans) - 5} textAnchor="middle" fontSize={10} fill="#334155" className="tabular font-mono">{d.scans}</text>
                      <text x={x2 + barW / 2} y={y(d.threats) - 5} textAnchor="middle" fontSize={10} fill="#334155" className="tabular font-mono">{d.threats}</text>
                    </>
                  )}
                  <text x={cx} y={H - 8} textAnchor="middle" fontSize={11} fill={i === last ? '#0F172A' : INK_MUTED} fontWeight={i === last ? 600 : 400}>
                    {i === last ? 'Today' : shortDay(d.date)}
                  </text>
                  {/* hit target larger than the marks */}
                  <rect
                    x={gx}
                    y={M.top}
                    width={groupW}
                    height={plotH + M.bottom}
                    fill="transparent"
                    onMouseEnter={() => setHover(i)}
                    onMouseLeave={() => setHover(null)}
                    onFocus={() => setHover(i)}
                    onBlur={() => setHover(null)}
                    tabIndex={0}
                    aria-label={`${d.date}: ${d.scans} scans, ${d.threats} threats`}
                  />
                </g>
              );
            })}
          </svg>

          {hover !== null && data[hover] && (
            <div
              className="pointer-events-none absolute top-0 z-10 w-44 -translate-x-1/2 rounded-lg bg-white px-3 py-2 text-xs shadow-pop ring-1 ring-line"
              style={{ left: `${((M.left + (hover + 0.5) * groupW) / W) * 100}%` }}
            >
              <p className="mb-1 font-semibold text-navy">{shortDay(data[hover].date)} · {data[hover].date}</p>
              {SERIES.map((s) => (
                <p key={s.key} className="flex items-center justify-between gap-3 text-navy-700">
                  <span className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-sm" style={{ backgroundColor: s.color }} />{s.label}</span>
                  <span className="tabular font-mono font-medium text-navy">{data[hover][s.key]}</span>
                </p>
              ))}
              <p className="mt-1 border-t border-line pt-1 text-slate-500">
                Threat rate{' '}
                <span className="tabular font-mono text-navy">
                  {data[hover].scans ? `${Math.round((data[hover].threats / data[hover].scans) * 100)}%` : '—'}
                </span>
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/** 100% stacked bar of verdicts (status colors always paired with icon + label). */
export function VerdictMixBar({ mix }: { mix: Record<Verdict, number> }) {
  const order: Verdict[] = ['SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM'];
  const total = order.reduce((a, v) => a + mix[v], 0);
  return (
    <div>
      <div className="flex h-3 w-full gap-[2px] overflow-hidden rounded-full bg-slate-100" role="img" aria-label={order.map((v) => `${VERDICT_META[v].label}: ${mix[v]}`).join(', ')}>
        {total > 0 &&
          order
            .filter((v) => mix[v] > 0)
            .map((v) => <div key={v} style={{ width: `${(mix[v] / total) * 100}%`, backgroundColor: VERDICT_META[v].hex }} title={`${VERDICT_META[v].label}: ${mix[v]}`} />)}
      </div>
      <ul className="mt-4 space-y-2.5">
        {order.map((v) => {
          const Icon = VERDICT_META[v].icon;
          return (
            <li key={v} className="flex items-center gap-2 text-sm">
              <Icon className="h-4 w-4" style={{ color: VERDICT_META[v].hex }} aria-hidden />
              <span className="text-navy-700">{VERDICT_META[v].label}</span>
              <span className="tabular ml-auto font-mono text-navy">{mix[v]}</span>
              <span className="tabular w-12 text-right font-mono text-xs text-slate-400">{total ? `${Math.round((mix[v] / total) * 100)}%` : '—'}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function KpiCard({ label, value, caption, icon, tone = 'default' }: { label: string; value: ReactNode; caption?: ReactNode; icon: ReactNode; tone?: 'default' | 'danger' | 'warning' }) {
  return (
    <div className="card p-5">
      <div className="flex items-start justify-between gap-3">
        <p className="text-sm font-medium text-slate-500">{label}</p>
        <span
          className={cn(
            'rounded-lg p-2',
            tone === 'danger' ? 'bg-danger-soft text-danger-ink' : tone === 'warning' ? 'bg-suspicious-soft text-suspicious-ink' : 'bg-primary-soft text-primary',
          )}
        >
          {icon}
        </span>
      </div>
      <p className="mt-2 font-heading text-3xl font-bold tracking-tight text-navy">{value}</p>
      {caption && <p className="mt-1 text-xs text-slate-500">{caption}</p>}
    </div>
  );
}
