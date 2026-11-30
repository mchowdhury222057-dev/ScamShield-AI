import type { Verdict } from '../api/types';
import { VERDICT_META } from '../lib/meta';

interface Props {
  score: number;
  verdict: Verdict;
  safeMax: number;
  highRiskMin: number;
  size?: number;
}

const CX = 110;
const CY = 110;
const R = 88;
const STROKE = 16;
const GAP = 0.8; // score units of surface gap between bands

/** value 0..100 → point on the upper semicircle (0 = left, 100 = right). */
function polar(value: number, radius = R) {
  const angle = Math.PI - (Math.min(Math.max(value, 0), 100) / 100) * Math.PI;
  return { x: CX + radius * Math.cos(angle), y: CY - radius * Math.sin(angle) };
}

function arc(from: number, to: number, radius = R) {
  const a = polar(from, radius);
  const b = polar(to, radius);
  return `M ${a.x.toFixed(2)} ${a.y.toFixed(2)} A ${radius} ${radius} 0 0 1 ${b.x.toFixed(2)} ${b.y.toFixed(2)}`;
}

/** Custom SVG 0–100 risk gauge with the policy's three verdict bands. */
export function RiskGauge({ score, verdict, safeMax, highRiskMin, size = 260 }: Props) {
  const meta = VERDICT_META[verdict];
  const bands = [
    { from: 0, to: safeMax + 0.5, color: '#D1FAE5', key: 'SAFE' },
    { from: safeMax + 0.5, to: highRiskMin - 0.5, color: '#FEF3C7', key: 'SUSPICIOUS' },
    { from: highRiskMin - 0.5, to: 100, color: '#FEE2E2', key: 'HIGH' },
  ];
  const needle = polar(score, R - STROKE / 2 - 10);
  const tip = polar(score, R + STROKE / 2 + 2);

  return (
    <figure className="flex flex-col items-center">
      <svg
        viewBox="0 0 220 132"
        width={size}
        height={(size * 132) / 220}
        role="img"
        aria-label={`Risk score ${score} out of 100: ${meta.label}`}
        className="max-w-full overflow-visible"
      >
        {/* policy bands (recessive) */}
        {bands.map((b, i) => (
          <path
            key={b.key}
            d={arc(b.from + (i === 0 ? 0 : GAP / 2), b.to - (i === bands.length - 1 ? 0 : GAP / 2))}
            fill="none"
            stroke={b.color}
            strokeWidth={STROKE}
            strokeLinecap={i === 0 || i === bands.length - 1 ? 'round' : 'butt'}
          />
        ))}
        {/* score progress */}
        {score > 0 && (
          <path d={arc(0, Math.max(score, 0.5))} fill="none" stroke={meta.hex} strokeWidth={STROKE - 6} strokeLinecap="round" />
        )}
        {/* marker */}
        <line x1={needle.x} y1={needle.y} x2={tip.x} y2={tip.y} stroke="#0F172A" strokeWidth={3} strokeLinecap="round" />
        <circle cx={tip.x} cy={tip.y} r={4} fill="#0F172A" stroke="#FFFFFF" strokeWidth={2} />

        {/* threshold ticks */}
        {[0, safeMax, highRiskMin, 100].map((v, i) => {
          const p = polar(v, R + STROKE / 2 + 12);
          const anchor = v < 35 ? 'end' : v > 65 ? 'start' : 'middle';
          return (
            <text key={`${v}-${i}`} x={p.x} y={p.y + 3} textAnchor={anchor} className="fill-slate-400 font-mono" fontSize={9}>
              {v}
            </text>
          );
        })}

        <text x={CX} y={CY - 18} textAnchor="middle" className="fill-navy font-mono" fontSize={40} fontWeight={600}>
          {score}
        </text>
        <text x={CX} y={CY + 2} textAnchor="middle" className="fill-slate-400 font-mono" fontSize={11}>
          / 100 risk
        </text>
      </svg>
      <figcaption className="mt-3 flex flex-wrap justify-center gap-x-4 gap-y-1 text-xs text-slate-500">
        <span className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-full bg-safe" />Safe 0–{safeMax}</span>
        <span className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-full bg-suspicious" />Suspicious {safeMax + 1}–{highRiskMin - 1}</span>
        <span className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-full bg-danger" />High risk {highRiskMin}–100</span>
      </figcaption>
    </figure>
  );
}
