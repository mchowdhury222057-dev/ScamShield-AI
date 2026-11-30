import type { Config } from 'tailwindcss';

/**
 * ScamShield design tokens (light mode only).
 * Canvas: Cool Alabaster · Cards: Pure White + #E2E8F0 hairline · Headers: Midnight Navy · Primary: Royal Indigo
 * Verdicts: SAFE #10B981 · SUSPICIOUS #F59E0B · HIGH_RISK_SCAM #EF4444 (always paired with icon + label).
 * `*-ink` shades are the AA-contrast text colors used on the matching `*-soft` tints.
 */
const config: Config = {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: '#F8FAFC',
        card: '#FFFFFF',
        line: '#E2E8F0',
        navy: { DEFAULT: '#0F172A', 800: '#1E293B', 700: '#334155' },
        primary: { DEFAULT: '#2563EB', hover: '#1D4ED8', soft: '#EFF6FF', ring: '#BFDBFE' },
        safe: { DEFAULT: '#10B981', soft: '#ECFDF5', ink: '#047857', line: '#A7F3D0' },
        suspicious: { DEFAULT: '#F59E0B', soft: '#FFFBEB', ink: '#B45309', line: '#FDE68A' },
        danger: { DEFAULT: '#EF4444', soft: '#FEF2F2', ink: '#B91C1C', line: '#FECACA' },
        // Data-viz categorical slots (validated: CVD ΔE 24.7, normal ΔE 33.6, ≥3:1 on white)
        series: { 1: '#2a78d6', 2: '#eb6834' },
      },
      fontFamily: {
        heading: ['"Plus Jakarta Sans"', 'Inter', 'system-ui', 'sans-serif'],
        sans: ['Inter', 'system-ui', '-apple-system', '"Segoe UI"', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      boxShadow: {
        card: '0 1px 2px rgba(15, 23, 42, 0.04)',
        pop: '0 12px 32px -8px rgba(15, 23, 42, 0.18)',
      },
      keyframes: {
        'slide-in': { from: { transform: 'translateX(100%)' }, to: { transform: 'translateX(0)' } },
        'fade-in': { from: { opacity: '0' }, to: { opacity: '1' } },
        'rise-in': { from: { opacity: '0', transform: 'translateY(6px)' }, to: { opacity: '1', transform: 'translateY(0)' } },
      },
      animation: {
        'slide-in': 'slide-in 220ms ease-out',
        'fade-in': 'fade-in 150ms ease-out',
        'rise-in': 'rise-in 200ms ease-out',
      },
    },
  },
  plugins: [],
};

export default config;
