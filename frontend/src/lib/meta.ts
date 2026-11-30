import {
  AtSign,
  CreditCard,
  Globe,
  IdCard,
  KeyRound,
  Mail,
  MessageCircle,
  MessageSquareText,
  Phone,
  ShieldCheck,
  ShieldExclamationPoint,
  ShieldX,
  Smartphone,
  type LucideIcon,
} from 'lucide-react';
import type { Channel, PiiType, Severity, Verdict } from '../api/types';

export interface VerdictMeta {
  label: string;
  headline: string;
  icon: LucideIcon;
  /** solid color (gauge, bars) */
  hex: string;
  badge: string;
  banner: string;
  ink: string;
}

export const VERDICT_META: Record<Verdict, VerdictMeta> = {
  SAFE: {
    label: 'Safe',
    headline: 'No strong scam indicators',
    icon: ShieldCheck,
    hex: '#10B981',
    badge: 'bg-safe-soft text-safe-ink ring-safe-line',
    banner: 'bg-safe-soft border-safe-line',
    ink: 'text-safe-ink',
  },
  SUSPICIOUS: {
    label: 'Suspicious',
    headline: 'Proceed with caution',
    icon: ShieldExclamationPoint,
    hex: '#F59E0B',
    badge: 'bg-suspicious-soft text-suspicious-ink ring-suspicious-line',
    banner: 'bg-suspicious-soft border-suspicious-line',
    ink: 'text-suspicious-ink',
  },
  HIGH_RISK_SCAM: {
    label: 'High-risk scam',
    headline: 'High-risk scam detected',
    icon: ShieldX,
    hex: '#EF4444',
    badge: 'bg-danger-soft text-danger-ink ring-danger-line',
    banner: 'bg-danger-soft border-danger-line',
    ink: 'text-danger-ink',
  },
};

export const SEVERITY_META: Record<Severity, { label: string; className: string; hex: string }> = {
  CRITICAL: { label: 'Critical', className: 'bg-danger-soft text-danger-ink ring-danger-line', hex: '#EF4444' },
  HIGH: { label: 'High', className: 'bg-danger-soft text-danger-ink ring-danger-line', hex: '#F97316' },
  MEDIUM: { label: 'Medium', className: 'bg-suspicious-soft text-suspicious-ink ring-suspicious-line', hex: '#F59E0B' },
  LOW: { label: 'Low', className: 'bg-slate-100 text-slate-600 ring-slate-200', hex: '#94A3B8' },
};

export const SEVERITY_RANK: Record<Severity, number> = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

export const PII_META: Record<PiiType, { label: string; token: string; icon: LucideIcon }> = {
  OTP: { label: 'One-time codes', token: '[OTP_REDACTED]', icon: KeyRound },
  PHONE: { label: 'Phone numbers', token: '[PHONE_REDACTED]', icon: Phone },
  FINANCIAL_ACCOUNT: { label: 'Bank / card accounts', token: '[ACCOUNT_REDACTED]', icon: CreditCard },
  NATIONAL_ID: { label: 'National IDs', token: '[NID_REDACTED]', icon: IdCard },
  EMAIL: { label: 'Email addresses', token: '[EMAIL_REDACTED]', icon: AtSign },
};

export const TOKEN_TO_PII: Record<string, PiiType> = {
  OTP: 'OTP',
  PHONE: 'PHONE',
  ACCOUNT: 'FINANCIAL_ACCOUNT',
  NID: 'NATIONAL_ID',
  EMAIL: 'EMAIL',
};

export const CHANNEL_META: Record<Channel, { label: string; icon: LucideIcon }> = {
  SMS: { label: 'SMS', icon: Smartphone },
  EMAIL: { label: 'Email', icon: Mail },
  URL: { label: 'Website / link', icon: Globe },
  PHONE_CALL: { label: 'Phone call', icon: Phone },
  SOCIAL_MEDIA: { label: 'Social media', icon: MessageCircle },
  MESSAGING_APP: { label: 'Messaging app', icon: MessageSquareText },
  OTHER: { label: 'Other', icon: Globe },
};

export const THREAT_CATEGORIES: { value: string; label: string }[] = [
  { value: 'FINANCIAL_WALLET_FRAUD', label: 'Fake mobile-money (MFS) receipt' },
  { value: 'OTP_HARVESTING', label: 'OTP / PIN theft' },
  { value: 'PHISHING_URL', label: 'Phishing link' },
  { value: 'BRAND_IMPERSONATION', label: 'Brand impersonation' },
  { value: 'IMPERSONATION', label: 'Person / authority impersonation' },
  { value: 'ADVANCE_FEE', label: 'Advance-fee / prize' },
  { value: 'DELIVERY_SCAM', label: 'Fake delivery' },
  { value: 'INVESTMENT_FRAUD', label: 'Investment / crypto' },
  { value: 'TECH_SUPPORT', label: 'Tech support' },
  { value: 'PAYMENT_FRAUD', label: 'Payment fraud' },
  { value: 'CREDENTIAL_HARVESTING', label: 'Credential theft' },
  { value: 'SOCIAL_ENGINEERING', label: 'Romance / emergency' },
  { value: 'SPAM', label: 'Spam' },
  { value: 'OTHER', label: 'Other' },
];

const CATEGORY_LABELS: Record<string, string> = Object.fromEntries(THREAT_CATEGORIES.map((c) => [c.value, c.label]));
CATEGORY_LABELS.NONE = 'No threat';
CATEGORY_LABELS.ACCOUNT_THREAT = 'Account threat';
CATEGORY_LABELS.URGENCY = 'Pressure tactics';
CATEGORY_LABELS.SUSPICIOUS_URL = 'Suspicious link';

export function categoryLabel(value: string): string {
  return CATEGORY_LABELS[value] ?? value.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase());
}
