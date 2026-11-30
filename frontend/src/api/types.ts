// Mirrors backend DTOs (backend/src/services/*).

export type Role = 'USER' | 'SOC_ADMIN';
export type Verdict = 'SAFE' | 'SUSPICIOUS' | 'HIGH_RISK_SCAM';
export type ScanType = 'TEXT' | 'URL' | 'SCREENSHOT';
export type Channel = 'SMS' | 'EMAIL' | 'URL' | 'PHONE_CALL' | 'SOCIAL_MEDIA' | 'MESSAGING_APP' | 'OTHER';
export type ReportStatus = 'PENDING' | 'PUBLISHED' | 'FLAGGED' | 'REJECTED';
export type PiiType = 'OTP' | 'PHONE' | 'FINANCIAL_ACCOUNT' | 'NATIONAL_ID' | 'EMAIL';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface User {
  id: string;
  email: string;
  displayName: string;
  role: Role;
  createdAt: string;
}

export interface SessionResponse {
  accessToken: string;
  user: User;
}

export interface RedactionSpan {
  type: PiiType;
  start: number;
  end: number;
  replacement: string;
}

export interface RedactPreview {
  sanitizedText: string;
  countsByType: Partial<Record<PiiType, number>>;
  spans: RedactionSpan[];
}

export interface RedFlag {
  id: string;
  label: string;
  category: string;
  severity: Severity;
  weight: number;
  matchedExcerpt: string | null;
  explanation: string;
}

export interface BBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface OcrLine {
  index: number;
  sanitizedText: string;
  rawText?: string;
  confidence: number;
  bbox: BBox;
  flagIds: string[];
}

export interface Scan {
  id: string;
  scanType: ScanType;
  channel: Channel | null;
  sanitizedInput: string;
  rawInput?: string;
  redactionCounts: Partial<Record<PiiType, number>>;
  riskScore: number;
  verdict: Verdict;
  threatCategory: string;
  redFlags: RedFlag[];
  recommendations: string[];
  urlFeatures: Record<string, unknown> | null;
  ocr: { engine: string; meanConfidence: number; width: number; height: number; lines: OcrLine[] } | null;
  hasScreenshot: boolean;
  policyVersion: number;
  thresholds: { safeMaxScore: number; highRiskMinScore: number };
  isOwner: boolean;
  createdAt: string;
}

export interface ScanSummary {
  id: string;
  scanType: ScanType;
  channel: Channel | null;
  verdict: Verdict;
  riskScore: number;
  threatCategory: string;
  preview: string;
  createdAt: string;
}

export interface Paged<T> {
  items: T[];
  total: number;
}

export interface AdvisorMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface AdvisorReply {
  reply: string;
  playbookId: string;
  actions: string[];
  source: 'playbook' | 'llm';
}

export interface Report {
  id: string;
  title: string;
  channel: Channel;
  threatCategory: string;
  sanitizedContent: string;
  indicator: string | null;
  redactionCounts: Partial<Record<PiiType, number>>;
  status: ReportStatus;
  upvoteCount: number;
  hasVoted?: boolean;
  moderationNote?: string | null;
  moderatedAt?: string | null;
  reporterName?: string | null;
  createdAt: string;
}

export interface Telemetry {
  kpis: { totalScans7d: number; threatsDetected7d: number; highRiskRate: number; pendingReports: number };
  daily: { date: string; scans: number; threats: number }[];
  verdictMix: Record<Verdict, number>;
}

export interface Policy {
  id: string;
  version: number;
  safeMaxScore: number;
  highRiskMinScore: number;
  redactOtp: boolean;
  redactPhone: boolean;
  redactAccount: boolean;
  redactNationalId: boolean;
  redactEmail: boolean;
  allowlistDomains: string[];
  blocklistDomains: string[];
  updatedAt: string;
}

export type PolicyInput = Omit<Policy, 'id' | 'version' | 'updatedAt'>;

export interface AuditLog {
  id: string;
  action: string;
  targetType: string | null;
  targetId: string | null;
  metadata: Record<string, unknown>;
  actorEmail: string | null;
  actorRole: Role | null;
  createdAt: string;
}
