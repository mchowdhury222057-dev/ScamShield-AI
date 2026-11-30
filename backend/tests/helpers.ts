import type { PrismaClient, ScanRecord, SecurityPolicy, User } from '@prisma/client';
import type { DeepMockProxy } from 'vitest-mock-extended';
import { prisma } from '../src/lib/prisma';
import { signAccessToken } from '../src/lib/jwt';
import type { AiAnalysisResult } from '../src/lib/aiClient';

/**
 * Each test file must declare (vi.mock is hoisted per file):
 *   vi.mock('../src/lib/prisma', async () => (await import('./prismaMock')).prismaModule());
 */
export const prismaMock = prisma as unknown as DeepMockProxy<PrismaClient>;

export const USER_ID = '11111111-1111-4111-8111-111111111111';
export const OTHER_USER_ID = '22222222-2222-4222-8222-222222222222';
export const ADMIN_ID = '33333333-3333-4333-8333-333333333333';

export const userToken = () => `Bearer ${signAccessToken({ id: USER_ID, email: 'user@scamshield.ai', role: 'USER' })}`;
export const otherUserToken = () => `Bearer ${signAccessToken({ id: OTHER_USER_ID, email: 'other@example.com', role: 'USER' })}`;
export const adminToken = () => `Bearer ${signAccessToken({ id: ADMIN_ID, email: 'admin@scamshield.ai', role: 'SOC_ADMIN' })}`;

export function makeUser(overrides: Partial<User> = {}): User {
  return {
    id: USER_ID,
    email: 'user@scamshield.ai',
    passwordHash: '',
    displayName: 'Demo User',
    role: 'USER',
    refreshTokenHash: null,
    tokenVersion: 0,
    lastLoginAt: null,
    createdAt: new Date('2026-11-01T00:00:00Z'),
    updatedAt: new Date('2026-11-01T00:00:00Z'),
    ...overrides,
  };
}

export function makePolicy(overrides: Partial<SecurityPolicy> = {}): SecurityPolicy {
  return {
    id: '44444444-4444-4444-8444-444444444444',
    name: 'default',
    safeMaxScore: 29,
    highRiskMinScore: 70,
    redactOtp: true,
    redactPhone: true,
    redactAccount: true,
    redactNationalId: true,
    redactEmail: true,
    allowlistDomains: ['google.com'],
    blocklistDomains: ['evil.xyz'],
    version: 3,
    updatedById: null,
    updatedAt: new Date('2026-11-20T00:00:00Z'),
    ...overrides,
  };
}

export function makeScan(overrides: Partial<ScanRecord> = {}): ScanRecord {
  return {
    id: '55555555-5555-4555-8555-555555555555',
    userId: USER_ID,
    scanType: 'TEXT',
    channel: 'SMS',
    rawInputEnc: null,
    sanitizedInput: 'Share the OTP [OTP_REDACTED]',
    redactionCounts: { OTP: 1 },
    storagePath: null,
    ocrLines: null,
    ocrRawLinesEnc: null,
    ocrMeta: null,
    riskScore: 90,
    verdict: 'HIGH_RISK_SCAM',
    threatCategory: 'OTP_HARVESTING',
    redFlags: [
      { id: 'otp_harvesting', label: 'Requests a one-time password', category: 'OTP_HARVESTING', severity: 'CRITICAL', weight: 0.45, matched_excerpt: 'Share the OTP', explanation: 'x' },
    ],
    recommendations: ['Do not share OTPs'],
    urlFeatures: null,
    engineVersion: 'heuristics-1.0.0',
    policyVersion: 3,
    createdAt: new Date('2026-11-29T10:00:00Z'),
    ...overrides,
  };
}

export function makeAnalysis(overrides: Partial<AiAnalysisResult> = {}): AiAnalysisResult {
  return {
    risk_score: 92,
    verdict: 'HIGH_RISK_SCAM',
    threat_category: 'OTP_HARVESTING',
    sanitized_text: 'Your account is blocked. Share the OTP [OTP_REDACTED] sent to [PHONE_REDACTED]',
    redaction: { counts_by_type: { OTP: 1, PHONE: 1 } },
    red_flags: [
      {
        id: 'otp_harvesting',
        label: 'Requests a one-time password',
        category: 'OTP_HARVESTING',
        severity: 'CRITICAL',
        weight: 0.45,
        matched_excerpt: 'Share the OTP [OTP_REDACTED]',
        explanation: 'Legitimate providers never ask for OTPs.',
      },
    ],
    recommendations: ['Never share OTPs.'],
    engine_version: 'heuristics-1.0.0',
    ...overrides,
  };
}

/** Makes `$transaction(async tx => ...)` run the callback against the same mock. */
export function passThroughTransactions() {
  prismaMock.$transaction.mockImplementation(async (arg: unknown) => {
    if (typeof arg === 'function') return (arg as (tx: unknown) => unknown)(prismaMock);
    return Promise.all(arg as Promise<unknown>[]);
  });
}
