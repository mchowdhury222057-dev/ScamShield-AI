import type { Prisma, SecurityPolicy } from '@prisma/client';
import { prisma } from '../lib/prisma';
import { writeAuditTx } from '../lib/audit';
import type { AiPolicy } from '../lib/aiClient';
import type { PolicyUpdateInput } from '../schemas/admin';

const POLICY_NAME = 'default';

export interface PolicyDTO {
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

/** Returns the singleton active policy, creating it with defaults on first use. */
export async function getActivePolicy(): Promise<SecurityPolicy> {
  const existing = await prisma.securityPolicy.findUnique({ where: { name: POLICY_NAME } });
  if (existing) return existing;
  return prisma.securityPolicy.upsert({
    where: { name: POLICY_NAME },
    update: {},
    create: { name: POLICY_NAME, allowlistDomains: [], blocklistDomains: [] },
  });
}

export function toAiPolicy(p: SecurityPolicy): AiPolicy {
  return {
    safe_max_score: p.safeMaxScore,
    high_risk_min_score: p.highRiskMinScore,
    allowlist: p.allowlistDomains,
    blocklist: p.blocklistDomains,
    redaction: {
      OTP: p.redactOtp,
      PHONE: p.redactPhone,
      FINANCIAL_ACCOUNT: p.redactAccount,
      NATIONAL_ID: p.redactNationalId,
      EMAIL: p.redactEmail,
    },
  };
}

export function toPolicyDTO(p: SecurityPolicy): PolicyDTO {
  return {
    id: p.id,
    version: p.version,
    safeMaxScore: p.safeMaxScore,
    highRiskMinScore: p.highRiskMinScore,
    redactOtp: p.redactOtp,
    redactPhone: p.redactPhone,
    redactAccount: p.redactAccount,
    redactNationalId: p.redactNationalId,
    redactEmail: p.redactEmail,
    allowlistDomains: p.allowlistDomains,
    blocklistDomains: p.blocklistDomains,
    updatedAt: p.updatedAt.toISOString(),
  };
}

const SCALAR_FIELDS = [
  'safeMaxScore',
  'highRiskMinScore',
  'redactOtp',
  'redactPhone',
  'redactAccount',
  'redactNationalId',
  'redactEmail',
] as const;

/** Builds an audit-friendly diff (domains are policy data, not PII). */
export function diffPolicy(before: SecurityPolicy, after: PolicyUpdateInput): Prisma.InputJsonObject {
  const changes: Record<string, Prisma.InputJsonValue> = {};
  for (const field of SCALAR_FIELDS) {
    if (before[field] !== after[field]) changes[field] = { from: before[field], to: after[field] };
  }
  for (const field of ['allowlistDomains', 'blocklistDomains'] as const) {
    const added = after[field].filter((d) => !before[field].includes(d));
    const removed = before[field].filter((d) => !after[field].includes(d));
    if (added.length || removed.length) changes[field] = { added, removed };
  }
  return changes;
}

export async function updatePolicy(actorId: string, input: PolicyUpdateInput, ip?: string): Promise<SecurityPolicy> {
  const current = await getActivePolicy();
  const changes = diffPolicy(current, input);
  return prisma.$transaction(async (tx) => {
    const updated = await tx.securityPolicy.update({
      where: { id: current.id },
      data: { ...input, version: { increment: 1 }, updatedById: actorId },
    });
    await writeAuditTx(tx, {
      actorId,
      action: 'POLICY_UPDATED',
      targetType: 'SecurityPolicy',
      targetId: updated.id,
      metadata: { fromVersion: current.version, toVersion: updated.version, changes },
      ip,
    });
    return updated;
  });
}
