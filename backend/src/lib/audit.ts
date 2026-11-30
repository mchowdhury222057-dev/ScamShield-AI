import type { Prisma } from '@prisma/client';
import { prisma, type TxClient } from './prisma';
import { hashIp } from './crypto';

export type AuditAction =
  | 'AUTH_REGISTER'
  | 'AUTH_LOGIN'
  | 'AUTH_LOGIN_FAILED'
  | 'AUTH_LOGOUT'
  | 'AUTH_REFRESH_REUSE_DETECTED'
  | 'SCAN_CREATED'
  | 'SCREENSHOT_URL_ISSUED'
  | 'REPORT_SUBMITTED'
  | 'REPORT_APPROVED'
  | 'REPORT_FLAGGED'
  | 'REPORT_REJECTED'
  | 'POLICY_UPDATED';

export interface AuditEntry {
  actorId?: string | null;
  action: AuditAction;
  targetType?: string;
  targetId?: string;
  /** Counts / ids / enum values only. Never raw user content. */
  metadata?: Prisma.InputJsonObject;
  ip?: string;
}

function toData(entry: AuditEntry): Prisma.AuditLogUncheckedCreateInput {
  return {
    actorId: entry.actorId ?? null,
    action: entry.action,
    targetType: entry.targetType,
    targetId: entry.targetId,
    metadata: entry.metadata ?? {},
    ipHash: hashIp(entry.ip),
  };
}

/** Best-effort audit write: failures are logged but never break the user's request. */
export async function writeAudit(entry: AuditEntry): Promise<void> {
  try {
    await prisma.auditLog.create({ data: toData(entry) });
  } catch (err) {
    console.error(`[audit] failed to write ${entry.action}:`, (err as Error).message);
  }
}

/** Transactional audit write: used where the audit record must commit atomically with the change. */
export function writeAuditTx(tx: TxClient, entry: AuditEntry) {
  return tx.auditLog.create({ data: toData(entry) });
}
