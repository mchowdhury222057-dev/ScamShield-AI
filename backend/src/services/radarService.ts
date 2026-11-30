import crypto from 'node:crypto';
import type { CommunityReport, Prisma, ReportStatus } from '@prisma/client';
import { prisma } from '../lib/prisma';
import { AppError } from '../lib/errors';
import { encryptJson } from '../lib/crypto';
import { writeAudit, writeAuditTx } from '../lib/audit';
import * as ai from '../lib/aiClient';
import type { AuthUser } from '../lib/jwt';
import { getActivePolicy, toAiPolicy } from './policyService';
import type { CreateReportInput, ListRadarQuery } from '../schemas/radar';
import type { ModerationActionInput } from '../schemas/admin';

export interface ReportDTO {
  id: string;
  title: string;
  channel: CommunityReport['channel'];
  threatCategory: string;
  sanitizedContent: string;
  indicator: string | null;
  redactionCounts: Record<string, number>;
  status: ReportStatus;
  upvoteCount: number;
  hasVoted?: boolean;
  moderationNote?: string | null;
  moderatedAt?: string | null;
  reporterName?: string | null;
  createdAt: string;
}

type ReportWithExtras = CommunityReport & {
  votes?: { id: string }[];
  reporter?: { displayName: string } | null;
};

export function toReportDTO(r: ReportWithExtras, opts: { admin?: boolean } = {}): ReportDTO {
  const dto: ReportDTO = {
    id: r.id,
    title: r.title,
    channel: r.channel,
    threatCategory: r.threatCategory,
    sanitizedContent: r.sanitizedContent,
    indicator: r.indicator,
    redactionCounts: (r.redactionCounts ?? {}) as Record<string, number>,
    status: r.status,
    upvoteCount: r.upvoteCount,
    createdAt: r.createdAt.toISOString(),
  };
  if (r.votes) dto.hasVoted = r.votes.length > 0;
  if (opts.admin) {
    dto.moderationNote = r.moderationNote;
    dto.moderatedAt = r.moderatedAt?.toISOString() ?? null;
    dto.reporterName = r.reporter?.displayName ?? null;
  }
  return dto;
}

export async function listPublished(viewer: AuthUser, query: ListRadarQuery) {
  const where: Prisma.CommunityReportWhereInput = {
    status: 'PUBLISHED',
    ...(query.channel ? { channel: query.channel } : {}),
    ...(query.category ? { threatCategory: { equals: query.category, mode: 'insensitive' } } : {}),
    ...(query.q
      ? {
          OR: [
            { title: { contains: query.q, mode: 'insensitive' } },
            { sanitizedContent: { contains: query.q, mode: 'insensitive' } },
            { indicator: { contains: query.q, mode: 'insensitive' } },
            { threatCategory: { contains: query.q, mode: 'insensitive' } },
          ],
        }
      : {}),
  };
  const orderBy: Prisma.CommunityReportOrderByWithRelationInput[] =
    query.sort === 'upvotes' ? [{ upvoteCount: 'desc' }, { createdAt: 'desc' }] : [{ createdAt: 'desc' }];

  const [rows, total] = await Promise.all([
    prisma.communityReport.findMany({
      where,
      orderBy,
      skip: (query.page - 1) * query.limit,
      take: query.limit,
      include: { votes: { where: { userId: viewer.id }, select: { id: true } } },
    }),
    prisma.communityReport.count({ where }),
  ]);
  return { items: rows.map((r) => toReportDTO(r)), total };
}

/** Every free-text field is redacted by the AI service before it is stored or shown to anyone. */
export async function createReport(viewer: AuthUser, input: CreateReportInput, ip?: string): Promise<ReportDTO> {
  if (input.scanId) {
    const scan = await prisma.scanRecord.findUnique({ where: { id: input.scanId }, select: { userId: true } });
    if (!scan || scan.userId !== viewer.id) throw AppError.notFound('Scan');
  }

  const policy = toAiPolicy(await getActivePolicy());
  const [title, content, indicator] = await Promise.all([
    ai.redact(input.title, policy),
    ai.redact(input.content, policy),
    input.indicator ? ai.redact(input.indicator, policy) : Promise.resolve(null),
  ]);

  const counts: Record<string, number> = {};
  for (const r of [title, content, indicator]) {
    if (!r) continue;
    for (const [type, n] of Object.entries(r.counts_by_type)) counts[type] = (counts[type] ?? 0) + (n ?? 0);
  }

  const id = crypto.randomUUID();
  const report = await prisma.communityReport.create({
    data: {
      id,
      reporterId: viewer.id,
      scanId: input.scanId,
      title: title.sanitized_text,
      channel: input.channel,
      threatCategory: input.threatCategory,
      sanitizedContent: content.sanitized_text,
      indicator: indicator?.sanitized_text ?? null,
      rawContentEnc: encryptJson(
        { title: input.title, content: input.content, indicator: input.indicator ?? null },
        `report:${id}:raw`,
      ),
      redactionCounts: counts,
      status: 'PENDING',
    },
  });
  await writeAudit({
    actorId: viewer.id,
    action: 'REPORT_SUBMITTED',
    targetType: 'CommunityReport',
    targetId: report.id,
    metadata: { channel: input.channel, redactions: counts },
    ip,
  });
  return toReportDTO(report);
}

/** Toggles the viewer's "Confirm sighting" vote on a published report. */
export async function toggleVote(viewer: AuthUser, reportId: string) {
  return prisma.$transaction(async (tx) => {
    const report = await tx.communityReport.findUnique({ where: { id: reportId }, select: { status: true } });
    if (!report || report.status !== 'PUBLISHED') throw AppError.notFound('Report');

    const existing = await tx.reportVote.findUnique({
      where: { reportId_userId: { reportId, userId: viewer.id } },
    });
    if (existing) {
      await tx.reportVote.delete({ where: { id: existing.id } });
      const updated = await tx.communityReport.update({
        where: { id: reportId },
        data: { upvoteCount: { decrement: 1 } },
        select: { upvoteCount: true },
      });
      return { upvoteCount: Math.max(0, updated.upvoteCount), hasVoted: false };
    }
    await tx.reportVote.create({ data: { reportId, userId: viewer.id } });
    const updated = await tx.communityReport.update({
      where: { id: reportId },
      data: { upvoteCount: { increment: 1 } },
      select: { upvoteCount: true },
    });
    return { upvoteCount: updated.upvoteCount, hasVoted: true };
  });
}

// ---------- Moderation (SOC_ADMIN) ----------

export async function listForModeration(status: ReportStatus) {
  const rows = await prisma.communityReport.findMany({
    where: { status },
    orderBy: { createdAt: status === 'PENDING' ? 'asc' : 'desc' },
    take: 100,
    include: { reporter: { select: { displayName: true } } },
  });
  return { items: rows.map((r) => toReportDTO(r, { admin: true })) };
}

const ACTION_MAP = {
  APPROVE: { status: 'PUBLISHED', audit: 'REPORT_APPROVED' },
  FLAG: { status: 'FLAGGED', audit: 'REPORT_FLAGGED' },
  REJECT: { status: 'REJECTED', audit: 'REPORT_REJECTED' },
} as const;

export async function moderate(admin: AuthUser, reportId: string, input: ModerationActionInput, ip?: string) {
  const mapping = ACTION_MAP[input.action];
  return prisma.$transaction(async (tx) => {
    const existing = await tx.communityReport.findUnique({ where: { id: reportId }, select: { status: true } });
    if (!existing) throw AppError.notFound('Report');
    const updated = await tx.communityReport.update({
      where: { id: reportId },
      data: {
        status: mapping.status,
        moderationNote: input.note ?? null,
        moderatedById: admin.id,
        moderatedAt: new Date(),
      },
      include: { reporter: { select: { displayName: true } } },
    });
    await writeAuditTx(tx, {
      actorId: admin.id,
      action: mapping.audit,
      targetType: 'CommunityReport',
      targetId: reportId,
      metadata: { from: existing.status, to: mapping.status, hasNote: Boolean(input.note) },
      ip,
    });
    return toReportDTO(updated, { admin: true });
  });
}
