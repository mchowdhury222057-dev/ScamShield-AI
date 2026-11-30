import { Prisma } from '@prisma/client';
import { prisma } from '../lib/prisma';
import type { AuditLogQuery } from '../schemas/admin';

interface DailyRow {
  day: Date;
  scans: number;
  threats: number;
  safe: number;
  suspicious: number;
  high_risk: number;
}

export interface TelemetryDTO {
  kpis: {
    totalScans7d: number;
    threatsDetected7d: number;
    highRiskRate: number;
    pendingReports: number;
  };
  daily: { date: string; scans: number; threats: number }[];
  verdictMix: { SAFE: number; SUSPICIOUS: number; HIGH_RISK_SCAM: number };
}

function utcDayStart(d: Date): Date {
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
}

export async function getTelemetry(now = new Date()): Promise<TelemetryDTO> {
  const start = utcDayStart(new Date(now.getTime() - 6 * 24 * 60 * 60 * 1000));

  const [rows, pendingReports] = await Promise.all([
    prisma.$queryRaw<DailyRow[]>(Prisma.sql`
      SELECT date_trunc('day', "createdAt")::date                                AS day,
             count(*)::int                                                       AS scans,
             count(*) FILTER (WHERE verdict <> 'SAFE')::int                      AS threats,
             count(*) FILTER (WHERE verdict = 'SAFE')::int                       AS safe,
             count(*) FILTER (WHERE verdict = 'SUSPICIOUS')::int                 AS suspicious,
             count(*) FILTER (WHERE verdict = 'HIGH_RISK_SCAM')::int             AS high_risk
      FROM public.scan_records
      WHERE "createdAt" >= ${start}
      GROUP BY 1
      ORDER BY 1`),
    prisma.communityReport.count({ where: { status: 'PENDING' } }),
  ]);

  const byDay = new Map(rows.map((r) => [new Date(r.day).toISOString().slice(0, 10), r]));
  const daily: TelemetryDTO['daily'] = [];
  for (let i = 0; i < 7; i++) {
    const date = new Date(start.getTime() + i * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    const r = byDay.get(date);
    daily.push({ date, scans: r?.scans ?? 0, threats: r?.threats ?? 0 });
  }

  const sum = (k: keyof Omit<DailyRow, 'day'>) => rows.reduce((acc, r) => acc + Number(r[k] ?? 0), 0);
  const totalScans7d = sum('scans');
  const highRisk = sum('high_risk');

  return {
    kpis: {
      totalScans7d,
      threatsDetected7d: sum('threats'),
      highRiskRate: totalScans7d === 0 ? 0 : Math.round((highRisk / totalScans7d) * 1000) / 10,
      pendingReports,
    },
    daily,
    verdictMix: { SAFE: sum('safe'), SUSPICIOUS: sum('suspicious'), HIGH_RISK_SCAM: highRisk },
  };
}

export async function listAuditLogs(query: AuditLogQuery) {
  const where: Prisma.AuditLogWhereInput = query.action ? { action: query.action } : {};
  const [rows, total] = await Promise.all([
    prisma.auditLog.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      skip: (query.page - 1) * query.limit,
      take: query.limit,
      include: { actor: { select: { email: true, role: true } } },
    }),
    prisma.auditLog.count({ where }),
  ]);
  return {
    items: rows.map((r) => ({
      id: r.id,
      action: r.action,
      targetType: r.targetType,
      targetId: r.targetId,
      metadata: r.metadata,
      actorEmail: r.actor?.email ?? null,
      actorRole: r.actor?.role ?? null,
      createdAt: r.createdAt.toISOString(),
    })),
    total,
  };
}
