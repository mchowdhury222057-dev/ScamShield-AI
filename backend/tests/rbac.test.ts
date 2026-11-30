import { describe, expect, it, vi } from 'vitest';
import request from 'supertest';

vi.mock('../src/lib/prisma', async () => (await import('./prismaMock')).prismaModule());

import { createApp } from '../src/app';
import { adminToken, makePolicy, prismaMock, userToken } from './helpers';

const app = createApp();

const ADMIN_ROUTES: [string, string][] = [
  ['get', '/api/admin/telemetry'],
  ['get', '/api/admin/moderation'],
  ['patch', '/api/admin/moderation/55555555-5555-4555-8555-555555555555'],
  ['get', '/api/admin/policies'],
  ['put', '/api/admin/policies'],
  ['get', '/api/admin/audit-logs'],
];

describe('RBAC', () => {
  it.each(ADMIN_ROUTES)('%s %s → 401 without a token', async (method, path) => {
    const res = await (request(app) as unknown as Record<string, (p: string) => request.Test>)[method](path);
    expect(res.status).toBe(401);
  });

  it.each(ADMIN_ROUTES)('%s %s → 403 for a USER', async (method, path) => {
    const res = await (request(app) as unknown as Record<string, (p: string) => request.Test>)[method](path).set(
      'Authorization',
      userToken(),
    );
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
  });

  it('allows SOC_ADMIN to read telemetry and fills all 7 days', async () => {
    const today = new Date();
    prismaMock.$queryRaw.mockResolvedValue([
      { day: today, scans: 10, threats: 6, safe: 4, suspicious: 2, high_risk: 4 },
    ] as never);
    prismaMock.communityReport.count.mockResolvedValue(3);

    const res = await request(app).get('/api/admin/telemetry').set('Authorization', adminToken());

    expect(res.status).toBe(200);
    expect(res.body.daily).toHaveLength(7);
    expect(res.body.daily[6]).toMatchObject({ scans: 10, threats: 6 });
    expect(res.body.kpis).toEqual({ totalScans7d: 10, threatsDetected7d: 6, highRiskRate: 40, pendingReports: 3 });
    expect(res.body.verdictMix).toEqual({ SAFE: 4, SUSPICIOUS: 2, HIGH_RISK_SCAM: 4 });
  });

  it('allows SOC_ADMIN to read the active policy', async () => {
    prismaMock.securityPolicy.findUnique.mockResolvedValue(makePolicy());
    const res = await request(app).get('/api/admin/policies').set('Authorization', adminToken());
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ safeMaxScore: 29, highRiskMinScore: 70, version: 3 });
  });

  it('rejects tokens signed with the wrong secret', async () => {
    const forged =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiU09DX0FETUlOIiwic3ViIjoieCJ9.c2lnbmF0dXJlLWZvcmdlZA';
    const res = await request(app).get('/api/admin/telemetry').set('Authorization', `Bearer ${forged}`);
    expect(res.status).toBe(401);
  });
});
