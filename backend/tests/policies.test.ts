import { beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';

vi.mock('../src/lib/prisma', async () => (await import('./prismaMock')).prismaModule());

import { createApp } from '../src/app';
import { normalizeDomain } from '../src/schemas/common';
import { ADMIN_ID, adminToken, makePolicy, passThroughTransactions, prismaMock } from './helpers';

const app = createApp();

const validBody = {
  safeMaxScore: 25,
  highRiskMinScore: 75,
  redactOtp: true,
  redactPhone: true,
  redactAccount: true,
  redactNationalId: false,
  redactEmail: true,
  allowlistDomains: ['https://Google.com/search', 'github.com', 'google.com'],
  blocklistDomains: ['evil.xyz', '*.phish.top'],
};

describe('policy management', () => {
  beforeEach(() => {
    prismaMock.securityPolicy.findUnique.mockResolvedValue(makePolicy());
    prismaMock.auditLog.create.mockResolvedValue({} as never);
    passThroughTransactions();
  });

  it('normalizes domains', () => {
    expect(normalizeDomain('HTTPS://User@Sub.Example.COM:8443/path?q=1')).toBe('sub.example.com');
    expect(normalizeDomain('*.phish.top.')).toBe('phish.top');
  });

  it('updates thresholds, bumps the version and writes an audit diff', async () => {
    prismaMock.securityPolicy.update.mockImplementation((async (args: { data: Record<string, unknown> }) =>
      makePolicy({ ...(args.data as object), version: 4 } as never)) as never);

    const res = await request(app).put('/api/admin/policies').set('Authorization', adminToken()).send(validBody);

    expect(res.status).toBe(200);
    const data = prismaMock.securityPolicy.update.mock.calls[0][0].data as Record<string, unknown>;
    expect(data.version).toEqual({ increment: 1 });
    expect(data.updatedById).toBe(ADMIN_ID);
    expect(data.allowlistDomains).toEqual(['github.com', 'google.com']);
    expect(data.blocklistDomains).toEqual(['evil.xyz', 'phish.top']);

    const audit = prismaMock.auditLog.create.mock.calls[0][0].data;
    expect(audit.action).toBe('POLICY_UPDATED');
    expect(audit.metadata).toMatchObject({
      fromVersion: 3,
      toVersion: 4,
      changes: {
        safeMaxScore: { from: 29, to: 25 },
        highRiskMinScore: { from: 70, to: 75 },
        redactNationalId: { from: true, to: false },
        allowlistDomains: { added: ['github.com'], removed: [] },
        blocklistDomains: { added: ['phish.top'], removed: [] },
      },
    });
    expect(res.body.version).toBe(4);
  });

  it('rejects overlapping thresholds', async () => {
    const res = await request(app)
      .put('/api/admin/policies')
      .set('Authorization', adminToken())
      .send({ ...validBody, safeMaxScore: 70, highRiskMinScore: 70 });
    expect(res.status).toBe(400);
    expect(prismaMock.securityPolicy.update).not.toHaveBeenCalled();
  });

  it('rejects a domain on both lists', async () => {
    const res = await request(app)
      .put('/api/admin/policies')
      .set('Authorization', adminToken())
      .send({ ...validBody, blocklistDomains: ['google.com'] });
    expect(res.status).toBe(400);
  });

  it('rejects invalid domains', async () => {
    const res = await request(app)
      .put('/api/admin/policies')
      .set('Authorization', adminToken())
      .send({ ...validBody, blocklistDomains: ['not a domain'] });
    expect(res.status).toBe(400);
  });

  it('lists audit logs with actor emails', async () => {
    prismaMock.auditLog.findMany.mockResolvedValue([
      { id: 'a1', action: 'POLICY_UPDATED', targetType: 'SecurityPolicy', targetId: 'p', metadata: {}, actorId: ADMIN_ID, ipHash: null, createdAt: new Date(), actor: { email: 'admin@scamshield.ai', role: 'SOC_ADMIN' } },
    ] as never);
    prismaMock.auditLog.count.mockResolvedValue(1);
    const res = await request(app).get('/api/admin/audit-logs?action=POLICY_UPDATED').set('Authorization', adminToken());
    expect(res.status).toBe(200);
    expect(res.body.items[0]).toMatchObject({ action: 'POLICY_UPDATED', actorEmail: 'admin@scamshield.ai' });
    expect(res.body.items[0].ipHash).toBeUndefined();
  });
});
