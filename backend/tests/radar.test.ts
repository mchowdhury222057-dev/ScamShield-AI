import { beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import type { CommunityReport } from '@prisma/client';

vi.mock('../src/lib/prisma', async () => (await import('./prismaMock')).prismaModule());
vi.mock('../src/lib/aiClient');

import { createApp } from '../src/app';
import * as ai from '../src/lib/aiClient';
import { ADMIN_ID, adminToken, makePolicy, makeScan, otherUserToken, passThroughTransactions, prismaMock, USER_ID, userToken } from './helpers';

const app = createApp();
const REPORT_ID = '66666666-6666-4666-8666-666666666666';

function makeReport(overrides: Partial<CommunityReport> = {}): CommunityReport {
  return {
    id: REPORT_ID,
    reporterId: USER_ID,
    scanId: null,
    title: 'Fake bank SMS',
    channel: 'SMS',
    threatCategory: 'OTP_HARVESTING',
    sanitizedContent: 'Call [PHONE_REDACTED]',
    rawContentEnc: 'v1:x:y:z',
    indicator: null,
    redactionCounts: { PHONE: 1 },
    status: 'PUBLISHED',
    upvoteCount: 5,
    moderationNote: null,
    moderatedById: null,
    moderatedAt: null,
    createdAt: new Date('2026-11-28T00:00:00Z'),
    updatedAt: new Date('2026-11-28T00:00:00Z'),
    ...overrides,
  };
}

describe('community radar', () => {
  beforeEach(() => {
    prismaMock.securityPolicy.findUnique.mockResolvedValue(makePolicy());
    prismaMock.auditLog.create.mockResolvedValue({} as never);
    passThroughTransactions();
  });

  it('lists only PUBLISHED reports with the viewer’s vote state and never exposes raw content', async () => {
    prismaMock.communityReport.findMany.mockResolvedValue([{ ...makeReport(), votes: [{ id: 'v1' }] }] as never);
    prismaMock.communityReport.count.mockResolvedValue(1);

    const res = await request(app).get('/api/radar?q=bank&sort=upvotes&channel=SMS').set('Authorization', userToken());

    expect(res.status).toBe(200);
    const args = prismaMock.communityReport.findMany.mock.calls[0][0]!;
    expect(args.where).toMatchObject({ status: 'PUBLISHED', channel: 'SMS' });
    expect(args.orderBy).toEqual([{ upvoteCount: 'desc' }, { createdAt: 'desc' }]);
    expect(res.body.items[0]).toMatchObject({ id: REPORT_ID, hasVoted: true, upvoteCount: 5 });
    expect(res.body.items[0].rawContentEnc).toBeUndefined();
    expect(res.body.items[0].reporterName).toBeUndefined();
  });

  it('redacts every free-text field and stores the report as PENDING', async () => {
    vi.mocked(ai.redact).mockImplementation(async (text: string) => ({
      sanitized_text: text.replace(/01\d{9}/g, '[PHONE_REDACTED]'),
      counts_by_type: /01\d{9}/.test(text) ? { PHONE: 1 } : {},
      spans: [],
    }));
    prismaMock.communityReport.create.mockImplementation((async (args: { data: Partial<CommunityReport> }) =>
      makeReport({ ...args.data, status: 'PENDING', upvoteCount: 0 })) as never);

    const res = await request(app).post('/api/radar').set('Authorization', userToken()).send({
      title: 'Scam call from 01712345678',
      channel: 'PHONE_CALL',
      threatCategory: 'IMPERSONATION',
      content: 'Caller 01812345678 claimed to be from my bank.',
      indicator: '01912345678',
    });

    expect(res.status).toBe(201);
    expect(ai.redact).toHaveBeenCalledTimes(3);
    const data = prismaMock.communityReport.create.mock.calls[0][0].data;
    expect(data.status).toBe('PENDING');
    expect(data.title).toBe('Scam call from [PHONE_REDACTED]');
    expect(data.sanitizedContent).not.toMatch(/01\d{9}/);
    expect(data.indicator).toBe('[PHONE_REDACTED]');
    expect(data.redactionCounts).toEqual({ PHONE: 3 });
    expect(String(data.rawContentEnc)).not.toContain('01712345678');
    expect(res.body.status).toBe('PENDING');
  });

  it('refuses to link a report to someone else’s scan', async () => {
    prismaMock.scanRecord.findUnique.mockResolvedValue(makeScan({ userId: USER_ID }) as never);
    const res = await request(app).post('/api/radar').set('Authorization', otherUserToken()).send({
      title: 'Linked report',
      channel: 'SMS',
      threatCategory: 'OTP_HARVESTING',
      content: 'Some long enough content here',
      scanId: makeScan().id,
    });
    expect(res.status).toBe(404);
  });

  it('toggles a vote on and off', async () => {
    prismaMock.communityReport.findUnique.mockResolvedValue({ status: 'PUBLISHED' } as never);
    prismaMock.reportVote.findUnique.mockResolvedValueOnce(null);
    prismaMock.communityReport.update.mockResolvedValueOnce({ upvoteCount: 6 } as never);

    const on = await request(app).post(`/api/radar/${REPORT_ID}/vote`).set('Authorization', userToken());
    expect(on.body).toEqual({ upvoteCount: 6, hasVoted: true });
    expect(prismaMock.reportVote.create).toHaveBeenCalledWith({ data: { reportId: REPORT_ID, userId: USER_ID } });

    prismaMock.reportVote.findUnique.mockResolvedValueOnce({ id: 'vote-1' } as never);
    prismaMock.communityReport.update.mockResolvedValueOnce({ upvoteCount: 5 } as never);
    const off = await request(app).post(`/api/radar/${REPORT_ID}/vote`).set('Authorization', userToken());
    expect(off.body).toEqual({ upvoteCount: 5, hasVoted: false });
    expect(prismaMock.reportVote.delete).toHaveBeenCalledWith({ where: { id: 'vote-1' } });
  });

  it('cannot vote on unpublished reports', async () => {
    prismaMock.communityReport.findUnique.mockResolvedValue({ status: 'PENDING' } as never);
    const res = await request(app).post(`/api/radar/${REPORT_ID}/vote`).set('Authorization', userToken());
    expect(res.status).toBe(404);
  });

  it('SOC admin approves a report and the change is audited atomically', async () => {
    prismaMock.communityReport.findUnique.mockResolvedValue({ status: 'PENDING' } as never);
    prismaMock.communityReport.update.mockResolvedValue({ ...makeReport({ status: 'PUBLISHED', moderatedById: ADMIN_ID }), reporter: { displayName: 'Demo User' } } as never);

    const res = await request(app)
      .patch(`/api/admin/moderation/${REPORT_ID}`)
      .set('Authorization', adminToken())
      .send({ action: 'APPROVE', note: 'Verified by SOC' });

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ status: 'PUBLISHED', reporterName: 'Demo User' });
    expect(prismaMock.communityReport.update.mock.calls[0][0].data).toMatchObject({ status: 'PUBLISHED', moderatedById: ADMIN_ID, moderationNote: 'Verified by SOC' });
    expect(prismaMock.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ action: 'REPORT_APPROVED', targetId: REPORT_ID }) }),
    );
  });

  it('rejects unknown moderation actions', async () => {
    const res = await request(app).patch(`/api/admin/moderation/${REPORT_ID}`).set('Authorization', adminToken()).send({ action: 'DELETE' });
    expect(res.status).toBe(400);
  });
});
