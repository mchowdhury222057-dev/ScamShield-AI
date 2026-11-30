import { beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';

vi.mock('../src/lib/prisma', async () => (await import('./prismaMock')).prismaModule());
vi.mock('../src/lib/aiClient');
vi.mock('../src/lib/storage');

import { createApp } from '../src/app';
import * as ai from '../src/lib/aiClient';
import * as storage from '../src/lib/storage';
import { AppError } from '../src/lib/errors';
import { decryptField, encryptField } from '../src/lib/crypto';
import {
  adminToken,
  makeAnalysis,
  makePolicy,
  makeScan,
  otherUserToken,
  prismaMock,
  USER_ID,
  userToken,
} from './helpers';

const app = createApp();
const RAW = 'Your account is blocked. Share the OTP 482913 sent to 01712345678';
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(64, 1)]);

describe('scans', () => {
  beforeEach(() => {
    prismaMock.securityPolicy.findUnique.mockResolvedValue(makePolicy());
    prismaMock.auditLog.create.mockResolvedValue({} as never);
    prismaMock.scanRecord.create.mockImplementation((async (args: { data: Record<string, unknown> }) =>
      makeScan({ ...(args.data as object), createdAt: new Date() })) as never);
    vi.mocked(storage.buildScreenshotPath).mockImplementation((u, s, e) => `${u}/${s}.${e}`);
  });

  describe('POST /api/scans/text', () => {
    it('analyzes with the active policy, encrypts raw input and returns the verdict DTO', async () => {
      vi.mocked(ai.analyzeText).mockResolvedValue(makeAnalysis());

      const res = await request(app).post('/api/scans/text').set('Authorization', userToken()).send({ content: RAW, channel: 'SMS' });

      expect(res.status).toBe(201);
      expect(ai.analyzeText).toHaveBeenCalledWith(
        RAW,
        'SMS',
        expect.objectContaining({ safe_max_score: 29, high_risk_min_score: 70, blocklist: ['evil.xyz'] }),
      );
      const data = prismaMock.scanRecord.create.mock.calls[0][0].data as unknown as Record<string, string>;
      expect(data.rawInputEnc.startsWith('v1:')).toBe(true);
      expect(data.rawInputEnc).not.toContain('482913');
      expect(decryptField(data.rawInputEnc, `scan:${data.id}:rawInput`)).toBe(RAW);
      expect(data.sanitizedInput).not.toContain('482913');

      expect(res.body).toMatchObject({
        verdict: 'HIGH_RISK_SCAM',
        riskScore: 92,
        threatCategory: 'OTP_HARVESTING',
        isOwner: true,
        rawInput: RAW,
        thresholds: { safeMaxScore: 29, highRiskMinScore: 70 },
      });
      expect(res.body.redFlags[0]).toMatchObject({ id: 'otp_harvesting', matchedExcerpt: 'Share the OTP [OTP_REDACTED]' });
    });

    it('writes an audit entry with no raw content', async () => {
      vi.mocked(ai.analyzeText).mockResolvedValue(makeAnalysis());
      await request(app).post('/api/scans/text').set('Authorization', userToken()).send({ content: RAW });
      const audit = prismaMock.auditLog.create.mock.calls[0][0];
      expect(audit.data.action).toBe('SCAN_CREATED');
      expect(JSON.stringify(audit.data)).not.toContain('482913');
    });

    it('validates input', async () => {
      const empty = await request(app).post('/api/scans/text').set('Authorization', userToken()).send({ content: '   ' });
      expect(empty.status).toBe(400);
      const badChannel = await request(app).post('/api/scans/text').set('Authorization', userToken()).send({ content: 'hi', channel: 'FAX' });
      expect(badChannel.status).toBe(400);
      expect(ai.analyzeText).not.toHaveBeenCalled();
    });

    it('requires authentication', async () => {
      const res = await request(app).post('/api/scans/text').send({ content: RAW });
      expect(res.status).toBe(401);
    });

    it('maps AI outages to 502', async () => {
      vi.mocked(ai.analyzeText).mockRejectedValue(new AppError(502, 'AI_SERVICE_UNAVAILABLE', 'down'));
      const res = await request(app).post('/api/scans/text').set('Authorization', userToken()).send({ content: RAW });
      expect(res.status).toBe(502);
      expect(prismaMock.scanRecord.create).not.toHaveBeenCalled();
    });
  });

  describe('POST /api/scans/url', () => {
    it('normalizes scheme-less URLs before analysis', async () => {
      vi.mocked(ai.analyzeUrl).mockResolvedValue(makeAnalysis({ url_features: { is_punycode: true } }));
      const res = await request(app).post('/api/scans/url').set('Authorization', userToken()).send({ url: 'xn--pypal-4ve.com/login' });
      expect(res.status).toBe(201);
      expect(ai.analyzeUrl).toHaveBeenCalledWith('http://xn--pypal-4ve.com/login', expect.any(Object));
      expect(res.body.urlFeatures).toEqual({ is_punycode: true });
    });

    it('rejects non-http schemes', async () => {
      const res = await request(app).post('/api/scans/url').set('Authorization', userToken()).send({ url: 'javascript:alert(1)' });
      expect(res.status).toBe(400);
    });
  });

  describe('POST /api/scans/screenshot', () => {
    const screenshotResult = {
      ...makeAnalysis(),
      ocr: {
        engine: 'tesseract',
        mean_confidence: 88.5,
        width: 1080,
        height: 1920,
        lines: [
          { index: 0, raw_text: 'Share OTP 482913', sanitized_text: 'Share OTP [OTP_REDACTED]', confidence: 91, bbox: { x: 0.1, y: 0.2, w: 0.5, h: 0.03 }, flag_ids: ['otp_harvesting'] },
        ],
      },
    };

    it('stores the image privately, encrypts raw OCR lines and returns sanitized lines', async () => {
      vi.mocked(ai.analyzeScreenshot).mockResolvedValue(screenshotResult);

      const res = await request(app)
        .post('/api/scans/screenshot')
        .set('Authorization', userToken())
        .attach('file', PNG, { filename: 'shot.png', contentType: 'image/png' });

      expect(res.status).toBe(201);
      expect(storage.uploadScreenshot).toHaveBeenCalledWith(expect.stringMatching(new RegExp(`^${USER_ID}/.+\\.png$`)), expect.any(Buffer), 'image/png');
      const data = prismaMock.scanRecord.create.mock.calls[0][0].data as Record<string, unknown>;
      expect(data.storagePath).toMatch(/\.png$/);
      expect(JSON.stringify(data.ocrLines)).not.toContain('482913');
      expect(String(data.ocrRawLinesEnc)).not.toContain('482913');
      expect(res.body.ocr.lines[0]).toMatchObject({ sanitizedText: 'Share OTP [OTP_REDACTED]', rawText: 'Share OTP 482913', flagIds: ['otp_harvesting'] });
      expect(res.body.hasScreenshot).toBe(true);
    });

    it('rejects files whose magic bytes are not PNG/JPG/WEBP (even if labelled image/png)', async () => {
      const res = await request(app)
        .post('/api/scans/screenshot')
        .set('Authorization', userToken())
        .attach('file', Buffer.from('%PDF-1.7 fake'), { filename: 'evil.png', contentType: 'image/png' });
      expect(res.status).toBe(415);
      expect(storage.uploadScreenshot).not.toHaveBeenCalled();
    });

    it('rejects files over 10 MB', async () => {
      const big = Buffer.concat([PNG, Buffer.alloc(10 * 1024 * 1024)]);
      const res = await request(app)
        .post('/api/scans/screenshot')
        .set('Authorization', userToken())
        .attach('file', big, { filename: 'big.png', contentType: 'image/png' });
      expect(res.status).toBe(413);
    });

    it('deletes the uploaded object if analysis fails', async () => {
      vi.mocked(ai.analyzeScreenshot).mockRejectedValue(new AppError(502, 'AI_SERVICE_UNAVAILABLE', 'down'));
      const res = await request(app)
        .post('/api/scans/screenshot')
        .set('Authorization', userToken())
        .attach('file', PNG, { filename: 'shot.png', contentType: 'image/png' });
      expect(res.status).toBe(502);
      expect(storage.deleteScreenshot).toHaveBeenCalledWith(vi.mocked(storage.uploadScreenshot).mock.calls[0][0]);
    });
  });

  describe('GET /api/scans/:id', () => {
    it('returns the decrypted raw input to the owner', async () => {
      const scan = makeScan();
      scan.rawInputEnc = encryptField(RAW, `scan:${scan.id}:rawInput`);
      prismaMock.scanRecord.findUnique.mockResolvedValue(scan);
      const res = await request(app).get(`/api/scans/${scan.id}`).set('Authorization', userToken());
      expect(res.status).toBe(200);
      expect(res.body.rawInput).toBe(RAW);
    });

    it('lets SOC admins view sanitized data only', async () => {
      const scan = makeScan();
      scan.rawInputEnc = encryptField(RAW, `scan:${scan.id}:rawInput`);
      prismaMock.scanRecord.findUnique.mockResolvedValue(scan);
      const res = await request(app).get(`/api/scans/${scan.id}`).set('Authorization', adminToken());
      expect(res.status).toBe(200);
      expect(res.body.rawInput).toBeUndefined();
      expect(res.body.isOwner).toBe(false);
    });

    it('returns 404 (not 403) for other users’ scans', async () => {
      prismaMock.scanRecord.findUnique.mockResolvedValue(makeScan());
      const res = await request(app).get(`/api/scans/${makeScan().id}`).set('Authorization', otherUserToken());
      expect(res.status).toBe(404);
    });

    it('rejects non-uuid ids', async () => {
      const res = await request(app).get('/api/scans/not-a-uuid').set('Authorization', userToken());
      expect(res.status).toBe(400);
    });
  });

  describe('GET /api/scans/:id/screenshot-url', () => {
    it('issues a 15-minute signed URL for the owner', async () => {
      prismaMock.scanRecord.findUnique.mockResolvedValue(makeScan({ scanType: 'SCREENSHOT', storagePath: `${USER_ID}/x.png` }));
      vi.mocked(storage.createScreenshotSignedUrl).mockResolvedValue({ signedUrl: 'https://signed', expiresAt: 'later' });
      const res = await request(app).get(`/api/scans/${makeScan().id}/screenshot-url`).set('Authorization', userToken());
      expect(res.status).toBe(200);
      expect(res.body.signedUrl).toBe('https://signed');
      expect(res.headers['cache-control']).toBe('no-store');
      expect(storage.createScreenshotSignedUrl).toHaveBeenCalledWith(`${USER_ID}/x.png`);
    });

    it('404s when the scan has no screenshot', async () => {
      prismaMock.scanRecord.findUnique.mockResolvedValue(makeScan());
      const res = await request(app).get(`/api/scans/${makeScan().id}/screenshot-url`).set('Authorization', userToken());
      expect(res.status).toBe(404);
    });
  });

  describe('GET /api/scans', () => {
    it('scopes the list to the current user', async () => {
      prismaMock.scanRecord.findMany.mockResolvedValue([makeScan()] as never);
      prismaMock.scanRecord.count.mockResolvedValue(1);
      const res = await request(app).get('/api/scans?verdict=HIGH_RISK_SCAM').set('Authorization', userToken());
      expect(res.status).toBe(200);
      expect(res.body.total).toBe(1);
      expect(prismaMock.scanRecord.findMany.mock.calls[0][0]?.where).toEqual({ userId: USER_ID, verdict: 'HIGH_RISK_SCAM' });
    });
  });

  describe('POST /api/scans/:id/advisor', () => {
    it('sends only sanitized scan context to the advisor', async () => {
      prismaMock.scanRecord.findUnique.mockResolvedValue(makeScan({ rawInputEnc: 'v1:secret' }));
      vi.mocked(ai.advisorChat).mockResolvedValue({ reply: 'Change your PIN', playbook_id: 'otp_theft', actions: ['Call your bank'], source: 'playbook' });

      const res = await request(app)
        .post(`/api/scans/${makeScan().id}/advisor`)
        .set('Authorization', userToken())
        .send({ messages: [{ role: 'user', content: 'I already shared the code, what now?' }] });

      expect(res.status).toBe(200);
      expect(res.body).toEqual({ reply: 'Change your PIN', playbookId: 'otp_theft', actions: ['Call your bank'], source: 'playbook' });
      const sent = vi.mocked(ai.advisorChat).mock.calls[0][0];
      expect(JSON.stringify(sent)).not.toContain('v1:secret');
      expect(sent.scan_context.red_flags).toEqual([{ id: 'otp_harvesting', label: 'Requests a one-time password' }]);
    });
  });

  describe('POST /api/scans/redact-preview', () => {
    it('returns the AI redaction result without persisting anything', async () => {
      vi.mocked(ai.redact).mockResolvedValue({
        sanitized_text: 'OTP [OTP_REDACTED]',
        counts_by_type: { OTP: 1 },
        spans: [{ type: 'OTP', start: 4, end: 10, replacement: '[OTP_REDACTED]' }],
      });
      const res = await request(app).post('/api/scans/redact-preview').set('Authorization', userToken()).send({ type: 'TEXT', content: 'OTP 482913' });
      expect(res.status).toBe(200);
      expect(res.body.sanitizedText).toBe('OTP [OTP_REDACTED]');
      expect(prismaMock.scanRecord.create).not.toHaveBeenCalled();
    });
  });
});
