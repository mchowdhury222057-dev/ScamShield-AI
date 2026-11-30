import { beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';

vi.mock('../src/lib/prisma', async () => (await import('./prismaMock')).prismaModule());

import { createApp } from '../src/app';
import { hashPassword } from '../src/lib/password';
import { signRefreshToken } from '../src/lib/jwt';
import { sha256 } from '../src/lib/crypto';
import { makeUser, prismaMock, userToken, USER_ID } from './helpers';

const app = createApp();

function refreshCookie(res: request.Response): string | undefined {
  const cookies = res.headers['set-cookie'] as unknown as string[] | undefined;
  return cookies?.find((c) => c.startsWith('ss_refresh='));
}

describe('auth', () => {
  beforeEach(() => {
    prismaMock.auditLog.create.mockResolvedValue({} as never);
    prismaMock.user.update.mockResolvedValue(makeUser());
  });

  it('registers a USER (role is never client-controlled) and sets an httpOnly refresh cookie', async () => {
    prismaMock.user.findUnique.mockResolvedValue(null);
    prismaMock.user.create.mockImplementation((async (args: { data: { email: string; displayName: string } }) =>
      makeUser({ email: args.data.email, displayName: args.data.displayName })) as never);

    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: 'New@Example.com', password: 'longpassword1', displayName: 'Newbie', role: 'SOC_ADMIN' });

    expect(res.status).toBe(201);
    expect(res.body.accessToken).toEqual(expect.any(String));
    expect(res.body.user.role).toBe('USER');
    const createArgs = prismaMock.user.create.mock.calls[0][0];
    expect(createArgs.data.role).toBe('USER');
    expect(createArgs.data.email).toBe('new@example.com');
    expect(createArgs.data.passwordHash).not.toBe('longpassword1');

    const cookie = refreshCookie(res);
    expect(cookie).toBeDefined();
    expect(cookie).toMatch(/HttpOnly/i);
    expect(cookie).toMatch(/SameSite=Strict/i);
    expect(cookie).toMatch(/Path=\/api\/auth/);
  });

  it('rejects weak passwords with a 400 validation error', async () => {
    const res = await request(app).post('/api/auth/register').send({ email: 'a@b.co', password: 'short', displayName: 'A' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('returns 409 when the email is already registered', async () => {
    prismaMock.user.findUnique.mockResolvedValue(makeUser());
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: 'user@scamshield.ai', password: 'longpassword1', displayName: 'Dup' });
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('EMAIL_TAKEN');
  });

  it('logs in with valid credentials', async () => {
    prismaMock.user.findUnique.mockResolvedValue(makeUser({ passwordHash: await hashPassword('correct-horse-1') }));
    const res = await request(app).post('/api/auth/login').send({ email: 'user@scamshield.ai', password: 'correct-horse-1' });
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('user@scamshield.ai');
    expect(refreshCookie(res)).toBeDefined();
  });

  it('returns a generic 401 for a wrong password or unknown account', async () => {
    prismaMock.user.findUnique.mockResolvedValueOnce(makeUser({ passwordHash: await hashPassword('correct-horse-1') }));
    const wrong = await request(app).post('/api/auth/login').send({ email: 'user@scamshield.ai', password: 'nope-nope-1' });
    prismaMock.user.findUnique.mockResolvedValueOnce(null);
    const unknown = await request(app).post('/api/auth/login').send({ email: 'ghost@x.io', password: 'nope-nope-1' });

    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body.error.message).toBe(unknown.body.error.message);
  });

  it('rotates the refresh token on /refresh', async () => {
    const { token, jti } = signRefreshToken(USER_ID, 0);
    prismaMock.user.findUnique.mockResolvedValue(makeUser({ refreshTokenHash: sha256(jti) }));

    const res = await request(app).post('/api/auth/refresh').set('Cookie', `ss_refresh=${token}`);

    expect(res.status).toBe(200);
    expect(res.body.accessToken).toEqual(expect.any(String));
    const newCookie = refreshCookie(res);
    expect(newCookie).toBeDefined();
    expect(newCookie).not.toContain(token);
    const updateArgs = prismaMock.user.update.mock.calls[0][0];
    expect(updateArgs.data.refreshTokenHash).not.toBe(sha256(jti));
  });

  it('detects refresh-token reuse and revokes all sessions', async () => {
    const { token } = signRefreshToken(USER_ID, 0);
    prismaMock.user.findUnique.mockResolvedValue(makeUser({ refreshTokenHash: sha256('some-newer-jti') }));

    const res = await request(app).post('/api/auth/refresh').set('Cookie', `ss_refresh=${token}`);

    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('SESSION_REVOKED');
    expect(prismaMock.user.update).toHaveBeenCalledWith(
      expect.objectContaining({ data: { tokenVersion: { increment: 1 }, refreshTokenHash: null } }),
    );
    expect(prismaMock.auditLog.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ action: 'AUTH_REFRESH_REUSE_DETECTED' }) }),
    );
  });

  it('rejects refresh without a cookie', async () => {
    const res = await request(app).post('/api/auth/refresh');
    expect(res.status).toBe(401);
  });

  it('logout clears the cookie and revokes the stored refresh hash', async () => {
    const { token } = signRefreshToken(USER_ID, 0);
    prismaMock.user.updateMany.mockResolvedValue({ count: 1 });
    const res = await request(app).post('/api/auth/logout').set('Cookie', `ss_refresh=${token}`);
    expect(res.status).toBe(204);
    expect(refreshCookie(res)).toMatch(/ss_refresh=;/);
    expect(prismaMock.user.updateMany).toHaveBeenCalled();
  });

  it('GET /me requires a valid bearer token', async () => {
    expect((await request(app).get('/api/auth/me')).status).toBe(401);
    expect((await request(app).get('/api/auth/me').set('Authorization', 'Bearer garbage')).status).toBe(401);

    prismaMock.user.findUnique.mockResolvedValue(makeUser());
    const res = await request(app).get('/api/auth/me').set('Authorization', userToken());
    expect(res.status).toBe(200);
    expect(res.body.user.id).toBe(USER_ID);
    expect(res.body.user.passwordHash).toBeUndefined();
  });
});
