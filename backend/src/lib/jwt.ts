import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import type { Role } from '@prisma/client';
import { env } from '../config/env';
import { AppError } from './errors';

const ISSUER = 'scamshield-api';
const ACCESS_AUDIENCE = 'scamshield-web';
const REFRESH_AUDIENCE = 'scamshield-refresh';

export interface AuthUser {
  id: string;
  email: string;
  role: Role;
}

interface AccessPayload {
  sub: string;
  email: string;
  role: Role;
}

interface RefreshPayload {
  sub: string;
  jti: string;
  tv: number;
}

export function signAccessToken(user: AuthUser): string {
  return jwt.sign({ email: user.email, role: user.role }, env.JWT_ACCESS_SECRET, {
    algorithm: 'HS256',
    subject: user.id,
    issuer: ISSUER,
    audience: ACCESS_AUDIENCE,
    expiresIn: env.ACCESS_TOKEN_TTL as jwt.SignOptions['expiresIn'],
  });
}

export function verifyAccessToken(token: string): AuthUser {
  try {
    const payload = jwt.verify(token, env.JWT_ACCESS_SECRET, {
      algorithms: ['HS256'],
      issuer: ISSUER,
      audience: ACCESS_AUDIENCE,
    }) as jwt.JwtPayload & AccessPayload;
    if (!payload.sub || !payload.role) throw new Error('missing claims');
    return { id: payload.sub, email: payload.email, role: payload.role };
  } catch (err) {
    const expired = err instanceof jwt.TokenExpiredError;
    throw AppError.unauthorized(expired ? 'Access token expired' : 'Invalid access token', expired ? 'TOKEN_EXPIRED' : 'INVALID_TOKEN');
  }
}

export function signRefreshToken(userId: string, tokenVersion: number): { token: string; jti: string; expiresAt: Date } {
  const jti = crypto.randomUUID();
  const ttlSeconds = env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60;
  const token = jwt.sign({ tv: tokenVersion }, env.JWT_REFRESH_SECRET, {
    algorithm: 'HS256',
    subject: userId,
    issuer: ISSUER,
    audience: REFRESH_AUDIENCE,
    jwtid: jti,
    expiresIn: ttlSeconds,
  });
  return { token, jti, expiresAt: new Date(Date.now() + ttlSeconds * 1000) };
}

export function verifyRefreshToken(token: string): RefreshPayload {
  try {
    const payload = jwt.verify(token, env.JWT_REFRESH_SECRET, {
      algorithms: ['HS256'],
      issuer: ISSUER,
      audience: REFRESH_AUDIENCE,
    }) as jwt.JwtPayload & { tv: number };
    if (!payload.sub || !payload.jti || typeof payload.tv !== 'number') throw new Error('missing claims');
    return { sub: payload.sub, jti: payload.jti, tv: payload.tv };
  } catch {
    throw AppError.unauthorized('Invalid or expired session', 'INVALID_REFRESH_TOKEN');
  }
}
