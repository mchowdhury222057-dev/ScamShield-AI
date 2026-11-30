import type { User } from '@prisma/client';
import { prisma } from '../lib/prisma';
import { AppError } from '../lib/errors';
import { burnPasswordCheck, hashPassword, verifyPassword } from '../lib/password';
import { signAccessToken, signRefreshToken, verifyRefreshToken } from '../lib/jwt';
import { sha256 } from '../lib/crypto';
import { writeAudit } from '../lib/audit';
import type { LoginInput, RegisterInput } from '../schemas/auth';

export interface UserDTO {
  id: string;
  email: string;
  displayName: string;
  role: User['role'];
  createdAt: string;
}

export interface Session {
  accessToken: string;
  refreshToken: string;
  refreshExpiresAt: Date;
  user: UserDTO;
}

export function toUserDTO(u: User): UserDTO {
  return { id: u.id, email: u.email, displayName: u.displayName, role: u.role, createdAt: u.createdAt.toISOString() };
}

async function issueSession(user: User, extra: { lastLoginAt?: Date } = {}): Promise<Session> {
  const refresh = signRefreshToken(user.id, user.tokenVersion);
  await prisma.user.update({
    where: { id: user.id },
    data: { refreshTokenHash: sha256(refresh.jti), ...extra },
  });
  return {
    accessToken: signAccessToken({ id: user.id, email: user.email, role: user.role }),
    refreshToken: refresh.token,
    refreshExpiresAt: refresh.expiresAt,
    user: toUserDTO(user),
  };
}

export async function register(input: RegisterInput, ip?: string): Promise<Session> {
  const existing = await prisma.user.findUnique({ where: { email: input.email } });
  if (existing) throw AppError.conflict('An account with this email already exists', 'EMAIL_TAKEN');

  const user = await prisma.user.create({
    data: {
      email: input.email,
      displayName: input.displayName,
      passwordHash: await hashPassword(input.password),
      role: 'USER', // privilege is never client-selectable
    },
  });
  await writeAudit({ actorId: user.id, action: 'AUTH_REGISTER', targetType: 'User', targetId: user.id, ip });
  return issueSession(user, { lastLoginAt: new Date() });
}

export async function login(input: LoginInput, ip?: string): Promise<Session> {
  const user = await prisma.user.findUnique({ where: { email: input.email } });
  if (!user) {
    await burnPasswordCheck(input.password);
    await writeAudit({ action: 'AUTH_LOGIN_FAILED', metadata: { reason: 'unknown_account' }, ip });
    throw AppError.unauthorized('Invalid email or password', 'INVALID_CREDENTIALS');
  }
  if (!(await verifyPassword(input.password, user.passwordHash))) {
    await writeAudit({ actorId: user.id, action: 'AUTH_LOGIN_FAILED', targetType: 'User', targetId: user.id, metadata: { reason: 'bad_password' }, ip });
    throw AppError.unauthorized('Invalid email or password', 'INVALID_CREDENTIALS');
  }
  await writeAudit({ actorId: user.id, action: 'AUTH_LOGIN', targetType: 'User', targetId: user.id, ip });
  return issueSession(user, { lastLoginAt: new Date() });
}

/**
 * Rotates the refresh token. If a token with a valid signature but a stale jti is presented,
 * it has been replayed (stolen or double-used): revoke every session for that user.
 */
export async function refresh(token: string | undefined, ip?: string): Promise<Session> {
  if (!token) throw AppError.unauthorized('No active session', 'NO_SESSION');
  const claims = verifyRefreshToken(token);
  const user = await prisma.user.findUnique({ where: { id: claims.sub } });
  if (!user || user.tokenVersion !== claims.tv) {
    throw AppError.unauthorized('Session has been revoked', 'SESSION_REVOKED');
  }
  if (!user.refreshTokenHash || user.refreshTokenHash !== sha256(claims.jti)) {
    await prisma.user.update({
      where: { id: user.id },
      data: { tokenVersion: { increment: 1 }, refreshTokenHash: null },
    });
    await writeAudit({ actorId: user.id, action: 'AUTH_REFRESH_REUSE_DETECTED', targetType: 'User', targetId: user.id, ip });
    throw AppError.unauthorized('Session has been revoked', 'SESSION_REVOKED');
  }
  return issueSession(user);
}

export async function logout(token: string | undefined, ip?: string): Promise<void> {
  if (!token) return;
  let claims: ReturnType<typeof verifyRefreshToken>;
  try {
    claims = verifyRefreshToken(token);
  } catch {
    return; // nothing to revoke
  }
  const result = await prisma.user.updateMany({
    where: { id: claims.sub, refreshTokenHash: sha256(claims.jti) },
    data: { refreshTokenHash: null },
  });
  if (result.count > 0) {
    await writeAudit({ actorId: claims.sub, action: 'AUTH_LOGOUT', targetType: 'User', targetId: claims.sub, ip });
  }
}

export async function getMe(userId: string): Promise<UserDTO> {
  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user) throw AppError.unauthorized('Account no longer exists', 'SESSION_REVOKED');
  return toUserDTO(user);
}
