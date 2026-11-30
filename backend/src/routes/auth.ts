import { Router, type Response } from 'express';
import { asyncHandler } from '../lib/asyncHandler';
import { validate } from '../middleware/validate';
import { authenticate, currentUser } from '../middleware/authenticate';
import { authLimiter } from '../middleware/rateLimit';
import { loginSchema, registerSchema } from '../schemas/auth';
import * as authService from '../services/authService';
import { isProd } from '../config/env';

export const REFRESH_COOKIE = 'ss_refresh';
const COOKIE_PATH = '/api/auth';

function setRefreshCookie(res: Response, session: authService.Session) {
  res.cookie(REFRESH_COOKIE, session.refreshToken, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'strict',
    path: COOKIE_PATH,
    expires: session.refreshExpiresAt,
  });
}

function sessionBody(session: authService.Session) {
  return { accessToken: session.accessToken, user: session.user };
}

export const authRouter = Router();

authRouter.post(
  '/register',
  authLimiter,
  validate({ body: registerSchema }),
  asyncHandler(async (req, res) => {
    const session = await authService.register(req.body, req.ip);
    setRefreshCookie(res, session);
    res.status(201).json(sessionBody(session));
  }),
);

authRouter.post(
  '/login',
  authLimiter,
  validate({ body: loginSchema }),
  asyncHandler(async (req, res) => {
    const session = await authService.login(req.body, req.ip);
    setRefreshCookie(res, session);
    res.json(sessionBody(session));
  }),
);

authRouter.post(
  '/refresh',
  authLimiter,
  asyncHandler(async (req, res) => {
    try {
      const session = await authService.refresh(req.cookies?.[REFRESH_COOKIE], req.ip);
      setRefreshCookie(res, session);
      res.json(sessionBody(session));
    } catch (err) {
      res.clearCookie(REFRESH_COOKIE, { path: COOKIE_PATH });
      throw err;
    }
  }),
);

authRouter.post(
  '/logout',
  asyncHandler(async (req, res) => {
    await authService.logout(req.cookies?.[REFRESH_COOKIE], req.ip);
    res.clearCookie(REFRESH_COOKIE, { path: COOKIE_PATH });
    res.status(204).end();
  }),
);

authRouter.get(
  '/me',
  authenticate,
  asyncHandler(async (req, res) => {
    res.json({ user: await authService.getMe(currentUser(req).id) });
  }),
);
