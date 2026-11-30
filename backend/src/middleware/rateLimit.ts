import rateLimit from 'express-rate-limit';
import { isTest } from '../config/env';

function limiter(windowMs: number, limit: number, message: string) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => isTest,
    handler: (_req, res) => {
      res.status(429).json({ error: { code: 'RATE_LIMITED', message } });
    },
  });
}

export const authLimiter = limiter(15 * 60 * 1000, 30, 'Too many authentication attempts. Try again in a few minutes.');
export const scanLimiter = limiter(60 * 1000, 30, 'Too many scans in a short period. Please slow down.');
export const writeLimiter = limiter(60 * 1000, 20, 'Too many submissions. Please slow down.');
