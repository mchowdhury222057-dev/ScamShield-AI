import type { NextFunction, Request, Response } from 'express';
import { ZodError } from 'zod';
import multer from 'multer';
import { Prisma } from '@prisma/client';
import { AppError } from '../lib/errors';

interface ErrorBody {
  error: { code: string; message: string; details?: unknown };
}

function send(res: Response, status: number, body: ErrorBody['error']) {
  res.status(status).json({ error: body } satisfies ErrorBody);
}

export function notFoundHandler(req: Request, res: Response): void {
  send(res, 404, { code: 'NOT_FOUND', message: `Route ${req.method} ${req.path} not found` });
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function errorHandler(err: unknown, _req: Request, res: Response, _next: NextFunction): void {
  if (err instanceof AppError) {
    return send(res, err.status, { code: err.code, message: err.message, details: err.details });
  }
  if (err instanceof ZodError) {
    return send(res, 400, {
      code: 'VALIDATION_ERROR',
      message: 'Request validation failed',
      details: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    });
  }
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return send(res, 413, { code: 'PAYLOAD_TOO_LARGE', message: 'Screenshot exceeds the 10 MB limit' });
    }
    return send(res, 400, { code: 'UPLOAD_ERROR', message: err.message });
  }
  if (err instanceof Prisma.PrismaClientKnownRequestError) {
    if (err.code === 'P2025') return send(res, 404, { code: 'NOT_FOUND', message: 'Resource not found' });
    if (err.code === 'P2002') return send(res, 409, { code: 'CONFLICT', message: 'Resource already exists' });
  }
  // body-parser errors (malformed JSON, payload too large)
  if (typeof err === 'object' && err !== null && 'type' in err) {
    const type = (err as { type: string }).type;
    if (type === 'entity.parse.failed') return send(res, 400, { code: 'INVALID_JSON', message: 'Malformed JSON body' });
    if (type === 'entity.too.large') return send(res, 413, { code: 'PAYLOAD_TOO_LARGE', message: 'Request body too large' });
  }

  console.error('[unhandled]', err);
  send(res, 500, { code: 'INTERNAL_ERROR', message: 'An unexpected error occurred' });
}
