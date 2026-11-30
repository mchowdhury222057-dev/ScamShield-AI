import { Router } from 'express';
import { asyncHandler } from '../lib/asyncHandler';
import { validate } from '../middleware/validate';
import { authenticate, currentUser } from '../middleware/authenticate';
import { scanLimiter } from '../middleware/rateLimit';
import { screenshotUpload } from '../middleware/upload';
import { idParamSchema } from '../schemas/common';
import { advisorSchema, listScansQuerySchema, redactPreviewSchema, textScanSchema, urlScanSchema } from '../schemas/scan';
import * as scanService from '../services/scanService';
import type { ListScansQuery } from '../schemas/scan';

export const scansRouter = Router();
scansRouter.use(authenticate);

scansRouter.post(
  '/redact-preview',
  scanLimiter,
  validate({ body: redactPreviewSchema }),
  asyncHandler(async (req, res) => {
    res.json(await scanService.redactPreview(req.body.content));
  }),
);

scansRouter.post(
  '/text',
  scanLimiter,
  validate({ body: textScanSchema }),
  asyncHandler(async (req, res) => {
    res.status(201).json(await scanService.createTextScan(currentUser(req), req.body, req.ip));
  }),
);

scansRouter.post(
  '/url',
  scanLimiter,
  validate({ body: urlScanSchema }),
  asyncHandler(async (req, res) => {
    res.status(201).json(await scanService.createUrlScan(currentUser(req), req.body, req.ip));
  }),
);

scansRouter.post(
  '/screenshot',
  scanLimiter,
  screenshotUpload,
  asyncHandler(async (req, res) => {
    res.status(201).json(await scanService.createScreenshotScan(currentUser(req), req.file, req.ip));
  }),
);

scansRouter.get(
  '/',
  validate({ query: listScansQuerySchema }),
  asyncHandler(async (req, res) => {
    res.json(await scanService.listScans(currentUser(req), req.query as unknown as ListScansQuery));
  }),
);

scansRouter.get(
  '/:id',
  validate({ params: idParamSchema }),
  asyncHandler(async (req, res) => {
    res.json(await scanService.getScan(currentUser(req), req.params.id));
  }),
);

scansRouter.get(
  '/:id/screenshot-url',
  validate({ params: idParamSchema }),
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json(await scanService.getScreenshotUrl(currentUser(req), req.params.id, req.ip));
  }),
);

scansRouter.post(
  '/:id/advisor',
  scanLimiter,
  validate({ params: idParamSchema, body: advisorSchema }),
  asyncHandler(async (req, res) => {
    res.json(await scanService.advisorChat(currentUser(req), req.params.id, req.body));
  }),
);
