import { Router } from 'express';
import { asyncHandler } from '../lib/asyncHandler';
import { validate } from '../middleware/validate';
import { authenticate, currentUser } from '../middleware/authenticate';
import { writeLimiter } from '../middleware/rateLimit';
import { idParamSchema } from '../schemas/common';
import { createReportSchema, listRadarQuerySchema, type ListRadarQuery } from '../schemas/radar';
import * as radarService from '../services/radarService';

export const radarRouter = Router();
radarRouter.use(authenticate);

radarRouter.get(
  '/',
  validate({ query: listRadarQuerySchema }),
  asyncHandler(async (req, res) => {
    res.json(await radarService.listPublished(currentUser(req), req.query as unknown as ListRadarQuery));
  }),
);

radarRouter.post(
  '/',
  writeLimiter,
  validate({ body: createReportSchema }),
  asyncHandler(async (req, res) => {
    res.status(201).json(await radarService.createReport(currentUser(req), req.body, req.ip));
  }),
);

radarRouter.post(
  '/:id/vote',
  writeLimiter,
  validate({ params: idParamSchema }),
  asyncHandler(async (req, res) => {
    res.json(await radarService.toggleVote(currentUser(req), req.params.id));
  }),
);
