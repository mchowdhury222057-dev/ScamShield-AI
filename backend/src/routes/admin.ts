import { Router } from 'express';
import type { ReportStatus } from '@prisma/client';
import { asyncHandler } from '../lib/asyncHandler';
import { validate } from '../middleware/validate';
import { authenticate, currentUser, requireRole } from '../middleware/authenticate';
import { idParamSchema } from '../schemas/common';
import {
  auditLogQuerySchema,
  moderationActionSchema,
  moderationQuerySchema,
  policyUpdateSchema,
  type AuditLogQuery,
} from '../schemas/admin';
import * as radarService from '../services/radarService';
import * as policyService from '../services/policyService';
import * as telemetryService from '../services/telemetryService';

export const adminRouter = Router();
adminRouter.use(authenticate, requireRole('SOC_ADMIN'));

adminRouter.get(
  '/telemetry',
  asyncHandler(async (_req, res) => {
    res.json(await telemetryService.getTelemetry());
  }),
);

adminRouter.get(
  '/moderation',
  validate({ query: moderationQuerySchema }),
  asyncHandler(async (req, res) => {
    res.json(await radarService.listForModeration((req.query as { status: ReportStatus }).status));
  }),
);

adminRouter.patch(
  '/moderation/:id',
  validate({ params: idParamSchema, body: moderationActionSchema }),
  asyncHandler(async (req, res) => {
    res.json(await radarService.moderate(currentUser(req), req.params.id, req.body, req.ip));
  }),
);

adminRouter.get(
  '/policies',
  asyncHandler(async (_req, res) => {
    res.json(policyService.toPolicyDTO(await policyService.getActivePolicy()));
  }),
);

adminRouter.put(
  '/policies',
  validate({ body: policyUpdateSchema }),
  asyncHandler(async (req, res) => {
    const updated = await policyService.updatePolicy(currentUser(req).id, req.body, req.ip);
    res.json(policyService.toPolicyDTO(updated));
  }),
);

adminRouter.get(
  '/audit-logs',
  validate({ query: auditLogQuerySchema }),
  asyncHandler(async (req, res) => {
    res.json(await telemetryService.listAuditLogs(req.query as unknown as AuditLogQuery));
  }),
);
