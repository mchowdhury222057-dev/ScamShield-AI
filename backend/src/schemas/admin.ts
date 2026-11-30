import { z } from 'zod';
import { domainListSchema, paginationSchema, REPORT_STATUSES } from './common';

export const moderationQuerySchema = z.object({
  status: z.enum(REPORT_STATUSES).default('PENDING'),
});

export const moderationActionSchema = z.object({
  action: z.enum(['APPROVE', 'FLAG', 'REJECT']),
  note: z.string().trim().max(500).optional(),
});

export const policyUpdateSchema = z
  .object({
    safeMaxScore: z.number().int().min(0).max(98),
    highRiskMinScore: z.number().int().min(1).max(100),
    redactOtp: z.boolean(),
    redactPhone: z.boolean(),
    redactAccount: z.boolean(),
    redactNationalId: z.boolean(),
    redactEmail: z.boolean(),
    allowlistDomains: domainListSchema,
    blocklistDomains: domainListSchema,
  })
  .refine((p) => p.safeMaxScore < p.highRiskMinScore - 1, {
    message: 'SAFE ceiling must be below the HIGH_RISK_SCAM floor, leaving room for a SUSPICIOUS band',
    path: ['safeMaxScore'],
  })
  .refine((p) => !p.allowlistDomains.some((d) => p.blocklistDomains.includes(d)), {
    message: 'A domain cannot be on both the allowlist and the blocklist',
    path: ['allowlistDomains'],
  });

export const auditLogQuerySchema = paginationSchema.extend({
  limit: z.coerce.number().int().min(1).max(100).default(25),
  action: z.string().trim().max(60).optional(),
});

export type ModerationActionInput = z.infer<typeof moderationActionSchema>;
export type PolicyUpdateInput = z.infer<typeof policyUpdateSchema>;
export type AuditLogQuery = z.infer<typeof auditLogQuerySchema>;
