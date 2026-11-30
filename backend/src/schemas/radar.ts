import { z } from 'zod';
import { channelSchema, paginationSchema } from './common';

export const listRadarQuerySchema = paginationSchema.extend({
  q: z.string().trim().max(100).optional(),
  channel: channelSchema.optional(),
  category: z.string().trim().max(60).optional(),
  sort: z.enum(['recent', 'upvotes']).default('recent'),
});

export const createReportSchema = z.object({
  title: z.string().trim().min(5, 'Title must be at least 5 characters').max(120),
  channel: channelSchema,
  threatCategory: z.string().trim().min(2).max(60),
  content: z.string().trim().min(10, 'Describe the scam in at least 10 characters').max(5000),
  indicator: z.string().trim().max(253).optional().transform((v) => (v ? v : undefined)),
  scanId: z.string().uuid().optional(),
});

export type ListRadarQuery = z.infer<typeof listRadarQuerySchema>;
export type CreateReportInput = z.infer<typeof createReportSchema>;
