import { z } from 'zod';
import { channelSchema, paginationSchema, verdictSchema } from './common';

export const MAX_TEXT_LENGTH = 20_000;

/** Adds a scheme to bare hosts ("paypa1-login.com/verify") so they can be parsed; rejects non-http(s) schemes. */
export function normalizeScanUrl(input: string): string {
  const trimmed = input.trim();
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
}

const urlField = z
  .string()
  .trim()
  .min(3)
  .max(2048)
  .transform(normalizeScanUrl)
  .refine((u) => {
    try {
      const parsed = new URL(u);
      return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.hostname.length > 0;
    } catch {
      return false;
    }
  }, 'Enter a valid http(s) URL');

export const redactPreviewSchema = z.object({
  type: z.enum(['TEXT', 'URL']),
  content: z.string().min(1).max(MAX_TEXT_LENGTH),
});

export const textScanSchema = z.object({
  content: z.string().trim().min(1, 'Paste the message to analyze').max(MAX_TEXT_LENGTH),
  channel: channelSchema.optional(),
});

export const urlScanSchema = z.object({ url: urlField });

export const listScansQuerySchema = paginationSchema.extend({
  verdict: verdictSchema.optional(),
});

export const advisorSchema = z.object({
  messages: z
    .array(
      z.object({
        role: z.enum(['user', 'assistant']),
        content: z.string().trim().min(1).max(2000),
      }),
    )
    .min(1)
    .max(20)
    .refine((m) => m[m.length - 1].role === 'user', 'The last message must be from the user'),
});

export type TextScanInput = z.infer<typeof textScanSchema>;
export type UrlScanInput = z.infer<typeof urlScanSchema>;
export type ListScansQuery = z.infer<typeof listScansQuerySchema>;
export type AdvisorInput = z.infer<typeof advisorSchema>;
