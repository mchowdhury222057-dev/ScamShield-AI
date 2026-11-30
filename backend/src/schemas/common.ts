import { z } from 'zod';

export const CHANNELS = ['SMS', 'EMAIL', 'URL', 'PHONE_CALL', 'SOCIAL_MEDIA', 'MESSAGING_APP', 'OTHER'] as const;
export const VERDICTS = ['SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM'] as const;
export const REPORT_STATUSES = ['PENDING', 'PUBLISHED', 'FLAGGED', 'REJECTED'] as const;

export const channelSchema = z.enum(CHANNELS);
export const verdictSchema = z.enum(VERDICTS);

export const idParamSchema = z.object({ id: z.string().uuid('Invalid id') });

export const paginationSchema = z.object({
  page: z.coerce.number().int().min(1).max(10_000).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(10),
});

const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/** Normalizes user-entered domains: strips scheme, credentials, path, port, wildcard prefix and trailing dot. */
export function normalizeDomain(input: string): string {
  let d = input.trim().toLowerCase();
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  d = d.replace(/^[^@/]*@/, '');
  d = d.split(/[/?#]/)[0];
  d = d.replace(/:\d+$/, '');
  d = d.replace(/^\*\./, '');
  d = d.replace(/\.$/, '');
  return d;
}

export const domainSchema = z
  .string()
  .max(300)
  .transform(normalizeDomain)
  .refine((d) => HOSTNAME_RE.test(d), { message: 'Invalid domain name' });

export const domainListSchema = z
  .array(domainSchema)
  .max(500)
  .transform((list) => Array.from(new Set(list)).sort());
