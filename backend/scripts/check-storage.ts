/* Service-role / Storage check: `npx tsx scripts/check-storage.ts` (never prints the key). */
import 'dotenv/config';
import { createClient } from '@supabase/supabase-js';

const url = process.env.SUPABASE_URL ?? '';
const key = (process.env.SUPABASE_SERVICE_ROLE_KEY ?? '').trim();
const bucket = process.env.SUPABASE_STORAGE_BUCKET ?? 'scan-screenshots';

function describeKey(k: string): string {
  if (!k || /placeholder|<|service-role-key/i.test(k)) return 'MISSING (placeholder or empty)';
  if (k.startsWith('sb_secret_')) return 'new-format secret key (sb_secret_…) ✓';
  if (k.startsWith('sb_publishable_')) return 'WRONG KEY: this is the publishable (public) key, not the secret/service_role key';
  const parts = k.split('.');
  if (parts.length === 3) {
    try {
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as { role?: string; ref?: string; exp?: number };
      const ref = payload.ref ? ` project=${payload.ref}` : '';
      if (payload.role === 'service_role') return `legacy JWT, role=service_role${ref} ✓`;
      return `WRONG KEY: legacy JWT with role=${payload.role ?? 'unknown'}${ref} (need service_role)`;
    } catch {
      return 'unrecognized JWT';
    }
  }
  return `unrecognized format (${k.length} chars)`;
}

async function main() {
  console.log(`SUPABASE_URL: ${url}`);
  console.log(`key: ${describeKey(key)}`);
  if (!key || /placeholder|<|service-role-key/i.test(key)) {
    process.exitCode = 1;
    return;
  }
  const sb = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
  const { data, error } = await sb.storage.listBuckets();
  if (error) {
    console.log(`storage access FAILED: ${error.message}`);
    process.exitCode = 1;
    return;
  }
  console.log(`storage access OK — buckets: ${data.length ? data.map((b) => `${b.name}${b.public ? ' (PUBLIC!)' : ' (private)'}`).join(', ') : '(none)'}`);
  console.log(data.some((b) => b.name === bucket) ? `bucket "${bucket}" exists` : `bucket "${bucket}" not created yet (backend creates it as private on startup)`);
}

main().catch((err: Error) => {
  console.error('check FAILED:', err.message);
  process.exitCode = 1;
});
