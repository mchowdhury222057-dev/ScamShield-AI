import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { env } from '../config/env';
import { AppError } from './errors';
import { MAX_UPLOAD_BYTES } from './imageType';

export const SIGNED_URL_TTL_SECONDS = 15 * 60;
const BUCKET = env.SUPABASE_STORAGE_BUCKET;

let client: SupabaseClient | null = null;

function supabase(): SupabaseClient {
  if (!client) {
    // Service-role client: server-side only. Never expose this key to the browser.
    client = createClient(env.SUPABASE_URL, env.SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    });
  }
  return client;
}

/** Creates the private bucket if it does not exist; warns if it exists but is public. */
export async function ensureBucket(): Promise<void> {
  const sb = supabase();
  const { data, error } = await sb.storage.getBucket(BUCKET);
  if (data) {
    if (data.public) console.warn(`[storage] bucket "${BUCKET}" is PUBLIC — set it to private in the Supabase dashboard`);
    return;
  }
  if (error && !/not found/i.test(error.message)) throw error;
  const created = await sb.storage.createBucket(BUCKET, {
    public: false,
    fileSizeLimit: MAX_UPLOAD_BYTES,
    allowedMimeTypes: ['image/png', 'image/jpeg', 'image/webp'],
  });
  if (created.error) throw created.error;
  console.info(`[storage] created private bucket "${BUCKET}"`);
}

export function buildScreenshotPath(userId: string, scanId: string, ext: string): string {
  return `${userId}/${scanId}.${ext}`;
}

export async function uploadScreenshot(path: string, body: Buffer, contentType: string): Promise<void> {
  const { error } = await supabase().storage.from(BUCKET).upload(path, body, { contentType, upsert: false });
  if (error) {
    console.error('[storage] upload failed:', error.message);
    throw new AppError(502, 'STORAGE_UNAVAILABLE', 'Could not store the screenshot. Please try again.');
  }
}

export async function createScreenshotSignedUrl(path: string): Promise<{ signedUrl: string; expiresAt: string }> {
  const { data, error } = await supabase().storage.from(BUCKET).createSignedUrl(path, SIGNED_URL_TTL_SECONDS);
  if (error || !data) {
    console.error('[storage] signed URL failed:', error?.message);
    throw new AppError(502, 'STORAGE_UNAVAILABLE', 'Could not generate a screenshot link.');
  }
  return { signedUrl: data.signedUrl, expiresAt: new Date(Date.now() + SIGNED_URL_TTL_SECONDS * 1000).toISOString() };
}

export async function deleteScreenshot(path: string): Promise<void> {
  const { error } = await supabase().storage.from(BUCKET).remove([path]);
  if (error) console.error('[storage] cleanup failed:', error.message);
}
