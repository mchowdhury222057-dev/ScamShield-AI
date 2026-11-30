import 'dotenv/config';
import { env } from './config/env';
import { createApp } from './app';
import { prisma } from './lib/prisma';
import { ensureBucket } from './lib/storage';

const app = createApp();

const server = app.listen(env.PORT, () => {
  console.info(`[api] ScamShield backend listening on http://localhost:${env.PORT}`);
});

ensureBucket().catch((err: Error) => {
  console.warn(`[storage] could not verify bucket "${env.SUPABASE_STORAGE_BUCKET}": ${err.message}`);
});

function shutdown(signal: string) {
  console.info(`[api] ${signal} received, shutting down`);
  server.close(() => {
    prisma.$disconnect().finally(() => process.exit(0));
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
