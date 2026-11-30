/* Connectivity check: `npx tsx scripts/check-db.ts` — uses the same Prisma Client + DATABASE_URL (pooler :6543) as the app. */
import 'dotenv/config';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

async function main() {
  const started = Date.now();
  const [row] = await prisma.$queryRaw<{ db: string; version: string }[]>`SELECT current_database() AS db, split_part(version(), ' ', 2) AS version`;
  const tables = await prisma.$queryRaw<{ table_name: string }[]>`
    SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`;
  console.log(`connected: db=${row.db} postgres=${row.version} (${Date.now() - started} ms)`);
  console.log(`public tables: ${tables.length ? tables.map((t) => t.table_name).join(', ') : '(none — run migrations)'}`);
}

main()
  .catch((err: Error) => {
    console.error('connection FAILED:', err.message.split('\n').slice(-3).join(' '));
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
