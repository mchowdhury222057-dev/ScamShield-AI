-- Supabase exposes the `public` schema through PostgREST. Prisma's bookkeeping table lives there too,
-- so lock it like every other table: RLS on, no policies => no anon/authenticated access.
-- Prisma itself connects as the table owner and is unaffected.
ALTER TABLE "public"."_prisma_migrations" ENABLE ROW LEVEL SECURITY;
