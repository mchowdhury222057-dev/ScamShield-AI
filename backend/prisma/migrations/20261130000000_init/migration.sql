-- CreateSchema
CREATE SCHEMA IF NOT EXISTS "public";

-- CreateEnum
CREATE TYPE "Role" AS ENUM ('USER', 'SOC_ADMIN');

-- CreateEnum
CREATE TYPE "ScanType" AS ENUM ('TEXT', 'URL', 'SCREENSHOT');

-- CreateEnum
CREATE TYPE "Verdict" AS ENUM ('SAFE', 'SUSPICIOUS', 'HIGH_RISK_SCAM');

-- CreateEnum
CREATE TYPE "ReportStatus" AS ENUM ('PENDING', 'PUBLISHED', 'FLAGGED', 'REJECTED');

-- CreateEnum
CREATE TYPE "Channel" AS ENUM ('SMS', 'EMAIL', 'URL', 'PHONE_CALL', 'SOCIAL_MEDIA', 'MESSAGING_APP', 'OTHER');

-- CreateTable
CREATE TABLE "users" (
    "id" UUID NOT NULL,
    "email" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "role" "Role" NOT NULL DEFAULT 'USER',
    "refreshTokenHash" TEXT,
    "tokenVersion" INTEGER NOT NULL DEFAULT 0,
    "lastLoginAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "users_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "scan_records" (
    "id" UUID NOT NULL,
    "userId" UUID NOT NULL,
    "scanType" "ScanType" NOT NULL,
    "channel" "Channel",
    "rawInputEnc" TEXT,
    "sanitizedInput" TEXT NOT NULL,
    "redactionCounts" JSONB NOT NULL,
    "storagePath" TEXT,
    "ocrLines" JSONB,
    "ocrRawLinesEnc" TEXT,
    "ocrMeta" JSONB,
    "riskScore" INTEGER NOT NULL,
    "verdict" "Verdict" NOT NULL,
    "threatCategory" TEXT NOT NULL,
    "redFlags" JSONB NOT NULL,
    "recommendations" JSONB NOT NULL,
    "urlFeatures" JSONB,
    "engineVersion" TEXT NOT NULL,
    "policyVersion" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "scan_records_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "community_reports" (
    "id" UUID NOT NULL,
    "reporterId" UUID,
    "scanId" UUID,
    "title" TEXT NOT NULL,
    "channel" "Channel" NOT NULL,
    "threatCategory" TEXT NOT NULL,
    "sanitizedContent" TEXT NOT NULL,
    "rawContentEnc" TEXT,
    "indicator" TEXT,
    "redactionCounts" JSONB NOT NULL,
    "status" "ReportStatus" NOT NULL DEFAULT 'PENDING',
    "upvoteCount" INTEGER NOT NULL DEFAULT 0,
    "moderationNote" TEXT,
    "moderatedById" UUID,
    "moderatedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "community_reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "report_votes" (
    "id" UUID NOT NULL,
    "reportId" UUID NOT NULL,
    "userId" UUID NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "report_votes_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "security_policies" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL DEFAULT 'default',
    "safeMaxScore" INTEGER NOT NULL DEFAULT 29,
    "highRiskMinScore" INTEGER NOT NULL DEFAULT 70,
    "redactOtp" BOOLEAN NOT NULL DEFAULT true,
    "redactPhone" BOOLEAN NOT NULL DEFAULT true,
    "redactAccount" BOOLEAN NOT NULL DEFAULT true,
    "redactNationalId" BOOLEAN NOT NULL DEFAULT true,
    "redactEmail" BOOLEAN NOT NULL DEFAULT true,
    "allowlistDomains" TEXT[],
    "blocklistDomains" TEXT[],
    "version" INTEGER NOT NULL DEFAULT 1,
    "updatedById" UUID,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "security_policies_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "audit_logs" (
    "id" UUID NOT NULL,
    "actorId" UUID,
    "action" TEXT NOT NULL,
    "targetType" TEXT,
    "targetId" TEXT,
    "metadata" JSONB NOT NULL DEFAULT '{}',
    "ipHash" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "audit_logs_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "users_email_key" ON "users"("email");

-- CreateIndex
CREATE INDEX "scan_records_userId_createdAt_idx" ON "scan_records"("userId", "createdAt");

-- CreateIndex
CREATE INDEX "scan_records_verdict_createdAt_idx" ON "scan_records"("verdict", "createdAt");

-- CreateIndex
CREATE INDEX "community_reports_status_createdAt_idx" ON "community_reports"("status", "createdAt");

-- CreateIndex
CREATE INDEX "community_reports_status_upvoteCount_idx" ON "community_reports"("status", "upvoteCount");

-- CreateIndex
CREATE UNIQUE INDEX "report_votes_reportId_userId_key" ON "report_votes"("reportId", "userId");

-- CreateIndex
CREATE UNIQUE INDEX "security_policies_name_key" ON "security_policies"("name");

-- CreateIndex
CREATE INDEX "audit_logs_createdAt_idx" ON "audit_logs"("createdAt");

-- CreateIndex
CREATE INDEX "audit_logs_action_createdAt_idx" ON "audit_logs"("action", "createdAt");

-- AddForeignKey
ALTER TABLE "scan_records" ADD CONSTRAINT "scan_records_userId_fkey" FOREIGN KEY ("userId") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "community_reports" ADD CONSTRAINT "community_reports_reporterId_fkey" FOREIGN KEY ("reporterId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "community_reports" ADD CONSTRAINT "community_reports_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "scan_records"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "community_reports" ADD CONSTRAINT "community_reports_moderatedById_fkey" FOREIGN KEY ("moderatedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "report_votes" ADD CONSTRAINT "report_votes_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "community_reports"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "report_votes" ADD CONSTRAINT "report_votes_userId_fkey" FOREIGN KEY ("userId") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "security_policies" ADD CONSTRAINT "security_policies_updatedById_fkey" FOREIGN KEY ("updatedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "audit_logs" ADD CONSTRAINT "audit_logs_actorId_fkey" FOREIGN KEY ("actorId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------
-- Supabase hardening: lock tables away from the PostgREST Data API.
-- RLS enabled with NO policies => `anon` / `authenticated` roles cannot read or
-- write these tables. Only the backend (Prisma, table owner) has access.
-- ---------------------------------------------------------------------------
ALTER TABLE "public"."users"             ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."scan_records"      ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."community_reports" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."report_votes"      ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."security_policies" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."audit_logs"        ENABLE ROW LEVEL SECURITY;