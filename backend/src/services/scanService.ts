import crypto from 'node:crypto';
import type { Prisma, ScanRecord } from '@prisma/client';
import { prisma } from '../lib/prisma';
import { AppError } from '../lib/errors';
import { encryptField, encryptJson, tryDecrypt } from '../lib/crypto';
import { writeAudit } from '../lib/audit';
import { detectImageType } from '../lib/imageType';
import * as ai from '../lib/aiClient';
import * as storage from '../lib/storage';
import type { AuthUser } from '../lib/jwt';
import { getActivePolicy, toAiPolicy } from './policyService';
import type { AdvisorInput, ListScansQuery, TextScanInput, UrlScanInput } from '../schemas/scan';

// ---------- DTOs ----------

export interface RedFlagDTO {
  id: string;
  label: string;
  category: string;
  severity: string;
  weight: number;
  matchedExcerpt: string | null;
  explanation: string;
}

export interface OcrLineDTO {
  index: number;
  sanitizedText: string;
  rawText?: string;
  confidence: number;
  bbox: ai.AiBBox;
  flagIds: string[];
}

export interface ScanDTO {
  id: string;
  scanType: ScanRecord['scanType'];
  channel: ScanRecord['channel'];
  sanitizedInput: string;
  rawInput?: string;
  redactionCounts: Record<string, number>;
  riskScore: number;
  verdict: ScanRecord['verdict'];
  threatCategory: string;
  redFlags: RedFlagDTO[];
  recommendations: string[];
  urlFeatures: Record<string, unknown> | null;
  ocr: { engine: string; meanConfidence: number; width: number; height: number; lines: OcrLineDTO[] } | null;
  hasScreenshot: boolean;
  policyVersion: number;
  thresholds: { safeMaxScore: number; highRiskMinScore: number };
  isOwner: boolean;
  createdAt: string;
}

export interface ScanSummaryDTO {
  id: string;
  scanType: ScanRecord['scanType'];
  channel: ScanRecord['channel'];
  verdict: ScanRecord['verdict'];
  riskScore: number;
  threatCategory: string;
  preview: string;
  createdAt: string;
}

interface StoredOcrLine {
  index: number;
  sanitized_text: string;
  confidence: number;
  bbox: ai.AiBBox;
  flag_ids: string[];
}

interface StoredOcrMeta {
  engine: string;
  mean_confidence: number;
  width: number;
  height: number;
}

const aad = {
  rawInput: (id: string) => `scan:${id}:rawInput`,
  ocrRaw: (id: string) => `scan:${id}:ocrRawLines`,
};

function mapRedFlags(flags: ai.AiRedFlag[]): RedFlagDTO[] {
  return flags.map((f) => ({
    id: f.id,
    label: f.label,
    category: f.category,
    severity: f.severity,
    weight: f.weight,
    matchedExcerpt: f.matched_excerpt,
    explanation: f.explanation,
  }));
}

export function toScanDTO(
  record: ScanRecord,
  viewer: AuthUser,
  thresholds: ScanDTO['thresholds'],
): ScanDTO {
  const isOwner = record.userId === viewer.id;
  const storedFlags = (record.redFlags ?? []) as unknown as ai.AiRedFlag[];

  let ocr: ScanDTO['ocr'] = null;
  if (record.ocrLines && record.ocrMeta) {
    const meta = record.ocrMeta as unknown as StoredOcrMeta;
    const lines = record.ocrLines as unknown as StoredOcrLine[];
    // Raw OCR text is decrypted for the scan owner only; admins see the sanitized transcript.
    const rawJson = isOwner ? tryDecrypt(record.ocrRawLinesEnc, aad.ocrRaw(record.id)) : undefined;
    const rawLines: string[] = rawJson ? (JSON.parse(rawJson) as string[]) : [];
    ocr = {
      engine: meta.engine,
      meanConfidence: meta.mean_confidence,
      width: meta.width,
      height: meta.height,
      lines: lines.map((l, i) => ({
        index: l.index,
        sanitizedText: l.sanitized_text,
        rawText: isOwner ? rawLines[i] : undefined,
        confidence: l.confidence,
        bbox: l.bbox,
        flagIds: l.flag_ids,
      })),
    };
  }

  return {
    id: record.id,
    scanType: record.scanType,
    channel: record.channel,
    sanitizedInput: record.sanitizedInput,
    rawInput: isOwner ? tryDecrypt(record.rawInputEnc, aad.rawInput(record.id)) : undefined,
    redactionCounts: (record.redactionCounts ?? {}) as Record<string, number>,
    riskScore: record.riskScore,
    verdict: record.verdict,
    threatCategory: record.threatCategory,
    redFlags: mapRedFlags(storedFlags),
    recommendations: (record.recommendations ?? []) as string[],
    urlFeatures: (record.urlFeatures ?? null) as Record<string, unknown> | null,
    ocr,
    hasScreenshot: Boolean(record.storagePath),
    policyVersion: record.policyVersion,
    thresholds,
    isOwner,
    createdAt: record.createdAt.toISOString(),
  };
}

function baseRecord(result: ai.AiAnalysisResult, policyVersion: number) {
  return {
    sanitizedInput: result.sanitized_text,
    redactionCounts: (result.redaction?.counts_by_type ?? {}) as Prisma.InputJsonObject,
    riskScore: Math.max(0, Math.min(100, Math.round(result.risk_score))),
    verdict: result.verdict,
    threatCategory: result.threat_category,
    redFlags: result.red_flags as unknown as Prisma.InputJsonArray,
    recommendations: result.recommendations as Prisma.InputJsonArray,
    engineVersion: result.engine_version,
    policyVersion,
  };
}

async function finish(viewer: AuthUser, record: ScanRecord, thresholds: ScanDTO['thresholds'], ip?: string) {
  await writeAudit({
    actorId: viewer.id,
    action: 'SCAN_CREATED',
    targetType: 'ScanRecord',
    targetId: record.id,
    metadata: { scanType: record.scanType, verdict: record.verdict, riskScore: record.riskScore },
    ip,
  });
  return toScanDTO(record, viewer, thresholds);
}

// ---------- Commands ----------

export async function redactPreview(content: string) {
  const policy = await getActivePolicy();
  const result = await ai.redact(content, toAiPolicy(policy));
  return { sanitizedText: result.sanitized_text, countsByType: result.counts_by_type, spans: result.spans };
}

export async function createTextScan(viewer: AuthUser, input: TextScanInput, ip?: string): Promise<ScanDTO> {
  const policy = await getActivePolicy();
  const result = await ai.analyzeText(input.content, input.channel, toAiPolicy(policy));
  const id = crypto.randomUUID();
  const record = await prisma.scanRecord.create({
    data: {
      id,
      userId: viewer.id,
      scanType: 'TEXT',
      channel: input.channel ?? null,
      rawInputEnc: encryptField(input.content, aad.rawInput(id)),
      ...baseRecord(result, policy.version),
    },
  });
  return finish(viewer, record, thresholdsOf(policy), ip);
}

export async function createUrlScan(viewer: AuthUser, input: UrlScanInput, ip?: string): Promise<ScanDTO> {
  const policy = await getActivePolicy();
  const result = await ai.analyzeUrl(input.url, toAiPolicy(policy));
  const id = crypto.randomUUID();
  const record = await prisma.scanRecord.create({
    data: {
      id,
      userId: viewer.id,
      scanType: 'URL',
      channel: 'URL',
      rawInputEnc: encryptField(input.url, aad.rawInput(id)),
      urlFeatures: (result.url_features ?? undefined) as Prisma.InputJsonObject | undefined,
      ...baseRecord(result, policy.version),
    },
  });
  return finish(viewer, record, thresholdsOf(policy), ip);
}

export async function createScreenshotScan(
  viewer: AuthUser,
  file: Express.Multer.File | undefined,
  ip?: string,
): Promise<ScanDTO> {
  if (!file || file.size === 0) throw AppError.badRequest('Attach a screenshot in the "file" field');
  const detected = detectImageType(file.buffer);
  if (!detected) throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Only PNG, JPG and WEBP screenshots are supported');

  const policy = await getActivePolicy();
  const id = crypto.randomUUID();
  const path = storage.buildScreenshotPath(viewer.id, id, detected.ext);

  await storage.uploadScreenshot(path, file.buffer, detected.mime);
  try {
    const result = await ai.analyzeScreenshot(file.buffer, `${id}.${detected.ext}`, detected.mime, toAiPolicy(policy));
    const storedLines: StoredOcrLine[] = result.ocr.lines.map((l) => ({
      index: l.index,
      sanitized_text: l.sanitized_text,
      confidence: l.confidence,
      bbox: l.bbox,
      flag_ids: l.flag_ids,
    }));
    const meta: StoredOcrMeta = {
      engine: result.ocr.engine,
      mean_confidence: result.ocr.mean_confidence,
      width: result.ocr.width,
      height: result.ocr.height,
    };
    const record = await prisma.scanRecord.create({
      data: {
        id,
        userId: viewer.id,
        scanType: 'SCREENSHOT',
        storagePath: path,
        ocrLines: storedLines as unknown as Prisma.InputJsonArray,
        ocrMeta: meta as unknown as Prisma.InputJsonObject,
        ocrRawLinesEnc: encryptJson(result.ocr.lines.map((l) => l.raw_text), aad.ocrRaw(id)),
        ...baseRecord(result, policy.version),
      },
    });
    return await finish(viewer, record, thresholdsOf(policy), ip);
  } catch (err) {
    // Never leave orphaned screenshots (which may contain PII) in storage.
    await storage.deleteScreenshot(path);
    throw err;
  }
}

// ---------- Queries ----------

function thresholdsOf(p: { safeMaxScore: number; highRiskMinScore: number }) {
  return { safeMaxScore: p.safeMaxScore, highRiskMinScore: p.highRiskMinScore };
}

/** Loads a scan the viewer may see. Non-owners (other than SOC admins) get 404 to avoid id enumeration. */
async function loadVisibleScan(viewer: AuthUser, id: string): Promise<ScanRecord> {
  const record = await prisma.scanRecord.findUnique({ where: { id } });
  if (!record || (record.userId !== viewer.id && viewer.role !== 'SOC_ADMIN')) throw AppError.notFound('Scan');
  return record;
}

export async function getScan(viewer: AuthUser, id: string): Promise<ScanDTO> {
  const [record, policy] = await Promise.all([loadVisibleScan(viewer, id), getActivePolicy()]);
  return toScanDTO(record, viewer, thresholdsOf(policy));
}

export async function listScans(viewer: AuthUser, query: ListScansQuery): Promise<{ items: ScanSummaryDTO[]; total: number }> {
  const where: Prisma.ScanRecordWhereInput = {
    ...(viewer.role === 'SOC_ADMIN' ? {} : { userId: viewer.id }),
    ...(query.verdict ? { verdict: query.verdict } : {}),
  };
  const [rows, total] = await Promise.all([
    prisma.scanRecord.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      skip: (query.page - 1) * query.limit,
      take: query.limit,
      select: {
        id: true,
        scanType: true,
        channel: true,
        verdict: true,
        riskScore: true,
        threatCategory: true,
        sanitizedInput: true,
        createdAt: true,
      },
    }),
    prisma.scanRecord.count({ where }),
  ]);
  return {
    items: rows.map((r) => ({
      id: r.id,
      scanType: r.scanType,
      channel: r.channel,
      verdict: r.verdict,
      riskScore: r.riskScore,
      threatCategory: r.threatCategory,
      preview: r.sanitizedInput.length > 140 ? `${r.sanitizedInput.slice(0, 140)}…` : r.sanitizedInput,
      createdAt: r.createdAt.toISOString(),
    })),
    total,
  };
}

export async function getScreenshotUrl(viewer: AuthUser, id: string, ip?: string) {
  const record = await loadVisibleScan(viewer, id);
  if (!record.storagePath) throw AppError.notFound('Screenshot');
  const signed = await storage.createScreenshotSignedUrl(record.storagePath);
  await writeAudit({ actorId: viewer.id, action: 'SCREENSHOT_URL_ISSUED', targetType: 'ScanRecord', targetId: id, ip });
  return signed;
}

export async function advisorChat(viewer: AuthUser, id: string, input: AdvisorInput) {
  const record = await loadVisibleScan(viewer, id);
  const flags = (record.redFlags ?? []) as unknown as ai.AiRedFlag[];
  const result = await ai.advisorChat({
    scan_context: {
      verdict: record.verdict,
      risk_score: record.riskScore,
      threat_category: record.threatCategory,
      red_flags: flags.map((f) => ({ id: f.id, label: f.label })),
    },
    messages: input.messages,
  });
  return { reply: result.reply, playbookId: result.playbook_id, actions: result.actions, source: result.source };
}
