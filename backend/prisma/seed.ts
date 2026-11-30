/* eslint-disable no-console */
import 'dotenv/config';
import crypto from 'node:crypto';
import { PrismaClient, type Channel, type Prisma, type ReportStatus, type ScanType, type Verdict } from '@prisma/client';
import bcrypt from 'bcryptjs';
import { encryptField } from '../src/lib/crypto';

const prisma = new PrismaClient();

const DAY = 24 * 60 * 60 * 1000;
const ago = (days: number, hours = 0) => new Date(Date.now() - days * DAY - hours * 60 * 60 * 1000);

const ADMIN_EMAIL = 'admin@scamshield.ai';
const USER_EMAIL = 'user@scamshield.ai';
const ENGINE_VERSION = 'heuristics-1.0.0';

interface SeedFlag {
  id: string;
  label: string;
  category: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  weight: number;
  matched_excerpt: string | null;
  explanation: string;
}

interface SeedScan {
  scanType: ScanType;
  channel: Channel;
  raw: string;
  sanitized: string;
  redactionCounts: Record<string, number>;
  riskScore: number;
  verdict: Verdict;
  threatCategory: string;
  redFlags: SeedFlag[];
  recommendations: string[];
  urlFeatures?: Prisma.InputJsonObject;
  daysAgo: number;
  hoursAgo: number;
}

const flag = (
  id: string,
  label: string,
  category: string,
  severity: SeedFlag['severity'],
  weight: number,
  matched_excerpt: string | null,
  explanation: string,
): SeedFlag => ({ id, label, category, severity, weight, matched_excerpt, explanation });

const REC_HIGH = [
  'Do not reply, click links, or call numbers in this message.',
  'Never share OTPs, PINs or passwords — no legitimate bank or wallet will ask for them.',
  'Contact the organization using the number on its official website or the back of your card.',
  'Report the message to your carrier (forward to 7726 / SPAM) and to the Community Scam Radar.',
];
const REC_SUSP = [
  'Verify the sender through an official channel before acting.',
  'Hover over or long-press links to inspect the real destination before opening them.',
  'Do not provide personal or financial details until the request is confirmed.',
];
const REC_SAFE = ['No strong scam indicators were found. Stay alert for unexpected requests for money or codes.'];

function scans(): SeedScan[] {
  return [
    {
      scanType: 'TEXT',
      channel: 'SMS',
      raw: 'Dear customer, your bKash account will be BLOCKED within 2 hours. Share the OTP 482913 sent to 01712345678 to verify: http://bkash-verify-secure.xyz/login',
      sanitized: 'Dear customer, your bKash account will be BLOCKED within 2 hours. Share the OTP [OTP_REDACTED] sent to [PHONE_REDACTED] to verify: http://bkash-verify-secure.xyz/login',
      redactionCounts: { OTP: 1, PHONE: 1 },
      riskScore: 96,
      verdict: 'HIGH_RISK_SCAM',
      threatCategory: 'OTP_HARVESTING',
      redFlags: [
        flag('otp_harvesting', 'Requests a one-time password', 'OTP_HARVESTING', 'CRITICAL', 0.45, 'Share the OTP [OTP_REDACTED]', 'Legitimate providers never ask you to share an OTP. Sharing it lets attackers take over your account.'),
        flag('brand_impersonation_url', 'Brand name on a look-alike domain', 'BRAND_IMPERSONATION', 'HIGH', 0.3, 'bkash-verify-secure.xyz', 'The link uses "bkash" but is not hosted on the official domain.'),
        flag('artificial_urgency', 'Artificial urgency / threat', 'URGENCY', 'MEDIUM', 0.25, 'will be BLOCKED within 2 hours', 'Deadlines and account-block threats pressure you into acting without thinking.'),
        flag('risky_tld', 'High-abuse top-level domain', 'SUSPICIOUS_URL', 'LOW', 0.15, '.xyz', 'This TLD is disproportionately used for phishing.'),
      ],
      recommendations: REC_HIGH,
      daysAgo: 0,
      hoursAgo: 2,
    },
    {
      scanType: 'URL',
      channel: 'URL',
      raw: 'https://xn--pypal-4ve.com/signin?session=8f2a',
      sanitized: 'https://xn--pypal-4ve.com/signin?session=8f2a',
      redactionCounts: {},
      riskScore: 88,
      verdict: 'HIGH_RISK_SCAM',
      threatCategory: 'PHISHING_URL',
      redFlags: [
        flag('punycode_homograph', 'Punycode / homograph domain', 'SUSPICIOUS_URL', 'CRITICAL', 0.45, 'xn--pypal-4ve.com', 'The domain uses look-alike Unicode characters to imitate a trusted brand.'),
        flag('typosquatting', 'Typosquat of "paypal"', 'BRAND_IMPERSONATION', 'HIGH', 0.5, 'pаypal.com', 'The decoded domain is within 1 edit of paypal.com.'),
        flag('credential_path', 'Login / sign-in path', 'CREDENTIAL_HARVESTING', 'MEDIUM', 0.15, '/signin', 'Phishing pages commonly mimic sign-in forms.'),
      ],
      recommendations: REC_HIGH,
      urlFeatures: { hostname: 'xn--pypal-4ve.com', decoded_hostname: 'pаypal.com', is_punycode: true, typosquat_target: 'paypal.com', levenshtein_distance: 1, tld: 'com', subdomain_entropy: 0, uses_https: true },
      daysAgo: 1,
      hoursAgo: 5,
    },
    {
      scanType: 'TEXT',
      channel: 'EMAIL',
      raw: 'CONGRATULATIONS! You have won $850,000 in the International Mobile Lottery. To release your prize pay a processing fee of $250 to account 0123456789012 and reply with your NID 1990123456789 to claims.office@lotto-winners.org',
      sanitized: 'CONGRATULATIONS! You have won $850,000 in the International Mobile Lottery. To release your prize pay a processing fee of $250 to account [ACCOUNT_REDACTED] and reply with your NID [NID_REDACTED] to [EMAIL_REDACTED]',
      redactionCounts: { FINANCIAL_ACCOUNT: 1, NATIONAL_ID: 1, EMAIL: 1 },
      riskScore: 91,
      verdict: 'HIGH_RISK_SCAM',
      threatCategory: 'ADVANCE_FEE',
      redFlags: [
        flag('advance_fee', 'Prize / lottery with upfront fee', 'ADVANCE_FEE', 'CRITICAL', 0.4, 'pay a processing fee of $250', 'You cannot win a lottery you never entered, and real prizes never require a fee.'),
        flag('pii_request', 'Requests national ID or personal data', 'CREDENTIAL_HARVESTING', 'HIGH', 0.35, 'reply with your NID [NID_REDACTED]', 'Identity documents enable SIM-swap and loan fraud.'),
        flag('excessive_caps', 'Shouting / excessive capitals', 'URGENCY', 'LOW', 0.1, 'CONGRATULATIONS!', 'All-caps excitement is a common lure pattern.'),
      ],
      recommendations: REC_HIGH,
      daysAgo: 2,
      hoursAgo: 3,
    },
    {
      scanType: 'TEXT',
      channel: 'SMS',
      raw: 'Your parcel could not be delivered due to an incomplete address. Update details here: https://bit.ly/3xPkgUpd',
      sanitized: 'Your parcel could not be delivered due to an incomplete address. Update details here: https://bit.ly/3xPkgUpd',
      redactionCounts: {},
      riskScore: 58,
      verdict: 'SUSPICIOUS',
      threatCategory: 'DELIVERY_SCAM',
      redFlags: [
        flag('delivery_lure', 'Failed-delivery lure', 'DELIVERY_SCAM', 'MEDIUM', 0.3, 'parcel could not be delivered', 'Fake delivery notices are a top SMS phishing pattern.'),
        flag('url_shortener', 'Shortened link hides destination', 'SUSPICIOUS_URL', 'MEDIUM', 0.15, 'bit.ly/3xPkgUpd', 'Shorteners conceal the real website you will land on.'),
        flag('info_update_request', 'Asks to update personal details', 'CREDENTIAL_HARVESTING', 'MEDIUM', 0.2, 'Update details here', 'Requests to "update details" via link often lead to card-harvesting forms.'),
      ],
      recommendations: REC_SUSP,
      daysAgo: 3,
      hoursAgo: 1,
    },
    {
      scanType: 'URL',
      channel: 'URL',
      raw: 'http://k8f3qz7x2m.secure-login.micros0ft-support.top/reset',
      sanitized: 'http://k8f3qz7x2m.secure-login.micros0ft-support.top/reset',
      redactionCounts: {},
      riskScore: 84,
      verdict: 'HIGH_RISK_SCAM',
      threatCategory: 'TECH_SUPPORT',
      redFlags: [
        flag('typosquatting', 'Typosquat of "microsoft"', 'BRAND_IMPERSONATION', 'HIGH', 0.5, 'micros0ft-support.top', 'Digit-for-letter substitution imitates microsoft.com.'),
        flag('high_entropy_subdomain', 'Random-looking subdomain', 'SUSPICIOUS_URL', 'MEDIUM', 0.2, 'k8f3qz7x2m', 'Machine-generated subdomains are typical of throwaway phishing kits.'),
        flag('risky_tld', 'High-abuse top-level domain', 'SUSPICIOUS_URL', 'LOW', 0.15, '.top', 'This TLD is disproportionately used for phishing.'),
        flag('no_https', 'No HTTPS', 'SUSPICIOUS_URL', 'LOW', 0.1, 'http://', 'Login pages without HTTPS expose what you type.'),
      ],
      recommendations: REC_HIGH,
      urlFeatures: { hostname: 'k8f3qz7x2m.secure-login.micros0ft-support.top', is_punycode: false, typosquat_target: 'microsoft.com', levenshtein_distance: 1, tld: 'top', subdomain_entropy: 3.32, uses_https: false },
      daysAgo: 4,
      hoursAgo: 6,
    },
    {
      scanType: 'TEXT',
      channel: 'MESSAGING_APP',
      raw: 'Hi, this is your manager. I am in a meeting — can you quickly buy 5 Google Play gift cards and send me the codes? I will reimburse you today.',
      sanitized: 'Hi, this is your manager. I am in a meeting — can you quickly buy 5 Google Play gift cards and send me the codes? I will reimburse you today.',
      redactionCounts: {},
      riskScore: 67,
      verdict: 'SUSPICIOUS',
      threatCategory: 'IMPERSONATION',
      redFlags: [
        flag('gift_card_request', 'Gift-card payment request', 'PAYMENT_FRAUD', 'HIGH', 0.4, 'buy 5 Google Play gift cards', 'Gift cards are untraceable — scammers favour them. Real managers do not ask for them.'),
        flag('authority_impersonation', 'Impersonates a person of authority', 'IMPERSONATION', 'MEDIUM', 0.25, 'this is your manager', 'Call the person on a known number to confirm.'),
      ],
      recommendations: REC_SUSP,
      daysAgo: 5,
      hoursAgo: 2,
    },
    {
      scanType: 'TEXT',
      channel: 'EMAIL',
      raw: 'Hi team, the quarterly all-hands is moved to Thursday 3pm in Room 4B. Agenda attached in the shared drive.',
      sanitized: 'Hi team, the quarterly all-hands is moved to Thursday 3pm in Room 4B. Agenda attached in the shared drive.',
      redactionCounts: {},
      riskScore: 4,
      verdict: 'SAFE',
      threatCategory: 'NONE',
      redFlags: [],
      recommendations: REC_SAFE,
      daysAgo: 1,
      hoursAgo: 9,
    },
    {
      scanType: 'URL',
      channel: 'URL',
      raw: 'https://www.google.com/maps',
      sanitized: 'https://www.google.com/maps',
      redactionCounts: {},
      riskScore: 0,
      verdict: 'SAFE',
      threatCategory: 'NONE',
      redFlags: [],
      recommendations: REC_SAFE,
      urlFeatures: { hostname: 'www.google.com', is_punycode: false, typosquat_target: null, tld: 'com', subdomain_entropy: 0, uses_https: true, allowlisted: true },
      daysAgo: 2,
      hoursAgo: 8,
    },
    {
      scanType: 'TEXT',
      channel: 'SMS',
      raw: 'Your verification code is 731904. It expires in 10 minutes. Do not share this code with anyone.',
      sanitized: 'Your verification code is [OTP_REDACTED]. It expires in 10 minutes. Do not share this code with anyone.',
      redactionCounts: { OTP: 1 },
      riskScore: 12,
      verdict: 'SAFE',
      threatCategory: 'NONE',
      redFlags: [],
      recommendations: REC_SAFE,
      daysAgo: 3,
      hoursAgo: 7,
    },
    {
      scanType: 'TEXT',
      channel: 'SOCIAL_MEDIA',
      raw: 'Earn 30% daily returns guaranteed! Join our crypto trading signal group. Send 0.05 BTC to start, withdraw anytime. Limited slots!!!',
      sanitized: 'Earn 30% daily returns guaranteed! Join our crypto trading signal group. Send 0.05 BTC to start, withdraw anytime. Limited slots!!!',
      redactionCounts: {},
      riskScore: 79,
      verdict: 'HIGH_RISK_SCAM',
      threatCategory: 'INVESTMENT_FRAUD',
      redFlags: [
        flag('guaranteed_returns', 'Guaranteed high returns', 'INVESTMENT_FRAUD', 'HIGH', 0.4, '30% daily returns guaranteed', 'No legitimate investment guarantees returns, let alone 30% per day.'),
        flag('crypto_payment', 'Crypto payment request', 'PAYMENT_FRAUD', 'MEDIUM', 0.25, 'Send 0.05 BTC', 'Crypto transfers are irreversible.'),
        flag('artificial_urgency', 'Artificial urgency / scarcity', 'URGENCY', 'MEDIUM', 0.25, 'Limited slots!!!', 'Scarcity claims push you to act before verifying.'),
      ],
      recommendations: REC_HIGH,
      daysAgo: 4,
      hoursAgo: 1,
    },
    {
      scanType: 'TEXT',
      channel: 'EMAIL',
      raw: 'Your Netflix membership is on hold. We could not authorize your last payment. Please confirm your billing information within 24 hours.',
      sanitized: 'Your Netflix membership is on hold. We could not authorize your last payment. Please confirm your billing information within 24 hours.',
      redactionCounts: {},
      riskScore: 52,
      verdict: 'SUSPICIOUS',
      threatCategory: 'BRAND_IMPERSONATION',
      redFlags: [
        flag('brand_impersonation', 'Mentions a commonly spoofed brand', 'BRAND_IMPERSONATION', 'MEDIUM', 0.3, 'Netflix membership is on hold', 'Billing-problem emails are a classic way to steal card details.'),
        flag('artificial_urgency', 'Artificial urgency / threat', 'URGENCY', 'MEDIUM', 0.25, 'within 24 hours', 'Deadlines pressure you into acting quickly.'),
      ],
      recommendations: REC_SUSP,
      daysAgo: 6,
      hoursAgo: 4,
    },
    {
      scanType: 'TEXT',
      channel: 'SMS',
      raw: 'Reminder: your dentist appointment is tomorrow at 10:30. Reply C to confirm.',
      sanitized: 'Reminder: your dentist appointment is tomorrow at 10:30. Reply C to confirm.',
      redactionCounts: {},
      riskScore: 3,
      verdict: 'SAFE',
      threatCategory: 'NONE',
      redFlags: [],
      recommendations: REC_SAFE,
      daysAgo: 6,
      hoursAgo: 9,
    },
  ];
}

interface SeedReport {
  title: string;
  channel: Channel;
  threatCategory: string;
  content: string;
  indicator: string | null;
  redactionCounts: Record<string, number>;
  status: ReportStatus;
  upvoteCount: number;
  daysAgo: number;
  moderationNote?: string;
}

function reports(): SeedReport[] {
  return [
    { title: 'Fake bKash "account blocked" SMS asking for OTP', channel: 'SMS', threatCategory: 'OTP_HARVESTING', content: 'Received from [PHONE_REDACTED]: "Your bKash account will be blocked. Share OTP [OTP_REDACTED] to verify." Link goes to bkash-verify-secure.xyz.', indicator: 'bkash-verify-secure.xyz', redactionCounts: { PHONE: 1, OTP: 1 }, status: 'PUBLISHED', upvoteCount: 142, daysAgo: 1 },
    { title: 'PayPal homograph login page (xn--pypal)', channel: 'EMAIL', threatCategory: 'PHISHING_URL', content: 'Email claims unusual sign-in activity and links to a look-alike PayPal domain using Cyrillic "а".', indicator: 'xn--pypal-4ve.com', redactionCounts: {}, status: 'PUBLISHED', upvoteCount: 87, daysAgo: 2 },
    { title: 'Courier "address incomplete" bit.ly link', channel: 'SMS', threatCategory: 'DELIVERY_SCAM', content: 'Parcel could not be delivered, update address via shortened link. Landing page asks for card number and a small re-delivery fee.', indicator: 'bit.ly/3xPkgUpd', redactionCounts: {}, status: 'PUBLISHED', upvoteCount: 64, daysAgo: 3 },
    { title: 'International lottery processing-fee email', channel: 'EMAIL', threatCategory: 'ADVANCE_FEE', content: 'Claims a $850,000 win; asks for a $250 fee to account [ACCOUNT_REDACTED] and a copy of NID. Sender [EMAIL_REDACTED].', indicator: 'lotto-winners.org', redactionCounts: { FINANCIAL_ACCOUNT: 1, EMAIL: 1 }, status: 'PUBLISHED', upvoteCount: 51, daysAgo: 4 },
    { title: '"Microsoft Support" pop-up with phone number', channel: 'OTHER', threatCategory: 'TECH_SUPPORT', content: 'Browser lock screen says the PC is infected and to call [PHONE_REDACTED]. Caller asks to install remote-access software.', indicator: 'micros0ft-support.top', redactionCounts: { PHONE: 1 }, status: 'PUBLISHED', upvoteCount: 39, daysAgo: 5 },
    { title: 'Crypto "guaranteed 30% daily" Telegram group', channel: 'SOCIAL_MEDIA', threatCategory: 'INVESTMENT_FRAUD', content: 'Promoted in Facebook comments. Requires BTC deposit; withdrawals blocked until more "tax" is paid.', indicator: null, redactionCounts: {}, status: 'PUBLISHED', upvoteCount: 28, daysAgo: 6 },
    { title: 'Boss gift-card WhatsApp request', channel: 'MESSAGING_APP', threatCategory: 'IMPERSONATION', content: 'New number using manager\'s profile photo asking for Google Play gift card codes urgently.', indicator: null, redactionCounts: {}, status: 'PUBLISHED', upvoteCount: 22, daysAgo: 7 },
    { title: 'Fake job offer asking for registration fee', channel: 'EMAIL', threatCategory: 'ADVANCE_FEE', content: 'Remote data-entry job, asks for a refundable "training kit" fee before onboarding. Contact [EMAIL_REDACTED].', indicator: 'careers-globalhire.work', redactionCounts: { EMAIL: 1 }, status: 'PENDING', upvoteCount: 0, daysAgo: 0 },
    { title: 'Electricity bill disconnection call', channel: 'PHONE_CALL', threatCategory: 'IMPERSONATION', content: 'Caller from [PHONE_REDACTED] says power will be cut in 1 hour unless paid via mobile wallet.', indicator: null, redactionCounts: { PHONE: 1 }, status: 'PENDING', upvoteCount: 0, daysAgo: 0 },
    { title: 'Netflix payment-failed email', channel: 'EMAIL', threatCategory: 'BRAND_IMPERSONATION', content: 'Membership on hold, confirm billing within 24h. Link goes to netflix-billing-update.com.', indicator: 'netflix-billing-update.com', redactionCounts: {}, status: 'PENDING', upvoteCount: 0, daysAgo: 1 },
    { title: 'Buy cheap followers — click here', channel: 'SOCIAL_MEDIA', threatCategory: 'SPAM', content: 'Generic spam post with affiliate link; not clearly a scam.', indicator: null, redactionCounts: {}, status: 'FLAGGED', upvoteCount: 0, daysAgo: 2, moderationNote: 'Spam rather than fraud — needs more evidence.' },
  ];
}

async function main() {
  console.log('🌱 Seeding ScamShield AI…');

  const adminPassword = process.env.SEED_ADMIN_PASSWORD ?? 'Admin@ScamShield1';
  const userPassword = process.env.SEED_USER_PASSWORD ?? 'User@ScamShield1';

  const [admin, user] = await Promise.all([
    prisma.user.upsert({
      where: { email: ADMIN_EMAIL },
      update: { role: 'SOC_ADMIN', displayName: 'SOC Analyst', passwordHash: await bcrypt.hash(adminPassword, 12) },
      create: { email: ADMIN_EMAIL, role: 'SOC_ADMIN', displayName: 'SOC Analyst', passwordHash: await bcrypt.hash(adminPassword, 12) },
    }),
    prisma.user.upsert({
      where: { email: USER_EMAIL },
      update: { role: 'USER', displayName: 'Demo User', passwordHash: await bcrypt.hash(userPassword, 12) },
      create: { email: USER_EMAIL, role: 'USER', displayName: 'Demo User', passwordHash: await bcrypt.hash(userPassword, 12) },
    }),
  ]);
  const demoIds = [admin.id, user.id];

  // Idempotent: clear only data owned by the demo accounts.
  await prisma.$transaction([
    prisma.communityReport.deleteMany({ where: { reporterId: { in: demoIds } } }),
    prisma.scanRecord.deleteMany({ where: { userId: { in: demoIds } } }),
    prisma.auditLog.deleteMany({ where: { actorId: { in: demoIds } } }),
  ]);

  const policy = await prisma.securityPolicy.upsert({
    where: { name: 'default' },
    update: {},
    create: {
      name: 'default',
      safeMaxScore: 29,
      highRiskMinScore: 70,
      allowlistDomains: ['google.com', 'microsoft.com', 'paypal.com', 'bkash.com', 'github.com'],
      blocklistDomains: ['bkash-verify-secure.xyz', 'micros0ft-support.top', 'lotto-winners.org'],
      updatedById: admin.id,
    },
  });

  const scanRows = scans();
  const createdScans: { id: string; verdict: Verdict; scanType: ScanType; riskScore: number; createdAt: Date; ownerId: string }[] = [];
  for (const [i, s] of scanRows.entries()) {
    const id = crypto.randomUUID();
    const ownerId = i % 4 === 3 ? admin.id : user.id;
    const createdAt = ago(s.daysAgo, s.hoursAgo);
    await prisma.scanRecord.create({
      data: {
        id,
        userId: ownerId,
        scanType: s.scanType,
        channel: s.channel,
        rawInputEnc: encryptField(s.raw, `scan:${id}:rawInput`),
        sanitizedInput: s.sanitized,
        redactionCounts: s.redactionCounts,
        riskScore: s.riskScore,
        verdict: s.verdict,
        threatCategory: s.threatCategory,
        redFlags: s.redFlags as unknown as Prisma.InputJsonArray,
        recommendations: s.recommendations,
        urlFeatures: s.urlFeatures,
        engineVersion: ENGINE_VERSION,
        policyVersion: policy.version,
        createdAt,
      },
    });
    createdScans.push({ id, verdict: s.verdict, scanType: s.scanType, riskScore: s.riskScore, createdAt, ownerId });
  }

  const reportRows = reports();
  const published: string[] = [];
  for (const r of reportRows) {
    const id = crypto.randomUUID();
    const createdAt = ago(r.daysAgo, 3);
    const moderated = r.status !== 'PENDING';
    await prisma.communityReport.create({
      data: {
        id,
        reporterId: user.id,
        title: r.title,
        channel: r.channel,
        threatCategory: r.threatCategory,
        sanitizedContent: r.content,
        indicator: r.indicator,
        redactionCounts: r.redactionCounts,
        status: r.status,
        upvoteCount: r.upvoteCount,
        moderationNote: r.moderationNote ?? null,
        moderatedById: moderated ? admin.id : null,
        moderatedAt: moderated ? new Date(createdAt.getTime() + 2 * 60 * 60 * 1000) : null,
        createdAt,
      },
    });
    if (r.status === 'PUBLISHED') published.push(id);
  }

  // Admin has confirmed sightings on the two most popular reports (counts above already include them).
  await prisma.reportVote.createMany({ data: published.slice(0, 2).map((reportId) => ({ reportId, userId: admin.id })) });

  const audit: Prisma.AuditLogCreateManyInput[] = [
    { actorId: admin.id, action: 'AUTH_LOGIN', targetType: 'User', targetId: admin.id, createdAt: ago(0, 1) },
    { actorId: user.id, action: 'AUTH_LOGIN', targetType: 'User', targetId: user.id, createdAt: ago(0, 3) },
    {
      actorId: admin.id,
      action: 'POLICY_UPDATED',
      targetType: 'SecurityPolicy',
      targetId: policy.id,
      metadata: { fromVersion: 0, toVersion: policy.version, changes: { blocklistDomains: { added: ['bkash-verify-secure.xyz'], removed: [] } } },
      createdAt: ago(6, 2),
    },
    ...published.slice(0, 4).map((id, i) => ({
      actorId: admin.id,
      action: 'REPORT_APPROVED',
      targetType: 'CommunityReport',
      targetId: id,
      metadata: { from: 'PENDING', to: 'PUBLISHED', hasNote: false },
      createdAt: ago(i + 1, 1),
    })),
    ...createdScans.map((s) => ({
      actorId: s.ownerId,
      action: 'SCAN_CREATED',
      targetType: 'ScanRecord',
      targetId: s.id,
      metadata: { scanType: s.scanType, verdict: s.verdict, riskScore: s.riskScore },
      createdAt: s.createdAt,
    })),
  ];
  await prisma.auditLog.createMany({ data: audit });

  console.log(`✅ Seeded: 2 users, ${createdScans.length} scans, ${reportRows.length} radar reports, policy v${policy.version}, ${audit.length} audit logs`);
  console.log(`   ${ADMIN_EMAIL} / ${adminPassword}  (SOC_ADMIN)`);
  console.log(`   ${USER_EMAIL} / ${userPassword}  (USER)`);
}

main()
  .catch((err) => {
    console.error('❌ Seed failed:', err);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
