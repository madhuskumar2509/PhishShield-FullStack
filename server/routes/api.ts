import { Router, Response } from 'express';
import multer from 'multer';
import { z } from 'zod';
import { env } from '../config/env.ts';
import { db, pingDatabase, UserRecord } from '../db/repository.ts';
import { isSupabaseAdminConfigured, isSupabaseConfigured } from '../lib/supabase.ts';
import {
  AuthenticatedRequest,
  optionalAuth,
  requireAdmin,
  requireAuth,
  scanRateLimiter,
} from '../middleware/auth.ts';
import { mlEngine } from '../ml/engine.ts';
import { answerThreatQuestion } from '../services/aiAnalyst.ts';
import { analyzeBrandImpersonation, VERIFIED_BRANDS } from '../services/brandGuard.ts';
import {
  LAB_VULNERABILITIES,
  runLabSimulation,
  SHIELDMART_PRODUCTS,
  SYNTHETIC_ORDERS,
} from '../services/labService.ts';
import { analyzeMessage } from '../services/messageAnalyzer.ts';
import { generateScanPdfBuffer } from '../services/pdfService.ts';
import { scanQrBuffer } from '../services/qrService.ts';
import { lookupThreatIntelligence } from '../services/threatIntel.ts';
import { analyzeUrl } from '../services/urlAnalyzer.ts';
import { buildMlTrainingPackageZip } from '../utils/mlPackageZip.ts';
import { validateExternalUrlSyntax } from '../utils/ssrf.ts';

const router = Router();

const qrUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (
      file.mimetype === 'image/png' ||
      file.mimetype === 'image/jpeg' ||
      file.mimetype === 'image/jpg'
    ) {
      cb(null, true);
    } else {
      cb(new Error('Only PNG and JPEG images up to 2MB are supported.'));
    }
  },
});

function sanitizeUser(u: UserRecord) {
  return {
    _id: u._id,
    name: u.name,
    email: u.email,
    role: u.role,
    organization: u.organization,
    avatarUrl: u.avatarUrl || null,
    theme: u.theme,
    emailConfirmed: u.emailConfirmed,
    notificationPreferences: u.notificationPreferences,
    createdAt: u.createdAt,
  };
}

function sendZodError(res: Response, err: z.ZodError) {
  res.status(400).json({
    error: 'Invalid request input.',
    details: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
  });
}

// ---------------------------------------------------------------------------
// Health & Status
// ---------------------------------------------------------------------------
router.get('/health', async (_req, res) => {
  const [storage, mlHealth] = await Promise.all([pingDatabase(), mlEngine.getHealthStatus()]);
  res.json({
    status: 'ok',
    service: 'phishshield-api',
    timestamp: new Date().toISOString(),
    database: storage,
    ml: {
      engine: mlHealth.engine,
      serviceStatus: mlHealth.serviceStatus,
      modelVersion: mlHealth.modelVersion,
      selectedModel: mlHealth.selectedModel,
      pythonServiceConfigured: mlHealth.pythonServiceConfigured,
      note: mlHealth.note,
    },
    integrations: {
      geminiConfigured: Boolean(env.geminiApiKey && env.geminiApiKey !== 'MY_GEMINI_API_KEY'),
      virusTotalConfigured: Boolean(env.virusTotalApiKey),
    },
    publicAppUrl: env.publicAppUrl || null,
    explicitPublicAppUrl: env.explicitPublicAppUrl || null,
    securityLabPublicVulnMode: env.enableSecurityLabVulnSimulation,
  });
});

// ---------------------------------------------------------------------------
// Supabase Auth Session Sync, Profile, Settings, Export & Account Deletion
// ---------------------------------------------------------------------------
router.get('/auth/me', optionalAuth, async (req: AuthenticatedRequest, res) => {
  res.json({
    user: req.user ? sanitizeUser(req.user) : null,
  });
});

router.post('/auth/record-signin', requireAuth, async (req: AuthenticatedRequest, res) => {
  if (!isSupabaseAdminConfigured()) {
    res.status(503).json({
      error: 'SUPABASE_SECRET_KEY is required on the backend to record sign-in events.',
    });
    return;
  }
  const userAgent =
    typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined;
  const event = await db.recordSignInEvent(req.user!, userAgent, req.accessToken);
  await db.createAuditLog({
    actorUserId: req.user!._id,
    actorEmail: req.user!.email,
    action: 'USER_LOGIN',
    targetType: 'user',
    targetId: req.user!._id,
    ipAddress: req.ip,
  });
  res.json({ ok: true, event });
});

router.post('/auth/logout', optionalAuth, async (req: AuthenticatedRequest, res) => {
  if (req.user) {
    await db.createAuditLog({
      actorUserId: req.user._id,
      actorEmail: req.user.email,
      action: 'USER_LOGOUT',
      targetType: 'user',
      targetId: req.user._id,
      ipAddress: req.ip,
    });
  }
  res.json({ ok: true });
});

const PRIVATE_AVATAR_PATH_RE = /^[0-9a-f-]{36}\/avatar-[0-9]+\.(png|jpe?g|webp)$/i;

const updateProfileSchema = z.object({
  name: z.string().trim().min(2).max(100).optional(),
  organization: z.string().trim().max(120).optional(),
  avatarUrl: z
    .string()
    .trim()
    .max(1024)
    .refine(
      (v) =>
        v === '' ||
        v.startsWith('https://') ||
        (PRIVATE_AVATAR_PATH_RE.test(v) && !v.includes('..')),
      'Avatar must be a valid private storage path or HTTPS URL'
    )
    .nullable()
    .optional(),
  theme: z.enum(['dark', 'light']).optional(),
  notificationPreferences: z
    .object({
      highRiskAlerts: z.boolean(),
      scanCompletions: z.boolean(),
      reportUpdates: z.boolean(),
      labMilestones: z.boolean(),
    })
    .optional(),
});

router.patch('/auth/profile', requireAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = updateProfileSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  if (
    typeof parsed.data.avatarUrl === 'string' &&
    PRIVATE_AVATAR_PATH_RE.test(parsed.data.avatarUrl) &&
    !parsed.data.avatarUrl.startsWith(`${req.user!._id}/`)
  ) {
    res.status(403).json({ error: 'Avatar storage path does not belong to your account.' });
    return;
  }

  const updated = await db.updateUserProfileAndSettings(
    req.user!._id,
    {
      name: parsed.data.name,
      organization: parsed.data.organization,
      avatarUrl: parsed.data.avatarUrl === '' ? null : parsed.data.avatarUrl,
      theme: parsed.data.theme,
      notificationPreferences: parsed.data.notificationPreferences,
    },
    req.accessToken
  );

  if (!updated) {
    res.status(404).json({ error: 'User profile not found.' });
    return;
  }

  await db.createAuditLog({
    actorUserId: req.user!._id,
    actorEmail: req.user!.email,
    action: 'USER_PROFILE_UPDATED',
    targetType: 'profile',
    targetId: req.user!._id,
    ipAddress: req.ip,
  });

  res.json({ user: sanitizeUser(updated) });
});

router.get('/auth/export', requireAuth, async (req: AuthenticatedRequest, res) => {
  const bundle = await db.exportUserData(req.user!._id, req.accessToken);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="phishshield-personal-data-${req.user!._id.slice(0, 8)}.json"`
  );
  res.send(JSON.stringify(bundle, null, 2));
});

const deleteAccountSchema = z.object({
  confirmation: z.literal('DELETE'),
});

router.delete('/auth/account', requireAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = deleteAccountSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Type DELETE to confirm account deletion.' });
    return;
  }

  if (!isSupabaseAdminConfigured()) {
    res.status(503).json({
      error: 'Account deletion requires SUPABASE_SECRET_KEY configured on the backend server.',
    });
    return;
  }

  const deletedUserId = req.user!._id;
  const deletedEmail = req.user!.email;

  await db.createAuditLog({
    actorUserId: deletedUserId,
    actorEmail: deletedEmail,
    action: 'USER_ACCOUNT_DELETED',
    targetType: 'user',
    targetId: deletedUserId,
    ipAddress: req.ip,
  });

  await db.deleteUserAccount(deletedUserId);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// URL Scanning, Quick Scan & E-Commerce Verification
// ---------------------------------------------------------------------------
const urlScanSchema = z.object({
  url: z.string().trim().min(3).max(2048),
  mode: z.enum(['standard', 'ecommerce']).optional(),
});

router.post('/scans/quick', scanRateLimiter, optionalAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = urlScanSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const result = await analyzeUrl({
    rawUrl: parsed.data.url,
    userId: req.user?._id,
    accessToken: req.accessToken,
    scanMode: 'quick',
    persist: Boolean(req.user),
    includeReputation: false,
    includeAiExplanation: true,
  });

  if (!result.ok) {
    res.status(400).json({ error: result.error });
    return;
  }
  res.json({ scan: result.scan, savedToHistory: Boolean(req.user) });
});

router.post('/scans/url', scanRateLimiter, optionalAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = urlScanSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const result = await analyzeUrl({
    rawUrl: parsed.data.url,
    userId: req.user?._id,
    accessToken: req.accessToken,
    scanMode: parsed.data.mode || 'standard',
    persist: Boolean(req.user),
    includeReputation: true,
    includeAiExplanation: true,
  });

  if (!result.ok) {
    res.status(400).json({ error: result.error });
    return;
  }
  res.json({ scan: result.scan, savedToHistory: Boolean(req.user) });
});

router.post('/scans/ecommerce', scanRateLimiter, optionalAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = urlScanSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const result = await analyzeUrl({
    rawUrl: parsed.data.url,
    userId: req.user?._id,
    accessToken: req.accessToken,
    scanMode: 'ecommerce',
    persist: Boolean(req.user),
    includeReputation: true,
    includeAiExplanation: true,
  });

  if (!result.ok) {
    res.status(400).json({ error: result.error });
    return;
  }
  res.json({
    scan: result.scan,
    savedToHistory: Boolean(req.user),
    consumerGuidance:
      'URL analysis evaluates technical phishing and brand impersonation signals, but cannot verify merchant fulfillment or legal business registration on its own.',
  });
});

// ---------------------------------------------------------------------------
// Personal Scan History, Detail, Clear History, PDF & CSV Export
// ---------------------------------------------------------------------------
router.get('/scans/history', requireAuth, async (req: AuthenticatedRequest, res) => {
  const classification = typeof req.query.classification === 'string' ? req.query.classification : 'all';
  const search = typeof req.query.search === 'string' ? req.query.search : '';
  const rangeParam = typeof req.query.range === 'string' ? req.query.range : 'all';
  const range: '7d' | '30d' | '90d' | 'all' =
    rangeParam === '7d' || rangeParam === '30d' || rangeParam === '90d' ? rangeParam : 'all';
  const sortBy = req.query.sortBy === 'score' ? 'score' : 'date';

  const [scans, messageScans, qrScans] = await Promise.all([
    db.listUrlScans(
      {
        userId: req.user!._id,
        classification,
        search,
        range,
        sortBy,
      },
      req.accessToken
    ),
    db.listMessageScans(req.user!._id, req.accessToken),
    db.listQrScans(req.user!._id, req.accessToken),
  ]);

  res.json({ scans, messageScans, qrScans });
});

router.delete('/scans/history', requireAuth, async (req: AuthenticatedRequest, res) => {
  const confirmed = req.body?.confirm === true || req.query.confirm === 'true';
  if (!confirmed) {
    res.status(400).json({ error: 'Confirmation is required to clear scan history.' });
    return;
  }
  const deletedCount = await db.clearUrlScanHistory(req.user!._id, req.accessToken);
  await db.createAuditLog({
    actorUserId: req.user!._id,
    actorEmail: req.user!.email,
    action: 'SCAN_HISTORY_CLEARED',
    targetType: 'scans',
    metadata: { deletedCount },
    ipAddress: req.ip,
  });
  res.json({ ok: true, deletedCount });
});

router.get('/scans/export/csv', requireAuth, async (req: AuthenticatedRequest, res) => {
  const scans = await db.listUrlScans(
    {
      userId: req.user!._id,
      range: 'all',
    },
    req.accessToken
  );

  const escapeCsv = (val: string | number) => `"${String(val).replace(/"/g, '""')}"`;
  const header = ['Scan ID', 'Timestamp', 'URL', 'Hostname', 'Mode', 'Risk Score', 'Classification', 'ML Prob'];
  const rows = scans.map((s) => [
    escapeCsv(s._id),
    escapeCsv(s.createdAt),
    escapeCsv(s.url),
    escapeCsv(s.hostname),
    escapeCsv(s.scanMode),
    s.riskScore,
    escapeCsv(s.classification),
    s.mlPrediction.randomForestProbability,
  ]);

  const csv = [header.join(','), ...rows.map((r) => r.join(','))].join('\n');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="phishshield-scan-history.csv"');
  res.send(csv);
});

router.get('/scans/:id', requireAuth, async (req: AuthenticatedRequest, res) => {
  const scan = await db.findUrlScanById(req.params.id, req.user!._id, req.accessToken);
  if (!scan) {
    res.status(404).json({ error: 'Scan record not found.' });
    return;
  }
  res.json({ scan });
});

router.get('/scans/:id/pdf', requireAuth, async (req: AuthenticatedRequest, res) => {
  const scan = await db.findUrlScanById(req.params.id, req.user!._id, req.accessToken);
  if (!scan) {
    res.status(404).json({ error: 'Scan record not found.' });
    return;
  }
  const pdf = await generateScanPdfBuffer(scan);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="phishshield-report-${scan._id}.pdf"`);
  res.send(pdf);
});

router.delete('/scans/:id', requireAuth, async (req: AuthenticatedRequest, res) => {
  const deleted = await db.deleteUrlScan(req.params.id, req.user!._id, req.accessToken);
  if (!deleted) {
    res.status(404).json({ error: 'Scan record not found or access denied.' });
    return;
  }
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// BrandGuard, Message Analyzer, QuishGuard, Threat Intel, ML & AI Analyst
// ---------------------------------------------------------------------------
const brandSchema = z.object({
  target: z.string().trim().min(2).max(2048),
});

router.post('/brandguard/analyze', scanRateLimiter, (req, res) => {
  const parsed = brandSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);
  const analysis = analyzeBrandImpersonation(parsed.data.target);
  res.json({ analysis, officialRegistryCount: VERIFIED_BRANDS.length });
});

router.get('/brandguard/registry', (_req, res) => {
  res.json({ brands: VERIFIED_BRANDS });
});

const messageSchema = z.object({
  content: z.string().trim().min(5).max(15000),
  sender: z.string().trim().max(256).optional(),
  channel: z.enum(['email', 'sms']).default('email'),
});

router.post('/scans/message', scanRateLimiter, optionalAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = messageSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const assessment = await analyzeMessage({
    content: parsed.data.content,
    sender: parsed.data.sender,
    channel: parsed.data.channel,
    userId: req.user?._id,
    accessToken: req.accessToken,
    persistMetadata: Boolean(req.user),
  });
  res.json({ assessment });
});

router.post('/scans/qr', scanRateLimiter, optionalAuth, (req: AuthenticatedRequest, res) => {
  qrUpload.single('qrImage')(req, res, async (err) => {
    if (err) {
      res.status(400).json({ error: err.message });
      return;
    }
    if (!req.file) {
      res.status(400).json({ error: 'Please upload a PNG or JPEG QR code image.' });
      return;
    }
    const result = await scanQrBuffer({
      buffer: req.file.buffer,
      filename: req.file.originalname,
      mimeType: req.file.mimetype,
      userId: req.user?._id,
      accessToken: req.accessToken,
    });
    if (!result.ok) {
      res.status(422).json({ error: result.error });
      return;
    }
    res.json({ result });
  });
});

const intelSchema = z.object({
  target: z.string().trim().min(3).max(2048),
});

router.post('/threat-intel/lookup', scanRateLimiter, async (req, res) => {
  const parsed = intelSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const syntax = validateExternalUrlSyntax(parsed.data.target);
  if (!syntax.valid || !syntax.hostname) {
    res.status(400).json({ error: syntax.reason || 'Invalid or disallowed target.' });
    return;
  }

  const intel = await lookupThreatIntelligence(syntax.hostname);
  res.json({ intel });
});

router.get('/ml/health', async (_req, res) => {
  const health = await mlEngine.getHealthStatus();
  res.json({ health });
});

router.get('/ml/metrics', async (_req, res) => {
  const metrics = await mlEngine.getMetrics();
  res.json({ metrics });
});

router.get('/ml/model-info', async (_req, res) => {
  const modelInfo = await mlEngine.getModelInfo();
  res.json({ modelInfo });
});

router.get('/ml/download-package', requireAuth, async (req: AuthenticatedRequest, res) => {
  try {
    const { buffer, fileList } = buildMlTrainingPackageZip();
    await db.createAuditLog({
      actorUserId: req.user!._id,
      actorEmail: req.user!.email,
      action: 'ML_TRAINING_PACKAGE_DOWNLOADED',
      targetType: 'mlPackage',
      metadata: { fileCount: fileList.length },
      ipAddress: req.ip,
    });
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="PhishShield_ML.zip"');
    res.setHeader('Cache-Control', 'no-store');
    res.send(buffer);
  } catch (err) {
    res.status(500).json({ error: (err as Error).message || 'Unable to package ML files.' });
  }
});

const mlPredictSchema = z.object({ url: z.string().trim().min(3).max(2048) });
router.post('/ml/predict', scanRateLimiter, async (req, res) => {
  const parsed = mlPredictSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);
  const syntax = validateExternalUrlSyntax(parsed.data.url);
  if (!syntax.valid || !syntax.normalizedUrl) {
    res.status(400).json({ error: syntax.reason || 'Invalid URL.' });
    return;
  }
  const prediction = await mlEngine.predict(syntax.normalizedUrl);
  res.json({ prediction });
});

const aiChatSchema = z.object({
  question: z.string().trim().min(2).max(600),
  scanContext: z.object({
    url: z.string().max(2048),
    riskScore: z.number(),
    classification: z.string(),
    indicators: z.array(z.object({ label: z.string(), severity: z.string(), detail: z.string() })),
    mlPrediction: z.object({
      randomForestProbability: z.number(),
      logisticRegressionProbability: z.number(),
      prediction: z.string(),
    }),
    brandImpersonation: z.object({
      suspectedBrand: z.string().nullable(),
      officialDomain: z.string().nullable(),
      status: z.string(),
    }),
    reputation: z.object({
      status: z.string(),
      maliciousCount: z.number(),
      suspiciousCount: z.number(),
      note: z.string(),
    }),
  }),
});

router.post('/ai/chat', scanRateLimiter, async (req, res) => {
  const parsed = aiChatSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const reply = await answerThreatQuestion(parsed.data.question, parsed.data.scanContext);
  res.json(reply);
});

// ---------------------------------------------------------------------------
// Personalized Dashboard Statistics (Strictly Authenticated User's Own Data)
// ---------------------------------------------------------------------------
router.get('/dashboard/stats', requireAuth, async (req: AuthenticatedRequest, res) => {
  const rangeParam = typeof req.query.range === 'string' ? req.query.range : '30d';
  const range: '7d' | '30d' | 'all' =
    rangeParam === '7d' || rangeParam === 'all' ? rangeParam : '30d';

  const [allUserScans, labProgress, notifications] = await Promise.all([
    db.listUrlScans({ userId: req.user!._id, range: 'all' }, req.accessToken),
    db.listLabProgress(req.user!._id, req.accessToken),
    db.listNotifications(req.user!._id, req.accessToken),
  ]);

  const now = Date.now();
  const weekCutoff = now - 7 * 86400_000;
  const monthCutoff = now - 30 * 86400_000;
  const cutoffMs =
    range === '7d' ? 7 * 86400_000 : range === '30d' ? 30 * 86400_000 : Number.MAX_SAFE_INTEGER;

  const filtered = allUserScans.filter((s) => now - new Date(s.createdAt).getTime() <= cutoffMs);
  const weeklyCount = allUserScans.filter((s) => new Date(s.createdAt).getTime() >= weekCutoff).length;
  const monthlyCount = allUserScans.filter((s) => new Date(s.createdAt).getTime() >= monthCutoff).length;

  const totalScanned = filtered.length;
  const highRiskCount = filtered.filter((s) => s.classification === 'high-risk').length;
  const suspiciousCount = filtered.filter((s) => s.classification === 'suspicious').length;
  const lowRiskCount = filtered.filter((s) => s.classification === 'low-risk').length;
  const inconclusiveCount = filtered.filter((s) => s.classification === 'inconclusive').length;
  const phishingDetected = highRiskCount + suspiciousCount;

  const dayBuckets = new Map<string, { date: string; total: number; threats: number }>();
  for (const s of filtered) {
    const day = s.createdAt.slice(0, 10);
    const curr = dayBuckets.get(day) || { date: day, total: 0, threats: 0 };
    curr.total += 1;
    if (s.classification === 'high-risk' || s.classification === 'suspicious') curr.threats += 1;
    dayBuckets.set(day, curr);
  }
  const activitySeries = Array.from(dayBuckets.values()).sort((a, b) => a.date.localeCompare(b.date));

  const categoryTally = new Map<string, number>();
  for (const s of filtered) {
    for (const cat of s.threatCategories) {
      if (cat === 'Verified Official' || cat === 'General Web') continue;
      categoryTally.set(cat, (categoryTally.get(cat) || 0) + 1);
    }
  }
  const topCategories = Array.from(categoryTally.entries())
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  const completedLabCount = labProgress.filter((p) => p.verificationPassed).length;
  const mlMetrics = await mlEngine.getMetrics();

  const mlFlaggedCount = filtered.filter((s) => s.mlPrediction?.prediction === 'phishing').length;
  const confidenceValues = filtered
    .map((s) => {
      if (typeof s.mlPrediction?.confidence === 'number') return s.mlPrediction.confidence;
      const p = s.mlPrediction?.randomForestProbability ?? 0;
      return Math.max(p, 1 - p);
    })
    .filter((v) => !Number.isNaN(v));
  const avgConfidence = confidenceValues.length
    ? Number((confidenceValues.reduce((a, b) => a + b, 0) / confidenceValues.length).toFixed(4))
    : 0;

  const recentMlDetections = filtered.slice(0, 6).map((s) => {
    const prob = s.mlPrediction?.phishingProbability ?? s.mlPrediction?.randomForestProbability ?? 0;
    const conf =
      typeof s.mlPrediction?.confidence === 'number'
        ? s.mlPrediction.confidence
        : Math.max(prob, 1 - prob);
    return {
      _id: s._id,
      hostname: s.hostname,
      url: s.url,
      prediction: s.mlPrediction?.prediction || 'legitimate',
      probability: Number((prob * 100).toFixed(1)),
      confidence: Number((conf * 100).toFixed(1)),
      modelUsed: s.mlPrediction?.selectedModel || mlMetrics.selectedModel,
      classification: s.classification,
      createdAt: s.createdAt,
    };
  });

  res.json({
    range,
    userName: req.user!.name,
    summary: {
      totalScanned,
      phishingDetected,
      lowRiskCount,
      suspiciousCount,
      highRiskCount,
      inconclusiveCount,
      weeklyCount,
      monthlyCount,
      labCompleted: completedLabCount,
      labTotal: LAB_VULNERABILITIES.length,
    },
    severityDistribution: [
      { name: 'Low Risk', value: lowRiskCount, color: '#16A34A' },
      { name: 'Suspicious', value: suspiciousCount, color: '#D97706' },
      { name: 'High Risk', value: highRiskCount, color: '#DC2626' },
      { name: 'Unknown / Insufficient Evidence', value: inconclusiveCount, color: '#64748B' },
    ],
    activitySeries,
    topCategories,
    recentScans: filtered.slice(0, 8),
    recentAlerts: notifications.slice(0, 6),
    mlAnalytics: {
      serviceStatus: mlMetrics.mlServiceStatus,
      serviceNote: mlMetrics.mlServiceNote,
      runtimeEngine: mlMetrics.runtimeEngine,
      selectedModel: mlMetrics.selectedModel,
      modelVersion: mlMetrics.modelVersion,
      selectedModelMetrics: mlMetrics.models[mlMetrics.selectedModel],
      mlFlaggedCount,
      averageConfidence: avgConfidence,
      topFeatureImportance: mlMetrics.featureImportance.slice(0, 6),
      recentMlDetections,
    },
  });
});

// ---------------------------------------------------------------------------
// Threat Reporting Centre
// ---------------------------------------------------------------------------
const reportSchema = z.object({
  url: z.string().trim().min(4).max(2048),
  category: z.enum([
    'brand-impersonation',
    'ecommerce-fraud',
    'credential-harvesting',
    'quishing',
    'smishing',
    'other',
  ]),
  severity: z.enum(['low', 'medium', 'high', 'critical']),
  description: z.string().trim().min(10).max(2000),
  evidenceNote: z.string().trim().max(1000).optional(),
});

router.post('/reports', requireAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = reportSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const syntax = validateExternalUrlSyntax(parsed.data.url);
  if (!syntax.valid || !syntax.hostname || !syntax.normalizedUrl) {
    res.status(400).json({ error: syntax.reason || 'Invalid URL.' });
    return;
  }

  const existing = await db.findDuplicateReport(syntax.hostname);
  if (existing) {
    await db.incrementReportDuplicate(existing._id, existing.duplicateCount + 1);
    res.status(200).json({
      duplicateDetected: true,
      existingReportId: existing._id,
      status: existing.status,
      message: `A report for ${syntax.hostname} is already tracked (${existing.status}). Duplicate counter incremented.`,
    });
    return;
  }

  const report = await db.createThreatReport(
    {
      userId: req.user!._id,
      reporterEmail: req.user!.email,
      url: syntax.normalizedUrl,
      normalizedDomain: syntax.hostname,
      category: parsed.data.category,
      severity: parsed.data.severity,
      description: parsed.data.description,
      evidenceNote: parsed.data.evidenceNote,
      status: 'submitted',
      duplicateCount: 0,
    },
    req.accessToken
  );

  await db.createAuditLog({
    actorUserId: req.user!._id,
    actorEmail: req.user!.email,
    action: 'THREAT_REPORT_SUBMITTED',
    targetType: 'threatReport',
    targetId: report._id,
    ipAddress: req.ip,
  });

  res.status(201).json({ duplicateDetected: false, report });
});

router.get('/reports', requireAuth, async (req: AuthenticatedRequest, res) => {
  const reports = await db.listThreatReports(
    req.user!._id,
    req.user!.role === 'admin',
    req.accessToken
  );
  res.json({ reports });
});

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------
router.get('/notifications', requireAuth, async (req: AuthenticatedRequest, res) => {
  const notifications = await db.listNotifications(req.user!._id, req.accessToken);
  const unreadCount = notifications.filter((n) => !n.read).length;
  res.json({ notifications, unreadCount });
});

router.patch('/notifications/:id/read', requireAuth, async (req: AuthenticatedRequest, res) => {
  const ok = await db.markNotificationRead(req.params.id, req.user!._id, req.accessToken);
  res.json({ ok });
});

router.post('/notifications/read-all', requireAuth, async (req: AuthenticatedRequest, res) => {
  await db.markAllNotificationsRead(req.user!._id, req.accessToken);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// ShieldMart & Isolated E-Commerce Security Lab
// ---------------------------------------------------------------------------
router.get('/lab/catalog', (_req, res) => {
  res.json({
    products: SHIELDMART_PRODUCTS,
    syntheticOrders: SYNTHETIC_ORDERS,
    vulnerabilities: LAB_VULNERABILITIES,
  });
});

router.get('/lab/progress', requireAuth, async (req: AuthenticatedRequest, res) => {
  const progress = await db.listLabProgress(req.user!._id, req.accessToken);
  const identifiedCount = progress.filter((p) => p.identified).length;
  const mitigatedCount = progress.filter((p) => p.mitigated).length;
  const verifiedCount = progress.filter((p) => p.verificationPassed).length;
  const score = Math.round((verifiedCount / LAB_VULNERABILITIES.length) * 100);

  res.json({
    progress,
    summary: {
      totalModules: LAB_VULNERABILITIES.length,
      identifiedCount,
      mitigatedCount,
      verifiedCount,
      securityImprovementScore: score,
    },
  });
});

const labSimulateSchema = z.object({
  vulnerabilityId: z.string().min(2).max(60),
  mode: z.enum(['vulnerable', 'secured']),
  payload: z.string().max(1000).default(''),
});

router.post('/lab/simulate', optionalAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = labSimulateSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const outcome = await runLabSimulation({
    vulnerabilityId: parsed.data.vulnerabilityId,
    mode: parsed.data.mode,
    payload: parsed.data.payload,
    userId: req.user?._id,
    accessToken: req.accessToken,
  });
  if (!outcome.ok) {
    res.status(404).json({ error: outcome.error });
    return;
  }
  res.json(outcome);
});

const labCheckoutSchema = z.object({
  items: z
    .array(
      z.object({
        productId: z.string(),
        qty: z.number().int().min(1).max(20),
      })
    )
    .min(1),
  customerName: z.string().trim().min(2).max(100),
  shippingAddress: z.string().trim().min(5).max(300),
});

router.get('/lab/orders', requireAuth, async (req: AuthenticatedRequest, res) => {
  const orders = await db.listCheckoutOrders(req.user!._id, req.accessToken);
  res.json({ orders });
});

router.post('/lab/checkout', optionalAuth, async (req: AuthenticatedRequest, res) => {
  if (!isSupabaseConfigured() || !isSupabaseAdminConfigured()) {
    res.status(503).json({
      error: 'Supabase server credentials (SUPABASE_URL and SUPABASE_SECRET_KEY) are required for checkout persistence.',
    });
    return;
  }

  const parsed = labCheckoutSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  let serverTotal = 0;
  const lineItems = [];
  for (const item of parsed.data.items) {
    const product = SHIELDMART_PRODUCTS.find((p) => p.id === item.productId);
    if (!product) {
      res.status(400).json({ error: `Unknown product ${item.productId}` });
      return;
    }
    serverTotal += product.price * item.qty;
    lineItems.push({
      productId: product.id,
      name: product.name,
      qty: item.qty,
      unitPrice: product.price,
    });
  }

  const orderId = `SM-${Date.now().toString(36).toUpperCase()}-${Math.floor(1000 + Math.random() * 9000)}`;
  const savedOrder = await db.createCheckoutOrder(
    {
      orderId,
      userId: req.user?._id,
      customerName: parsed.data.customerName,
      customerEmail: req.user?.email,
      shippingAddress: parsed.data.shippingAddress,
      items: lineItems,
      total: serverTotal,
      status: 'Order Confirmed (Saved in Supabase)',
    },
    req.accessToken
  );

  if (req.user) {
    await db.createAuditLog({
      actorUserId: req.user._id,
      actorEmail: req.user.email,
      action: 'CUSTOMER_CHECKOUT_COMPLETED',
      targetType: 'checkoutOrder',
      targetId: savedOrder.orderId,
      metadata: { total: serverTotal, itemCount: lineItems.length },
      ipAddress: req.ip,
    });
  }

  res.status(201).json({
    order: savedOrder,
    savedToDatabase: true,
  });
});

// ---------------------------------------------------------------------------
// Administration (Backend Role-Enforced)
// ---------------------------------------------------------------------------
router.get('/admin/overview', requireAuth, requireAdmin, async (_req, res) => {
  if (!isSupabaseAdminConfigured()) {
    res.status(503).json({ error: 'SUPABASE_SECRET_KEY is required for admin operations.' });
    return;
  }
  const [users, realScansCount, reports, auditLogs, mlMetrics, storage] = await Promise.all([
    db.listUsers(),
    db.countAllScansForAdmin(),
    db.listThreatReports('', true),
    db.listAuditLogs(50),
    mlEngine.getMetrics(),
    pingDatabase(),
  ]);

  res.json({
    users: users.map(sanitizeUser),
    stats: {
      totalUsers: users.length,
      realScansCount,
      pendingReportsCount: reports.filter(
        (r) => r.status === 'submitted' || r.status === 'under-review'
      ).length,
      verifiedThreatsCount: reports.filter((r) => r.status === 'verified').length,
    },
    reports,
    auditLogs,
    mlMetrics,
    health: {
      database: storage,
      geminiConfigured: Boolean(env.geminiApiKey && env.geminiApiKey !== 'MY_GEMINI_API_KEY'),
      virusTotalConfigured: Boolean(env.virusTotalApiKey),
      mlServiceUrlConfigured: Boolean(env.mlServiceUrl),
    },
  });
});

const rolePatchSchema = z.object({
  role: z.enum(['user', 'admin']),
});

router.patch('/admin/users/:id/role', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res) => {
  if (!isSupabaseAdminConfigured()) {
    res.status(503).json({ error: 'SUPABASE_SECRET_KEY is required for admin operations.' });
    return;
  }
  const parsed = rolePatchSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  if (req.params.id === req.user!._id && parsed.data.role !== 'admin') {
    res.status(400).json({ error: 'Administrators cannot demote their own active session.' });
    return;
  }

  const updated = await db.updateUserRole(req.params.id, parsed.data.role);
  if (!updated) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }

  await db.createAuditLog({
    actorUserId: req.user!._id,
    actorEmail: req.user!.email,
    action: 'ADMIN_USER_ROLE_UPDATED',
    targetType: 'user',
    targetId: updated._id,
    metadata: { newRole: parsed.data.role },
    ipAddress: req.ip,
  });

  res.json({ user: sanitizeUser(updated) });
});

const reportStatusSchema = z.object({
  status: z.enum(['submitted', 'under-review', 'verified', 'dismissed']),
  adminNotes: z.string().trim().max(1000).optional(),
});

router.patch('/admin/reports/:id', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res) => {
  if (!isSupabaseAdminConfigured()) {
    res.status(503).json({ error: 'SUPABASE_SECRET_KEY is required for admin operations.' });
    return;
  }
  const parsed = reportStatusSchema.safeParse(req.body);
  if (!parsed.success) return sendZodError(res, parsed.error);

  const updated = await db.updateThreatReport(req.params.id, {
    status: parsed.data.status,
    adminNotes: parsed.data.adminNotes,
    reviewedBy: req.user!.email,
  });

  if (!updated) {
    res.status(404).json({ error: 'Threat report not found.' });
    return;
  }

  await db.createNotification({
    userId: updated.userId,
    title: 'Threat Report Status Updated',
    message: `Your report for ${updated.normalizedDomain} is now "${updated.status}".`,
    type: 'report-status',
    severity: updated.status === 'verified' ? 'high' : 'info',
    read: false,
    relatedId: updated._id,
  });

  await db.createAuditLog({
    actorUserId: req.user!._id,
    actorEmail: req.user!.email,
    action: 'ADMIN_REPORT_MODERATED',
    targetType: 'threatReport',
    targetId: updated._id,
    metadata: { status: parsed.data.status },
    ipAddress: req.ip,
  });

  res.json({ report: updated });
});

export default router;
