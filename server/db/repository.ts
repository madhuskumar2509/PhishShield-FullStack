import { SupabaseClient } from '@supabase/supabase-js';
import { env } from '../config/env.ts';
import {
  createSupabaseUserClient,
  getSupabaseAdmin,
  getSupabasePublicClient,
  isSupabaseAdminConfigured,
  isSupabaseConfigured,
} from '../lib/supabase.ts';

export interface NotificationPreferences {
  highRiskAlerts: boolean;
  scanCompletions: boolean;
  reportUpdates: boolean;
  labMilestones: boolean;
}

export interface UserRecord {
  _id: string;
  name: string;
  email: string;
  role: 'user' | 'admin';
  organization: string;
  avatarUrl?: string | null;
  theme: 'dark' | 'light';
  emailConfirmed?: boolean;
  notificationPreferences: NotificationPreferences;
  createdAt: string;
  updatedAt: string;
}

export interface UrlScanRecord {
  _id: string;
  userId?: string;
  url: string;
  hostname: string;
  rootDomain: string;
  scanMode: 'standard' | 'ecommerce' | 'quick' | 'qr' | 'message';
  riskScore: number;
  classification: 'low-risk' | 'suspicious' | 'high-risk' | 'inconclusive';
  indicators: Array<{
    id: string;
    label: string;
    category: string;
    severity: 'info' | 'low' | 'medium' | 'high';
    detail: string;
  }>;
  mlPrediction: {
    modelVersion: string;
    runtimeEngine?: 'python-fastapi' | 'typescript-native-ml';
    serviceStatus?: 'connected' | 'unavailable' | 'unconfigured';
    serviceNote?: string;
    selectedModel?: 'randomForest' | 'logisticRegression' | 'gradientBoosting';
    randomForestProbability: number;
    logisticRegressionProbability: number;
    gradientBoostingProbability?: number;
    phishingProbability?: number;
    confidence?: number;
    prediction: string;
    executionTimeMs?: number;
    topFeatures: Array<{ feature: string; value: number; importance: number }>;
    shapContributions?: Array<{
      feature: string;
      value: number;
      shapValue: number;
      importance: number;
      direction: 'risk' | 'safe';
      description: string;
    }>;
    suspiciousComponents?: Array<{ component: string; value: string; reason: string }>;
  };
  brandImpersonation: {
    suspectedBrand: string | null;
    officialDomain: string | null;
    similarityScore: number;
    status: 'none' | 'suspected' | 'high-similarity';
    differences: string[];
  };
  reputation: {
    provider: string;
    status: 'verified' | 'unavailable' | 'inconclusive' | 'rate-limited';
    maliciousCount: number;
    suspiciousCount: number;
    harmlessCount: number;
    registrar?: string;
    createdDate?: string;
    checkedAt: string;
    note: string;
  };
  explanation: {
    summary: string;
    techniques: string[];
    recommendations: string[];
    source: 'gemini' | 'rule-based';
    hybridContributions?: {
      ml: {
        status: 'connected' | 'local-fallback' | 'unavailable';
        engine: 'python-fastapi' | 'typescript-native-ml';
        modelUsed: string;
        probability: number;
        confidence: number;
        weight: number;
        weightedPoints: number;
        detail: string;
      };
      reputation: {
        status: 'verified' | 'unavailable' | 'inconclusive' | 'rate-limited';
        provider: string;
        maliciousCount: number;
        suspiciousCount: number;
        weight: number;
        weightedPoints: number;
        detail: string;
      };
      heuristics: {
        status: 'active';
        heuristicScore: number;
        brandStatus: string;
        weight: number;
        weightedPoints: number;
        detail: string;
      };
    };
  };
  threatCategories: string[];
  isDemo?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface MessageScanRecord {
  _id: string;
  userId?: string;
  channel: 'email' | 'sms';
  messageLength: number;
  storedContentRedacted: boolean;
  riskScore: number;
  classification: 'low-risk' | 'suspicious' | 'high-risk' | 'inconclusive';
  extractedUrlsCount: number;
  matchedCategories: string[];
  recommendations: string[];
  createdAt: string;
}

export interface QrScanRecord {
  _id: string;
  userId?: string;
  filename: string;
  fileSize: number;
  mimeType: string;
  decodedPayloadPreview: string;
  payloadType: 'url' | 'text';
  riskScore: number;
  classification: 'low-risk' | 'suspicious' | 'high-risk' | 'inconclusive';
  linkedUrlScanId?: string;
  createdAt: string;
}

export interface ThreatReportRecord {
  _id: string;
  userId: string;
  reporterEmail: string;
  url: string;
  normalizedDomain: string;
  category:
    | 'brand-impersonation'
    | 'ecommerce-fraud'
    | 'credential-harvesting'
    | 'quishing'
    | 'smishing'
    | 'other';
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
  evidenceNote?: string;
  status: 'submitted' | 'under-review' | 'verified' | 'dismissed';
  adminNotes?: string;
  reviewedBy?: string;
  duplicateCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationRecord {
  _id: string;
  userId: string;
  title: string;
  message: string;
  type: 'high-risk-url' | 'scan-completed' | 'report-status' | 'lab-completed' | 'account-security';
  severity: 'info' | 'low' | 'medium' | 'high';
  read: boolean;
  relatedId?: string;
  createdAt: string;
}

export interface LabProgressRecord {
  _id: string;
  userId: string;
  vulnerabilityId: string;
  title: string;
  identified: boolean;
  mitigated: boolean;
  verificationPassed: boolean;
  completionStatus: 'not_started' | 'identified' | 'mitigated' | 'completed';
  securityScore: number;
  completedAt?: string;
  updatedAt: string;
}

export interface AuditLogRecord {
  _id: string;
  actorUserId?: string;
  actorEmail?: string;
  action: string;
  targetType: string;
  targetId?: string;
  metadata?: Record<string, unknown>;
  ipAddress?: string;
  createdAt: string;
}

export interface SignInEventRecord {
  _id: string;
  userId: string;
  email: string;
  fullName: string;
  organization: string;
  userAgent?: string;
  signedInAt: string;
}

export interface CheckoutOrderItem {
  productId: string;
  name: string;
  qty: number;
  unitPrice: number;
}

export interface CheckoutOrderRecord {
  _id?: string;
  orderId: string;
  userId?: string | null;
  customerName: string;
  customerEmail?: string;
  shippingAddress: string;
  items: CheckoutOrderItem[];
  total: number;
  status: string;
  createdAt: string;
}

const DEFAULT_PREFS: NotificationPreferences = {
  highRiskAlerts: true,
  scanCompletions: true,
  reportUpdates: true,
  labMilestones: true,
};

// Bounded ephemeral in-memory caches for external RDAP/VT lookups and ML evaluation metrics
const reputationCache = new Map<string, { payload: unknown; expiresAtMs: number }>();
let cachedModelMetrics: Record<string, unknown> | null = null;

function getClient(accessToken?: string): SupabaseClient {
  if (accessToken) {
    return createSupabaseUserClient(accessToken);
  }
  return getSupabaseAdmin();
}

function getWriteClient(accessToken?: string): SupabaseClient {
  if (isSupabaseAdminConfigured()) {
    return getSupabaseAdmin();
  }
  if (accessToken) {
    return createSupabaseUserClient(accessToken);
  }
  throw new Error('Supabase server credentials are not configured.');
}

function getTrustedServerClient(): SupabaseClient {
  if (!isSupabaseAdminConfigured()) {
    throw new Error(
      'Trusted server operation requires SUPABASE_SECRET_KEY configured on the backend.'
    );
  }
  return getSupabaseAdmin();
}

async function resolveAvatarUrl(
  rawAvatar: unknown,
  accessToken?: string
): Promise<string | null> {
  if (!rawAvatar || typeof rawAvatar !== 'string') return null;
  const trimmed = rawAvatar.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('https://') || trimmed.startsWith('http://')) {
    return trimmed;
  }
  try {
    const client = isSupabaseAdminConfigured()
      ? getSupabaseAdmin()
      : accessToken
      ? createSupabaseUserClient(accessToken)
      : null;
    if (!client) return null;
    const { data, error } = await client.storage
      .from('avatars')
      .createSignedUrl(trimmed, 3600);
    if (error || !data?.signedUrl) return null;
    return data.signedUrl;
  } catch {
    return null;
  }
}

function mapScanRow(row: Record<string, unknown>): UrlScanRecord {
  const expDetails = (row.explanation_details as Record<string, unknown> | null) || {};
  const recommendations = Array.isArray(row.recommendations)
    ? (row.recommendations as string[])
    : Array.isArray(expDetails.recommendations)
    ? (expDetails.recommendations as string[])
    : [];

  return {
    _id: String(row.id),
    userId: row.user_id ? String(row.user_id) : undefined,
    url: String(row.url),
    hostname: String(row.domain),
    rootDomain: String(row.root_domain || row.domain),
    scanMode: (row.scan_type as UrlScanRecord['scanMode']) || 'standard',
    riskScore: Number(row.risk_score),
    classification: row.classification as UrlScanRecord['classification'],
    indicators: (row.indicators as UrlScanRecord['indicators']) || [],
    mlPrediction: (row.ml_prediction as UrlScanRecord['mlPrediction']) || {
      modelVersion: 'phishshield-ml-1.0.0',
      randomForestProbability: 0,
      logisticRegressionProbability: 0,
      prediction: 'legitimate',
      topFeatures: [],
    },
    brandImpersonation: (row.brand_impersonation as UrlScanRecord['brandImpersonation']) || {
      suspectedBrand: null,
      officialDomain: null,
      similarityScore: 0,
      status: 'none',
      differences: [],
    },
    reputation: (row.reputation as UrlScanRecord['reputation']) || {
      provider: 'Unavailable',
      status: 'unavailable',
      maliciousCount: 0,
      suspiciousCount: 0,
      harmlessCount: 0,
      checkedAt: String(row.created_at),
      note: 'No external reputation recorded.',
    },
    explanation: {
      summary: String(row.explanation || expDetails.summary || ''),
      techniques: Array.isArray(expDetails.techniques) ? (expDetails.techniques as string[]) : [],
      recommendations,
      source: expDetails.source === 'gemini' ? 'gemini' : 'rule-based',
      hybridContributions: expDetails.hybridContributions as UrlScanRecord['explanation']['hybridContributions'],
    },
    threatCategories: Array.isArray(row.threat_categories)
      ? (row.threat_categories as string[])
      : [],
    isDemo: false,
    createdAt: String(row.created_at),
    updatedAt: String(row.created_at),
  };
}

function mapReportRow(row: Record<string, unknown>): ThreatReportRecord {
  return {
    _id: String(row.id),
    userId: String(row.user_id),
    reporterEmail: String(row.reporter_email || ''),
    url: String(row.reported_url),
    normalizedDomain: String(row.normalized_domain),
    category: row.category as ThreatReportRecord['category'],
    severity: row.severity as ThreatReportRecord['severity'],
    description: String(row.description),
    evidenceNote: row.evidence_note ? String(row.evidence_note) : undefined,
    status: row.status as ThreatReportRecord['status'],
    adminNotes: row.admin_notes ? String(row.admin_notes) : undefined,
    reviewedBy: row.reviewed_by ? String(row.reviewed_by) : undefined,
    duplicateCount: Number(row.duplicate_count || 0),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at || row.created_at),
  };
}

function mapNotificationRow(row: Record<string, unknown>): NotificationRecord {
  return {
    _id: String(row.id),
    userId: String(row.user_id),
    title: String(row.title),
    message: String(row.message),
    type: (row.type as NotificationRecord['type']) || 'scan-completed',
    severity: (row.severity as NotificationRecord['severity']) || 'info',
    read: Boolean(row.is_read),
    relatedId: row.related_id ? String(row.related_id) : undefined,
    createdAt: String(row.created_at),
  };
}

function mapLabProgressRow(row: Record<string, unknown>): LabProgressRecord {
  const status = String(row.completion_status || 'not_started') as LabProgressRecord['completionStatus'];
  return {
    _id: String(row.id),
    userId: String(row.user_id),
    vulnerabilityId: String(row.challenge_id),
    title: String(row.title || row.challenge_id),
    identified: Boolean(row.identified),
    mitigated: Boolean(row.mitigated),
    verificationPassed: status === 'completed',
    completionStatus: status,
    securityScore: Number(row.security_score || 0),
    completedAt: row.completed_at ? String(row.completed_at) : undefined,
    updatedAt: String(row.updated_at || new Date().toISOString()),
  };
}

export async function initDatabase(): Promise<{
  mode: 'supabase' | 'unconfigured';
  connected: boolean;
  detail: string;
}> {
  if (!isSupabaseConfigured()) {
    return {
      mode: 'unconfigured',
      connected: false,
      detail:
        'Supabase credentials not configured (set SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, and SUPABASE_SECRET_KEY).',
    };
  }
  const health = await pingDatabase();
  return {
    mode: health.configured ? 'supabase' : 'unconfigured',
    connected: health.connected,
    detail: health.statusDetail,
  };
}

export async function pingDatabase(): Promise<{
  mode: 'supabase' | 'unconfigured';
  provider: 'supabase';
  configured: boolean;
  connected: boolean;
  adminConfigured: boolean;
  statusDetail: string;
}> {
  if (!isSupabaseConfigured()) {
    return {
      mode: 'unconfigured',
      provider: 'supabase',
      configured: false,
      connected: false,
      adminConfigured: false,
      statusDetail:
        'Supabase environment variables missing. Set SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, and SUPABASE_SECRET_KEY.',
    };
  }

  try {
    const client = isSupabaseAdminConfigured()
      ? getSupabaseAdmin()
      : getSupabasePublicClient();
    const [profilesRes, scansRes, reportsRes, notificationsRes, ordersRes] = await Promise.all([
      client.from('profiles').select('id').limit(1),
      client.from('scans').select('id').limit(1),
      client.from('threat_reports').select('id').limit(1),
      client.from('notifications').select('id').limit(1),
      client.from('checkout_orders').select('id').limit(1),
    ]);
    const error =
      profilesRes.error ||
      scansRes.error ||
      reportsRes.error ||
      notificationsRes.error ||
      ordersRes.error;
    if (error) {
      return {
        mode: 'supabase',
        provider: 'supabase',
        configured: true,
        connected: false,
        adminConfigured: isSupabaseAdminConfigured(),
        statusDetail: `Supabase schema check failed: ${error.message}. Run supabase/COMPLETE_MIGRATION.sql in Supabase SQL Editor.`,
      };
    }
    return {
      mode: 'supabase',
      provider: 'supabase',
      configured: true,
      connected: true,
      adminConfigured: isSupabaseAdminConfigured(),
      statusDetail: 'Connected to Supabase PostgreSQL & Supabase Auth',
    };
  } catch (err) {
    return {
      mode: 'supabase',
      provider: 'supabase',
      configured: true,
      connected: false,
      adminConfigured: isSupabaseAdminConfigured(),
      statusDetail: `Supabase connection error: ${(err as Error).message}`,
    };
  }
}

export const db = {
  async findOrSyncProfile(
    authUser: {
      id: string;
      email?: string;
      email_confirmed_at?: string | null;
      user_metadata?: Record<string, unknown>;
      created_at?: string;
    },
    accessToken?: string
  ): Promise<UserRecord> {
    const client = isSupabaseAdminConfigured() ? getSupabaseAdmin() : getClient(accessToken);
    const { data: profileRow, error } = await client
      .from('profiles')
      .select('*')
      .eq('id', authUser.id)
      .maybeSingle();

    let profile = profileRow as Record<string, unknown> | null;
    if (!profile && !error) {
      const fullName =
        String(authUser.user_metadata?.full_name || '').trim() ||
        (authUser.email ? authUser.email.split('@')[0] : 'Analyst');
      const org = String(authUser.user_metadata?.organization || '').trim() || 'Security Analyst';
      const { data: inserted, error: insertErr } = await client
        .from('profiles')
        .upsert(
          {
            id: authUser.id,
            full_name: fullName,
            email: authUser.email || '',
            organization: org,
            role: 'user',
          },
          { onConflict: 'id' }
        )
        .select('*')
        .single();
      if (insertErr) {
        throw new Error(`Unable to provision profile: ${insertErr.message}`);
      }
      profile = inserted as Record<string, unknown>;
    } else if (error) {
      throw new Error(`Unable to load user profile: ${error.message}`);
    }

    const { data: settingsRow } = await client
      .from('user_settings')
      .select('*')
      .eq('user_id', authUser.id)
      .maybeSingle();

    let settings = settingsRow as Record<string, unknown> | null;
    if (!settings) {
      const { data: createdSettings } = await client
        .from('user_settings')
        .upsert({ user_id: authUser.id }, { onConflict: 'user_id' })
        .select('*')
        .maybeSingle();
      settings = (createdSettings as Record<string, unknown> | null) || null;
    }

    const prefs = (settings?.notification_preferences as NotificationPreferences | undefined) || DEFAULT_PREFS;
    const resolvedAvatarUrl = await resolveAvatarUrl(profile!.avatar_url, accessToken);

    return {
      _id: String(profile!.id),
      name: String(profile!.full_name || authUser.email || 'Analyst'),
      email: String(authUser.email || profile!.email || ''),
      role: profile!.role === 'admin' ? 'admin' : 'user',
      organization: String(profile!.organization || 'Security Analyst'),
      avatarUrl: resolvedAvatarUrl,
      theme: settings?.theme === 'light' ? 'light' : 'dark',
      emailConfirmed: Boolean(authUser.email_confirmed_at),
      notificationPreferences: {
        highRiskAlerts: prefs.highRiskAlerts !== false,
        scanCompletions: prefs.scanCompletions !== false,
        reportUpdates: prefs.reportUpdates !== false,
        labMilestones: prefs.labMilestones !== false,
      },
      createdAt: String(profile!.created_at || authUser.created_at || new Date().toISOString()),
      updatedAt: String(profile!.updated_at || new Date().toISOString()),
    };
  },

  async findUserById(id: string, accessToken?: string): Promise<UserRecord | null> {
    if (!isSupabaseConfigured()) return null;
    const client = isSupabaseAdminConfigured() ? getSupabaseAdmin() : getClient(accessToken);
    const { data: profile } = await client.from('profiles').select('*').eq('id', id).maybeSingle();
    if (!profile) return null;
    const { data: settings } = await client
      .from('user_settings')
      .select('*')
      .eq('user_id', id)
      .maybeSingle();
    const prefs = (settings?.notification_preferences as NotificationPreferences | undefined) || DEFAULT_PREFS;
    const resolvedAvatarUrl = await resolveAvatarUrl(profile.avatar_url, accessToken);
    return {
      _id: String(profile.id),
      name: String(profile.full_name || profile.email || 'Analyst'),
      email: String(profile.email || ''),
      role: profile.role === 'admin' ? 'admin' : 'user',
      organization: String(profile.organization || 'Security Analyst'),
      avatarUrl: resolvedAvatarUrl,
      theme: settings?.theme === 'light' ? 'light' : 'dark',
      notificationPreferences: prefs,
      createdAt: String(profile.created_at),
      updatedAt: String(profile.updated_at),
    };
  },

  async updateUserProfileAndSettings(
    userId: string,
    patch: {
      name?: string;
      organization?: string;
      avatarUrl?: string | null;
      theme?: 'dark' | 'light';
      notificationPreferences?: NotificationPreferences;
    },
    accessToken?: string
  ): Promise<UserRecord | null> {
    const client = getWriteClient(accessToken);

    const profilePatch: Record<string, unknown> = {};
    if (patch.name !== undefined) profilePatch.full_name = patch.name;
    if (patch.organization !== undefined) profilePatch.organization = patch.organization;
    if (patch.avatarUrl !== undefined) profilePatch.avatar_url = patch.avatarUrl;

    if (Object.keys(profilePatch).length > 0) {
      const { error } = await client.from('profiles').update(profilePatch).eq('id', userId);
      if (error) throw new Error(error.message);
    }

    const settingsPatch: Record<string, unknown> = { user_id: userId };
    if (patch.theme !== undefined) settingsPatch.theme = patch.theme;
    if (patch.notificationPreferences !== undefined) {
      settingsPatch.notification_preferences = patch.notificationPreferences;
    }

    if (patch.theme !== undefined || patch.notificationPreferences !== undefined) {
      const { error } = await client
        .from('user_settings')
        .upsert(settingsPatch, { onConflict: 'user_id' });
      if (error) throw new Error(error.message);
    }

    return this.findUserById(userId, accessToken);
  },

  async updateUserRole(targetUserId: string, role: 'user' | 'admin'): Promise<UserRecord | null> {
    const admin = getSupabaseAdmin();
    const { error } = await admin.from('profiles').update({ role }).eq('id', targetUserId);
    if (error) throw new Error(error.message);
    return this.findUserById(targetUserId);
  },

  async listUsers(): Promise<UserRecord[]> {
    const admin = getSupabaseAdmin();
    const { data, error } = await admin
      .from('profiles')
      .select('*')
      .order('created_at', { ascending: false });
    if (error) throw new Error(error.message);
    return (data || []).map((row) => ({
      _id: String(row.id),
      name: String(row.full_name || row.email || 'Analyst'),
      email: String(row.email || ''),
      role: row.role === 'admin' ? 'admin' : 'user',
      organization: String(row.organization || 'Security Analyst'),
      avatarUrl: row.avatar_url ? String(row.avatar_url) : null,
      theme: 'dark',
      notificationPreferences: DEFAULT_PREFS,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }));
  },

  async createUrlScan(
    input: Omit<UrlScanRecord, '_id' | 'createdAt' | 'updatedAt'>,
    _accessToken?: string
  ): Promise<UrlScanRecord> {
    if (!input.userId) {
      throw new Error('Authenticated userId required to store scan record.');
    }
    const client = getTrustedServerClient();
    const { data, error } = await client
      .from('scans')
      .insert({
        user_id: input.userId,
        url: input.url,
        domain: input.hostname,
        root_domain: input.rootDomain,
        scan_type: input.scanMode,
        risk_score: input.riskScore,
        classification: input.classification,
        indicators: input.indicators,
        ml_prediction: input.mlPrediction,
        brand_impersonation: input.brandImpersonation,
        reputation: input.reputation,
        explanation: input.explanation.summary,
        explanation_details: input.explanation,
        recommendations: input.explanation.recommendations,
        threat_categories: input.threatCategories,
      })
      .select('*')
      .single();

    if (error) throw new Error(`Failed to save scan: ${error.message}`);
    return mapScanRow(data as Record<string, unknown>);
  },

  async findUrlScanById(id: string, userId: string, accessToken?: string): Promise<UrlScanRecord | null> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('scans')
      .select('*')
      .eq('id', id)
      .eq('user_id', userId)
      .maybeSingle();
    if (error || !data) return null;
    return mapScanRow(data as Record<string, unknown>);
  },

  async listUrlScans(
    filter: {
      userId: string;
      classification?: string;
      search?: string;
      range?: '7d' | '30d' | '90d' | 'all';
      sortBy?: 'date' | 'score';
    },
    accessToken?: string
  ): Promise<UrlScanRecord[]> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    let query = client.from('scans').select('*').eq('user_id', filter.userId);

    if (filter.classification && filter.classification !== 'all') {
      query = query.eq('classification', filter.classification);
    }

    if (filter.range && filter.range !== 'all') {
      const days = filter.range === '7d' ? 7 : filter.range === '30d' ? 30 : 90;
      const sinceIso = new Date(Date.now() - days * 86400_000).toISOString();
      query = query.gte('created_at', sinceIso);
    }

    if (filter.sortBy === 'score') {
      query = query.order('risk_score', { ascending: false }).order('created_at', { ascending: false });
    } else {
      query = query.order('created_at', { ascending: false });
    }

    const { data, error } = await query.limit(500);
    if (error) throw new Error(error.message);

    let rows = (data || []).map((r) => mapScanRow(r as Record<string, unknown>));

    if (filter.search) {
      const q = filter.search.toLowerCase();
      rows = rows.filter(
        (r) =>
          r.url.toLowerCase().includes(q) ||
          r.hostname.toLowerCase().includes(q) ||
          r.threatCategories.some((c) => c.toLowerCase().includes(q))
      );
    }
    return rows;
  },

  async countAllScansForAdmin(): Promise<number> {
    const admin = getSupabaseAdmin();
    const { count, error } = await admin.from('scans').select('id', { count: 'exact', head: true });
    if (error) return 0;
    return count || 0;
  },

  async deleteUrlScan(id: string, userId: string, accessToken?: string): Promise<boolean> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('scans')
      .delete()
      .eq('id', id)
      .eq('user_id', userId)
      .select('id');
    if (error) throw new Error(error.message);
    return (data || []).length > 0;
  },

  async clearUrlScanHistory(userId: string, accessToken?: string): Promise<number> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('scans')
      .delete()
      .eq('user_id', userId)
      .select('id');
    if (error) throw new Error(error.message);
    return (data || []).length;
  },

  async createMessageScan(
    input: Omit<MessageScanRecord, '_id' | 'createdAt'>,
    _accessToken?: string
  ): Promise<MessageScanRecord> {
    if (!input.userId) {
      throw new Error('Authenticated userId required.');
    }
    const client = getTrustedServerClient();
    const { data, error } = await client
      .from('message_scans')
      .insert({
        user_id: input.userId,
        channel: input.channel,
        message_length: input.messageLength,
        stored_content_redacted: input.storedContentRedacted,
        risk_score: input.riskScore,
        classification: input.classification,
        extracted_urls_count: input.extractedUrlsCount,
        matched_categories: input.matchedCategories,
        recommendations: input.recommendations,
      })
      .select('*')
      .single();
    if (error) throw new Error(error.message);
    const row = data as Record<string, unknown>;
    return {
      _id: String(row.id),
      userId: String(row.user_id),
      channel: row.channel as 'email' | 'sms',
      messageLength: Number(row.message_length),
      storedContentRedacted: Boolean(row.stored_content_redacted),
      riskScore: Number(row.risk_score),
      classification: row.classification as MessageScanRecord['classification'],
      extractedUrlsCount: Number(row.extracted_urls_count),
      matchedCategories: (row.matched_categories as string[]) || [],
      recommendations: (row.recommendations as string[]) || [],
      createdAt: String(row.created_at),
    };
  },

  async listMessageScans(userId: string, accessToken?: string): Promise<MessageScanRecord[]> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('message_scans')
      .select('*')
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
      .limit(100);
    if (error) throw new Error(error.message);
    return (data || []).map((row) => ({
      _id: String(row.id),
      userId: String(row.user_id),
      channel: row.channel as 'email' | 'sms',
      messageLength: Number(row.message_length),
      storedContentRedacted: Boolean(row.stored_content_redacted),
      riskScore: Number(row.risk_score),
      classification: row.classification as MessageScanRecord['classification'],
      extractedUrlsCount: Number(row.extracted_urls_count),
      matchedCategories: (row.matched_categories as string[]) || [],
      recommendations: (row.recommendations as string[]) || [],
      createdAt: String(row.created_at),
    }));
  },

  async createQrScan(
    input: Omit<QrScanRecord, '_id' | 'createdAt'>,
    _accessToken?: string
  ): Promise<QrScanRecord> {
    if (!input.userId) {
      throw new Error('Authenticated userId required.');
    }
    const client = getTrustedServerClient();
    const { data, error } = await client
      .from('qr_scans')
      .insert({
        user_id: input.userId,
        filename: input.filename,
        file_size: input.fileSize,
        mime_type: input.mimeType,
        decoded_payload_preview: input.decodedPayloadPreview,
        payload_type: input.payloadType,
        risk_score: input.riskScore,
        classification: input.classification,
        linked_url_scan_id: input.linkedUrlScanId || null,
      })
      .select('*')
      .single();
    if (error) throw new Error(error.message);
    const row = data as Record<string, unknown>;
    return {
      _id: String(row.id),
      userId: String(row.user_id),
      filename: String(row.filename),
      fileSize: Number(row.file_size),
      mimeType: String(row.mime_type),
      decodedPayloadPreview: String(row.decoded_payload_preview),
      payloadType: row.payload_type as 'url' | 'text',
      riskScore: Number(row.risk_score),
      classification: row.classification as QrScanRecord['classification'],
      linkedUrlScanId: row.linked_url_scan_id ? String(row.linked_url_scan_id) : undefined,
      createdAt: String(row.created_at),
    };
  },

  async listQrScans(userId: string, accessToken?: string): Promise<QrScanRecord[]> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('qr_scans')
      .select('*')
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
      .limit(100);
    if (error) throw new Error(error.message);
    return (data || []).map((row) => ({
      _id: String(row.id),
      userId: String(row.user_id),
      filename: String(row.filename),
      fileSize: Number(row.file_size),
      mimeType: String(row.mime_type),
      decodedPayloadPreview: String(row.decoded_payload_preview),
      payloadType: row.payload_type as 'url' | 'text',
      riskScore: Number(row.risk_score),
      classification: row.classification as QrScanRecord['classification'],
      linkedUrlScanId: row.linked_url_scan_id ? String(row.linked_url_scan_id) : undefined,
      createdAt: String(row.created_at),
    }));
  },

  async createThreatReport(
    input: Omit<ThreatReportRecord, '_id' | 'createdAt' | 'updatedAt'>,
    _accessToken?: string
  ): Promise<ThreatReportRecord> {
    const client = getTrustedServerClient();
    const { data, error } = await client
      .from('threat_reports')
      .insert({
        user_id: input.userId,
        reporter_email: input.reporterEmail,
        reported_url: input.url,
        normalized_domain: input.normalizedDomain,
        category: input.category,
        severity: input.severity,
        description: input.description,
        evidence_note: input.evidenceNote || null,
        status: 'submitted',
        duplicate_count: 0,
      })
      .select('*')
      .single();
    if (error) throw new Error(error.message);
    return mapReportRow(data as Record<string, unknown>);
  },

  async findDuplicateReport(normalizedDomain: string): Promise<ThreatReportRecord | null> {
    if (!isSupabaseAdminConfigured()) return null;
    const admin = getSupabaseAdmin();
    const { data } = await admin
      .from('threat_reports')
      .select('*')
      .eq('normalized_domain', normalizedDomain)
      .order('created_at', { ascending: false })
      .limit(1)
      .maybeSingle();
    return data ? mapReportRow(data as Record<string, unknown>) : null;
  },

  async incrementReportDuplicate(reportId: string, nextCount: number): Promise<void> {
    const admin = getSupabaseAdmin();
    await admin.from('threat_reports').update({ duplicate_count: nextCount }).eq('id', reportId);
  },

  async listThreatReports(
    userId: string,
    isAdmin = false,
    accessToken?: string
  ): Promise<ThreatReportRecord[]> {
    const client = isAdmin
      ? getSupabaseAdmin()
      : accessToken
      ? createSupabaseUserClient(accessToken)
      : getSupabaseAdmin();

    let query = client
      .from('threat_reports')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(200);
    if (!isAdmin) {
      query = query.eq('user_id', userId);
    }
    const { data, error } = await query;
    if (error) throw new Error(error.message);
    return (data || []).map((r) => mapReportRow(r as Record<string, unknown>));
  },

  async updateThreatReport(
    id: string,
    patch: Partial<ThreatReportRecord>
  ): Promise<ThreatReportRecord | null> {
    const admin = getSupabaseAdmin();
    const dbPatch: Record<string, unknown> = {};
    if (patch.status !== undefined) dbPatch.status = patch.status;
    if (patch.adminNotes !== undefined) dbPatch.admin_notes = patch.adminNotes;
    if (patch.reviewedBy !== undefined) dbPatch.reviewed_by = patch.reviewedBy;
    if (patch.duplicateCount !== undefined) dbPatch.duplicate_count = patch.duplicateCount;

    const { data, error } = await admin
      .from('threat_reports')
      .update(dbPatch)
      .eq('id', id)
      .select('*')
      .maybeSingle();
    if (error) throw new Error(error.message);
    return data ? mapReportRow(data as Record<string, unknown>) : null;
  },

  async createNotification(
    input: Omit<NotificationRecord, '_id' | 'createdAt'>
  ): Promise<NotificationRecord | null> {
    if (!isSupabaseAdminConfigured()) return null;
    try {
      const client = getSupabaseAdmin();
      const { data, error } = await client
        .from('notifications')
        .insert({
          user_id: input.userId,
          title: input.title,
          message: input.message,
          type: input.type,
          severity: input.severity,
          is_read: input.read,
          related_id: input.relatedId || null,
        })
        .select('*')
        .single();
      if (error) return null;
      return mapNotificationRow(data as Record<string, unknown>);
    } catch {
      return null;
    }
  },

  async listNotifications(userId: string, accessToken?: string): Promise<NotificationRecord[]> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('notifications')
      .select('*')
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
      .limit(100);
    if (error) throw new Error(error.message);
    return (data || []).map((n) => mapNotificationRow(n as Record<string, unknown>));
  },

  async markNotificationRead(id: string, userId: string, accessToken?: string): Promise<boolean> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('notifications')
      .update({ is_read: true })
      .eq('id', id)
      .eq('user_id', userId)
      .select('id');
    if (error) throw new Error(error.message);
    return (data || []).length > 0;
  },

  async markAllNotificationsRead(userId: string, accessToken?: string): Promise<void> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { error } = await client
      .from('notifications')
      .update({ is_read: true })
      .eq('user_id', userId)
      .eq('is_read', false);
    if (error) throw new Error(error.message);
  },

  async upsertLabProgress(
    userId: string,
    vulnerabilityId: string,
    patch: Partial<LabProgressRecord> & { title: string },
    _accessToken?: string
  ): Promise<LabProgressRecord> {
    const client = getTrustedServerClient();
    const { data: existing } = await client
      .from('lab_progress')
      .select('*')
      .eq('user_id', userId)
      .eq('challenge_id', vulnerabilityId)
      .maybeSingle();

    const identified = patch.identified ?? Boolean(existing?.identified);
    const mitigated = patch.mitigated ?? Boolean(existing?.mitigated);
    const verificationPassed =
      patch.verificationPassed ?? (existing?.completion_status === 'completed');

    let completionStatus: LabProgressRecord['completionStatus'] = 'not_started';
    let securityScore = 0;
    if (verificationPassed) {
      completionStatus = 'completed';
      securityScore = 100;
    } else if (mitigated) {
      completionStatus = 'mitigated';
      securityScore = 70;
    } else if (identified) {
      completionStatus = 'identified';
      securityScore = 35;
    }

    const { data, error } = await client
      .from('lab_progress')
      .upsert(
        {
          user_id: userId,
          challenge_id: vulnerabilityId,
          title: patch.title,
          identified,
          mitigated,
          completion_status: completionStatus,
          security_score: securityScore,
          completed_at:
            verificationPassed
              ? patch.completedAt || existing?.completed_at || new Date().toISOString()
              : existing?.completed_at || null,
        },
        { onConflict: 'user_id,challenge_id' }
      )
      .select('*')
      .single();

    if (error) throw new Error(error.message);
    return mapLabProgressRow(data as Record<string, unknown>);
  },

  async listLabProgress(userId: string, accessToken?: string): Promise<LabProgressRecord[]> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('lab_progress')
      .select('*')
      .eq('user_id', userId);
    if (error) throw new Error(error.message);
    return (data || []).map((r) => mapLabProgressRow(r as Record<string, unknown>));
  },

  async createAuditLog(input: Omit<AuditLogRecord, '_id' | 'createdAt'>): Promise<void> {
    if (!isSupabaseAdminConfigured()) return;
    try {
      const admin = getSupabaseAdmin();
      await admin.from('audit_logs').insert({
        actor_user_id: input.actorUserId || null,
        actor_email: input.actorEmail || null,
        action: input.action,
        target_type: input.targetType,
        target_id: input.targetId || null,
        metadata: input.metadata || {},
        ip_address: input.ipAddress || null,
      });
    } catch {
      // Never fail primary request flow on audit logging hiccup
    }
  },

  async listAuditLogs(limit = 100): Promise<AuditLogRecord[]> {
    const admin = getSupabaseAdmin();
    const { data, error } = await admin
      .from('audit_logs')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(limit);
    if (error) throw new Error(error.message);
    return (data || []).map((row) => ({
      _id: String(row.id),
      actorUserId: row.actor_user_id ? String(row.actor_user_id) : undefined,
      actorEmail: row.actor_email ? String(row.actor_email) : undefined,
      action: String(row.action),
      targetType: String(row.target_type),
      targetId: row.target_id ? String(row.target_id) : undefined,
      metadata: (row.metadata as Record<string, unknown>) || {},
      ipAddress: row.ip_address ? String(row.ip_address) : undefined,
      createdAt: String(row.created_at),
    }));
  },

  async recordSignInEvent(
    user: UserRecord,
    userAgent?: string,
    _accessToken?: string
  ): Promise<SignInEventRecord | null> {
    if (!isSupabaseConfigured()) return null;
    const client = getTrustedServerClient();
    const now = new Date().toISOString();

    await client
      .from('profiles')
      .update({ last_sign_in_at: now })
      .eq('id', user._id);

    const { data, error } = await client
      .from('sign_in_events')
      .insert({
        user_id: user._id,
        email: user.email,
        full_name: user.name,
        organization: user.organization,
        user_agent: userAgent ? userAgent.slice(0, 300) : null,
        signed_in_at: now,
      })
      .select('*')
      .single();

    if (error || !data) {
      throw new Error(error?.message || 'Unable to save sign-in record.');
    }

    return {
      _id: String(data.id),
      userId: String(data.user_id),
      email: String(data.email),
      fullName: String(data.full_name || ''),
      organization: String(data.organization || ''),
      userAgent: data.user_agent ? String(data.user_agent) : undefined,
      signedInAt: String(data.signed_in_at),
    };
  },

  async listSignInEvents(userId: string, accessToken?: string): Promise<SignInEventRecord[]> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('sign_in_events')
      .select('*')
      .eq('user_id', userId)
      .order('signed_in_at', { ascending: false })
      .limit(50);
    if (error) return [];
    return (data || []).map((row) => ({
      _id: String(row.id),
      userId: String(row.user_id),
      email: String(row.email),
      fullName: String(row.full_name || ''),
      organization: String(row.organization || ''),
      userAgent: row.user_agent ? String(row.user_agent) : undefined,
      signedInAt: String(row.signed_in_at),
    }));
  },

  async createCheckoutOrder(
    input: {
      orderId: string;
      userId?: string;
      customerName: string;
      customerEmail?: string;
      shippingAddress: string;
      items: CheckoutOrderItem[];
      total: number;
      status: string;
    },
    _accessToken?: string
  ): Promise<CheckoutOrderRecord> {
    const client = getTrustedServerClient();
    const payload = {
      order_code: input.orderId,
      user_id: input.userId || null,
      customer_name: input.customerName,
      customer_email: input.customerEmail || null,
      shipping_address: input.shippingAddress,
      items: input.items,
      total: input.total,
      status: input.status,
    };

    const { data, error } = await client
      .from('checkout_orders')
      .insert(payload)
      .select('*')
      .single();
    if (error || !data) {
      throw new Error(error?.message || 'Unable to save checkout order.');
    }
    return {
      _id: String(data.id),
      orderId: String(data.order_code),
      userId: data.user_id ? String(data.user_id) : null,
      customerName: String(data.customer_name),
      customerEmail: data.customer_email ? String(data.customer_email) : undefined,
      shippingAddress: String(data.shipping_address),
      items: (data.items as CheckoutOrderItem[]) || [],
      total: Number(data.total),
      status: String(data.status),
      createdAt: String(data.created_at),
    };
  },

  async listCheckoutOrders(userId: string, accessToken?: string): Promise<CheckoutOrderRecord[]> {
    const client = accessToken ? createSupabaseUserClient(accessToken) : getSupabaseAdmin();
    const { data, error } = await client
      .from('checkout_orders')
      .select('*')
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
      .limit(100);
    if (error) throw new Error(error.message);
    return (data || []).map((row) => ({
      _id: String(row.id),
      orderId: String(row.order_code),
      userId: row.user_id ? String(row.user_id) : null,
      customerName: String(row.customer_name),
      customerEmail: row.customer_email ? String(row.customer_email) : undefined,
      shippingAddress: String(row.shipping_address),
      items: (row.items as CheckoutOrderItem[]) || [],
      total: Number(row.total),
      status: String(row.status),
      createdAt: String(row.created_at),
    }));
  },

  async exportUserData(userId: string, accessToken?: string) {
    const [
      profile,
      scans,
      messageScans,
      qrScans,
      threatReports,
      notifications,
      labProgress,
      signInEvents,
      checkoutOrders,
    ] = await Promise.all([
      this.findUserById(userId, accessToken),
      this.listUrlScans({ userId, range: 'all' }, accessToken),
      this.listMessageScans(userId, accessToken),
      this.listQrScans(userId, accessToken),
      this.listThreatReports(userId, false, accessToken),
      this.listNotifications(userId, accessToken),
      this.listLabProgress(userId, accessToken),
      this.listSignInEvents(userId, accessToken),
      this.listCheckoutOrders(userId, accessToken),
    ]);

    return {
      exportedAt: new Date().toISOString(),
      account: profile,
      urlScans: scans,
      messageScans,
      qrScans,
      threatReports,
      notifications,
      labProgress,
      signInEvents,
      checkoutOrders,
    };
  },

  async deleteUserAccount(userId: string): Promise<void> {
    const admin = getSupabaseAdmin();
    // Clean up any avatar objects stored under user's folder
    try {
      const { data: files } = await admin.storage.from('avatars').list(userId);
      if (files && files.length > 0) {
        await admin.storage
          .from('avatars')
          .remove(files.map((f) => `${userId}/${f.name}`));
      }
    } catch {
      // Ignore missing avatar folder
    }

    const { error } = await admin.auth.admin.deleteUser(userId);
    if (error) {
      throw new Error(`Failed to delete Supabase Auth account: ${error.message}`);
    }
  },

  async saveModelMetrics(metrics: Record<string, unknown>): Promise<void> {
    cachedModelMetrics = metrics;
  },

  getCachedModelMetrics(): Record<string, unknown> | null {
    return cachedModelMetrics;
  },

  async getReputationCache(lookupKey: string): Promise<unknown | null> {
    const hit = reputationCache.get(lookupKey);
    if (!hit) return null;
    if (hit.expiresAtMs <= Date.now()) {
      reputationCache.delete(lookupKey);
      return null;
    }
    return hit.payload;
  },

  async setReputationCache(
    lookupKey: string,
    _targetType: 'domain' | 'url',
    _provider: string,
    _status: string,
    payload: unknown,
    ttlMinutes = 60
  ): Promise<void> {
    if (reputationCache.size > 500) {
      const oldestKey = reputationCache.keys().next().value;
      if (oldestKey) reputationCache.delete(oldestKey);
    }
    reputationCache.set(lookupKey, {
      payload,
      expiresAtMs: Date.now() + ttlMinutes * 60_000,
    });
  },
};
