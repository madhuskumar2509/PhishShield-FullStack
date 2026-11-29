import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config();

function normalizeSupabaseUrl(raw: string): string {
  const cleaned = raw.trim().replace(/^['"]+|['"]+$/g, '').trim();
  if (!cleaned) return '';
  if (/^[a-z0-9]{15,30}$/.test(cleaned)) {
    return `https://${cleaned}.supabase.co`;
  }
  try {
    const parsed = new URL(cleaned);
    const dashboardMatch = parsed.pathname.match(/\/project\/([a-z0-9]{15,30})/i);
    if (parsed.hostname.endsWith('supabase.com') && dashboardMatch) {
      return `https://${dashboardMatch[1]}.supabase.co`;
    }
    return parsed.origin;
  } catch {
    return cleaned.replace(/\/+$/, '');
  }
}

function cleanEnvValue(raw: string): string {
  return raw.trim().replace(/^['"]+|['"]+$/g, '').trim();
}

function normalizeMlServiceUrl(raw: string): string {
  const cleaned = cleanEnvValue(raw).replace(/\/+$/, '');
  if (!cleaned) return '';
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return '';
    }
    return cleaned;
  } catch {
    return '';
  }
}

function normalizePublicAppUrl(raw: string): string {
  const cleaned = cleanEnvValue(raw).replace(/\/+$/, '');
  if (!cleaned || cleaned === 'MY_APP_URL') return '';
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    if (parsed.username || parsed.password) return '';
    const firstLabel = parsed.hostname.split('.')[0] || '';
    if (
      parsed.protocol === 'https:' &&
      parsed.hostname.endsWith('.run.app') &&
      /^ais-dev-([a-z0-9-]+)$/i.test(firstLabel)
    ) {
      return `https://${parsed.hostname.replace(/^ais-dev-/i, 'ais-pre-')}`;
    }
    return parsed.origin;
  } catch {
    return '';
  }
}

export const env = {
  nodeEnv: process.env.NODE_ENV || 'development',
  port: Number(process.env.PORT || 3000),
  appUrl: process.env.APP_URL || 'http://localhost:3000',
  explicitPublicAppUrl: normalizePublicAppUrl(
    process.env.PUBLIC_APP_URL || process.env.VITE_PUBLIC_APP_URL || ''
  ),
  publicAppUrl: normalizePublicAppUrl(
    process.env.PUBLIC_APP_URL || process.env.VITE_PUBLIC_APP_URL || process.env.APP_URL || ''
  ),
  supabaseUrl: normalizeSupabaseUrl(
    process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || ''
  ),
  supabasePublishableKey: cleanEnvValue(
    process.env.SUPABASE_PUBLISHABLE_KEY ||
      process.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
      process.env.SUPABASE_ANON_KEY ||
      process.env.VITE_SUPABASE_ANON_KEY ||
      ''
  ),
  supabaseSecretKey: cleanEnvValue(
    process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || ''
  ),
  geminiApiKey: cleanEnvValue(process.env.GEMINI_API_KEY || ''),
  virusTotalApiKey: cleanEnvValue(process.env.VIRUSTOTAL_API_KEY || ''),
  mlServiceUrl: normalizeMlServiceUrl(process.env.ML_SERVICE_URL || ''),
  mlServiceApiKey: cleanEnvValue(process.env.ML_SERVICE_API_KEY || ''),
  enableSecurityLabVulnSimulation:
    process.env.ENABLE_SECURITY_LAB_VULN_SIMULATION === 'true',
  dataDir: path.resolve(process.cwd(), 'data'),
  datasetsDir: path.resolve(process.cwd(), 'datasets'),
};
