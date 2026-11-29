import { createClient, SupabaseClient } from '@supabase/supabase-js';
import { parseRecoveryUrlSnapshot, RecoveryUrlSnapshot } from './recovery';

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

export const initialRecoverySnapshot: RecoveryUrlSnapshot =
  typeof window !== 'undefined'
    ? parseRecoveryUrlSnapshot(window.location.href)
    : parseRecoveryUrlSnapshot('');

let earlyPasswordRecoveryEvent = false;
export function hasEarlyPasswordRecoveryEvent(): boolean {
  return earlyPasswordRecoveryEvent;
}
export function clearEarlyPasswordRecoveryEvent(): void {
  earlyPasswordRecoveryEvent = false;
}

const supabaseUrl = normalizeSupabaseUrl(import.meta.env.VITE_SUPABASE_URL || '');
const supabasePublishableKey = (
  import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
  import.meta.env.VITE_SUPABASE_ANON_KEY ||
  ''
)
  .trim()
  .replace(/^['"]+|['"]+$/g, '')
  .trim();

export const isSupabaseClientConfigured = Boolean(supabaseUrl && supabasePublishableKey);

export const supabase: SupabaseClient | null = isSupabaseClientConfigured
  ? createClient(supabaseUrl, supabasePublishableKey, {
      auth: {
        flowType: 'implicit',
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
      },
    })
  : null;

if (supabase) {
  supabase.auth.onAuthStateChange((event) => {
    if (event === 'PASSWORD_RECOVERY') {
      earlyPasswordRecoveryEvent = true;
    }
  });
}

export async function getCurrentAccessToken(): Promise<string | null> {
  if (!supabase) return null;
  const { data } = await supabase.auth.getSession();
  return data.session?.access_token ?? null;
}
