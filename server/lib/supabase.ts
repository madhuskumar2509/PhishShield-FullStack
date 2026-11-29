import { createClient, SupabaseClient, User } from '@supabase/supabase-js';
import { env } from '../config/env.ts';

let adminClient: SupabaseClient | null = null;
let publicClient: SupabaseClient | null = null;

export function isSupabaseConfigured(): boolean {
  return Boolean(env.supabaseUrl && (env.supabaseSecretKey || env.supabasePublishableKey));
}

export function isSupabaseAdminConfigured(): boolean {
  return Boolean(env.supabaseUrl && env.supabaseSecretKey);
}

export function getSupabaseAdmin(): SupabaseClient {
  if (!env.supabaseUrl || !env.supabaseSecretKey) {
    throw new Error(
      'Supabase server credentials missing. Configure SUPABASE_URL and SUPABASE_SECRET_KEY.'
    );
  }
  if (!adminClient) {
    adminClient = createClient(env.supabaseUrl, env.supabaseSecretKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
        detectSessionInUrl: false,
      },
    });
  }
  return adminClient;
}

export function getSupabasePublicClient(): SupabaseClient {
  const key = env.supabasePublishableKey || env.supabaseSecretKey;
  if (!env.supabaseUrl || !key) {
    throw new Error(
      'Supabase client credentials missing. Configure SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY.'
    );
  }
  if (!publicClient) {
    publicClient = createClient(env.supabaseUrl, key, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
        detectSessionInUrl: false,
      },
    });
  }
  return publicClient;
}

export function createSupabaseUserClient(accessToken: string): SupabaseClient {
  const key = env.supabasePublishableKey || env.supabaseSecretKey;
  if (!env.supabaseUrl || !key) {
    throw new Error(
      'Supabase client credentials missing. Configure SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY.'
    );
  }
  return createClient(env.supabaseUrl, key, {
    global: {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    },
    auth: {
      autoRefreshToken: false,
      persistSession: false,
      detectSessionInUrl: false,
    },
  });
}

export async function verifySupabaseAccessToken(accessToken: string): Promise<User | null> {
  if (!accessToken || !isSupabaseConfigured()) return null;
  try {
    const client = isSupabaseAdminConfigured() ? getSupabaseAdmin() : getSupabasePublicClient();
    const { data, error } = await client.auth.getUser(accessToken);
    if (error || !data?.user) {
      return null;
    }
    return data.user;
  } catch {
    return null;
  }
}
