const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'auth',
  'authorization',
  'code',
  'otp',
  'pin',
  'password',
  'passwd',
  'pwd',
  'secret',
  'client_secret',
  'key',
  'apikey',
  'api_key',
  'session',
  'sessionid',
  'sid',
  'jwt',
  'sig',
  'signature',
  'reset_token',
  'verify_token',
  'email',
  'ssn',
  'card',
  'cvv',
]);

/**
 * Redacts embedded credentials (userinfo) and sensitive query parameter values
 * before persisting scanned URLs in Supabase PostgreSQL.
 */
export function redactSensitiveUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? '[REDACTED]' : '';
      parsed.password = parsed.password ? '[REDACTED]' : '';
    }

    const keys = Array.from(parsed.searchParams.keys());
    for (const key of keys) {
      const lower = key.toLowerCase();
      if (
        SENSITIVE_QUERY_KEYS.has(lower) ||
        lower.includes('token') ||
        lower.includes('secret') ||
        lower.includes('password') ||
        lower.includes('passwd') ||
        lower.includes('apikey')
      ) {
        parsed.searchParams.set(key, '[REDACTED]');
      }
    }

    if (parsed.hash && /(token|code|secret|password|key)=/i.test(parsed.hash)) {
      parsed.hash = '#[REDACTED]';
    }

    return parsed.toString();
  } catch {
    return rawUrl;
  }
}
