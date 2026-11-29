export interface RecoveryUrlSnapshot {
  pathname: string;
  isResetRoute: boolean;
  type: string | null;
  hasAccessToken: boolean;
  code: string | null;
  tokenHash: string | null;
  error: string | null;
  errorCode: string | null;
  errorDescription: string | null;
  isRecoveryIntent: boolean;
}

export function parseRecoveryUrlSnapshot(href: string): RecoveryUrlSnapshot {
  try {
    const url = new URL(href);
    const pathname = url.pathname || '/';
    const isResetRoute =
      pathname === '/reset-password' || pathname === '/reset-password/';

    const rawHash = url.hash.startsWith('#') ? url.hash.slice(1) : url.hash;
    const hashParams = new URLSearchParams(rawHash);
    const searchParams = url.searchParams;

    const type = hashParams.get('type') || searchParams.get('type');
    const hasAccessToken = Boolean(hashParams.get('access_token'));
    const code = searchParams.get('code');
    const tokenHash = searchParams.get('token_hash');
    const error = hashParams.get('error') || searchParams.get('error');
    const errorCode =
      hashParams.get('error_code') || searchParams.get('error_code');
    const errorDescription =
      hashParams.get('error_description') ||
      searchParams.get('error_description');

    const isRecoveryError = Boolean(
      (error || errorCode || errorDescription) &&
        (isResetRoute ||
          type === 'recovery' ||
          errorCode === 'otp_expired' ||
          (errorDescription || '').toLowerCase().includes('expired') ||
          (errorDescription || '').toLowerCase().includes('invalid'))
    );

    const isRecoveryIntent =
      isResetRoute ||
      type === 'recovery' ||
      isRecoveryError;

    return {
      pathname,
      isResetRoute,
      type,
      hasAccessToken,
      code,
      tokenHash,
      error,
      errorCode,
      errorDescription,
      isRecoveryIntent,
    };
  } catch {
    return {
      pathname: '/',
      isResetRoute: false,
      type: null,
      hasAccessToken: false,
      code: null,
      tokenHash: null,
      error: null,
      errorCode: null,
      errorDescription: null,
      isRecoveryIntent: false,
    };
  }
}

export function formatRecoveryErrorMessage(
  snapshot: Pick<RecoveryUrlSnapshot, 'error' | 'errorCode' | 'errorDescription'>
): string {
  if (snapshot.errorCode === 'otp_expired') {
    return 'This password reset link has expired. Please request a new password reset email.';
  }
  const desc = (snapshot.errorDescription || '').replace(/\+/g, ' ').trim();
  if (desc) {
    if (desc.toLowerCase().includes('expired') || desc.toLowerCase().includes('invalid')) {
      return `${desc}. Please request a new password reset email.`;
    }
    return desc;
  }
  if (snapshot.error) {
    return 'This password reset link is invalid or has expired. Please request a new password reset email.';
  }
  return 'Unable to verify your password reset session. Please request a new password reset email.';
}

const PROTECTED_DEV_PREVIEW_HOST_RE = /^ais-dev-([a-z0-9-]+)$/i;

export function isProtectedDevPreviewOrigin(originOrUrl?: string | null): boolean {
  if (!originOrUrl) return false;
  try {
    const parsed = new URL(originOrUrl);
    const firstLabel = parsed.hostname.split('.')[0] || '';
    return (
      parsed.protocol === 'https:' &&
      parsed.hostname.endsWith('.run.app') &&
      PROTECTED_DEV_PREVIEW_HOST_RE.test(firstLabel)
    );
  } catch {
    return false;
  }
}

function normalizeToPublicOrigin(raw?: string | null): string | undefined {
  const cleaned = (raw || '').trim().replace(/^['"]+|['"]+$/g, '').trim();
  if (!cleaned || cleaned === 'MY_APP_URL') return undefined;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined;
    if (parsed.username || parsed.password) return undefined;
    if (isProtectedDevPreviewOrigin(parsed.origin)) {
      const publicHost = parsed.hostname.replace(/^ais-dev-/i, 'ais-pre-');
      return `https://${publicHost}`;
    }
    return parsed.origin;
  } catch {
    return undefined;
  }
}

export function resolvePublicAuthOrigin(options?: {
  currentOrigin?: string | null;
  explicitPublicUrl?: string | null;
  fallbackAppUrl?: string | null;
}): string | undefined {
  const explicit = normalizeToPublicOrigin(options?.explicitPublicUrl);
  if (explicit) return explicit;

  const current = normalizeToPublicOrigin(options?.currentOrigin);
  if (current) return current;

  return normalizeToPublicOrigin(options?.fallbackAppUrl);
}

export function buildPasswordResetRedirectUrl(options?: {
  currentOrigin?: string | null;
  explicitPublicUrl?: string | null;
  fallbackAppUrl?: string | null;
}): string | undefined {
  const origin = resolvePublicAuthOrigin(options);
  return origin ? `${origin}/reset-password` : undefined;
}

export function buildEmailConfirmRedirectUrl(options?: {
  currentOrigin?: string | null;
  explicitPublicUrl?: string | null;
  fallbackAppUrl?: string | null;
}): string | undefined {
  const origin = resolvePublicAuthOrigin(options);
  return origin ? `${origin}/` : undefined;
}
