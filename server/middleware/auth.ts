import { NextFunction, Request, Response } from 'express';
import rateLimit from 'express-rate-limit';
import { env } from '../config/env.ts';
import { db, UserRecord } from '../db/repository.ts';
import { isSupabaseConfigured, verifySupabaseAccessToken } from '../lib/supabase.ts';

export interface AuthenticatedRequest extends Request {
  user?: UserRecord;
  accessToken?: string;
}

function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    return token.length > 0 ? token : null;
  }
  return null;
}

function getAllowedPublicHosts(): string[] {
  const hosts: string[] = [];
  for (const candidate of [env.publicAppUrl, env.explicitPublicAppUrl, env.appUrl]) {
    if (!candidate) continue;
    try {
      hosts.push(new URL(candidate).host);
    } catch {
      // ignore invalid URL
    }
  }
  return hosts;
}

export function verifyCsrfOrigin(req: Request, res: Response, next: NextFunction): void {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    next();
    return;
  }
  if (req.headers.authorization?.startsWith('Bearer ')) {
    next();
    return;
  }
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string) || req.headers.host;
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      const allowedPublicHosts = getAllowedPublicHosts();
      if (
        originHost !== host &&
        !originHost.startsWith('localhost') &&
        !originHost.startsWith('127.0.0.1') &&
        !allowedPublicHosts.includes(originHost)
      ) {
        res.status(403).json({ error: 'Cross-origin state-changing request rejected.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Invalid request origin.' });
      return;
    }
  }
  next();
}

export async function optionalAuth(
  req: AuthenticatedRequest,
  _res: Response,
  next: NextFunction
): Promise<void> {
  const token = extractBearerToken(req);
  if (token && isSupabaseConfigured()) {
    try {
      const authUser = await verifySupabaseAccessToken(token);
      if (authUser) {
        req.accessToken = token;
        req.user = await db.findOrSyncProfile(authUser, token);
      }
    } catch {
      // Ignore expired/invalid optional tokens
    }
  }
  next();
}

export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  if (!isSupabaseConfigured()) {
    res.status(503).json({
      error:
        'Supabase is not configured. Set SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, and SUPABASE_SECRET_KEY.',
    });
    return;
  }

  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }

  try {
    const authUser = await verifySupabaseAccessToken(token);
    if (!authUser) {
      res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
      return;
    }
    req.accessToken = token;
    req.user = await db.findOrSyncProfile(authUser, token);
    next();
  } catch (err) {
    res.status(401).json({
      error: (err as Error).message || 'Session verification failed.',
    });
  }
}

export function requireAdmin(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (req.user.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  next();
}

export const loginRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication requests. Please wait 15 minutes before retrying.' },
});

export const scanRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 45,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Scan rate limit exceeded. Please slow down requests.' },
});
