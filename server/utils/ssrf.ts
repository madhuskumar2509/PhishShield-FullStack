import dns from 'node:dns/promises';
import net from 'node:net';

const PRIVATE_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
]);

export function isPrivateOrReservedIp(ip: string): boolean {
  if (!net.isIP(ip)) return false;

  // Strip IPv6 mapped IPv4 prefix
  const normalized = ip.startsWith('::ffff:') ? ip.slice(7) : ip;

  if (net.isIPv4(normalized)) {
    const parts = normalized.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }

  // IPv6 checks
  const lower = normalized.toLowerCase();
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // unique local fc00::/7
  if (lower.startsWith('fe80:')) return true; // link-local fe80::/10
  return false;
}

export interface ValidatedUrlResult {
  valid: boolean;
  normalizedUrl?: string;
  parsed?: URL;
  hostname?: string;
  isPrivateTarget?: boolean;
  reason?: string;
}

export function validateExternalUrlSyntax(rawInput: string): ValidatedUrlResult {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { valid: false, reason: 'URL must be between 1 and 2048 characters.' };
  }

  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `http://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, reason: 'Malformed URL syntax.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, reason: `Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.` };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    return { valid: false, reason: 'URL is missing a valid hostname.' };
  }

  if (
    PRIVATE_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    return {
      valid: false,
      isPrivateTarget: true,
      reason: 'Access to loopback, internal, or metadata hostnames is blocked to prevent SSRF.',
    };
  }

  if (isPrivateOrReservedIp(hostname)) {
    return {
      valid: false,
      isPrivateTarget: true,
      reason: 'Access to private, loopback, or link-local IP addresses is blocked to prevent SSRF.',
    };
  }

  return {
    valid: true,
    normalizedUrl: parsed.toString(),
    parsed,
    hostname,
  };
}

export async function assertSafeOutboundHost(hostname: string): Promise<{ safe: boolean; reason?: string }> {
  if (PRIVATE_HOSTNAMES.has(hostname) || isPrivateOrReservedIp(hostname)) {
    return { safe: false, reason: 'Blocked private or loopback host.' };
  }
  try {
    const records = await Promise.race([
      dns.lookup(hostname, { all: true }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('DNS timeout')), 2500)),
    ]);
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return { safe: false, reason: `Resolved IP ${rec.address} is in a private/reserved range.` };
      }
    }
    return { safe: true };
  } catch {
    // Unresolvable domains are safe from outbound SSRF since we won't connect if DNS fails
    return { safe: false, reason: 'Domain did not resolve to a public IP address.' };
  }
}
