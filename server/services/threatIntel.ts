import dns from 'node:dns/promises';
import { env } from '../config/env.ts';
import { db } from '../db/repository.ts';
import { assertSafeOutboundHost, isPrivateOrReservedIp } from '../utils/ssrf.ts';
import { analyzeBrandImpersonation, getRootDomain } from './brandGuard.ts';

export interface ThreatIntelLookupResult {
  domain: string;
  rootDomain: string;
  provider: string;
  status: 'verified' | 'unavailable' | 'inconclusive' | 'rate-limited';
  maliciousCount: number;
  suspiciousCount: number;
  harmlessCount: number;
  undetectedCount: number;
  categories: string[];
  registrar?: string;
  createdDate?: string;
  resolvedIps: string[];
  checkedAt: string;
  note: string;
  vendorFindings: Array<{ engine: string; category: string; result: string }>;
  graph: {
    nodes: Array<{ id: string; label: string; type: string; risk?: string }>;
    edges: Array<{ source: string; target: string; label: string }>;
  };
}

async function safeResolveDns(hostname: string): Promise<string[]> {
  try {
    const res = await Promise.race([
      dns.lookup(hostname, { all: true }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('timeout')), 1500)),
    ]);
    return res
      .map((r) => r.address)
      .filter((ip) => !isPrivateOrReservedIp(ip))
      .slice(0, 4);
  } catch {
    return [];
  }
}

async function safeRdapLookup(rootDomain: string): Promise<{ registrar?: string; createdDate?: string }> {
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(rootDomain)) return {};
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(rootDomain)}`, {
      signal: AbortSignal.timeout(2500),
      headers: { Accept: 'application/rdap+json' },
    });
    if (!res.ok) return {};
    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>;
    };
    const regEvent = data.events?.find((e) => e.eventAction === 'registration');
    const registrarEnt = data.entities?.find((e) => e.roles?.includes('registrar'));
    let registrar: string | undefined;
    if (registrarEnt && Array.isArray(registrarEnt.vcardArray) && Array.isArray(registrarEnt.vcardArray[1])) {
      const fnEntry = (registrarEnt.vcardArray[1] as Array<unknown>).find(
        (item) => Array.isArray(item) && item[0] === 'fn'
      ) as Array<unknown> | undefined;
      if (fnEntry && typeof fnEntry[3] === 'string') registrar = fnEntry[3];
    }
    return {
      registrar,
      createdDate: regEvent?.eventDate ? regEvent.eventDate.slice(0, 10) : undefined,
    };
  } catch {
    return {};
  }
}

export async function lookupThreatIntelligence(rawTarget: string): Promise<ThreatIntelLookupResult> {
  let hostname = rawTarget.trim().toLowerCase();
  if (hostname.includes('://') || hostname.includes('/')) {
    try {
      hostname = new URL(hostname.includes('://') ? hostname : `http://${hostname}`).hostname.toLowerCase();
    } catch {
      hostname = hostname.split('/')[0];
    }
  }
  const rootDomain = getRootDomain(hostname);
  const cacheKey = `domain:${hostname}`;

  const cached = (await db.getReputationCache(cacheKey)) as ThreatIntelLookupResult | null;
  if (cached) {
    return cached;
  }

  const ssrfCheck = await assertSafeOutboundHost(hostname);
  const resolvedIps = ssrfCheck.safe ? await safeResolveDns(hostname) : [];
  const rdap = await safeRdapLookup(rootDomain);
  const brand = analyzeBrandImpersonation(hostname);
  const checkedAt = new Date().toISOString();

  let status: ThreatIntelLookupResult['status'] = 'unavailable';
  let provider = 'VirusTotal API v3';
  let maliciousCount = 0;
  let suspiciousCount = 0;
  let harmlessCount = 0;
  let undetectedCount = 0;
  let categories: string[] = [];
  let vendorFindings: Array<{ engine: string; category: string; result: string }> = [];
  let note =
    'VIRUSTOTAL_API_KEY is not configured. Displaying live DNS/RDAP metadata and BrandGuard structural intelligence without simulated vendor detections.';

  if (env.virusTotalApiKey) {
    try {
      const vtRes = await fetch(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(rootDomain)}`, {
        headers: { 'x-apikey': env.virusTotalApiKey },
        signal: AbortSignal.timeout(4500),
      });
      if (vtRes.status === 429) {
        status = 'rate-limited';
        note = 'VirusTotal API quota or rate limit reached; try again shortly.';
      } else if (vtRes.status === 404) {
        status = 'inconclusive';
        note = 'Domain has no prior VirusTotal reputation record.';
      } else if (vtRes.ok) {
        const json = (await vtRes.json()) as {
          data?: {
            attributes?: {
              last_analysis_stats?: Record<string, number>;
              categories?: Record<string, string>;
              registrar?: string;
              last_analysis_results?: Record<string, { category: string; result: string }>;
            };
          };
        };
        const attrs = json.data?.attributes;
        const stats = attrs?.last_analysis_stats || {};
        maliciousCount = stats.malicious || 0;
        suspiciousCount = stats.suspicious || 0;
        harmlessCount = stats.harmless || 0;
        undetectedCount = stats.undetected || 0;
        categories = attrs?.categories ? Array.from(new Set(Object.values(attrs.categories))) : [];
        if (attrs?.registrar && !rdap.registrar) rdap.registrar = attrs.registrar;
        if (attrs?.last_analysis_results) {
          vendorFindings = Object.entries(attrs.last_analysis_results)
            .filter(([, v]) => v.category === 'malicious' || v.category === 'suspicious')
            .slice(0, 12)
            .map(([engine, v]) => ({
              engine,
              category: v.category,
              result: v.result || v.category,
            }));
        }
        status = 'verified';
        note = `Verified VirusTotal domain analysis across ${
          maliciousCount + suspiciousCount + harmlessCount + undetectedCount
        } security engines.`;
      } else {
        status = 'inconclusive';
        note = `VirusTotal lookup returned HTTP ${vtRes.status}.`;
      }
    } catch {
      status = 'inconclusive';
      note = 'External VirusTotal service timed out or could not be reached.';
    }
  } else {
    provider = 'RDAP + DNS + BrandGuard (VT unconfigured)';
  }

  // Build Cytoscape relationship graph strictly from observed data
  const nodes: ThreatIntelLookupResult['graph']['nodes'] = [
    { id: `host:${hostname}`, label: hostname, type: 'host', risk: maliciousCount > 0 ? 'high' : 'neutral' },
  ];
  const edges: ThreatIntelLookupResult['graph']['edges'] = [];

  if (rootDomain !== hostname) {
    nodes.push({ id: `root:${rootDomain}`, label: rootDomain, type: 'root-domain' });
    edges.push({ source: `host:${hostname}`, target: `root:${rootDomain}`, label: 'subdomain_of' });
  }

  const anchorId = rootDomain !== hostname ? `root:${rootDomain}` : `host:${hostname}`;

  for (const ip of resolvedIps) {
    nodes.push({ id: `ip:${ip}`, label: ip, type: 'ip' });
    edges.push({ source: `host:${hostname}`, target: `ip:${ip}`, label: 'resolves_to' });
  }

  if (rdap.registrar) {
    const regId = `reg:${rdap.registrar}`;
    nodes.push({ id: regId, label: rdap.registrar, type: 'registrar' });
    edges.push({ source: anchorId, target: regId, label: 'registered_with' });
  }

  if (brand.suspectedBrand && brand.officialDomain && !brand.isOfficialVerified) {
    const brandId = `brand:${brand.officialDomain}`;
    nodes.push({ id: brandId, label: `${brand.suspectedBrand} (${brand.officialDomain})`, type: 'brand-target' });
    edges.push({ source: `host:${hostname}`, target: brandId, label: 'resembles_brand' });
  }

  for (const vf of vendorFindings.slice(0, 5)) {
    const vId = `vendor:${vf.engine}`;
    nodes.push({ id: vId, label: `${vf.engine}: ${vf.result}`, type: 'vendor-flag', risk: 'high' });
    edges.push({ source: anchorId, target: vId, label: 'flagged_by' });
  }

  const result: ThreatIntelLookupResult = {
    domain: hostname,
    rootDomain,
    provider,
    status,
    maliciousCount,
    suspiciousCount,
    harmlessCount,
    undetectedCount,
    categories,
    registrar: rdap.registrar,
    createdDate: rdap.createdDate,
    resolvedIps,
    checkedAt,
    note,
    vendorFindings,
    graph: { nodes, edges },
  };

  await db.setReputationCache(cacheKey, 'domain', provider, status, result, 30);
  return result;
}
