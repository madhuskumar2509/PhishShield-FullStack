import { db, UrlScanRecord } from '../db/repository.ts';
import { extractUrlFeatures, mlEngine, SUSPICIOUS_KEYWORDS } from '../ml/engine.ts';
import { redactSensitiveUrl } from '../utils/redact.ts';
import { validateExternalUrlSyntax } from '../utils/ssrf.ts';
import { generateThreatExplanation } from './aiAnalyst.ts';
import { analyzeBrandImpersonation, getRootDomain } from './brandGuard.ts';
import { lookupThreatIntelligence } from './threatIntel.ts';

export interface AnalyzeUrlOptions {
  rawUrl: string;
  userId?: string;
  accessToken?: string;
  scanMode?: 'standard' | 'ecommerce' | 'quick' | 'qr' | 'message';
  persist?: boolean;
  includeReputation?: boolean;
  includeAiExplanation?: boolean;
}

export async function analyzeUrl(options: AnalyzeUrlOptions): Promise<{
  ok: boolean;
  error?: string;
  scan?: UrlScanRecord | Omit<UrlScanRecord, '_id' | 'createdAt' | 'updatedAt'>;
}> {
  const syntax = validateExternalUrlSyntax(options.rawUrl);
  if (!syntax.valid || !syntax.normalizedUrl || !syntax.parsed || !syntax.hostname) {
    return { ok: false, error: syntax.reason || 'Invalid URL' };
  }

  const url = syntax.normalizedUrl;
  const hostname = syntax.hostname;
  const rootDomain = getRootDomain(hostname);
  const features = extractUrlFeatures(url);
  const mlPred = await mlEngine.predict(url);
  const brand = analyzeBrandImpersonation(url);

  const indicators: UrlScanRecord['indicators'] = [];
  const threatCategories = new Set<string>();
  let heuristicScore = 0;

  if (features.has_ip_host === 1) {
    heuristicScore += 32;
    threatCategories.add('IP-Hosted Infrastructure');
    indicators.push({
      id: 'ip_host',
      label: 'Raw IP Address Hostname',
      category: 'structural',
      severity: 'high',
      detail: `URL uses raw IPv4/IPv6 literal (${hostname}) instead of a registered domain name.`,
    });
  }

  if (features.punycode_or_non_ascii === 1) {
    heuristicScore += 26;
    threatCategories.add('Homograph Attack');
    indicators.push({
      id: 'punycode',
      label: 'Punycode / Homograph Characters',
      category: 'impersonation',
      severity: 'high',
      detail: 'Hostname contains Punycode (xn--) or non-ASCII characters capable of visual spoofing.',
    });
  }

  if (features.has_at_symbol === 1) {
    heuristicScore += 24;
    threatCategories.add('Credential Obfuscation');
    indicators.push({
      id: 'at_symbol',
      label: 'Embedded "@" Authority Obfuscation',
      category: 'lexical',
      severity: 'high',
      detail: 'The "@" character precedes the actual target host and can mislead users about the destination.',
    });
  }

  if (features.is_url_shortener === 1) {
    heuristicScore += 18;
    threatCategories.add('URL Shortener Obfuscation');
    indicators.push({
      id: 'url_shortener',
      label: `URL Shortening Service (${hostname})`,
      category: 'structural',
      severity: 'medium',
      detail: 'Shortened URLs mask the true landing domain and require destination verification before clicking.',
    });
  }

  if (features.redirect_param_count >= 1) {
    heuristicScore += Math.min(24, features.redirect_param_count * 12);
    threatCategories.add('Open-Redirect Chaining');
    indicators.push({
      id: 'redirect_params',
      label: `Redirect Query Parameters (${features.redirect_param_count})`,
      category: 'lexical',
      severity: features.redirect_param_count >= 2 ? 'high' : 'medium',
      detail: 'Contains redirect or embedded destination URL parameters commonly used in credential-handoff chaining.',
    });
  }

  if (features.has_double_slash_redirect === 1) {
    heuristicScore += 14;
    indicators.push({
      id: 'double_slash',
      label: 'Suspicious Path Redirect ("//")',
      category: 'lexical',
      severity: 'medium',
      detail: 'Contains an extra "//" sequence after the protocol, common in open-redirect chaining.',
    });
  }

  if (features.suspicious_tld === 1) {
    const tld = hostname.split('.').pop() || '';
    heuristicScore += 14;
    threatCategories.add('High-Abuse TLD');
    indicators.push({
      id: 'suspicious_tld',
      label: `Elevated-Risk TLD (.${tld})`,
      category: 'domain',
      severity: 'medium',
      detail: `Top-level domain .${tld} is frequently abused in disposable phishing campaigns.`,
    });
  }

  if (features.subdomain_count >= 3) {
    heuristicScore += 12;
    indicators.push({
      id: 'deep_subdomains',
      label: `Excessive Subdomain Depth (${features.subdomain_count})`,
      category: 'structural',
      severity: 'medium',
      detail: 'Deeply nested subdomains are often used to push the true registrable domain out of sight.',
    });
  }

  if (features.url_length > 85) {
    heuristicScore += 8;
    indicators.push({
      id: 'long_url',
      label: `Unusually Long URL (${features.url_length} chars)`,
      category: 'lexical',
      severity: 'low',
      detail: 'Long URLs can obscure malicious query parameters or spoofed paths.',
    });
  }

  if (features.pct_encoded_count >= 3) {
    heuristicScore += 10;
    indicators.push({
      id: 'url_encoding',
      label: `Heavy Percent-Encoding (${features.pct_encoded_count} sequences)`,
      category: 'lexical',
      severity: 'medium',
      detail: 'Multiple %XX encoded characters may attempt to evade simple string filters.',
    });
  }

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => url.toLowerCase().includes(kw));
  if (matchedKeywords.length >= 2) {
    heuristicScore += Math.min(22, matchedKeywords.length * 6);
    threatCategories.add('Credential Harvesting');
    indicators.push({
      id: 'keywords',
      label: `High-Intent Phishing Keywords (${matchedKeywords.length})`,
      category: 'lexical',
      severity: matchedKeywords.length >= 3 ? 'high' : 'medium',
      detail: `Detected sensitive lure tokens: ${matchedKeywords.slice(0, 6).join(', ')}.`,
    });
  }

  if (brand.status === 'high-similarity' || brand.status === 'suspected') {
    heuristicScore += brand.status === 'high-similarity' ? 28 : 16;
    threatCategories.add('Brand Impersonation');
    indicators.push({
      id: 'brand_impersonation',
      label: `Suspected ${brand.suspectedBrand} Impersonation`,
      category: 'impersonation',
      severity: brand.status === 'high-similarity' ? 'high' : 'medium',
      detail: brand.differences.join(' '),
    });
  } else if (brand.isOfficialVerified) {
    indicators.push({
      id: 'official_brand',
      label: `Matches Verified ${brand.suspectedBrand} Domain`,
      category: 'impersonation',
      severity: 'info',
      detail: `Root domain ${rootDomain} matches the verified BrandGuard registry for ${brand.suspectedBrand}.`,
    });
  }

  if (features.is_https === 0) {
    heuristicScore += 8;
    indicators.push({
      id: 'no_https',
      label: 'Unencrypted HTTP Transport',
      category: 'transport',
      severity: 'medium',
      detail: 'Connection does not use HTTPS encryption.',
    });
  } else {
    indicators.push({
      id: 'https_caveat',
      label: 'HTTPS Present (Signal Only)',
      category: 'transport',
      severity: 'info',
      detail: 'HTTPS encrypts transit but does not prove legitimacy; phishing sites routinely use valid TLS certificates.',
    });
  }

  // E-commerce specific scrutiny
  if (options.scanMode === 'ecommerce') {
    const ecomTokens = ['checkout', 'promo', 'gift', 'discount', 'voucher', 'refund', 'order', 'parcel', 'invoice'];
    const matchedEcom = ecomTokens.filter((t) => url.toLowerCase().includes(t));
    if (matchedEcom.length >= 1 && !brand.isOfficialVerified) {
      heuristicScore += 10;
      threatCategories.add('E-Commerce Fraud');
      indicators.push({
        id: 'ecommerce_lure',
        label: 'Unverified Merchant Checkout / Promo Pattern',
        category: 'ecommerce',
        severity: 'medium',
        detail: `E-commerce lure terms (${matchedEcom.join(', ')}) on unverified merchant domain ${rootDomain}.`,
      });
    }
  }

  // External reputation lookup
  const reputation = options.includeReputation !== false
    ? await lookupThreatIntelligence(hostname)
    : {
        provider: 'Deferred (Quick Scan)',
        status: 'unavailable' as const,
        maliciousCount: 0,
        suspiciousCount: 0,
        harmlessCount: 0,
        checkedAt: new Date().toISOString(),
        note: 'Run full scan to check external VirusTotal/RDAP reputation.',
      };

  let vtReputationScore = 0;
  if (reputation.maliciousCount > 0 || reputation.suspiciousCount > 0) {
    vtReputationScore = Math.min(
      100,
      reputation.maliciousCount * 22 + reputation.suspiciousCount * 12 + (reputation.maliciousCount > 0 ? 35 : 15)
    );
  }

  if (reputation.maliciousCount > 0) {
    heuristicScore += Math.min(30, reputation.maliciousCount * 8);
    threatCategories.add('Known Malicious Reputation');
    indicators.push({
      id: 'vt_malicious',
      label: `External Security Vendors Flagged (${reputation.maliciousCount})`,
      category: 'reputation',
      severity: 'high',
      detail: `${reputation.maliciousCount} security engine(s) flagged ${rootDomain} as malicious.`,
    });
  }

  // Transparent Hybrid Risk Engine with separate contributions per layer
  const primaryProb = mlPred.phishingProbability;
  const mlScore = Math.round(primaryProb * 100);
  const cappedHeuristicScore = Math.min(100, heuristicScore);
  const vtAvailable = reputation.status === 'verified';

  const mlWeight = vtAvailable ? 0.45 : 0.55;
  const heurWeight = vtAvailable ? 0.35 : 0.45;
  const vtWeight = vtAvailable ? 0.2 : 0;

  const mlWeightedPoints = Math.round(mlScore * mlWeight);
  const heurWeightedPoints = Math.round(cappedHeuristicScore * heurWeight);
  const vtWeightedPoints = Math.round(vtReputationScore * vtWeight);

  let combinedScore = mlWeightedPoints + heurWeightedPoints + vtWeightedPoints;

  if (reputation.maliciousCount >= 2) {
    combinedScore = Math.max(combinedScore, 75);
  }
  if (
    brand.isOfficialVerified &&
    reputation.maliciousCount === 0 &&
    features.has_at_symbol === 0 &&
    features.redirect_param_count === 0
  ) {
    combinedScore = Math.min(combinedScore, 18);
  }
  combinedScore = Math.max(0, Math.min(100, combinedScore));

  let classification: UrlScanRecord['classification'] = 'low-risk';
  if (combinedScore >= 70) {
    classification = 'high-risk';
  } else if (combinedScore >= 38) {
    classification = 'suspicious';
  } else if (
    ((combinedScore >= 24 && reputation.status !== 'verified') ||
      (features.is_url_shortener === 1 && !brand.isOfficialVerified && combinedScore < 38)) &&
    !brand.isOfficialVerified
  ) {
    classification = 'inconclusive';
  }

  if (threatCategories.size === 0) {
    threatCategories.add(brand.isOfficialVerified ? 'Verified Official' : 'General Web');
  }

  const hybridContributions: NonNullable<UrlScanRecord['explanation']['hybridContributions']> = {
    ml: {
      status: mlPred.serviceStatus === 'connected' ? 'connected' : 'local-fallback',
      engine: mlPred.runtimeEngine,
      modelUsed: mlPred.selectedModel,
      probability: primaryProb,
      confidence: mlPred.confidence,
      weight: mlWeight,
      weightedPoints: mlWeightedPoints,
      detail: mlPred.serviceNote,
    },
    reputation: {
      status: reputation.status,
      provider: reputation.provider,
      maliciousCount: reputation.maliciousCount,
      suspiciousCount: reputation.suspiciousCount,
      weight: vtWeight,
      weightedPoints: vtWeightedPoints,
      detail: vtAvailable
        ? `${reputation.maliciousCount} malicious / ${reputation.suspiciousCount} suspicious / ${reputation.harmlessCount} clean vendor reports`
        : `${reputation.status}: ${reputation.note}`,
    },
    heuristics: {
      status: 'active',
      heuristicScore: cappedHeuristicScore,
      brandStatus: brand.status,
      weight: heurWeight,
      weightedPoints: heurWeightedPoints,
      detail: `${indicators.filter((i) => i.severity !== 'info').length} elevated structural/BrandGuard signals triggered`,
    },
  };

  const repSummary = {
    provider: reputation.provider,
    status: reputation.status,
    maliciousCount: reputation.maliciousCount,
    suspiciousCount: reputation.suspiciousCount,
    harmlessCount: reputation.harmlessCount,
    registrar: 'registrar' in reputation ? reputation.registrar : undefined,
    createdDate: 'createdDate' in reputation ? reputation.createdDate : undefined,
    checkedAt: reputation.checkedAt,
    note: reputation.note,
  };

  const baseExplanation = await generateThreatExplanation({
    url,
    riskScore: combinedScore,
    classification,
    indicators,
    mlPrediction: mlPred,
    brandImpersonation: brand,
    reputation: repSummary,
  });

  const explanation: UrlScanRecord['explanation'] = {
    ...baseExplanation,
    hybridContributions,
  };

  const safeStoredUrl = redactSensitiveUrl(url);

  const payload: Omit<UrlScanRecord, '_id' | 'createdAt' | 'updatedAt'> = {
    userId: options.userId,
    url: safeStoredUrl,
    hostname,
    rootDomain,
    scanMode: options.scanMode || 'standard',
    riskScore: combinedScore,
    classification,
    indicators,
    mlPrediction: {
      modelVersion: mlPred.modelVersion,
      runtimeEngine: mlPred.runtimeEngine,
      serviceStatus: mlPred.serviceStatus,
      serviceNote: mlPred.serviceNote,
      selectedModel: mlPred.selectedModel,
      randomForestProbability: mlPred.randomForestProbability,
      logisticRegressionProbability: mlPred.logisticRegressionProbability,
      gradientBoostingProbability: mlPred.gradientBoostingProbability,
      phishingProbability: mlPred.phishingProbability,
      confidence: mlPred.confidence,
      prediction: mlPred.prediction,
      executionTimeMs: mlPred.executionTimeMs,
      topFeatures: mlPred.topFeatures,
      shapContributions: mlPred.shapContributions,
      suspiciousComponents: mlPred.suspiciousComponents,
    },
    brandImpersonation: {
      suspectedBrand: brand.suspectedBrand,
      officialDomain: brand.officialDomain,
      similarityScore: brand.similarityScore,
      status: brand.status,
      differences: brand.differences,
    },
    reputation: repSummary,
    explanation,
    threatCategories: Array.from(threatCategories),
  };

  if (options.persist && options.userId) {
    const saved = await db.createUrlScan(payload, options.accessToken);
    const user = await db.findUserById(options.userId, options.accessToken);
    if (classification === 'high-risk' && user?.notificationPreferences?.highRiskAlerts !== false) {
      await db.createNotification({
        userId: options.userId,
        title: 'High-Risk URL Detected',
        message: `${hostname} scored ${combinedScore}/100 (${Array.from(threatCategories).join(', ')}).`,
        type: 'high-risk-url',
        severity: 'high',
        read: false,
        relatedId: saved._id,
      });
    } else if (user?.notificationPreferences?.scanCompletions) {
      await db.createNotification({
        userId: options.userId,
        title: 'URL Scan Completed',
        message: `Completed assessment for ${hostname} (${classification}, ${combinedScore}/100).`,
        type: 'scan-completed',
        severity: classification === 'suspicious' ? 'medium' : 'info',
        read: false,
        relatedId: saved._id,
      });
    }
    return { ok: true, scan: saved };
  }

  return { ok: true, scan: payload };
}
