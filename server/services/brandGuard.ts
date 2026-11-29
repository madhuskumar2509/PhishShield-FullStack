export interface VerifiedBrand {
  brand: string;
  category: 'E-Commerce' | 'Payments' | 'Banking' | 'Technology' | 'Logistics' | 'Crypto';
  officialDomains: string[];
}

export const VERIFIED_BRANDS: VerifiedBrand[] = [
  { brand: 'Amazon', category: 'E-Commerce', officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'aws.amazon.com'] },
  { brand: 'PayPal', category: 'Payments', officialDomains: ['paypal.com'] },
  { brand: 'Stripe', category: 'Payments', officialDomains: ['stripe.com'] },
  { brand: 'Shopify', category: 'E-Commerce', officialDomains: ['shopify.com', 'myshopify.com'] },
  { brand: 'Apple', category: 'Technology', officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'Microsoft', category: 'Technology', officialDomains: ['microsoft.com', 'live.com', 'office.com'] },
  { brand: 'Google', category: 'Technology', officialDomains: ['google.com', 'gmail.com', 'accounts.google.com'] },
  { brand: 'Chase', category: 'Banking', officialDomains: ['chase.com'] },
  { brand: 'Bank of America', category: 'Banking', officialDomains: ['bankofamerica.com'] },
  { brand: 'Wells Fargo', category: 'Banking', officialDomains: ['wellsfargo.com'] },
  { brand: 'Citibank', category: 'Banking', officialDomains: ['citibank.com', 'citi.com'] },
  { brand: 'eBay', category: 'E-Commerce', officialDomains: ['ebay.com'] },
  { brand: 'Walmart', category: 'E-Commerce', officialDomains: ['walmart.com'] },
  { brand: 'Target', category: 'E-Commerce', officialDomains: ['target.com'] },
  { brand: 'DHL', category: 'Logistics', officialDomains: ['dhl.com'] },
  { brand: 'FedEx', category: 'Logistics', officialDomains: ['fedex.com'] },
  { brand: 'UPS', category: 'Logistics', officialDomains: ['ups.com'] },
  { brand: 'Coinbase', category: 'Crypto', officialDomains: ['coinbase.com'] },
  { brand: 'Revolut', category: 'Banking', officialDomains: ['revolut.com'] },
  { brand: 'Wise', category: 'Payments', officialDomains: ['wise.com'] },
  { brand: 'Netflix', category: 'Technology', officialDomains: ['netflix.com'] },
  { brand: 'GitHub', category: 'Technology', officialDomains: ['github.com'] },
  { brand: 'HSBC', category: 'Banking', officialDomains: ['hsbc.com', 'hsbc.co.uk'] },
  { brand: 'Barclays', category: 'Banking', officialDomains: ['barclays.co.uk', 'barclays.com'] },
  { brand: 'ShieldMart', category: 'E-Commerce', officialDomains: ['shieldmart.local'] },
];

const CONFUSABLE_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '@': 'a',
  '$': 's',
  '\u0430': 'a', // Cyrillic а
  '\u0435': 'e', // Cyrillic е
  '\u043e': 'o', // Cyrillic о
  '\u0440': 'p', // Cyrillic р
  '\u0441': 'c', // Cyrillic с
  '\u0445': 'x', // Cyrillic х
  '\u0456': 'i', // Cyrillic і
  '\u0443': 'y', // Cyrillic у
  '\u03bf': 'o', // Greek omicron
  '\u03b1': 'a', // Greek alpha
};

export function normalizeLookalikes(input: string): { normalized: string; substitutions: string[] } {
  const substitutions: string[] = [];
  let out = '';
  for (const ch of input.toLowerCase()) {
    if (CONFUSABLE_MAP[ch]) {
      substitutions.push(`"${ch}" -> "${CONFUSABLE_MAP[ch]}"`);
      out += CONFUSABLE_MAP[ch];
    } else {
      out += ch;
    }
  }
  out = out.replace(/rn/g, 'm').replace(/vv/g, 'w');
  if (input.toLowerCase().includes('rn')) {
    substitutions.push('"rn" digraph resembles "m"');
  }
  return { normalized: out, substitutions };
}

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

export function getRootDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/^www\./, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const multiPartTlds = new Set(['co.uk', 'com.ar', 'com.au', 'co.jp', 'org.uk']);
  const lastTwo = parts.slice(-2).join('.');
  if (multiPartTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export interface BrandGuardResult {
  inputHostname: string;
  inputRootDomain: string;
  isOfficialVerified: boolean;
  suspectedBrand: string | null;
  officialDomain: string | null;
  category: string | null;
  similarityScore: number;
  status: 'none' | 'suspected' | 'high-similarity';
  differences: string[];
  disclaimer: string;
}

export function analyzeBrandImpersonation(rawUrlOrHost: string): BrandGuardResult {
  let hostname = rawUrlOrHost.trim().toLowerCase();
  if (hostname.includes('://') || hostname.includes('/')) {
    try {
      const candidate = hostname.includes('://') ? hostname : `http://${hostname}`;
      hostname = new URL(candidate).hostname.toLowerCase();
    } catch {
      hostname = hostname.split('/')[0];
    }
  }
  hostname = hostname.replace(/^www\./, '');
  const rootDomain = getRootDomain(hostname);

  // Check exact match against verified official domain registry
  for (const entry of VERIFIED_BRANDS) {
    for (const official of entry.officialDomains) {
      if (rootDomain === official || hostname === official || hostname.endsWith('.' + official)) {
        return {
          inputHostname: hostname,
          inputRootDomain: rootDomain,
          isOfficialVerified: true,
          suspectedBrand: entry.brand,
          officialDomain: official,
          category: entry.category,
          similarityScore: 1,
          status: 'none',
          differences: [`Exact domain ownership match with verified ${entry.brand} domain (${official}).`],
          disclaimer:
            'Official domain match indicates hostname alignment only; always inspect the full URL path and TLS context.',
        };
      }
    }
  }

  const rootLabel = rootDomain.split('.')[0] || '';
  const { normalized: skeletonRoot, substitutions } = normalizeLookalikes(rootLabel);
  const { normalized: skeletonHost } = normalizeLookalikes(hostname);

  let bestBrand: VerifiedBrand | null = null;
  let bestOfficial = '';
  let bestScore = 0;
  let bestDiffs: string[] = [];

  for (const entry of VERIFIED_BRANDS) {
    const primaryOfficial = entry.officialDomains[0];
    const brandLabel = primaryOfficial.split('.')[0];

    // 1. Subdomain spoofing or brand keyword embedded in foreign root domain
    if (hostname.includes(brandLabel) || skeletonHost.includes(brandLabel)) {
      const score = hostname.split('.').slice(0, -2).join('.').includes(brandLabel) ? 0.9 : 0.82;
      if (score > bestScore) {
        bestScore = score;
        bestBrand = entry;
        bestOfficial = primaryOfficial;
        bestDiffs = [
          `Contains brand token "${brandLabel}" inside unverified domain "${rootDomain}".`,
          `Official ${entry.brand} domain is "${primaryOfficial}".`,
        ];
        if (substitutions.length > 0) {
          bestDiffs.push(`Lookalike substitutions observed: ${substitutions.join(', ')}.`);
        }
      }
    }

    // 2. Typographical / lookalike similarity on root label
    const dist = Math.min(
      levenshtein(rootLabel, brandLabel),
      levenshtein(skeletonRoot, brandLabel)
    );
    const maxLen = Math.max(rootLabel.length, brandLabel.length, 1);
    const sim = Number((1 - dist / maxLen).toFixed(2));
    if (sim >= 0.65 && sim > bestScore) {
      bestScore = sim;
      bestBrand = entry;
      bestOfficial = primaryOfficial;
      bestDiffs = [
        `Root label "${rootLabel}" has ${Math.round(sim * 100)}% edit-distance similarity to "${brandLabel}" (${primaryOfficial}).`,
      ];
      if (substitutions.length > 0) {
        bestDiffs.push(`Homoglyph / lookalike replacements: ${substitutions.join(', ')}.`);
      }
      if (rootDomain.split('.').pop() !== primaryOfficial.split('.').pop()) {
        bestDiffs.push(
          `TLD mismatch: uses ".${rootDomain.split('.').pop()}" instead of ".${primaryOfficial.split('.').pop()}".`
        );
      }
    }
  }

  if (hostname.includes('xn--')) {
    bestDiffs.push('Uses Punycode (xn--) internationalized domain encoding, which can mask homograph characters.');
    bestScore = Math.max(bestScore, 0.78);
  }

  const status: BrandGuardResult['status'] =
    bestScore >= 0.8 ? 'high-similarity' : bestScore >= 0.65 ? 'suspected' : 'none';

  return {
    inputHostname: hostname,
    inputRootDomain: rootDomain,
    isOfficialVerified: false,
    suspectedBrand: status !== 'none' && bestBrand ? bestBrand.brand : null,
    officialDomain: status !== 'none' ? bestOfficial : null,
    category: status !== 'none' && bestBrand ? bestBrand.category : null,
    similarityScore: bestScore,
    status,
    differences: bestDiffs,
    disclaimer:
      'High domain similarity flags suspected brand impersonation for analyst review; it is not standalone proof of confirmed malicious activity without threat intelligence or contextual verification.',
  };
}
