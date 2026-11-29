import fs from 'node:fs';
import path from 'node:path';
import { env } from '../config/env.ts';
import { db } from '../db/repository.ts';

export const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'icu', 'tk', 'ml', 'gq', 'cf', 'ga', 'click', 'buzz',
  'shop', 'work', 'lat', 'sbs', 'cyou', 'vip', 'loan', 'mom', 'fit',
  'monster', 'bid', 'cam', 'support', 'rest', 'cfd', 'zip', 'mov',
]);

export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'bl.ink',
  'clk.sh', 's.id', 'v.gd', 't.ly',
]);

export const REDIRECT_PARAM_KEYS = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'redir', 'url', 'next',
  'dest', 'destination', 'goto', 'continue', 'return', 'returnurl',
  'return_to', 'target', 'out', 'u', 'link',
]);

export const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'verify', 'secure', 'account', 'update', 'confirm',
  'banking', 'password', 'otp', 'pin', 'ssn', 'cvv', 'billing', 'invoice',
  'refund', 'reward', 'winner', 'claim', 'urgent', 'suspended', 'locked',
  'unlock', 'wallet', 'seed', 'phrase', 'kyc', 'redirect', 'oauth', 'webscr',
  'reset', 'alert',
];

export const BRAND_TOKENS = [
  'amazon', 'paypal', 'stripe', 'shopify', 'apple', 'microsoft', 'google',
  'chase', 'bankofamerica', 'wellsfargo', 'citibank', 'ebay', 'walmart',
  'target', 'bestbuy', 'netflix', 'dhl', 'fedex', 'ups', 'coinbase',
  'revolut', 'wise', 'klarna', 'venmo', 'cashapp', 'hsbc', 'barclays',
  'usps', 'royalmail', 'binance', 'metamask', 'shieldmart',
];

export const FEATURE_NAMES = [
  'url_length',
  'host_length',
  'path_length',
  'subdomain_count',
  'dot_count',
  'hyphen_count',
  'digit_ratio',
  'special_char_count',
  'has_ip_host',
  'is_https',
  'has_at_symbol',
  'has_double_slash_redirect',
  'redirect_param_count',
  'pct_encoded_count',
  'is_url_shortener',
  'suspicious_tld',
  'suspicious_keyword_count',
  'brand_token_in_subdomain',
  'punycode_or_non_ascii',
  'shannon_entropy',
] as const;

export type FeatureName = (typeof FEATURE_NAMES)[number];

export const FEATURE_DESCRIPTIONS: Record<FeatureName, string> = {
  url_length: 'Total URL character length',
  host_length: 'Hostname length',
  path_length: 'Path and query string length',
  subdomain_count: 'Number of nested subdomain labels',
  dot_count: 'Dot separator count in hostname',
  hyphen_count: 'Hyphen count in hostname',
  digit_ratio: 'Proportion of numeric characters in URL',
  special_char_count: 'Special delimiter/obfuscation characters',
  has_ip_host: 'Raw IP literal used instead of domain name',
  is_https: 'HTTPS scheme (transport encryption only, not proof of safety)',
  has_at_symbol: 'Embedded @ credential/authority delimiter',
  has_double_slash_redirect: 'Extra // sequence in path or query',
  redirect_param_count: 'Open-redirect query parameter count or embedded target URLs',
  pct_encoded_count: 'URL percent-encoding (%XX) sequences',
  is_url_shortener: 'Known URL shortening service hiding final destination',
  suspicious_tld: 'High-abuse disposable top-level domain',
  suspicious_keyword_count: 'Phishing & credential-harvesting lure keywords',
  brand_token_in_subdomain: 'Known brand token placed inside spoofed subdomain or lookalike host',
  punycode_or_non_ascii: 'Punycode (xn--) or non-ASCII homograph characters',
  shannon_entropy: 'Character randomness (Shannon entropy) of hostname',
};

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const MULTI_TLDS = new Set(['co.uk', 'com.au', 'com.ar', 'co.jp', 'org.uk', 'ac.uk', 'gov.uk']);

function extractRootDomainLocal(host: string): string {
  const clean = (host || '').toLowerCase().replace(/\.+$/, '');
  if (!clean) return '';
  if (IPV4_RE.test(clean)) return clean;
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const tail2 = parts.slice(-2).join('.');
  if (MULTI_TLDS.has(tail2) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export function shannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / text.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function extractUrlFeatures(rawUrl: string): Record<FeatureName, number> {
  let url = (rawUrl || '').trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url)) {
    url = 'http://' + url;
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    parsed = new URL('http://invalid.local/');
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const pathAndQuery = (parsed.pathname || '') + (parsed.search || '');
  const labels = host.split('.').filter(Boolean);
  const tld = labels.length ? labels[labels.length - 1] : '';
  const rootDomain = extractRootDomainLocal(host);
  const isIp = IPV4_RE.test(host) || host.includes(':') ? 1 : 0;
  const subdomainCount = isIp ? 0 : Math.max(0, labels.length - 2);
  const subdomainPart = labels.length > 2 ? labels.slice(0, -2).join('.') : '';

  let digits = 0;
  let specialChars = 0;
  for (const ch of url) {
    if (ch >= '0' && ch <= '9') digits++;
    if ('@!$*+,;~?&=%'.includes(ch)) specialChars++;
  }
  const digitRatio = digits / Math.max(1, url.length);
  const pctEncodedCount = (url.match(/%[0-9a-fA-F]{2}/g) || []).length;
  const lowerUrl = url.toLowerCase();
  const kwCount = SUSPICIOUS_KEYWORDS.filter((kw) => lowerUrl.includes(kw)).length;

  let brandInSub = BRAND_TOKENS.some((b) => subdomainPart.includes(b)) ? 1 : 0;
  if (!brandInSub) {
    for (const b of BRAND_TOKENS) {
      if (host.includes(b) && !rootDomain.startsWith(`${b}.`)) {
        brandInSub = 1;
        break;
      }
    }
  }

  const hasPunycode =
    host.includes('xn--') || [...host].some((c) => c.charCodeAt(0) > 127) ? 1 : 0;
  const afterProto = url.includes('://') ? url.split('://', 2)[1] : url;
  const hasDoubleSlash = afterProto.includes('//') ? 1 : 0;

  // Redirect parameters and chained URLs inside query string
  let redirectHits = 0;
  for (const [key, value] of parsed.searchParams.entries()) {
    const lk = key.toLowerCase();
    const lv = value.toLowerCase();
    if (REDIRECT_PARAM_KEYS.has(lk) || lv.includes('http://') || lv.includes('https://')) {
      redirectHits++;
    }
  }
  const embeddedHttpCount = ((parsed.search || '').match(/https?:\/\//gi) || []).length;
  const redirectParamCount = Math.max(redirectHits, embeddedHttpCount);

  const isShortener = URL_SHORTENERS.has(host) || URL_SHORTENERS.has(rootDomain) ? 1 : 0;

  return {
    url_length: url.length,
    host_length: host.length,
    path_length: pathAndQuery.length,
    subdomain_count: subdomainCount,
    dot_count: (host.match(/\./g) || []).length,
    hyphen_count: (host.match(/-/g) || []).length,
    digit_ratio: Number(digitRatio.toFixed(4)),
    special_char_count: specialChars,
    has_ip_host: isIp,
    is_https: parsed.protocol === 'https:' ? 1 : 0,
    has_at_symbol: url.includes('@') ? 1 : 0,
    has_double_slash_redirect: hasDoubleSlash,
    redirect_param_count: redirectParamCount,
    pct_encoded_count: pctEncodedCount,
    is_url_shortener: isShortener,
    suspicious_tld: SUSPICIOUS_TLDS.has(tld) ? 1 : 0,
    suspicious_keyword_count: kwCount,
    brand_token_in_subdomain: brandInSub,
    punycode_or_non_ascii: hasPunycode,
    shannon_entropy: Number(shannonEntropy(host || url).toFixed(4)),
  };
}

export function extractSuspiciousComponents(
  rawUrl: string
): Array<{ component: string; value: string; reason: string }> {
  let url = (rawUrl || '').trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url)) {
    url = 'http://' + url;
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return [];
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const labels = host.split('.').filter(Boolean);
  const tld = labels.length ? labels[labels.length - 1] : '';
  const subdomain = labels.length > 2 ? labels.slice(0, -2).join('.') : '';
  const feats = extractUrlFeatures(url);
  const components: Array<{ component: string; value: string; reason: string }> = [];

  if (feats.has_ip_host === 1) {
    components.push({ component: 'host', value: host, reason: 'Raw IP address host' });
  }
  if (feats.punycode_or_non_ascii === 1) {
    components.push({ component: 'host', value: host, reason: 'Punycode / homograph characters' });
  }
  if (feats.is_url_shortener === 1) {
    components.push({
      component: 'shortener',
      value: host,
      reason: 'URL shortening service obscures final destination',
    });
  }
  if (feats.brand_token_in_subdomain === 1 && subdomain) {
    components.push({
      component: 'subdomain',
      value: subdomain,
      reason: 'Known brand token placed inside subdomain',
    });
  }
  if (feats.suspicious_tld === 1) {
    components.push({
      component: 'tld',
      value: `.${tld}`,
      reason: 'High-abuse disposable top-level domain',
    });
  }
  if (feats.redirect_param_count >= 1 && parsed.search) {
    components.push({
      component: 'query',
      value: parsed.search.slice(0, 120),
      reason: 'Open-redirect / chained URL query parameters',
    });
  }
  if (feats.has_at_symbol === 1) {
    components.push({
      component: 'authority',
      value: '@',
      reason: 'Authority obfuscation via @ symbol',
    });
  }
  if (feats.has_double_slash_redirect === 1) {
    components.push({
      component: 'path',
      value: '//',
      reason: 'Extra double-slash path redirect',
    });
  }
  if (feats.is_https === 0) {
    components.push({
      component: 'scheme',
      value: parsed.protocol.replace(':', '') || 'http',
      reason: 'Unencrypted HTTP transport',
    });
  }
  const matchedKws = SUSPICIOUS_KEYWORDS.filter((kw) => url.toLowerCase().includes(kw));
  if (matchedKws.length > 0) {
    components.push({
      component: 'keywords',
      value: matchedKws.slice(0, 6).join(', '),
      reason: `${matchedKws.length} credential/urgency keyword(s) detected`,
    });
  }
  return components;
}

// Deterministic PRNG for reproducible tree ensembles & domain-grouped splits
function mulberry32(seed: number) {
  let a = seed;
  return function () {
    let t = (a += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface TreeNode {
  leaf: boolean;
  value: number;
  featureIndex?: number;
  threshold?: number;
  left?: TreeNode;
  right?: TreeNode;
}

function giniImpurity(labels: number[]): number {
  if (labels.length === 0) return 0;
  let pos = 0;
  for (const l of labels) if (l === 1) pos++;
  const p = pos / labels.length;
  return 1 - (p * p + (1 - p) * (1 - p));
}

function buildClassificationTree(
  X: number[][],
  y: number[],
  depth: number,
  maxDepth: number,
  minSamplesLeaf: number,
  rng: () => number,
  featureGainAccumulator: number[]
): TreeNode {
  const n = y.length;
  const pos = y.reduce((s, v) => s + v, 0);
  const prob = n > 0 ? pos / n : 0.5;

  if (depth >= maxDepth || n < minSamplesLeaf * 2 || pos === 0 || pos === n) {
    return { leaf: true, value: prob };
  }

  const numFeatures = X[0].length;
  const mtry = Math.max(1, Math.floor(Math.sqrt(numFeatures)));
  const indices = Array.from({ length: numFeatures }, (_, i) => i);
  for (let i = indices.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [indices[i], indices[j]] = [indices[j], indices[i]];
  }
  const candidateFeatures = indices.slice(0, mtry);

  const parentGini = giniImpurity(y);
  let bestGain = 0;
  let bestFeature = -1;
  let bestThreshold = 0;

  for (const fIdx of candidateFeatures) {
    const vals = Array.from(new Set(X.map((row) => row[fIdx]))).sort((a, b) => a - b);
    if (vals.length <= 1) continue;
    const step = vals.length > 20 ? Math.ceil(vals.length / 20) : 1;
    for (let k = 0; k < vals.length - 1; k += step) {
      const threshold = (vals[k] + vals[k + 1]) / 2;
      const leftY: number[] = [];
      const rightY: number[] = [];
      for (let i = 0; i < n; i++) {
        if (X[i][fIdx] <= threshold) leftY.push(y[i]);
        else rightY.push(y[i]);
      }
      if (leftY.length < minSamplesLeaf || rightY.length < minSamplesLeaf) continue;
      const weightedGini =
        (leftY.length / n) * giniImpurity(leftY) + (rightY.length / n) * giniImpurity(rightY);
      const gain = parentGini - weightedGini;
      if (gain > bestGain) {
        bestGain = gain;
        bestFeature = fIdx;
        bestThreshold = threshold;
      }
    }
  }

  if (bestFeature === -1 || bestGain <= 1e-6) {
    return { leaf: true, value: prob };
  }

  featureGainAccumulator[bestFeature] += bestGain * n;

  const leftX: number[][] = [];
  const leftY: number[] = [];
  const rightX: number[][] = [];
  const rightY: number[] = [];
  for (let i = 0; i < n; i++) {
    if (X[i][bestFeature] <= bestThreshold) {
      leftX.push(X[i]);
      leftY.push(y[i]);
    } else {
      rightX.push(X[i]);
      rightY.push(y[i]);
    }
  }

  return {
    leaf: false,
    value: prob,
    featureIndex: bestFeature,
    threshold: bestThreshold,
    left: buildClassificationTree(
      leftX,
      leftY,
      depth + 1,
      maxDepth,
      minSamplesLeaf,
      rng,
      featureGainAccumulator
    ),
    right: buildClassificationTree(
      rightX,
      rightY,
      depth + 1,
      maxDepth,
      minSamplesLeaf,
      rng,
      featureGainAccumulator
    ),
  };
}

function buildRegressionTree(
  X: number[][],
  residuals: number[],
  depth: number,
  maxDepth: number,
  minSamplesLeaf: number,
  gainAccumulator: number[]
): TreeNode {
  const n = residuals.length;
  const meanVal = n > 0 ? residuals.reduce((s, v) => s + v, 0) / n : 0;

  if (depth >= maxDepth || n < minSamplesLeaf * 2) {
    return { leaf: true, value: meanVal };
  }

  const totalSqErr = residuals.reduce((s, v) => s + (v - meanVal) ** 2, 0);
  if (totalSqErr <= 1e-7) {
    return { leaf: true, value: meanVal };
  }

  let bestGain = 0;
  let bestFeature = -1;
  let bestThreshold = 0;

  const numFeatures = X[0].length;
  for (let fIdx = 0; fIdx < numFeatures; fIdx++) {
    const vals = Array.from(new Set(X.map((row) => row[fIdx]))).sort((a, b) => a - b);
    if (vals.length <= 1) continue;
    const step = vals.length > 18 ? Math.ceil(vals.length / 18) : 1;
    for (let k = 0; k < vals.length - 1; k += step) {
      const threshold = (vals[k] + vals[k + 1]) / 2;
      const leftR: number[] = [];
      const rightR: number[] = [];
      for (let i = 0; i < n; i++) {
        if (X[i][fIdx] <= threshold) leftR.push(residuals[i]);
        else rightR.push(residuals[i]);
      }
      if (leftR.length < minSamplesLeaf || rightR.length < minSamplesLeaf) continue;
      const leftMean = leftR.reduce((s, v) => s + v, 0) / leftR.length;
      const rightMean = rightR.reduce((s, v) => s + v, 0) / rightR.length;
      const sse =
        leftR.reduce((s, v) => s + (v - leftMean) ** 2, 0) +
        rightR.reduce((s, v) => s + (v - rightMean) ** 2, 0);
      const gain = totalSqErr - sse;
      if (gain > bestGain) {
        bestGain = gain;
        bestFeature = fIdx;
        bestThreshold = threshold;
      }
    }
  }

  if (bestFeature === -1 || bestGain <= 1e-6) {
    return { leaf: true, value: meanVal };
  }

  gainAccumulator[bestFeature] += bestGain;

  const leftX: number[][] = [];
  const leftR: number[] = [];
  const rightX: number[][] = [];
  const rightR: number[] = [];
  for (let i = 0; i < n; i++) {
    if (X[i][bestFeature] <= bestThreshold) {
      leftX.push(X[i]);
      leftR.push(residuals[i]);
    } else {
      rightX.push(X[i]);
      rightR.push(residuals[i]);
    }
  }

  return {
    leaf: false,
    value: meanVal,
    featureIndex: bestFeature,
    threshold: bestThreshold,
    left: buildRegressionTree(leftX, leftR, depth + 1, maxDepth, minSamplesLeaf, gainAccumulator),
    right: buildRegressionTree(rightX, rightR, depth + 1, maxDepth, minSamplesLeaf, gainAccumulator),
  };
}

function predictTree(node: TreeNode, x: number[]): number {
  let curr = node;
  while (!curr.leaf && curr.featureIndex !== undefined && curr.threshold !== undefined) {
    curr = x[curr.featureIndex] <= curr.threshold ? curr.left! : curr.right!;
  }
  return curr.value;
}

interface LogisticModel {
  means: number[];
  stds: number[];
  weights: number[];
  bias: number;
}

interface GradientBoostingModel {
  baseLogOdds: number;
  learningRate: number;
  trees: TreeNode[];
  featureGains: number[];
}

function sigmoid(z: number): number {
  const clamped = Math.max(-30, Math.min(30, z));
  return 1 / (1 + Math.exp(-clamped));
}

function trainLogisticRegression(X: number[][], y: number[]): LogisticModel {
  const n = X.length;
  const d = X[0].length;
  const means = new Array(d).fill(0);
  const stds = new Array(d).fill(1);

  for (let j = 0; j < d; j++) {
    let sum = 0;
    for (let i = 0; i < n; i++) sum += X[i][j];
    means[j] = sum / n;
    let sq = 0;
    for (let i = 0; i < n; i++) sq += (X[i][j] - means[j]) ** 2;
    stds[j] = Math.sqrt(sq / n) || 1;
  }

  const Xnorm = X.map((row) => row.map((v, j) => (v - means[j]) / stds[j]));
  const weights = new Array(d).fill(0);
  let bias = 0;
  const lr = 0.15;
  const reg = 0.01;

  for (let epoch = 0; epoch < 450; epoch++) {
    const gradW = new Array(d).fill(0);
    let gradB = 0;
    for (let i = 0; i < n; i++) {
      let z = bias;
      for (let j = 0; j < d; j++) z += weights[j] * Xnorm[i][j];
      const err = sigmoid(z) - y[i];
      gradB += err;
      for (let j = 0; j < d; j++) gradW[j] += err * Xnorm[i][j];
    }
    bias -= (lr * gradB) / n;
    for (let j = 0; j < d; j++) {
      weights[j] -= lr * (gradW[j] / n + reg * weights[j]);
    }
  }

  return { means, stds, weights, bias };
}

function predictLogistic(model: LogisticModel, x: number[]): number {
  let z = model.bias;
  for (let j = 0; j < x.length; j++) {
    z += model.weights[j] * ((x[j] - model.means[j]) / model.stds[j]);
  }
  return sigmoid(z);
}

function trainGradientBoosting(X: number[][], y: number[]): GradientBoostingModel {
  const n = X.length;
  const pos = y.reduce((s, v) => s + v, 0);
  const p0 = Math.max(0.01, Math.min(0.99, pos / Math.max(1, n)));
  const baseLogOdds = Math.log(p0 / (1 - p0));
  const learningRate = 0.1;
  const nEstimators = 55;
  const rawPreds = new Array(n).fill(baseLogOdds);
  const trees: TreeNode[] = [];
  const featureGains = new Array(X[0].length).fill(0);

  for (let m = 0; m < nEstimators; m++) {
    const residuals = y.map((yi, i) => yi - sigmoid(rawPreds[i]));
    const tree = buildRegressionTree(X, residuals, 0, 3, 3, featureGains);
    trees.push(tree);
    for (let i = 0; i < n; i++) {
      rawPreds[i] += learningRate * predictTree(tree, X[i]);
    }
  }

  return { baseLogOdds, learningRate, trees, featureGains };
}

function predictGradientBoosting(model: GradientBoostingModel, x: number[]): number {
  let raw = model.baseLogOdds;
  for (const t of model.trees) {
    raw += model.learningRate * predictTree(t, x);
  }
  return sigmoid(raw);
}

export interface EvaluationMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  rocAuc: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
  confusionMatrix: { tn: number; fp: number; fn: number; tp: number };
}

function computeRocAuc(yTrue: number[], yProbs: number[]): number {
  const pairs = yTrue.map((y, idx) => ({ y, p: yProbs[idx] }));
  const totalPos = pairs.filter((pt) => pt.y === 1).length;
  const totalNeg = pairs.length - totalPos;
  if (totalPos === 0 || totalNeg === 0) return 0.5;

  pairs.sort((a, b) => b.p - a.p);
  let tp = 0;
  let fp = 0;
  let prevTpr = 0;
  let prevFpr = 0;
  let auc = 0;
  let idx = 0;

  while (idx < pairs.length) {
    const threshold = pairs[idx].p;
    while (idx < pairs.length && pairs[idx].p === threshold) {
      if (pairs[idx].y === 1) tp++;
      else fp++;
      idx++;
    }
    const tpr = tp / totalPos;
    const fpr = fp / totalNeg;
    auc += ((fpr - prevFpr) * (tpr + prevTpr)) / 2;
    prevTpr = tpr;
    prevFpr = fpr;
  }
  return auc;
}

function computeMetrics(yTrue: number[], yProbs: number[]): EvaluationMetrics {
  const yPred = yProbs.map((p) => (p >= 0.5 ? 1 : 0));
  let tn = 0,
    fp = 0,
    fn = 0,
    tp = 0;
  for (let i = 0; i < yTrue.length; i++) {
    if (yTrue[i] === 1 && yPred[i] === 1) tp++;
    else if (yTrue[i] === 0 && yPred[i] === 1) fp++;
    else if (yTrue[i] === 0 && yPred[i] === 0) tn++;
    else fn++;
  }
  const accuracy = (tp + tn) / Math.max(1, yTrue.length);
  const precision = tp / Math.max(1, tp + fp);
  const recall = tp / Math.max(1, tp + fn);
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const falsePositiveRate = fp / Math.max(1, fp + tn);
  const falseNegativeRate = fn / Math.max(1, fn + tp);
  const rocAuc = computeRocAuc(yTrue, yProbs);

  return {
    accuracy: Number(accuracy.toFixed(4)),
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1Score: Number(f1Score.toFixed(4)),
    rocAuc: Number(rocAuc.toFixed(4)),
    falsePositiveRate: Number(falsePositiveRate.toFixed(4)),
    falseNegativeRate: Number(falseNegativeRate.toFixed(4)),
    confusionMatrix: { tn, fp, fn, tp },
  };
}

export type ModelKey = 'randomForest' | 'logisticRegression' | 'gradientBoosting';
export type MlServiceStatus = 'connected' | 'unavailable' | 'unconfigured';

export interface ShapContribution {
  feature: string;
  value: number;
  shapValue: number;
  importance: number;
  direction: 'risk' | 'safe';
  description: string;
}

export interface ModelEvaluationReport {
  modelVersion: string;
  trainedAt: string;
  runtimeEngine: 'python-fastapi' | 'typescript-native-ml';
  mlServiceStatus: MlServiceStatus;
  mlServiceNote: string;
  selectedModel: ModelKey;
  featureCount: number;
  dataset: {
    name: string;
    totalSamples: number;
    duplicatesRemoved?: number;
    trainSamples: number;
    testSamples: number;
    uniqueDomains: number;
    domainOverlapCount: number;
    splitMethod: string;
  };
  models: {
    randomForest: EvaluationMetrics;
    logisticRegression: EvaluationMetrics;
    gradientBoosting: EvaluationMetrics;
  };
  featureImportance: Array<{ feature: string; importance: number; description?: string }>;
  limitations: string[];
}

export interface MlPredictionResult {
  modelVersion: string;
  runtimeEngine: 'python-fastapi' | 'typescript-native-ml';
  serviceStatus: MlServiceStatus;
  serviceNote: string;
  selectedModel: ModelKey;
  randomForestProbability: number;
  logisticRegressionProbability: number;
  gradientBoostingProbability: number;
  phishingProbability: number;
  confidence: number;
  prediction: 'phishing' | 'legitimate';
  executionTimeMs: number;
  features: Record<FeatureName, number>;
  topFeatures: Array<{ feature: string; value: number; importance: number }>;
  shapContributions: ShapContribution[];
  suspiciousComponents: Array<{ component: string; value: string; reason: string }>;
}

function selectBestModelKey(models: ModelEvaluationReport['models']): ModelKey {
  const entries = Object.entries(models) as Array<[ModelKey, EvaluationMetrics]>;
  entries.sort((a, b) => {
    if (b[1].f1Score !== a[1].f1Score) return b[1].f1Score - a[1].f1Score;
    if (b[1].rocAuc !== a[1].rocAuc) return b[1].rocAuc - a[1].rocAuc;
    return a[1].falseNegativeRate - b[1].falseNegativeRate;
  });
  return entries[0][0];
}

function getRemoteMlConfig(): { url: string; apiKey: string } {
  const rawUrl = (env.mlServiceUrl || process.env.ML_SERVICE_URL || '')
    .trim()
    .replace(/^['"]+|['"]+$/g, '')
    .trim()
    .replace(/\/+$/, '');
  const rawKey = (env.mlServiceApiKey || process.env.ML_SERVICE_API_KEY || '')
    .trim()
    .replace(/^['"]+|['"]+$/g, '')
    .trim();
  return { url: rawUrl, apiKey: rawKey };
}

function buildRemoteHeaders(includeJsonContentType = true): Record<string, string> {
  const headers: Record<string, string> = {};
  if (includeJsonContentType) {
    headers['Content-Type'] = 'application/json';
  }
  const { apiKey } = getRemoteMlConfig();
  if (apiKey) {
    headers['x-ml-api-key'] = apiKey;
  }
  return headers;
}

class PhishShieldMLEngine {
  private trees: TreeNode[] = [];
  private lrModel: LogisticModel | null = null;
  private gbModel: GradientBoostingModel | null = null;
  private featureBaselines: number[] = [];
  private featureImportance: Array<{ feature: string; importance: number; description?: string }> = [];
  private metricsReport: ModelEvaluationReport | null = null;

  public async initialize(): Promise<void> {
    const csvPath = path.join(env.datasetsDir, 'phishing_urls.csv');
    if (!fs.existsSync(csvPath)) {
      throw new Error(`Dataset not found at ${csvPath}`);
    }

    const lines = fs
      .readFileSync(csvPath, 'utf-8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);

    const seenUrls = new Set<string>();
    const rawRowsCount = Math.max(0, lines.length - 1);
    const rows: Array<{ url: string; label: number; rootDomain: string }> = [];

    for (let i = 1; i < lines.length; i++) {
      const parts = lines[i].split(',');
      if (parts.length < 3) continue;
      const url = parts[0].trim();
      const label = Number(parts[1].trim());
      const rootDomain = parts[2].trim().toLowerCase();
      if (!url || !rootDomain || (label !== 0 && label !== 1)) continue;
      if (seenUrls.has(url)) continue;
      seenUrls.add(url);
      rows.push({ url, label, rootDomain });
    }

    const duplicatesRemoved = rawRowsCount - rows.length;

    // Domain-grouped deterministic split (zero domain leakage)
    const uniqueDomains = Array.from(new Set(rows.map((r) => r.rootDomain)));
    const rng = mulberry32(42);
    const shuffledDomains = [...uniqueDomains];
    for (let i = shuffledDomains.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [shuffledDomains[i], shuffledDomains[j]] = [shuffledDomains[j], shuffledDomains[i]];
    }
    const testDomainCount = Math.max(1, Math.round(shuffledDomains.length * 0.25));
    const testDomainSet = new Set(shuffledDomains.slice(0, testDomainCount));

    const trainRows = rows.filter((r) => !testDomainSet.has(r.rootDomain));
    const testRows = rows.filter((r) => testDomainSet.has(r.rootDomain));

    // Verify zero domain overlap
    const trainDomains = new Set(trainRows.map((r) => r.rootDomain));
    let overlapCount = 0;
    for (const d of testDomainSet) {
      if (trainDomains.has(d)) overlapCount++;
    }

    const toVec = (u: string) => {
      const f = extractUrlFeatures(u);
      return FEATURE_NAMES.map((name) => f[name]);
    };

    const XTrain = trainRows.map((r) => toVec(r.url));
    const yTrain = trainRows.map((r) => r.label);
    const XTest = testRows.map((r) => toVec(r.url));
    const yTest = testRows.map((r) => r.label);

    // Store median baseline vector for Shapley-style local feature contributions
    this.featureBaselines = FEATURE_NAMES.map((_, colIdx) => {
      const col = XTrain.map((r) => r[colIdx]).sort((a, b) => a - b);
      return col.length ? col[Math.floor(col.length / 2)] : 0;
    });

    // 1. Train Random Forest (80 bagged trees)
    const nTrees = 80;
    const gainAccumulator = new Array(FEATURE_NAMES.length).fill(0);
    this.trees = [];
    for (let t = 0; t < nTrees; t++) {
      const bootX: number[][] = [];
      const bootY: number[] = [];
      for (let i = 0; i < XTrain.length; i++) {
        const idx = Math.floor(rng() * XTrain.length);
        bootX.push(XTrain[idx]);
        bootY.push(yTrain[idx]);
      }
      this.trees.push(buildClassificationTree(bootX, bootY, 0, 8, 2, rng, gainAccumulator));
    }

    const totalGain = gainAccumulator.reduce((a, b) => a + b, 0) || 1;
    this.featureImportance = FEATURE_NAMES.map((name, idx) => ({
      feature: name,
      importance: Number((gainAccumulator[idx] / totalGain).toFixed(4)),
      description: FEATURE_DESCRIPTIONS[name],
    })).sort((a, b) => b.importance - a.importance);

    // 2. Train Logistic Regression
    this.lrModel = trainLogisticRegression(XTrain, yTrain);

    // 3. Train Gradient Boosting
    this.gbModel = trainGradientBoosting(XTrain, yTrain);

    // Evaluate all three models on held-out zero-overlap test set
    const rfProbs = XTest.map(
      (x) => this.trees.reduce((s, tr) => s + predictTree(tr, x), 0) / this.trees.length
    );
    const lrProbs = XTest.map((x) => predictLogistic(this.lrModel!, x));
    const gbProbs = XTest.map((x) => predictGradientBoosting(this.gbModel!, x));

    const models = {
      randomForest: computeMetrics(yTest, rfProbs),
      logisticRegression: computeMetrics(yTest, lrProbs),
      gradientBoosting: computeMetrics(yTest, gbProbs),
    };
    const selectedModel = selectBestModelKey(models);

    const { url: remoteUrl } = getRemoteMlConfig();
    this.metricsReport = {
      modelVersion: 'phishshield-ml-2.0.0',
      trainedAt: new Date().toISOString(),
      runtimeEngine: 'typescript-native-ml',
      mlServiceStatus: remoteUrl ? 'unavailable' : 'unconfigured',
      mlServiceNote: remoteUrl
        ? 'Configured Python FastAPI ML microservice was unreachable; reporting local TypeScript ensemble metrics.'
        : 'ML_SERVICE_URL is not configured; running verified local TypeScript ML ensemble trained on datasets/phishing_urls.csv.',
      selectedModel,
      featureCount: FEATURE_NAMES.length,
      dataset: {
        name: 'datasets/phishing_urls.csv',
        totalSamples: rows.length,
        duplicatesRemoved,
        trainSamples: trainRows.length,
        testSamples: testRows.length,
        uniqueDomains: uniqueDomains.length,
        domainOverlapCount: overlapCount,
        splitMethod: 'Domain-Grouped Shuffle Split (75% Train / 25% Test, seed=42)',
      },
      models,
      featureImportance: this.featureImportance,
      limitations: [
        'Evaluates 20 lexical and structural URL signals without fetching or executing target webpage DOM.',
        'HTTPS presence is treated as transport encryption only and never as evidence that a site is safe.',
        'Compromised legitimate domains and URL shorteners require external reputation context (e.g. VirusTotal).',
        'Trained and evaluated with strict zero-domain-overlap splits; deploy Python FastAPI microservice (ML_SERVICE_URL) for full Scikit-learn + SHAP execution.',
      ],
    };

    await db.saveModelMetrics(this.metricsReport as unknown as Record<string, unknown>);
  }

  public async getHealthStatus(): Promise<{
    engine: 'python-fastapi' | 'typescript-native-ml';
    serviceStatus: MlServiceStatus;
    modelVersion: string;
    selectedModel: ModelKey;
    pythonServiceConfigured: boolean;
    note: string;
  }> {
    const { url: remoteUrl } = getRemoteMlConfig();
    if (remoteUrl) {
      let failureDetail = 'unreachable or timed out';
      try {
        const res = await fetch(`${remoteUrl}/health`, {
          headers: buildRemoteHeaders(false),
          signal: AbortSignal.timeout(15000),
        });
        if (res.ok) {
          const data = (await res.json()) as {
            status?: string;
            modelLoaded?: boolean;
            modelVersion?: string;
            selectedModel?: ModelKey;
          };
          if (data && data.status === 'ok') {
            return {
              engine: 'python-fastapi',
              serviceStatus: 'connected',
              modelVersion: data.modelVersion || 'phishshield-ml-2.0.0',
              selectedModel: data.selectedModel || 'gradientBoosting',
              pythonServiceConfigured: true,
              note: 'Connected to external Python FastAPI ML microservice (Scikit-learn + SHAP).',
            };
          }
          failureDetail = 'returned unexpected health payload';
        } else {
          failureDetail = `returned HTTP ${res.status}`;
        }
      } catch {
        // Fall through honestly as unavailable
      }
      if (!this.metricsReport) await this.initialize();
      return {
        engine: 'typescript-native-ml',
        serviceStatus: 'unavailable',
        modelVersion: this.metricsReport!.modelVersion,
        selectedModel: this.metricsReport!.selectedModel,
        pythonServiceConfigured: true,
        note: `ML_SERVICE_URL is configured but ${failureDetail}; local TypeScript ML ensemble is serving requests.`,
      };
    }

    if (!this.metricsReport) await this.initialize();
    return {
      engine: 'typescript-native-ml',
      serviceStatus: 'unconfigured',
      modelVersion: this.metricsReport!.modelVersion,
      selectedModel: this.metricsReport!.selectedModel,
      pythonServiceConfigured: false,
      note: 'ML_SERVICE_URL is unset; running verified local TypeScript ML ensemble.',
    };
  }

  public async getMetrics(): Promise<ModelEvaluationReport> {
    const { url: remoteUrl } = getRemoteMlConfig();
    let failureDetail = 'unreachable or timed out';
    if (remoteUrl) {
      try {
        const res = await fetch(`${remoteUrl}/metrics`, {
          headers: buildRemoteHeaders(false),
          signal: AbortSignal.timeout(15000),
        });
        if (res.ok) {
          const data = (await res.json()) as Partial<ModelEvaluationReport>;
          if (
            data &&
            data.models?.randomForest &&
            data.models?.logisticRegression &&
            data.dataset &&
            Array.isArray(data.featureImportance)
          ) {
            return {
              ...(data as ModelEvaluationReport),
              runtimeEngine: 'python-fastapi',
              mlServiceStatus: 'connected',
              mlServiceNote: 'Live measured metrics retrieved from Python FastAPI Scikit-learn service.',
            };
          }
          failureDetail = 'returned incomplete metrics payload';
        } else {
          failureDetail = `returned HTTP ${res.status}`;
        }
      } catch {
        // Fall through honestly with unavailable status
      }
    }

    if (!this.metricsReport) {
      await this.initialize();
    }
    return {
      ...this.metricsReport!,
      mlServiceStatus: remoteUrl ? 'unavailable' : 'unconfigured',
      mlServiceNote: remoteUrl
        ? `Configured Python FastAPI ML service (ML_SERVICE_URL) ${failureDetail}; showing measured local TypeScript ML metrics.`
        : 'ML_SERVICE_URL is not configured; showing measured local TypeScript ML metrics trained on datasets/phishing_urls.csv.',
    };
  }

  public async getModelInfo(): Promise<Record<string, unknown>> {
    const { url: remoteUrl } = getRemoteMlConfig();
    let failureDetail = 'unreachable or timed out';
    if (remoteUrl) {
      try {
        const res = await fetch(`${remoteUrl}/model-info`, {
          headers: buildRemoteHeaders(false),
          signal: AbortSignal.timeout(15000),
        });
        if (res.ok) {
          const data = (await res.json()) as Record<string, unknown>;
          if (data && typeof data === 'object') {
            return {
              ...data,
              runtimeEngine: 'python-fastapi',
              mlServiceStatus: 'connected',
            };
          }
          failureDetail = 'returned unexpected model-info payload';
        } else {
          failureDetail = `returned HTTP ${res.status}`;
        }
      } catch {
        // Fall through honestly
      }
    }
    const metrics = await this.getMetrics();
    return {
      service: 'phishshield-local-ml',
      runtimeEngine: 'typescript-native-ml',
      mlServiceStatus: metrics.mlServiceStatus,
      mlServiceNote: remoteUrl
        ? `Configured Python FastAPI ML service (ML_SERVICE_URL) ${failureDetail}; reporting local TypeScript ML ensemble info.`
        : metrics.mlServiceNote,
      modelVersion: metrics.modelVersion,
      selectedModel: metrics.selectedModel,
      trainedAt: metrics.trainedAt,
      algorithmsCompared: ['RandomForest (80 trees)', 'LogisticRegression', 'GradientBoosting (55 trees)'],
      featureCount: FEATURE_NAMES.length,
      features: FEATURE_NAMES.map((name) => ({
        name,
        description: FEATURE_DESCRIPTIONS[name],
      })),
      dataset: metrics.dataset,
      limitations: metrics.limitations,
    };
  }

  public async predict(url: string): Promise<MlPredictionResult> {
    const started = performance.now();
    const { url: remoteUrl } = getRemoteMlConfig();
    let serviceStatus: MlServiceStatus = remoteUrl ? 'unavailable' : 'unconfigured';
    let serviceNote = remoteUrl
      ? 'Configured Python FastAPI ML service (ML_SERVICE_URL) was unreachable; evaluated using local TypeScript ML ensemble.'
      : 'ML_SERVICE_URL not configured; evaluated using local TypeScript ML ensemble.';

    if (remoteUrl) {
      try {
        const res = await fetch(`${remoteUrl}/predict`, {
          method: 'POST',
          headers: buildRemoteHeaders(true),
          body: JSON.stringify({ url }),
          signal: AbortSignal.timeout(20000),
        });
        if (res.ok) {
          const data = await res.json();
          const selectedModel: ModelKey = data.selectedModel || 'gradientBoosting';
          const primaryProb =
            typeof data.phishingProbability === 'number'
              ? data.phishingProbability
              : data.randomForestProbability;
          const confidence =
            typeof data.confidence === 'number'
              ? data.confidence
              : Number(Math.max(primaryProb, 1 - primaryProb).toFixed(4));
          const shapList: ShapContribution[] = Array.isArray(data.shapContributions)
            ? data.shapContributions
            : (data.topFeatureContributions || []).map(
                (item: { feature: string; value: number; importance: number }) => ({
                  feature: item.feature,
                  value: item.value,
                  shapValue: item.importance,
                  importance: item.importance,
                  direction: 'risk' as const,
                  description:
                    FEATURE_DESCRIPTIONS[item.feature as FeatureName] || item.feature,
                })
              );

          return {
            modelVersion: data.modelVersion || 'phishshield-ml-2.0.0',
            runtimeEngine: 'python-fastapi',
            serviceStatus: 'connected',
            serviceNote: 'Evaluated live by Python FastAPI Scikit-learn + SHAP microservice.',
            selectedModel,
            randomForestProbability: data.randomForestProbability,
            logisticRegressionProbability: data.logisticRegressionProbability,
            gradientBoostingProbability:
              typeof data.gradientBoostingProbability === 'number'
                ? data.gradientBoostingProbability
                : data.randomForestProbability,
            phishingProbability: Number(primaryProb.toFixed(4)),
            confidence,
            prediction: data.prediction,
            executionTimeMs:
              typeof data.executionTimeMs === 'number'
                ? data.executionTimeMs
                : Number((performance.now() - started).toFixed(2)),
            features: data.features,
            topFeatures: (data.topFeatureContributions || []).slice(0, 6),
            shapContributions: shapList.slice(0, 10),
            suspiciousComponents:
              Array.isArray(data.suspiciousComponents)
                ? data.suspiciousComponents
                : extractSuspiciousComponents(url),
          };
        }
        serviceNote = `Python FastAPI ML service returned HTTP ${res.status}; evaluated using local TypeScript ML ensemble.`;
      } catch {
        // Record honest unavailable status and evaluate with local trained TypeScript models
      }
    }

    if (!this.lrModel || !this.gbModel || this.trees.length === 0) {
      await this.initialize();
    }

    const features = extractUrlFeatures(url);
    const vec = FEATURE_NAMES.map((name) => features[name]);
    const rfProb = this.trees.reduce((s, tr) => s + predictTree(tr, vec), 0) / this.trees.length;
    const lrProb = predictLogistic(this.lrModel!, vec);
    const gbProb = predictGradientBoosting(this.gbModel!, vec);

    const selectedModel = this.metricsReport?.selectedModel || 'gradientBoosting';
    const probByModel: Record<ModelKey, number> = {
      randomForest: rfProb,
      logisticRegression: lrProb,
      gradientBoosting: gbProb,
    };
    const primaryProb = probByModel[selectedModel];
    const confidence = Number(Math.max(primaryProb, 1 - primaryProb).toFixed(4));

    const predictSelected = (x: number[]): number => {
      if (selectedModel === 'randomForest') {
        return this.trees.reduce((s, tr) => s + predictTree(tr, x), 0) / this.trees.length;
      }
      if (selectedModel === 'logisticRegression') {
        return predictLogistic(this.lrModel!, x);
      }
      return predictGradientBoosting(this.gbModel!, x);
    };

    // Local baseline-perturbation Shapley-style contributions
    const impMap = new Map(this.featureImportance.map((fi) => [fi.feature, fi.importance]));
    const shapContributions: ShapContribution[] = FEATURE_NAMES.map((name, idx) => {
      const masked = [...vec];
      masked[idx] = this.featureBaselines[idx] ?? 0;
      const shapValue = Number((primaryProb - predictSelected(masked)).toFixed(4));
      return {
        feature: name,
        value: features[name],
        shapValue,
        importance: impMap.get(name) || 0,
        direction: shapValue >= 0 ? ('risk' as const) : ('safe' as const),
        description: FEATURE_DESCRIPTIONS[name],
      };
    }).sort((a, b) => Math.abs(b.shapValue) + b.importance * 0.1 - (Math.abs(a.shapValue) + a.importance * 0.1));

    const topFeatures = this.featureImportance.slice(0, 6).map((fi) => ({
      feature: fi.feature,
      value: features[fi.feature as FeatureName],
      importance: fi.importance,
    }));

    return {
      modelVersion: this.metricsReport?.modelVersion || 'phishshield-ml-2.0.0',
      runtimeEngine: 'typescript-native-ml',
      serviceStatus,
      serviceNote,
      selectedModel,
      randomForestProbability: Number(rfProb.toFixed(4)),
      logisticRegressionProbability: Number(lrProb.toFixed(4)),
      gradientBoostingProbability: Number(gbProb.toFixed(4)),
      phishingProbability: Number(primaryProb.toFixed(4)),
      confidence,
      prediction: primaryProb >= 0.5 ? 'phishing' : 'legitimate',
      executionTimeMs: Number((performance.now() - started).toFixed(2)),
      features,
      topFeatures,
      shapContributions: shapContributions.slice(0, 10),
      suspiciousComponents: extractSuspiciousComponents(url),
    };
  }
}

export const mlEngine = new PhishShieldMLEngine();
