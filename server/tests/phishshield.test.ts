import assert from 'node:assert/strict';
import test from 'node:test';
import { mlEngine } from '../ml/engine.ts';
import { analyzeBrandImpersonation } from '../services/brandGuard.ts';
import { runLabSimulation } from '../services/labService.ts';
import { analyzeMessage } from '../services/messageAnalyzer.ts';
import { analyzeUrl } from '../services/urlAnalyzer.ts';
import { isPrivateOrReservedIp, validateExternalUrlSyntax } from '../utils/ssrf.ts';

test('SSRF Protection blocks loopback, private CIDRs, and cloud metadata endpoints', () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('10.0.0.5'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.10'), true);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);

  const localhostRes = validateExternalUrlSyntax('http://localhost:3000/admin');
  assert.equal(localhostRes.valid, false);
  assert.equal(localhostRes.isPrivateTarget, true);

  const metadataRes = validateExternalUrlSyntax('http://169.254.169.254/latest/meta-data/');
  assert.equal(metadataRes.valid, false);

  const jsRes = validateExternalUrlSyntax('javascript:alert(1)');
  assert.equal(jsRes.valid, false);
});

test('ML Engine trains with zero domain overlap and evaluates real metrics', async () => {
  await mlEngine.initialize();
  const metrics = await mlEngine.getMetrics();
  assert.equal(metrics.dataset.domainOverlapCount, 0);
  assert.ok(metrics.models.randomForest.accuracy >= 0.75);
  assert.ok(metrics.models.logisticRegression.accuracy >= 0.7);
  assert.ok(metrics.featureImportance.length >= 10);

  const phishPred = await mlEngine.predict('http://amaz0n-security-verify-billing.xyz/account/login');
  assert.ok(phishPred.randomForestProbability > 0.5);
});

test('BrandGuard detects typosquatting and subdomain spoofing vs verified domains', () => {
  const spoof = analyzeBrandImpersonation('https://paypal.com.verify-account-update-982.top/signin');
  assert.equal(spoof.isOfficialVerified, false);
  assert.equal(spoof.suspectedBrand, 'PayPal');
  assert.equal(spoof.status, 'high-similarity');

  const official = analyzeBrandImpersonation('https://www.stripe.com/docs/payments');
  assert.equal(official.isOfficialVerified, true);
  assert.equal(official.suspectedBrand, 'Stripe');
});

test('URL Analyzer classifies phishing and benign URLs accurately without remote fetch', async () => {
  const phish = await analyzeUrl({
    rawUrl: 'http://amaz0n-security-verify-billing.xyz/account/login',
    includeReputation: false,
    includeAiExplanation: false,
  });
  assert.equal(phish.ok, true);
  assert.ok((phish.scan?.riskScore || 0) >= 65);

  const safe = await analyzeUrl({
    rawUrl: 'https://www.amazon.com/dp/B09G9FPHY6',
    includeReputation: false,
    includeAiExplanation: false,
  });
  assert.equal(safe.ok, true);
  assert.equal(safe.scan?.classification, 'low-risk');
});

test('Message Analyzer highlights suspicious spans and extracts URLs without storing raw body', async () => {
  const res = await analyzeMessage({
    channel: 'email',
    sender: 'security@paypal-desk.top',
    content:
      'Urgent notice: Your account has been suspended. Verify your password immediately at https://paypal.com.verify-account-update-982.top/signin',
    persistMetadata: false,
  });
  assert.ok(res.riskScore >= 60);
  assert.ok(res.highlights.length >= 2);
  assert.equal(res.extractedUrls.length, 1);
});

test('Security Lab simulation demonstrates vulnerable vs secured controls across modules', async () => {
  const xssVuln = await runLabSimulation({
    vulnerabilityId: 'xss',
    mode: 'vulnerable',
    payload: '<img src=x onerror=alert(1)>',
  });
  assert.equal(xssVuln.exploited, true);

  const xssSec = await runLabSimulation({
    vulnerabilityId: 'xss',
    mode: 'secured',
    payload: '<img src=x onerror=alert(1)>',
  });
  assert.equal(xssSec.exploited, false);
  assert.equal(xssSec.verificationPassed, true);

  const nosqlSec = await runLabSimulation({
    vulnerabilityId: 'nosql-injection',
    mode: 'secured',
    payload: '{"email":{"$ne":""}}',
  });
  assert.equal(nosqlSec.verificationPassed, true);
});
