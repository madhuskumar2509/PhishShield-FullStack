import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import test from 'node:test';
import { createExpressApp } from '../app.ts';
import { env } from '../config/env.ts';
import {
  extractSuspiciousComponents,
  extractUrlFeatures,
  FEATURE_NAMES,
  mlEngine,
} from '../ml/engine.ts';
import { analyzeUrl } from '../services/urlAnalyzer.ts';

test('20-feature extractor detects URL shorteners, redirect query params, and brand spoofing', () => {
  assert.equal(FEATURE_NAMES.length, 20);

  const shortenerFeats = extractUrlFeatures('https://bit.ly/3xVerifyPayPalAccountNow');
  assert.equal(shortenerFeats.is_url_shortener, 1);

  const redirectFeats = extractUrlFeatures(
    'https://login-check-gateway.xyz/auth?redirect=http://192.0.2.88/steal&next=https://verify-token.top'
  );
  assert.ok(redirectFeats.redirect_param_count >= 2);
  assert.equal(redirectFeats.suspicious_tld, 1);

  const components = extractSuspiciousComponents(
    'https://paypal.com.verify-account.xyz/login?redirect=https://evil.top'
  );
  assert.ok(components.some((c) => c.component === 'tld'));
  assert.ok(components.some((c) => c.component === 'query'));
  assert.ok(components.some((c) => c.component === 'subdomain'));
});

test('3-model comparison includes Gradient Boosting, ROC-AUC, FNR, and SHAP contributions', async () => {
  await mlEngine.initialize();
  const metrics = await mlEngine.getMetrics();

  assert.equal(metrics.dataset.domainOverlapCount, 0);
  assert.equal(metrics.featureCount, 20);
  assert.ok(['randomForest', 'logisticRegression', 'gradientBoosting'].includes(metrics.selectedModel));
  assert.ok(metrics.models.gradientBoosting);

  for (const key of ['randomForest', 'logisticRegression', 'gradientBoosting'] as const) {
    const m = metrics.models[key];
    assert.ok(m.rocAuc >= 0 && m.rocAuc <= 1);
    assert.ok(m.falseNegativeRate >= 0 && m.falseNegativeRate <= 1);
    assert.ok(m.accuracy >= 0.7);
  }

  const pred = await mlEngine.predict(
    'http://amaz0n-security-verify-billing.xyz/account/login?redirect=http://192.0.2.5/auth'
  );
  assert.equal(pred.prediction, 'phishing');
  assert.ok(pred.confidence >= 0.5 && pred.confidence <= 1.0);
  assert.ok(pred.executionTimeMs >= 0);
  assert.ok(pred.shapContributions.length >= 5);
  assert.ok(pred.suspiciousComponents.length >= 2);
});

test('Hybrid Threat Engine exposes separate layer contributions and honest unavailable VT status', async () => {
  const result = await analyzeUrl({
    rawUrl: 'https://bit.ly/3xVerifyPayPalAccountNow',
    includeReputation: false,
    includeAiExplanation: false,
  });

  assert.equal(result.ok, true);
  assert.ok(result.scan);
  const scan = result.scan!;
  assert.ok(scan.explanation.hybridContributions);
  const hc = scan.explanation.hybridContributions!;

  assert.equal(hc.reputation.status, 'unavailable');
  assert.equal(hc.reputation.weight, 0);
  assert.equal(hc.reputation.weightedPoints, 0);
  assert.ok(hc.ml.weight > 0);
  assert.ok(hc.heuristics.weight > 0);
  assert.ok(scan.indicators.some((i) => i.id === 'url_shortener'));
});

test('Remote ML service integration sends x-ml-api-key to /health, /metrics, /model-info, and /predict and handles unavailability honestly', async (t) => {
  await mlEngine.initialize();
  const baseMetrics = await mlEngine.getMetrics();
  const expectedKey = 'test-ml-secret-key-123';
  const seenPaths: Array<{ path: string; keyHeader: string | undefined }> = [];
  let forceUnauthorized = false;

  const remoteMl = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const keyHeader = req.headers['x-ml-api-key'] as string | undefined;
    seenPaths.push({ path: url.pathname, keyHeader });

    if (forceUnauthorized || keyHeader !== expectedKey) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ detail: 'Invalid or missing ML service API key.' }));
      return;
    }

    if (url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          service: 'phishshield-ml-service',
          modelLoaded: true,
          modelVersion: 'phishshield-ml-2.0.0',
          selectedModel: 'logisticRegression',
        })
      );
      return;
    }

    if (url.pathname === '/metrics') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ...baseMetrics, selectedModel: 'logisticRegression' }));
      return;
    }

    if (url.pathname === '/model-info') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          service: 'phishshield-ml-service',
          modelVersion: 'phishshield-ml-2.0.0',
          selectedModel: 'logisticRegression',
          featureCount: 20,
        })
      );
      return;
    }

    if (url.pathname === '/predict' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          modelVersion: 'phishshield-ml-2.0.0',
          selectedModel: 'logisticRegression',
          randomForestProbability: 0.91,
          logisticRegressionProbability: 0.96,
          gradientBoostingProbability: 0.94,
          phishingProbability: 0.96,
          confidence: 0.96,
          prediction: 'phishing',
          executionTimeMs: 12.4,
          features: extractUrlFeatures('https://paypal-verify-login.xyz/account'),
          topFeatureContributions: [
            { feature: 'suspicious_keyword_count', value: 3, importance: 0.25 },
          ],
          shapContributions: [
            {
              feature: 'suspicious_keyword_count',
              value: 3,
              shapValue: 1.82,
              importance: 0.25,
              direction: 'risk',
              description: 'Phishing & credential-harvesting lure keywords',
            },
          ],
          suspiciousComponents: [],
        })
      );
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => remoteMl.listen(0, '127.0.0.1', resolve));
  const remoteAddr = remoteMl.address() as AddressInfo;

  const prevUrl = env.mlServiceUrl;
  const prevKey = env.mlServiceApiKey;
  env.mlServiceUrl = `http://127.0.0.1:${remoteAddr.port}`;
  env.mlServiceApiKey = expectedKey;

  const app = createExpressApp();
  const apiServer = http.createServer(app);
  await new Promise<void>((resolve) => apiServer.listen(0, '127.0.0.1', resolve));
  const apiAddr = apiServer.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${apiAddr.port}`;

  t.after(async () => {
    env.mlServiceUrl = prevUrl;
    env.mlServiceApiKey = prevKey;
    await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    await new Promise<void>((resolve) => remoteMl.close(() => resolve()));
  });

  const healthRes = await fetch(`${baseUrl}/api/ml/health`);
  assert.equal(healthRes.status, 200);
  const healthJson = (await healthRes.json()) as {
    health: { engine: string; serviceStatus: string; selectedModel: string };
  };
  assert.equal(healthJson.health.engine, 'python-fastapi');
  assert.equal(healthJson.health.serviceStatus, 'connected');
  assert.equal(healthJson.health.selectedModel, 'logisticRegression');

  const metricsRes = await fetch(`${baseUrl}/api/ml/metrics`);
  assert.equal(metricsRes.status, 200);
  const metricsJson = (await metricsRes.json()) as {
    metrics: { runtimeEngine: string; mlServiceStatus: string; selectedModel: string };
  };
  assert.equal(metricsJson.metrics.runtimeEngine, 'python-fastapi');
  assert.equal(metricsJson.metrics.mlServiceStatus, 'connected');

  const infoRes = await fetch(`${baseUrl}/api/ml/model-info`);
  assert.equal(infoRes.status, 200);
  const infoJson = (await infoRes.json()) as {
    modelInfo: { runtimeEngine: string; mlServiceStatus: string };
  };
  assert.equal(infoJson.modelInfo.runtimeEngine, 'python-fastapi');
  assert.equal(infoJson.modelInfo.mlServiceStatus, 'connected');

  const predRes = await fetch(`${baseUrl}/api/ml/predict`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'https://paypal-verify-login.xyz/account' }),
  });
  assert.equal(predRes.status, 200);
  const predJson = (await predRes.json()) as {
    prediction: { runtimeEngine: string; serviceStatus: string; phishingProbability: number };
  };
  assert.equal(predJson.prediction.runtimeEngine, 'python-fastapi');
  assert.equal(predJson.prediction.serviceStatus, 'connected');
  assert.equal(predJson.prediction.phishingProbability, 0.96);

  assert.deepEqual(
    seenPaths.map((s) => [s.path, s.keyHeader]),
    [
      ['/health', expectedKey],
      ['/metrics', expectedKey],
      ['/model-info', expectedKey],
      ['/predict', expectedKey],
    ]
  );

  // Verify honest unavailable reporting when remote rejects with 401
  forceUnauthorized = true;
  const fallbackRes = await fetch(`${baseUrl}/api/ml/metrics`);
  assert.equal(fallbackRes.status, 200);
  const fallbackJson = (await fallbackRes.json()) as {
    metrics: { runtimeEngine: string; mlServiceStatus: string; mlServiceNote: string };
  };
  assert.equal(fallbackJson.metrics.runtimeEngine, 'typescript-native-ml');
  assert.equal(fallbackJson.metrics.mlServiceStatus, 'unavailable');
  assert.ok(fallbackJson.metrics.mlServiceNote.includes('HTTP 401'));
});

