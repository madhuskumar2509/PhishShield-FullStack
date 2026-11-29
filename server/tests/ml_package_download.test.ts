import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createExpressApp } from '../app.ts';
import { env } from '../config/env.ts';
import { ALLOWED_ML_PACKAGE_FILES, buildMlTrainingPackageZip } from '../utils/mlPackageZip.ts';

test('buildMlTrainingPackageZip packages allowlisted ML & dataset files without any secrets or env files', () => {
  const { buffer, fileList } = buildMlTrainingPackageZip();
  assert.equal(fileList.length, ALLOWED_ML_PACKAGE_FILES.length);
  assert.ok(buffer.length > 5000);

  for (const name of fileList) {
    assert.ok(name.startsWith('ml-service/') || name.startsWith('datasets/'));
    assert.equal(path.basename(name).startsWith('.env'), false);
    assert.equal(name.includes('artifacts'), false);
  }

  // Verify ZIP integrity and extractability with standard Python zipfile
  const tmpZip = path.join(os.tmpdir(), `phishshield-ml-test-${Date.now()}.zip`);
  fs.writeFileSync(tmpZip, buffer);
  try {
    const out = execFileSync(
      'python3',
      [
        '-c',
        `import zipfile, sys; zf = zipfile.ZipFile(sys.argv[1]); assert zf.testzip() is None; print("\\n".join(zf.namelist()))`,
        tmpZip,
      ],
      { encoding: 'utf8' }
    );
    const archivedNames = out.trim().split(/\r?\n/);
    assert.equal(archivedNames.length, ALLOWED_ML_PACKAGE_FILES.length);
    assert.ok(archivedNames.includes('datasets/phishing_urls.csv'));
    assert.ok(archivedNames.includes('ml-service/train_model.py'));
    assert.ok(archivedNames.includes('ml-service/Dockerfile'));
    assert.ok(archivedNames.includes('ml-service/requirements.txt'));
    assert.ok(archivedNames.includes('ml-service/tests/test_ml_service.py'));
  } finally {
    fs.unlinkSync(tmpZip);
  }
});

test('GET /api/ml/download-package requires authentication and streams valid PhishShield_ML.zip when authenticated', async (t) => {
  const userId = '11111111-1111-4111-8111-111111111111';
  const auditInserts: Array<Record<string, unknown>> = [];

  const mockSupabase = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const rawBody = Buffer.concat(chunks).toString('utf-8');
    const body = rawBody ? JSON.parse(rawBody) : null;

    const sendJson = (status: number, payload: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    };

    if (url.pathname === '/auth/v1/user') {
      if (bearer !== 'valid-user-token') {
        return sendJson(401, { error: 'Invalid token' });
      }
      return sendJson(200, {
        id: userId,
        email: 'analyst@example.com',
        email_confirmed_at: new Date().toISOString(),
        created_at: new Date().toISOString(),
        user_metadata: { full_name: 'ML Analyst' },
      });
    }

    if (url.pathname === '/rest/v1/profiles') {
      return sendJson(200, {
        id: userId,
        full_name: 'ML Analyst',
        email: 'analyst@example.com',
        organization: 'PhishShield Lab',
        role: 'user',
        avatar_url: null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
    }

    if (url.pathname === '/rest/v1/user_settings') {
      return sendJson(200, {
        user_id: userId,
        theme: 'dark',
        notification_preferences: {
          highRiskAlerts: true,
          scanCompletions: true,
          reportUpdates: true,
          labMilestones: true,
        },
        updated_at: new Date().toISOString(),
      });
    }

    if (url.pathname === '/rest/v1/audit_logs' && req.method === 'POST') {
      auditInserts.push(body as Record<string, unknown>);
      return sendJson(201, []);
    }

    return sendJson(200, []);
  });

  await new Promise<void>((resolve) => mockSupabase.listen(0, '127.0.0.1', resolve));
  const mockAddr = mockSupabase.address() as AddressInfo;

  const prevEnv = {
    supabaseUrl: env.supabaseUrl,
    supabasePublishableKey: env.supabasePublishableKey,
    supabaseSecretKey: env.supabaseSecretKey,
  };
  env.supabaseUrl = `http://127.0.0.1:${mockAddr.port}`;
  env.supabasePublishableKey = 'test-pub-key';
  env.supabaseSecretKey = 'test-secret-key';

  const app = createExpressApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  t.after(async () => {
    env.supabaseUrl = prevEnv.supabaseUrl;
    env.supabasePublishableKey = prevEnv.supabasePublishableKey;
    env.supabaseSecretKey = prevEnv.supabaseSecretKey;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await new Promise<void>((resolve) => mockSupabase.close(() => resolve()));
  });

  // Unauthenticated request rejected with 401
  const unauthRes = await fetch(`${baseUrl}/api/ml/download-package`);
  assert.equal(unauthRes.status, 401);

  // Invalid bearer token rejected with 401
  const badTokenRes = await fetch(`${baseUrl}/api/ml/download-package`, {
    headers: { Authorization: 'Bearer tampered-token' },
  });
  assert.equal(badTokenRes.status, 401);

  // Valid authenticated download returns valid PhishShield_ML.zip
  const okRes = await fetch(`${baseUrl}/api/ml/download-package`, {
    headers: { Authorization: 'Bearer valid-user-token' },
  });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get('content-type'), 'application/zip');
  assert.equal(
    okRes.headers.get('content-disposition'),
    'attachment; filename="PhishShield_ML.zip"'
  );
  assert.equal(okRes.headers.get('cache-control'), 'no-store');

  const zipBuf = Buffer.from(await okRes.arrayBuffer());
  assert.equal(zipBuf.subarray(0, 4).readUInt32LE(0), 0x04034b50);

  const tmpZip = path.join(os.tmpdir(), `phishshield-http-ml-${Date.now()}.zip`);
  fs.writeFileSync(tmpZip, zipBuf);
  try {
    const out = execFileSync(
      'python3',
      [
        '-c',
        `import zipfile, sys; zf = zipfile.ZipFile(sys.argv[1]); assert zf.testzip() is None; print("\\n".join(zf.namelist()))`,
        tmpZip,
      ],
      { encoding: 'utf8' }
    );
    const archivedNames = out.trim().split(/\r?\n/);
    assert.equal(archivedNames.length, ALLOWED_ML_PACKAGE_FILES.length);
    assert.equal(
      archivedNames.some((n) => n.includes('.env') || n.includes('artifacts')),
      false
    );
  } finally {
    fs.unlinkSync(tmpZip);
  }

  assert.equal(auditInserts.length, 1);
  assert.equal(auditInserts[0].action, 'ML_TRAINING_PACKAGE_DOWNLOADED');
});

