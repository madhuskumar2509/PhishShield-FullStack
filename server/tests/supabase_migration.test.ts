import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import path from 'node:path';
import test from 'node:test';
import { createExpressApp } from '../app.ts';
import { env } from '../config/env.ts';
import { mlEngine } from '../ml/engine.ts';
import { redactSensitiveUrl } from '../utils/redact.ts';

function collectFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectFiles(full));
    else out.push(full);
  }
  return out;
}

test('SQL migrations define all required tables, constraints, triggers, RLS auth.uid() policies, and Storage rules', () => {
  const migrationsDir = path.resolve(process.cwd(), 'supabase/migrations');
  const schemaSql = fs.readFileSync(path.join(migrationsDir, '202611280001_initial_schema.sql'), 'utf-8');
  const rlsSql = fs.readFileSync(path.join(migrationsDir, '202611280002_rls_and_storage.sql'), 'utf-8');
  const extraSql = fs.readFileSync(path.join(migrationsDir, '202611280003_checkout_and_signin_events.sql'), 'utf-8');

  for (const table of [
    'public.profiles',
    'public.user_settings',
    'public.scans',
    'public.threat_reports',
    'public.notifications',
    'public.lab_progress',
    'public.message_scans',
    'public.qr_scans',
    'public.audit_logs',
  ]) {
    assert.ok(schemaSql.includes(`CREATE TABLE IF NOT EXISTS ${table}`), `Missing table ${table}`);
    assert.ok(rlsSql.includes(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`), `Missing RLS on ${table}`);
  }

  assert.ok(extraSql.includes('CREATE TABLE IF NOT EXISTS public.sign_in_events'));
  assert.ok(extraSql.includes('CREATE TABLE IF NOT EXISTS public.checkout_orders'));
  assert.ok(extraSql.includes('ALTER TABLE public.sign_in_events ENABLE ROW LEVEL SECURITY'));
  assert.ok(extraSql.includes('ALTER TABLE public.checkout_orders ENABLE ROW LEVEL SECURITY'));

  assert.ok(schemaSql.includes('REFERENCES auth.users(id) ON DELETE CASCADE'));
  assert.ok(schemaSql.includes('CREATE OR REPLACE FUNCTION public.handle_new_user()'));
  assert.ok(schemaSql.includes('CREATE TRIGGER on_auth_user_created'));
  assert.ok(rlsSql.includes('auth.uid() = user_id'));
  assert.ok(rlsSql.includes('auth.uid() = id'));
  assert.ok(rlsSql.includes('protect_profile_role_escalation'));
  assert.ok(rlsSql.includes('protect_notification_fields'));
  assert.ok(rlsSql.includes("VALUES (\n  'avatars'"));
  assert.ok(rlsSql.includes('(storage.foldername(name))[1] = auth.uid()::text'));

  // Consolidated migration security checks
  const completeSql = fs.readFileSync(
    path.resolve(process.cwd(), 'supabase/COMPLETE_MIGRATION.sql'),
    'utf-8'
  );
  assert.equal(/\bDROP\b|\bTRUNCATE\b/i.test(completeSql), false, 'COMPLETE_MIGRATION.sql must not contain DROP or TRUNCATE');

  // Guard trigger functions must be SECURITY INVOKER (never SECURITY DEFINER)
  const roleFnMatch = completeSql.match(/FUNCTION public\.protect_profile_role_escalation[\s\S]*?\$\$;/);
  assert.ok(roleFnMatch, 'Missing protect_profile_role_escalation function');
  assert.ok(roleFnMatch[0].includes('SECURITY INVOKER'));
  assert.equal(roleFnMatch[0].includes('SECURITY DEFINER'), false);

  const notifFnMatch = completeSql.match(/FUNCTION public\.protect_notification_fields[\s\S]*?\$\$;/);
  assert.ok(notifFnMatch, 'Missing protect_notification_fields function');
  assert.ok(notifFnMatch[0].includes('SECURITY INVOKER'));
  assert.equal(notifFnMatch[0].includes('SECURITY DEFINER'), false);

  // Least-privilege grants & server-only writes for scans/audit/login/reports/orders/lab
  for (const tbl of [
    'public.scans',
    'public.message_scans',
    'public.qr_scans',
    'public.threat_reports',
    'public.notifications',
    'public.lab_progress',
    'public.audit_logs',
    'public.sign_in_events',
    'public.checkout_orders',
  ]) {
    assert.ok(completeSql.includes(`REVOKE ALL ON TABLE ${tbl} FROM PUBLIC, anon, authenticated`), `Missing REVOKE on ${tbl}`);
  }
  assert.ok(completeSql.includes('GRANT UPDATE (full_name, organization, avatar_url) ON TABLE public.profiles TO authenticated'));
  assert.ok(completeSql.includes('GRANT UPDATE (is_read) ON TABLE public.notifications TO authenticated'));
  assert.equal(/CREATE POLICY\s+"avatars_public_read"/i.test(completeSql), false, 'Avatars must not be publicly readable');
  assert.equal(/\bTO\s+public\b/i.test(completeSql), false, 'No policy should grant TO public');
  assert.ok(completeSql.includes('avatars_user_read_own'));
  assert.ok(completeSql.includes('SET public = FALSE'));
});

test('Frontend source never exposes secret/service-role keys or legacy MongoDB/JWT packages', () => {
  const srcFiles = collectFiles(path.resolve(process.cwd(), 'src'));
  for (const file of srcFiles) {
    const content = fs.readFileSync(file, 'utf-8');
    assert.equal(/SUPABASE_SECRET_KEY|SERVICE_ROLE|VITE_SUPABASE_SECRET/i.test(content), false, `Forbidden secret ref in ${file}`);
  }

  const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf-8')) as {
    dependencies: Record<string, string>;
  };
  assert.ok(pkg.dependencies['@supabase/supabase-js']);
  assert.equal(pkg.dependencies.mongoose, undefined);
  assert.equal(pkg.dependencies.bcryptjs, undefined);
  assert.equal(pkg.dependencies.jsonwebtoken, undefined);
});

test('redactSensitiveUrl strips userinfo passwords, tokens, OTPs, API keys, and hash secrets', () => {
  const dirty =
    'https://alice:SuperSecret99@shop-example.com/reset?token=abc123&api_key=sk_live_999&otp=4421&ref=home#access_token=xyz';
  const clean = redactSensitiveUrl(dirty);
  assert.equal(clean.includes('SuperSecret99'), false);
  assert.equal(clean.includes('abc123'), false);
  assert.equal(clean.includes('sk_live_999'), false);
  assert.equal(clean.includes('4421'), false);
  assert.equal(clean.includes('access_token=xyz'), false);
  assert.ok(clean.includes('ref=home'));
});

test('Unconfigured Supabase returns 503 on protected endpoints without faking auth or DB', async (t) => {
  const origUrl = env.supabaseUrl;
  const origPub = env.supabasePublishableKey;
  const origSec = env.supabaseSecretKey;
  env.supabaseUrl = '';
  env.supabasePublishableKey = '';
  env.supabaseSecretKey = '';

  await mlEngine.initialize();
  const app = createExpressApp();
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  t.after(async () => {
    env.supabaseUrl = origUrl;
    env.supabasePublishableKey = origPub;
    env.supabaseSecretKey = origSec;
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  const healthRes = await fetch(`${baseUrl}/api/health`);
  assert.equal(healthRes.status, 200);
  const healthJson = (await healthRes.json()) as {
    database: { mode: string; configured: boolean; connected: boolean };
  };
  assert.equal(healthJson.database.mode, 'unconfigured');
  assert.equal(healthJson.database.configured, false);
  assert.equal(healthJson.database.connected, false);

  const protectedRes = await fetch(`${baseUrl}/api/dashboard/stats`);
  assert.equal(protectedRes.status, 503);

  const quickRes = await fetch(`${baseUrl}/api/scans/quick`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'https://www.shopify.com/pricing' }),
  });
  assert.equal(quickRes.status, 200);
  const quickJson = (await quickRes.json()) as { savedToHistory: boolean };
  assert.equal(quickJson.savedToHistory, false);
});

test('Two-user RLS isolation, server-only scoring/audit/reports, private avatars, and unauthorized admin rejection', async (t) => {
  const userAId = '11111111-1111-4111-8111-111111111111';
  const userBId = '22222222-2222-4222-8222-222222222222';
  const adminId = '33333333-3333-4333-8333-333333333333';
  const tokens: Record<string, { id: string; email: string; name: string }> = {
    'token-user-a': { id: userAId, email: 'alice@phishshield.test', name: 'Alice Analyst' },
    'token-user-b': { id: userBId, email: 'bob@phishshield.test', name: 'Bob Analyst' },
    'token-admin': { id: adminId, email: 'soc-admin@phishshield.test', name: 'SOC Admin' },
  };

  // Ephemeral in-test Supabase Auth + PostgREST protocol server enforcing RLS & service_role-only writes
  const store: Record<string, Array<Record<string, unknown>>> = {
    profiles: [
      {
        id: userAId,
        full_name: 'Alice Analyst',
        email: 'alice@phishshield.test',
        organization: 'Alpha SOC',
        avatar_url: null,
        role: 'user',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
      {
        id: userBId,
        full_name: 'Bob Analyst',
        email: 'bob@phishshield.test',
        organization: 'Beta SOC',
        avatar_url: null,
        role: 'user',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
      {
        id: adminId,
        full_name: 'SOC Admin',
        email: 'soc-admin@phishshield.test',
        organization: 'PhishShield SecOps',
        avatar_url: null,
        role: 'admin',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
    ],
    user_settings: [
      {
        user_id: userAId,
        theme: 'dark',
        notification_preferences: {
          highRiskAlerts: true,
          scanCompletions: true,
          reportUpdates: true,
          labMilestones: true,
        },
        updated_at: new Date().toISOString(),
      },
      {
        user_id: userBId,
        theme: 'light',
        notification_preferences: {
          highRiskAlerts: true,
          scanCompletions: true,
          reportUpdates: true,
          labMilestones: true,
        },
        updated_at: new Date().toISOString(),
      },
      {
        user_id: adminId,
        theme: 'dark',
        notification_preferences: {
          highRiskAlerts: true,
          scanCompletions: true,
          reportUpdates: true,
          labMilestones: true,
        },
        updated_at: new Date().toISOString(),
      },
    ],
    scans: [],
    threat_reports: [],
    notifications: [],
    lab_progress: [],
    message_scans: [],
    qr_scans: [],
    audit_logs: [],
    sign_in_events: [],
    checkout_orders: [],
  };

  const deletedAuthUsers = new Set<string>();
  const serverOnlyInsertTables = new Set([
    'scans',
    'message_scans',
    'qr_scans',
    'threat_reports',
    'notifications',
    'lab_progress',
    'audit_logs',
    'sign_in_events',
    'checkout_orders',
  ]);

  const mockSupabaseServer = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const isServiceRole = bearer === 'test-secret-key';
    const tokenUser = tokens[bearer] || null;

    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const rawBody = Buffer.concat(chunks).toString('utf-8');
    const body = rawBody ? JSON.parse(rawBody) : null;

    const sendJson = (status: number, payload: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    };

    if (url.pathname === '/auth/v1/user') {
      if (!tokenUser || deletedAuthUsers.has(tokenUser.id)) {
        return sendJson(401, { error: 'Invalid token' });
      }
      return sendJson(200, {
        id: tokenUser.id,
        email: tokenUser.email,
        email_confirmed_at: new Date().toISOString(),
        created_at: new Date().toISOString(),
        user_metadata: { full_name: tokenUser.name },
      });
    }

    if (url.pathname.startsWith('/auth/v1/admin/users/') && req.method === 'GET') {
      if (!isServiceRole) return sendJson(403, { error: 'Forbidden' });
      const uid = url.pathname.split('/').pop()!;
      const profile = store.profiles.find((p) => p.id === uid);
      if (!profile || deletedAuthUsers.has(uid)) {
        return sendJson(404, { error: 'User not found' });
      }
      return sendJson(200, {
        user: {
          id: uid,
          email: profile.email,
          created_at: profile.created_at,
          updated_at: profile.updated_at,
        },
      });
    }

    if (url.pathname.startsWith('/auth/v1/admin/users/') && req.method === 'DELETE') {
      if (!isServiceRole) return sendJson(403, { error: 'Forbidden' });
      const uid = url.pathname.split('/').pop()!;
      deletedAuthUsers.add(uid);
      for (const table of Object.keys(store)) {
        store[table] = store[table].filter((r) => r.user_id !== uid && r.id !== uid);
      }
      return sendJson(200, { user: null });
    }

    if (url.pathname.startsWith('/storage/v1/object/sign/avatars/')) {
      const objectPath = url.pathname.replace('/storage/v1/object/sign/avatars/', '');
      if (!isServiceRole && (!tokenUser || !objectPath.startsWith(`${tokenUser.id}/`))) {
        return sendJson(403, { error: 'Forbidden private avatar access' });
      }
      return sendJson(200, {
        signedURL: `/object/sign/avatars/${objectPath}?token=signed-${objectPath}`,
      });
    }

    if (url.pathname.startsWith('/storage/v1/')) {
      return sendJson(200, []);
    }

    if (url.pathname.startsWith('/rest/v1/')) {
      const table = url.pathname.replace('/rest/v1/', '');
      const rows = store[table];
      if (!rows) return sendJson(404, { message: `Unknown table ${table}` });

      const callerProfile = tokenUser
        ? store.profiles.find((p) => p.id === tokenUser.id)
        : undefined;
      const isTokenAdmin = callerProfile?.role === 'admin';

      const canSeeRow = (r: Record<string, unknown>) => {
        if (isServiceRole) return true;
        if (!tokenUser) return false;
        if (table === 'profiles') return r.id === tokenUser.id || isTokenAdmin;
        if (table === 'audit_logs') return isTokenAdmin;
        if (table === 'threat_reports' || table === 'sign_in_events' || table === 'checkout_orders') {
          return r.user_id === tokenUser.id || isTokenAdmin;
        }
        return r.user_id === tokenUser.id;
      };

      const matchesFilters = (r: Record<string, unknown>) => {
        for (const [k, v] of url.searchParams.entries()) {
          if (['select', 'order', 'limit', 'on_conflict'].includes(k)) continue;
          if (v.startsWith('eq.')) {
            const expected = v.slice(3);
            if (String(r[k]) !== expected) return false;
          } else if (v.startsWith('gte.')) {
            if (String(r[k]) < v.slice(4)) return false;
          }
        }
        return true;
      };

      const prefer = String(req.headers.prefer || '');
      const accept = String(req.headers.accept || '');
      const wantSingle = accept.includes('vnd.pgrst.object+json');

      if (req.method === 'GET' || req.method === 'HEAD') {
        const filtered = rows.filter((r) => canSeeRow(r) && matchesFilters(r));
        const orderParam = url.searchParams.get('order');
        if (orderParam) {
          const [col, dir] = orderParam.split('.');
          filtered.sort((a, b) =>
            dir === 'desc'
              ? String(b[col] || '').localeCompare(String(a[col] || ''))
              : String(a[col] || '').localeCompare(String(b[col] || ''))
          );
        }
        if (wantSingle) {
          if (filtered.length === 0) return sendJson(406, { code: 'PGRST116', message: 'Not found' });
          return sendJson(200, filtered[0]);
        }
        return sendJson(200, filtered);
      }

      if (req.method === 'POST') {
        if (!isServiceRole && serverOnlyInsertTables.has(table)) {
          return sendJson(403, { message: `permission denied for table ${table}` });
        }
        const items = Array.isArray(body) ? body : [body];
        const conflictCol = url.searchParams.get('on_conflict');
        const inserted: Array<Record<string, unknown>> = [];
        for (const item of items) {
          if (!isServiceRole && tokenUser && item.user_id && item.user_id !== tokenUser.id) {
            return sendJson(403, { message: 'new row violates row-level security policy' });
          }
          const existing = conflictCol
            ? rows.find((r) => String(r[conflictCol]) === String(item[conflictCol]))
            : undefined;
          if (existing && prefer.includes('resolution=merge-duplicates')) {
            Object.assign(existing, item, { updated_at: new Date().toISOString() });
            inserted.push(existing);
          } else {
            const row = {
              id: item.id || crypto.randomUUID(),
              created_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
              ...item,
            };
            rows.push(row);
            inserted.push(row);
          }
        }
        if (prefer.includes('return=representation')) {
          return sendJson(201, wantSingle ? inserted[0] : inserted);
        }
        return sendJson(201, {});
      }

      if (req.method === 'PATCH') {
        if (!isServiceRole && table === 'profiles' && body && 'role' in body) {
          return sendJson(403, { message: 'Forbidden: role changes require trusted server service_role' });
        }
        const updated: Array<Record<string, unknown>> = [];
        for (const r of rows) {
          if (canSeeRow(r) && matchesFilters(r)) {
            Object.assign(r, body, { updated_at: new Date().toISOString() });
            updated.push(r);
          }
        }
        return sendJson(200, wantSingle ? updated[0] || null : updated);
      }

      if (req.method === 'DELETE') {
        const deleted: Array<Record<string, unknown>> = [];
        store[table] = rows.filter((r) => {
          const del = canSeeRow(r) && matchesFilters(r);
          if (del) deleted.push(r);
          return !del;
        });
        return sendJson(200, deleted);
      }
    }

    sendJson(404, { error: 'Unhandled mock route' });
  });

  await new Promise<void>((resolve) => mockSupabaseServer.listen(0, '127.0.0.1', () => resolve()));
  const { port: supaPort } = mockSupabaseServer.address() as AddressInfo;

  const origUrl = env.supabaseUrl;
  const origPub = env.supabasePublishableKey;
  const origSec = env.supabaseSecretKey;
  env.supabaseUrl = `http://127.0.0.1:${supaPort}`;
  env.supabasePublishableKey = 'test-publishable-key';
  env.supabaseSecretKey = 'test-secret-key';

  await mlEngine.initialize();
  const app = createExpressApp();
  const appServer = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  t.after(async () => {
    env.supabaseUrl = origUrl;
    env.supabasePublishableKey = origPub;
    env.supabaseSecretKey = origSec;
    appServer.closeAllConnections?.();
    mockSupabaseServer.closeAllConnections?.();
    await new Promise<void>((resolve) => appServer.close(() => resolve()));
    await new Promise<void>((resolve) => mockSupabaseServer.close(() => resolve()));
  });

  const { port: appPort } = appServer.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${appPort}`;

  // 1. Unauthorized access rejected with 401
  const noAuthStats = await fetch(`${baseUrl}/api/dashboard/stats`);
  assert.equal(noAuthStats.status, 401);

  const noAuthAdmin = await fetch(`${baseUrl}/api/admin/overview`);
  assert.equal(noAuthAdmin.status, 401);

  const badAuthStats = await fetch(`${baseUrl}/api/dashboard/stats`, {
    headers: { Authorization: 'Bearer forged-token' },
  });
  assert.equal(badAuthStats.status, 401);

  // 1b. Direct user PostgREST writes to server-only tables are blocked
  const directScanSpoof = await fetch(`${env.supabaseUrl}/rest/v1/scans`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({ user_id: userAId, risk_score: 0, classification: 'low-risk' }),
  });
  assert.equal(directScanSpoof.status, 403);

  const directAuditSpoof = await fetch(`${env.supabaseUrl}/rest/v1/audit_logs`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({ action: 'FAKE_ADMIN_ACTION', target_type: 'user' }),
  });
  assert.equal(directAuditSpoof.status, 403);

  const directRoleSpoof = await fetch(`${env.supabaseUrl}/rest/v1/profiles?id=eq.${userAId}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({ role: 'admin' }),
  });
  assert.equal(directRoleSpoof.status, 403);

  // 2. User A scans a URL with spoofed userId & riskScore in payload; backend computes score and saves under User A only
  const scanARes = await fetch(`${baseUrl}/api/scans/url`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({
      url: 'http://userA:SecretPass123@amaz0n-security-verify-billing.xyz/login?token=secret_tok_1',
      userId: userBId, // spoofed userId in request body must be ignored
      riskScore: 0, // spoofed score must be ignored
      classification: 'low-risk',
    }),
  });
  assert.equal(scanARes.status, 200);
  const scanAJson = (await scanARes.json()) as {
    savedToHistory: boolean;
    scan: { _id: string; url: string; riskScore: number; classification: string };
  };
  assert.equal(scanAJson.savedToHistory, true);
  assert.ok(scanAJson.scan.riskScore >= 65);
  assert.equal(scanAJson.scan.classification, 'high-risk');
  assert.equal(scanAJson.scan.url.includes('SecretPass123'), false);
  assert.equal(scanAJson.scan.url.includes('secret_tok_1'), false);
  assert.equal(store.scans.length, 1);
  assert.equal(store.scans[0].user_id, userAId);

  // 3. User A personalized dashboard reflects User A's scan; User B dashboard stays 0
  const statsARes = await fetch(`${baseUrl}/api/dashboard/stats?range=30d`, {
    headers: { Authorization: 'Bearer token-user-a' },
  });
  assert.equal(statsARes.status, 200);
  const statsA = (await statsARes.json()) as {
    userName: string;
    summary: { totalScanned: number; weeklyCount: number; monthlyCount: number };
  };
  assert.equal(statsA.userName, 'Alice Analyst');
  assert.equal(statsA.summary.totalScanned, 1);
  assert.equal(statsA.summary.weeklyCount, 1);
  assert.equal(statsA.summary.monthlyCount, 1);

  const statsBRes = await fetch(`${baseUrl}/api/dashboard/stats?range=30d`, {
    headers: { Authorization: 'Bearer token-user-b' },
  });
  assert.equal(statsBRes.status, 200);
  const statsB = (await statsBRes.json()) as {
    userName: string;
    summary: { totalScanned: number };
  };
  assert.equal(statsB.userName, 'Bob Analyst');
  assert.equal(statsB.summary.totalScanned, 0);

  // 4. Cross-user access rejected: User B cannot read, export PDF, or delete User A's scan
  const crossRead = await fetch(`${baseUrl}/api/scans/${scanAJson.scan._id}`, {
    headers: { Authorization: 'Bearer token-user-b' },
  });
  assert.equal(crossRead.status, 404);

  const crossPdf = await fetch(`${baseUrl}/api/scans/${scanAJson.scan._id}/pdf`, {
    headers: { Authorization: 'Bearer token-user-b' },
  });
  assert.equal(crossPdf.status, 404);

  const crossDelete = await fetch(`${baseUrl}/api/scans/${scanAJson.scan._id}`, {
    method: 'DELETE',
    headers: { Authorization: 'Bearer token-user-b' },
  });
  assert.equal(crossDelete.status, 404);

  // 5. User B creates their own scan -> only User B sees it in history
  const scanBRes = await fetch(`${baseUrl}/api/scans/url`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-b',
    },
    body: JSON.stringify({ url: 'https://www.shopify.com/pricing' }),
  });
  assert.equal(scanBRes.status, 200);

  const histARes = await fetch(`${baseUrl}/api/scans/history`, {
    headers: { Authorization: 'Bearer token-user-a' },
  });
  const histA = (await histARes.json()) as { scans: Array<{ _id: string }> };
  assert.equal(histA.scans.length, 1);
  assert.equal(histA.scans[0]._id, scanAJson.scan._id);

  // 6. Unauthorized administrator access & privilege escalation checks
  const userAReportRes = await fetch(`${baseUrl}/api/reports`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({
      url: 'https://paypal.com.verify-account-update-982.top/signin',
      category: 'brand-impersonation',
      severity: 'high',
      description: 'Reported spoofed login domain impersonating PayPal.',
    }),
  });
  assert.equal(userAReportRes.status, 201);
  const reportAJson = (await userAReportRes.json()) as { report: { _id: string } };

  // User B cannot view User A's threat report
  const reportsBRes = await fetch(`${baseUrl}/api/reports`, {
    headers: { Authorization: 'Bearer token-user-b' },
  });
  const reportsBJson = (await reportsBRes.json()) as { reports: Array<{ _id: string }> };
  assert.equal(reportsBJson.reports.length, 0);

  // Standard users (User A & User B) denied all admin endpoints with 403
  const adminOverviewDenied = await fetch(`${baseUrl}/api/admin/overview`, {
    headers: { Authorization: 'Bearer token-user-a' },
  });
  assert.equal(adminOverviewDenied.status, 403);

  const adminRolePromoteDenied = await fetch(`${baseUrl}/api/admin/users/${userBId}/role`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-b',
    },
    body: JSON.stringify({ role: 'admin' }),
  });
  assert.equal(adminRolePromoteDenied.status, 403);

  const adminReportModerateDenied = await fetch(
    `${baseUrl}/api/admin/reports/${reportAJson.report._id}`,
    {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer token-user-a',
      },
      body: JSON.stringify({ status: 'verified', adminNotes: 'Self-verified spoof' }),
    }
  );
  assert.equal(adminReportModerateDenied.status, 403);

  // Verified Admin can inspect overview & moderate report, but cannot self-demote
  const adminOverviewOk = await fetch(`${baseUrl}/api/admin/overview`, {
    headers: { Authorization: 'Bearer token-admin' },
  });
  assert.equal(adminOverviewOk.status, 200);

  const adminModerateOk = await fetch(
    `${baseUrl}/api/admin/reports/${reportAJson.report._id}`,
    {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer token-admin',
      },
      body: JSON.stringify({ status: 'verified', adminNotes: 'Confirmed phishing campaign' }),
    }
  );
  assert.equal(adminModerateOk.status, 200);

  const adminSelfDemote = await fetch(`${baseUrl}/api/admin/users/${adminId}/role`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-admin',
    },
    body: JSON.stringify({ role: 'user' }),
  });
  assert.equal(adminSelfDemote.status, 400);

  // 7. Clear history requires confirmation and only clears User A's records
  const unconfirmedClear = await fetch(`${baseUrl}/api/scans/history`, {
    method: 'DELETE',
    headers: { Authorization: 'Bearer token-user-a' },
  });
  assert.equal(unconfirmedClear.status, 400);

  const confirmedClear = await fetch(`${baseUrl}/api/scans/history?confirm=true`, {
    method: 'DELETE',
    headers: { Authorization: 'Bearer token-user-a' },
  });
  assert.equal(confirmedClear.status, 200);
  assert.equal(store.scans.length, 1);
  assert.equal(store.scans[0].user_id, userBId);

  // 7b. Sign-in recording and customer checkout persistence + User A vs User B order isolation
  const recordSigninRes = await fetch(`${baseUrl}/api/auth/record-signin`, {
    method: 'POST',
    headers: { Authorization: 'Bearer token-user-a' },
  });
  assert.equal(recordSigninRes.status, 200);
  assert.equal(store.sign_in_events.length, 1);
  assert.equal(store.sign_in_events[0].user_id, userAId);

  const checkoutARes = await fetch(`${baseUrl}/api/lab/checkout`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({
      items: [{ productId: 'sm-fido-01', qty: 2 }],
      customerName: 'Alice Analyst',
      shippingAddress: '100 Security Plaza, Suite 400',
    }),
  });
  assert.equal(checkoutARes.status, 201);
  const checkoutAJson = (await checkoutARes.json()) as {
    savedToDatabase: boolean;
    order: { orderId: string; total: number };
  };
  assert.equal(checkoutAJson.savedToDatabase, true);
  assert.ok(checkoutAJson.order.total > 0);
  assert.equal(store.checkout_orders.length, 1);
  assert.equal(store.checkout_orders[0].user_id, userAId);

  const guestCheckoutRes = await fetch(`${baseUrl}/api/lab/checkout`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      items: [{ productId: 'sm-fido-01', qty: 1 }],
      customerName: 'Guest Shopper',
      shippingAddress: '500 Commerce Ave, Austin TX',
    }),
  });
  assert.equal(guestCheckoutRes.status, 201);
  assert.equal(store.checkout_orders.length, 2);
  assert.equal(store.checkout_orders[1].user_id, null);

  const ordersARes = await fetch(`${baseUrl}/api/lab/orders`, {
    headers: { Authorization: 'Bearer token-user-a' },
  });
  const ordersAJson = (await ordersARes.json()) as { orders: Array<{ orderId: string }> };
  assert.equal(ordersAJson.orders.length, 1);

  const ordersBRes = await fetch(`${baseUrl}/api/lab/orders`, {
    headers: { Authorization: 'Bearer token-user-b' },
  });
  const ordersBJson = (await ordersBRes.json()) as { orders: Array<{ orderId: string }> };
  assert.equal(ordersBJson.orders.length, 0);

  // 8. Profile & private avatar path check (User A cannot link User B's avatar folder; role escalation ignored)
  const crossAvatarPatch = await fetch(`${baseUrl}/api/auth/profile`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({ avatarUrl: `${userBId}/avatar-1700000000000.png` }),
  });
  assert.equal(crossAvatarPatch.status, 403);

  const patchProfile = await fetch(`${baseUrl}/api/auth/profile`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({
      name: 'Alice Updated',
      theme: 'light',
      role: 'admin',
      avatarUrl: `${userAId}/avatar-1700000000000.png`,
    }),
  });
  assert.equal(patchProfile.status, 200);
  const patchJson = (await patchProfile.json()) as {
    user: { name: string; theme: string; role: string; avatarUrl: string | null };
  };
  assert.equal(patchJson.user.name, 'Alice Updated');
  assert.equal(patchJson.user.theme, 'light');
  assert.equal(patchJson.user.role, 'user');
  assert.ok(patchJson.user.avatarUrl?.includes(`/${userAId}/avatar-1700000000000.png`));

  const exportRes = await fetch(`${baseUrl}/api/auth/export`, {
    headers: { Authorization: 'Bearer token-user-a' },
  });
  assert.equal(exportRes.status, 200);
  const exportJson = (await exportRes.json()) as {
    account: { name: string };
    signInEvents: Array<{ email: string }>;
    checkoutOrders: Array<{ orderId: string }>;
  };
  assert.equal(exportJson.account.name, 'Alice Updated');
  assert.equal(exportJson.signInEvents.length, 1);
  assert.equal(exportJson.checkoutOrders.length, 1);

  const badDeleteAcct = await fetch(`${baseUrl}/api/auth/account`, {
    method: 'DELETE',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({ confirmation: 'NO' }),
  });
  assert.equal(badDeleteAcct.status, 400);

  const okDeleteAcct = await fetch(`${baseUrl}/api/auth/account`, {
    method: 'DELETE',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer token-user-a',
    },
    body: JSON.stringify({ confirmation: 'DELETE' }),
  });
  assert.equal(okDeleteAcct.status, 200);

  // Deleted user's token is rejected immediately
  const postDeleteMe = await fetch(`${baseUrl}/api/dashboard/stats`, {
    headers: { Authorization: 'Bearer token-user-a' },
  });
  assert.equal(postDeleteMe.status, 401);
});
