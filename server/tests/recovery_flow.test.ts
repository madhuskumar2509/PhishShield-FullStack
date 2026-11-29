import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildEmailConfirmRedirectUrl,
  buildPasswordResetRedirectUrl,
  formatRecoveryErrorMessage,
  isProtectedDevPreviewOrigin,
  parseRecoveryUrlSnapshot,
  resolvePublicAuthOrigin,
} from '../../src/lib/recovery.ts';

test('parseRecoveryUrlSnapshot detects implicit hash recovery URLs before GoTrue clears hash', () => {
  const snap = parseRecoveryUrlSnapshot(
    'https://ais-dev-example.run.app/#access_token=jwt123&expires_in=3600&refresh_token=ref123&token_type=bearer&type=recovery'
  );
  assert.equal(snap.isRecoveryIntent, true);
  assert.equal(snap.type, 'recovery');
  assert.equal(snap.hasAccessToken, true);
  assert.equal(snap.error, null);
});

test('parseRecoveryUrlSnapshot detects /reset-password path and PKCE or token_hash recovery URLs', () => {
  const resetCode = parseRecoveryUrlSnapshot(
    'https://ais-dev-example.run.app/reset-password?code=pkce-code-123'
  );
  assert.equal(resetCode.isResetRoute, true);
  assert.equal(resetCode.isRecoveryIntent, true);
  assert.equal(resetCode.code, 'pkce-code-123');

  const tokenHash = parseRecoveryUrlSnapshot(
    'https://ais-dev-example.run.app/reset-password?token_hash=th_abc&type=recovery'
  );
  assert.equal(tokenHash.isRecoveryIntent, true);
  assert.equal(tokenHash.tokenHash, 'th_abc');
  assert.equal(tokenHash.type, 'recovery');
});

test('parseRecoveryUrlSnapshot detects expired or invalid recovery links and formats clear errors', () => {
  const expired = parseRecoveryUrlSnapshot(
    'https://ais-dev-example.run.app/reset-password#error=access_denied&error_code=otp_expired&error_description=Email+link+is+invalid+or+has+expired'
  );
  assert.equal(expired.isRecoveryIntent, true);
  assert.equal(expired.errorCode, 'otp_expired');
  const msg = formatRecoveryErrorMessage(expired);
  assert.ok(msg.toLowerCase().includes('expired'));

  const expiredRoot = parseRecoveryUrlSnapshot(
    'https://ais-dev-example.run.app/#error=access_denied&error_code=otp_expired&error_description=Email+link+is+invalid+or+has+expired'
  );
  assert.equal(expiredRoot.isRecoveryIntent, true);
});

test('parseRecoveryUrlSnapshot does not hijack normal homepage or signup confirmation visits', () => {
  const home = parseRecoveryUrlSnapshot('https://ais-dev-example.run.app/');
  assert.equal(home.isRecoveryIntent, false);

  const signup = parseRecoveryUrlSnapshot(
    'https://ais-dev-example.run.app/#access_token=jwt123&type=signup'
  );
  assert.equal(signup.isRecoveryIntent, false);
});

test('buildPasswordResetRedirectUrl maps protected ais-dev preview URLs to public ais-pre deployed URLs', () => {
  const devOrigin = 'https://ais-dev-fmknsqcrwkepjfssmjh7ov-55217551402.asia-northeast1.run.app';
  const preOrigin = 'https://ais-pre-fmknsqcrwkepjfssmjh7ov-55217551402.asia-northeast1.run.app';

  assert.equal(isProtectedDevPreviewOrigin(devOrigin), true);
  assert.equal(isProtectedDevPreviewOrigin(preOrigin), false);

  assert.equal(
    buildPasswordResetRedirectUrl({ currentOrigin: devOrigin }),
    `${preOrigin}/reset-password`
  );
  assert.equal(
    buildEmailConfirmRedirectUrl({ currentOrigin: devOrigin }),
    `${preOrigin}/`
  );

  // Explicit custom public deployment URL takes precedence over ais-dev preview origin
  assert.equal(
    buildPasswordResetRedirectUrl({
      currentOrigin: devOrigin,
      explicitPublicUrl: 'https://phishshield.example.com/custom-path',
    }),
    'https://phishshield.example.com/reset-password'
  );

  // Already public ais-pre origin and localhost work directly
  assert.equal(
    buildPasswordResetRedirectUrl({ currentOrigin: preOrigin }),
    `${preOrigin}/reset-password`
  );
  assert.equal(
    buildPasswordResetRedirectUrl({ currentOrigin: 'http://localhost:3000' }),
    'http://localhost:3000/reset-password'
  );

  // Unsafe URLs or embedded credentials are rejected
  assert.equal(
    resolvePublicAuthOrigin({
      explicitPublicUrl: 'javascript:alert(1)',
      currentOrigin: 'https://user:pass@evil.example',
    }),
    undefined
  );
});

test('configured https://phishshield-1.ai.studio public URL drives password recovery and signup redirects', () => {
  const devOrigin = 'https://ais-dev-fmknsqcrwkepjfssmjh7ov-55217551402.asia-northeast1.run.app';
  const publishedUrl = 'https://phishshield-1.ai.studio';

  assert.equal(
    buildPasswordResetRedirectUrl({
      currentOrigin: devOrigin,
      explicitPublicUrl: publishedUrl,
      fallbackAppUrl: publishedUrl,
    }),
    'https://phishshield-1.ai.studio/reset-password'
  );

  assert.equal(
    buildEmailConfirmRedirectUrl({
      currentOrigin: devOrigin,
      explicitPublicUrl: publishedUrl,
      fallbackAppUrl: publishedUrl,
    }),
    'https://phishshield-1.ai.studio/'
  );
});

