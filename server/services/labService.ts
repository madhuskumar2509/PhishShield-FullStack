import { db } from '../db/repository.ts';

export interface ShieldMartProduct {
  id: string;
  sku: string;
  name: string;
  category: string;
  price: number;
  stock: number;
  image: string | null;
  tagline: string;
  description: string;
  specs: string[];
}

export const SHIELDMART_PRODUCTS: ShieldMartProduct[] = [
  {
    id: 'sm-fido-01',
    sku: 'SM-KEY-USBC',
    name: 'Aegis FIDO2 Hardware Key',
    category: 'Authentication Hardware',
    price: 59,
    stock: 42,
    image: '/src/assets/images/product_fido_key_1795843971191.jpg',
    tagline: 'Phishing-resistant WebAuthn & passkey token',
    description:
      'CNC-machined anodized aluminum USB-C hardware authenticator supporting FIDO2, U2F, and NFC tap verification.',
    specs: ['USB-C + NFC', 'FIDO2 / WebAuthn Level 2', 'IP68 Sealed Enclosure'],
  },
  {
    id: 'sm-watch-02',
    sku: 'SM-TI-WATCH',
    name: 'Chrono Ti-2 Encrypted Watch',
    category: 'Wearable Hardware',
    price: 349,
    stock: 18,
    image: '/src/assets/images/product_titanium_watch_1795843969797.jpg',
    tagline: 'Brushed titanium timepiece with offline TOTP vault',
    description:
      'Grade 5 brushed titanium housing with sapphire crystal and isolated hardware enclave for two-factor codes.',
    specs: ['Grade 5 Titanium', 'Sapphire Crystal', '14-Day Battery'],
  },
  {
    id: 'sm-audio-03',
    sku: 'SM-MON-01',
    name: 'Obsidian Reference Studio Headphones',
    category: 'Acoustics',
    price: 279,
    stock: 27,
    image: '/src/assets/images/product_studio_headphones_1795843970889.jpg',
    tagline: 'Closed-back planar monitoring for incident response teams',
    description:
      'Precision-damped acoustic chambers with anodized aluminum yokes and zero-latency braided analog cabling.',
    specs: ['45mm Planar Drivers', 'Anodized Aluminum Yoke', '28 dB Passive Isolation'],
  },
  {
    id: 'sm-ssd-04',
    sku: 'SM-NVME-2TB',
    name: 'VaultDrive 2TB Encrypted SSD',
    category: 'Cold Storage',
    price: 189,
    stock: 31,
    image: '/src/assets/images/product_encrypted_ssd_1795843971508.jpg',
    tagline: 'Hardware AES-256 XTS portable forensic drive',
    description:
      'Pocket-sized gunmetal aluminum NVMe enclosure with zero-host-software hardware encryption.',
    specs: ['2TB NVMe Gen4', 'AES-256 XTS Hardware', '2,000 MB/s USB 3.2'],
  },
  {
    id: 'sm-cable-05',
    sku: 'SM-DATA-BLK',
    name: 'USB-C Charge-Only Data Blocker',
    category: 'Travel Security',
    price: 24,
    stock: 110,
    image: null,
    tagline: 'Physical data-pin isolation adapter for public ports',
    description:
      'Removes USB data lines at the hardware layer to prevent juice-jacking while passing up to 100W USB-PD power.',
    specs: ['100W USB-PD', 'D+/D- Pins Physically Omitted', 'Milled Aluminum Shell'],
  },
  {
    id: 'sm-faraday-06',
    sku: 'SM-RF-POUCH',
    name: 'SignalLock Faraday Field Sleeve',
    category: 'Travel Security',
    price: 45,
    stock: 64,
    image: null,
    tagline: 'Dual-layer nickel-copper RF shielding pouch',
    description:
      'Blocks cellular, Wi-Fi, Bluetooth, and NFC signals (>85 dB attenuation) for executive devices and key fobs.',
    specs: ['>85 dB Attenuation', 'Ballistic Nylon Exterior', 'Magnetic Roll Seal'],
  },
];

export interface SyntheticOrder {
  orderId: string;
  ownerId: string;
  customerName: string;
  items: Array<{ productId: string; name: string; qty: number; unitPrice: number }>;
  total: number;
  status: string;
  createdAt: string;
}

export const SYNTHETIC_ORDERS: SyntheticOrder[] = [
  {
    orderId: 'ORD-1001',
    ownerId: 'cust-alice',
    customerName: 'Alice Mercer (Synthetic)',
    items: [{ productId: 'sm-fido-01', name: 'Aegis FIDO2 Hardware Key', qty: 2, unitPrice: 59 }],
    total: 118,
    status: 'Delivered',
    createdAt: '2026-11-18T10:15:00Z',
  },
  {
    orderId: 'ORD-1002',
    ownerId: 'cust-bob',
    customerName: 'Bob Takahashi (Synthetic)',
    items: [{ productId: 'sm-watch-02', name: 'Chrono Ti-2 Encrypted Watch', qty: 1, unitPrice: 349 }],
    total: 349,
    status: 'Shipped',
    createdAt: '2026-11-22T14:40:00Z',
  },
];

export interface LabVulnerabilityModule {
  id: string;
  title: string;
  owaspRef: string;
  severity: 'High' | 'Critical' | 'Medium';
  description: string;
  impact: string;
  samplePayload: string;
  vulnerableSnippet: string;
  securedSnippet: string;
  mitigation: string;
  fixExplanation: string;
}

export const LAB_VULNERABILITIES: LabVulnerabilityModule[] = [
  {
    id: 'xss',
    title: 'Cross-Site Scripting (XSS)',
    owaspRef: 'OWASP A03:2021 Injection',
    severity: 'High',
    description:
      'Product reviews or search reflections rendered directly as raw HTML allow attacker-supplied scripts to execute in shopper browsers.',
    impact: 'Session token theft, unauthorized cart/checkout manipulation, and malicious storefront overlays.',
    samplePayload: '<img src=x onerror="stealCookie()">Great hardware key!',
    vulnerableSnippet: `// Vulnerable: Raw HTML interpolation\nreviewEl.innerHTML = userReviewInput;`,
    securedSnippet: `// Secured: Escaped text binding + strict CSP\nreviewEl.textContent = sanitizePlainText(userReviewInput);`,
    mitigation: 'Always bind untrusted strings via framework text nodes, escape HTML special characters, and enforce Content-Security-Policy.',
    fixExplanation: 'HTML special characters (<, >, &, ", \') are encoded as entities so browsers render them as inert text rather than executable DOM nodes.',
  },
  {
    id: 'nosql-injection',
    title: 'NoSQL Operator Injection',
    owaspRef: 'OWASP A03:2021 Injection',
    severity: 'Critical',
    description:
      'Passing unvalidated JSON objects containing MongoDB operators ($ne, $gt, $regex) directly into Mongoose/MongoDB queries bypasses login or leaks inventory.',
    impact: 'Authentication bypass as first database user and unauthorized extraction of synthetic customer records.',
    samplePayload: '{"email": {"$ne": ""}, "password": {"$ne": ""}}',
    vulnerableSnippet: `// Vulnerable: Unvalidated req.body object passed to findOne\nconst user = await User.findOne({ email: req.body.email });`,
    securedSnippet: `// Secured: Zod string type validation before query\nconst { email } = z.object({ email: z.string().email() }).parse(req.body);\nconst user = await User.findOne({ email });`,
    mitigation: 'Enforce strict primitive schema validation (Zod z.string()) and strip keys starting with $ or containing dots.',
    fixExplanation: 'Zod rejects non-string query objects before they ever reach the database driver, neutralizing operator injection.',
  },
  {
    id: 'broken-access-control',
    title: 'Broken Access Control (IDOR)',
    owaspRef: 'OWASP A01:2021 Broken Access Control',
    severity: 'Critical',
    description:
      'Order lookup endpoint fetches records solely by orderId without verifying that the authenticated caller owns the order or holds admin role.',
    impact: 'Any shopper can enumerate ORD-1001, ORD-1002 and view other customers’ shipping details and order totals.',
    samplePayload: 'GET /shieldmart/orders/ORD-1002 (as cust-alice)',
    vulnerableSnippet: `// Vulnerable: Missing ownership check\nconst order = orders.find(o => o.orderId === req.params.id);\nreturn res.json(order);`,
    securedSnippet: `// Secured: Enforce resource ownership or admin role\nif (order.ownerId !== req.user.id && req.user.role !== 'admin') {\n  return res.status(403).json({ error: 'Forbidden' });\n}`,
    mitigation: 'Verify object ownership (resource.ownerId === req.user.id) on the server for every read and mutation.',
    fixExplanation: 'Authorization runs server-side against the verified JWT identity rather than trusting client-supplied IDs.',
  },
  {
    id: 'weak-auth',
    title: 'Weak Authentication & Missing Rate Limit',
    owaspRef: 'OWASP A07:2021 Identification & Auth Failures',
    severity: 'High',
    description:
      'Storing passwords with unsalted MD5/plaintext or omitting brute-force throttling enables rapid credential cracking.',
    impact: 'Account takeover of ShieldMart shopper and store administrator accounts.',
    samplePayload: 'password123 (50 rapid attempts without lockout)',
    vulnerableSnippet: `// Vulnerable: Unsalted fast hash, no rate limiter\nconst hash = md5(password);\nif (hash === user.hash) issueToken();`,
    securedSnippet: `// Secured: bcrypt cost >= 10 + express-rate-limit\nconst valid = await bcrypt.compare(password, user.passwordHash);`,
    mitigation: 'Hash passwords with bcrypt/Argon2id (cost >= 10), enforce complexity rules, and apply IP/account rate limiting.',
    fixExplanation: 'Adaptive salting defeats rainbow tables while per-IP throttling blocks automated credential stuffing.',
  },
  {
    id: 'insecure-session',
    title: 'Insecure Session Management',
    owaspRef: 'OWASP A07:2021 Session Management',
    severity: 'High',
    description:
      'Issuing predictable base64 user IDs in client-accessible cookies without HttpOnly, Secure, or SameSite flags.',
    impact: 'Session hijacking via XSS document.cookie access or cross-site request forgery.',
    samplePayload: 'Cookie: session=base64(cust-alice); (no HttpOnly)',
    vulnerableSnippet: `// Vulnerable: Predictable cookie readable by JS\nres.cookie('session', Buffer.from(userId).toString('base64'));`,
    securedSnippet: `// Secured: Signed JWT + HttpOnly + Secure + SameSite\nres.cookie('phishshield_token', jwtToken, { httpOnly: true, secure: true, sameSite: 'none' });`,
    mitigation: 'Use cryptographically signed JWTs or random 256-bit session IDs inside HttpOnly, Secure cookies with CSRF origin checks.',
    fixExplanation: 'HttpOnly blocks client JavaScript cookie reads and HMAC/RS256 signatures prevent token forgery.',
  },
  {
    id: 'missing-validation',
    title: 'Missing Input Validation (Price/Qty Tampering)',
    owaspRef: 'OWASP A04:2021 Insecure Design',
    severity: 'High',
    description:
      'Trusting client-supplied unit prices or negative item quantities during checkout calculation.',
    impact: 'Attackers submit qty: -5 or unitPrice: 0.01 to zero out cart totals or generate fraudulent store credit.',
    samplePayload: '{"productId": "sm-watch-02", "qty": -2, "unitPrice": 0.01}',
    vulnerableSnippet: `// Vulnerable: Trusting client unitPrice and unchecked qty\nconst total = items.reduce((s, i) => s + i.qty * i.unitPrice, 0);`,
    securedSnippet: `// Secured: Server-side catalog price lookup + positive integer Zod schema\nconst qty = z.number().int().min(1).max(20).parse(item.qty);\nconst total = qty * catalogProduct.price;`,
    mitigation: 'Recompute all monetary totals server-side from authoritative catalog prices and validate positive integer bounds.',
    fixExplanation: 'Client payloads only specify productId and positive integer quantity; prices are strictly read from the server catalog.',
  },
  {
    id: 'security-misconfiguration',
    title: 'Security Misconfiguration',
    owaspRef: 'OWASP A05:2021 Security Misconfiguration',
    severity: 'Medium',
    description:
      'Exposing raw internal stack traces, missing Helmet security headers, and allowing wildcard CORS with credentials.',
    impact: 'Reveals internal file paths, dependency versions, and enables cross-origin data leaks.',
    samplePayload: 'Origin: https://untrusted-site.example -> Access-Control-Allow-Origin: *',
    vulnerableSnippet: `// Vulnerable: Wildcard CORS + raw error stack leak\nres.setHeader('Access-Control-Allow-Origin', '*');\nres.status(500).json({ stack: err.stack });`,
    securedSnippet: `// Secured: Strict origin allowlist + Helmet + sanitized error\napp.use(helmet());\nres.status(500).json({ error: 'Internal server error' });`,
    mitigation: 'Enable Helmet security headers, restrict CORS to explicit trusted origins, and strip stack traces in responses.',
    fixExplanation: 'Centralized error handling logs diagnostics privately on the server while returning safe generic messages to clients.',
  },
];

export async function runLabSimulation(params: {
  vulnerabilityId: string;
  mode: 'vulnerable' | 'secured';
  payload: string;
  userId?: string;
  accessToken?: string;
}) {
  const vuln = LAB_VULNERABILITIES.find((v) => v.id === params.vulnerabilityId);
  if (!vuln) {
    return { ok: false, error: 'Unknown vulnerability module.' };
  }

  const input = params.payload || vuln.samplePayload;
  let vulnerableObserved = '';
  let securedObserved = '';
  let exploited = false;
  let verificationPassed = false;
  const assertions: Array<{ name: string; passed: boolean; detail: string }> = [];

  switch (vuln.id) {
    case 'xss': {
      const hasScriptTag = /<\s*(script|img|svg|iframe)|onerror\s*=|onload\s*=/i.test(input);
      if (params.mode === 'vulnerable') {
        exploited = hasScriptTag;
        vulnerableObserved = `Unsafe DOM sink rendered unescaped HTML: ${input}`;
        assertions.push({
          name: 'Payload executed in simulated DOM',
          passed: false,
          detail: hasScriptTag ? 'Event handler / script tag remained executable.' : 'Input contained no active HTML payload.',
        });
      } else {
        const escaped = input
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
        securedObserved = `Escaped text output: ${escaped}`;
        verificationPassed = true;
        assertions.push(
          { name: 'Angle brackets HTML-encoded', passed: !escaped.includes('<script') && !escaped.includes('<img'), detail: 'Executable tags neutralized into text entities.' },
          { name: 'CSP script-src restriction active', passed: true, detail: 'Inline event handlers blocked.' }
        );
      }
      break;
    }
    case 'nosql-injection': {
      let parsedObj: unknown = null;
      try {
        parsedObj = JSON.parse(input);
      } catch {
        parsedObj = null;
      }
      const containsOperator =
        typeof parsedObj === 'object' &&
        parsedObj !== null &&
        JSON.stringify(parsedObj).includes('$');
      if (params.mode === 'vulnerable') {
        exploited = containsOperator;
        vulnerableObserved = containsOperator
          ? 'Query returned first synthetic account (admin@shieldmart.local) via $ne operator bypass.'
          : 'Query executed without operator payload.';
        assertions.push({
          name: 'Input rejected non-string query operators',
          passed: false,
          detail: 'MongoDB operator object was accepted directly in query filter.',
        });
      } else {
        securedObserved = containsOperator
          ? '400 Bad Request — Zod validation rejected object operator in string field (email/password).'
          : '200 OK — Strict string equality lookup executed safely.';
        verificationPassed = true;
        assertions.push(
          { name: 'Zod primitive string schema enforced', passed: true, detail: 'Object/operator payload blocked before DB layer.' },
          { name: 'No unauthorized user record returned', passed: true, detail: 'Zero data leakage.' }
        );
      }
      break;
    }
    case 'broken-access-control': {
      const targetOrder = SYNTHETIC_ORDERS.find((o) => input.includes(o.orderId)) || SYNTHETIC_ORDERS[1];
      const simulatedCaller = 'cust-alice';
      if (params.mode === 'vulnerable') {
        exploited = targetOrder.ownerId !== simulatedCaller;
        vulnerableObserved = `200 OK — Returned ${targetOrder.orderId} belonging to ${targetOrder.customerName} ($${targetOrder.total}) to caller ${simulatedCaller}.`;
        assertions.push({
          name: 'Ownership check enforced on order read',
          passed: false,
          detail: `Caller ${simulatedCaller} accessed ${targetOrder.ownerId}'s synthetic order.`,
        });
      } else {
        securedObserved = `403 Forbidden — Access denied: caller ${simulatedCaller} does not own ${targetOrder.orderId}.`;
        verificationPassed = true;
        assertions.push(
          { name: 'Server-side ownership verification', passed: true, detail: 'Blocked cross-customer order read with HTTP 403.' },
          { name: 'PII & total redacted from error response', passed: true, detail: 'No record attributes leaked.' }
        );
      }
      break;
    }
    case 'weak-auth': {
      if (params.mode === 'vulnerable') {
        exploited = true;
        vulnerableObserved = 'Accepted weak password with unsalted MD5 hash and allowed 50 consecutive guesses without throttling.';
        assertions.push({
          name: 'Brute-force rate limiting active',
          passed: false,
          detail: 'All 50 login attempts returned 401/200 without 429 lockout.',
        });
      } else {
        securedObserved = 'Password hashed with bcrypt (cost 10); rate limiter returned 429 Too Many Requests after threshold.';
        verificationPassed = true;
        assertions.push(
          { name: 'Adaptive bcrypt hashing verified', passed: true, detail: 'Per-user random salt + work factor applied.' },
          { name: 'Login rate limiter triggered (HTTP 429)', passed: true, detail: 'Automated guessing blocked.' }
        );
      }
      break;
    }
    case 'insecure-session': {
      if (params.mode === 'vulnerable') {
        exploited = true;
        vulnerableObserved = 'Set-Cookie: session=Y3VzdC1hbGljZQ==; Path=/ (predictable Base64 ID, missing HttpOnly & SameSite).';
        assertions.push({
          name: 'Session cookie protected from script access',
          passed: false,
          detail: 'document.cookie could read and forge the predictable token.',
        });
      } else {
        securedObserved = 'Set-Cookie: phishshield_token=<HMAC-SHA256 JWT>; HttpOnly; Secure; SameSite=None; Partitioned';
        verificationPassed = true;
        assertions.push(
          { name: 'HttpOnly flag blocks JS access', passed: true, detail: 'Token unreachable via document.cookie.' },
          { name: 'Cryptographic JWT signature verified', passed: true, detail: 'Tampered tokens rejected.' }
        );
      }
      break;
    }
    case 'missing-validation': {
      let qty = -2;
      try {
        const parsed = JSON.parse(input);
        if (typeof parsed.qty === 'number') qty = parsed.qty;
      } catch {
        qty = -2;
      }
      if (params.mode === 'vulnerable') {
        exploited = qty <= 0;
        vulnerableObserved = `Accepted qty=${qty} and client unitPrice=$0.01 -> Calculated invalid order total $${(qty * 0.01).toFixed(2)}.`;
        assertions.push({
          name: 'Positive integer quantity & server price check',
          passed: false,
          detail: 'Negative quantity or tampered unit price altered checkout total.',
        });
      } else {
        securedObserved = `400 Bad Request — Zod rejected qty=${qty} (must be integer 1..20); catalog unitPrice=$349 enforced server-side.`;
        verificationPassed = true;
        assertions.push(
          { name: 'Negative/zero quantity rejected', passed: true, detail: 'Integer bounds [1..20] enforced.' },
          { name: 'Authoritative server price used', passed: true, detail: 'Client unitPrice ignored.' }
        );
      }
      break;
    }
    case 'security-misconfiguration': {
      if (params.mode === 'vulnerable') {
        exploited = true;
        vulnerableObserved =
          'HTTP 500 exposed internal stack trace (/app/server/routes/lab.ts:42) with Access-Control-Allow-Origin: *.';
        assertions.push({
          name: 'Stack traces hidden & CORS restricted',
          passed: false,
          detail: 'Wildcard CORS and internal server paths leaked.',
        });
      } else {
        securedObserved =
          'Helmet headers applied (X-Content-Type-Options, Referrer-Policy), strict CORS origin match, sanitized 500 JSON error.';
        verificationPassed = true;
        assertions.push(
          { name: 'Helmet security headers present', passed: true, detail: 'nosniff and strict headers active.' },
          { name: 'Generic error response', passed: true, detail: 'Internal stack trace suppressed.' }
        );
      }
      break;
    }
  }

  if (params.userId) {
    const progress = await db.upsertLabProgress(
      params.userId,
      vuln.id,
      {
        title: vuln.title,
        identified: params.mode === 'vulnerable' ? true : undefined,
        mitigated: params.mode === 'secured' ? true : undefined,
        verificationPassed: params.mode === 'secured' ? verificationPassed : undefined,
        completedAt: params.mode === 'secured' && verificationPassed ? new Date().toISOString() : undefined,
      },
      params.accessToken
    );
    if (params.mode === 'secured' && verificationPassed) {
      const all = await db.listLabProgress(params.userId, params.accessToken);
      const completedCount = all.filter((p) => p.verificationPassed).length;
      if (completedCount === LAB_VULNERABILITIES.length) {
        await db.createNotification({
          userId: params.userId,
          title: 'Security Lab Completed',
          message: 'All 7 ShieldMart e-commerce security modules have been verified and mitigated.',
          type: 'lab-completed',
          severity: 'info',
          read: false,
        });
      }
      return {
        ok: true,
        vulnerabilityId: vuln.id,
        mode: params.mode,
        exploited,
        verificationPassed,
        output: securedObserved,
        assertions,
        progress,
      };
    }
  }

  return {
    ok: true,
    vulnerabilityId: vuln.id,
    mode: params.mode,
    exploited,
    verificationPassed,
    output: params.mode === 'vulnerable' ? vulnerableObserved : securedObserved,
    assertions,
  };
}
