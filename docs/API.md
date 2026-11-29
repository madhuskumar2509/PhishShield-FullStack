# PhishShield REST API Reference

Base URL: `/api`

Protected endpoints require `Authorization: Bearer <supabase_access_token>` obtained from Supabase Auth.

## Health & Diagnostics
- `GET /api/health` — Returns service status, Supabase PostgreSQL connection state (`mode`, `configured`, `connected`), ML engine status, and integration configuration booleans.

## Account & Profile Sync (`/api/auth`)
- `GET /api/auth/me` — Verifies the Bearer token via Supabase Auth and returns the authenticated user's profile & settings.
- `POST /api/auth/logout` — Records logout in `audit_logs` (session invalidation is handled via `supabase.auth.signOut()`).
- `PATCH /api/auth/profile` — Updates full name, organization, avatar URL, theme (`dark` | `light`), and notification preferences (`user_settings`).
- `GET /api/auth/export` — Downloads a JSON bundle containing the authenticated user's profile, scan history, reports, alerts, and lab progress.
- `DELETE /api/auth/account` — Requires `{ "confirmation": "DELETE" }` and permanently deletes the user's Supabase Auth account (cascading user tables & deleting stored avatars).

## Scanning & Intelligence
- `POST /api/scans/quick` — Public quick URL risk evaluation for landing page (saves to personal history only when authenticated).
- `POST /api/scans/url` — Full URL inspection (SSRF check, sensitive URL credential redaction, ML prediction, BrandGuard, Threat Intel, AI explanation).
- `POST /api/scans/ecommerce` — Consumer-focused shopping link verification.
- `POST /api/scans/message` — Email/SMS phishing analysis with highlight spans (no raw message body persisted).
- `POST /api/scans/qr` — Multipart PNG/JPEG upload (`qrImage`, max 2MB) decoded via `jsqr` without redirecting.
- `POST /api/brandguard/analyze` — Domain similarity & homograph lookalike check.
- `POST /api/threat-intel/lookup` — VirusTotal / RDAP / DNS lookup and Cytoscape graph payload.
- `GET /api/ml/metrics` — Live Random Forest vs Logistic Regression evaluation metrics.
- `POST /api/ai/chat` — Explainable AI analyst Q&A grounded in structured scan telemetry.

## Personal History, Dashboard, Reports, Alerts, Lab & Admin
- `GET /api/scans/history` — Supports `search`, `classification`, `range` (`7d|30d|90d|all`), and `sortBy` (`date|score`), strictly scoped to `auth.uid()`.
- `GET /api/scans/:id`, `GET /api/scans/:id/pdf`, `GET /api/scans/export/csv` — Scoped strictly to owning user.
- `DELETE /api/scans/:id` — Delete a single personal scan record.
- `DELETE /api/scans/history?confirm=true` — Clear all personal scan records after explicit confirmation.
- `GET /api/dashboard/stats` — Personal dashboard metrics (`range=7d|30d|all`), including weekly & monthly counts and user lab progress.
- `POST /api/reports`, `GET /api/reports`
- `GET /api/notifications`, `PATCH /api/notifications/:id/read`, `POST /api/notifications/read-all`
- `POST /api/auth/record-signin` — Records authenticated sign-in event in `sign_in_events` and updates `profiles.last_sign_in_at`.
- `GET /api/lab/catalog`, `GET /api/lab/progress`, `GET /api/lab/orders`, `POST /api/lab/simulate`, `POST /api/lab/checkout` (persists customer checkout orders to Supabase `checkout_orders`)
- `GET /api/admin/overview`, `PATCH /api/admin/users/:id/role`, `PATCH /api/admin/reports/:id` (Administrator role enforced server-side & via RLS).
