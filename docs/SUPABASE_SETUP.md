# Connecting Supabase (PostgreSQL, Auth & Storage) to PhishShield

Follow these exact steps to connect PhishShield to your Supabase project:

## 1. Create a Supabase Project
1. Sign in to [Supabase](https://supabase.com/dashboard) and click **New project**.
2. Choose your organization, enter a project name (for example, `phishshield`), generate a strong PostgreSQL database password, and select a region close to your users.
3. Wait ~1–2 minutes for the PostgreSQL database, Auth, and Storage services to finish provisioning.

## 2. Obtain Your Project URL and API Keys
1. In your Supabase project dashboard, go to **Project Settings -> API** (or click **Connect -> API Keys**).
2. Copy the following values:
   - **Project URL** (`https://<project-ref>.supabase.co`)
   - **Publishable key** (or legacy `anon` public key) — safe for frontend and backend
   - **Secret key** (or legacy `service_role` key) — **strictly server-side only** (never prefix with `VITE_` or expose in browser code)

## 3. Configure Frontend & Backend Environment Variables
Copy `.env.example` to `.env` (or add these values in your deployment/Secrets panel):

```env
PORT=3000

# Frontend (browser-safe)
VITE_SUPABASE_URL=https://<project-ref>.supabase.co
VITE_SUPABASE_PUBLISHABLE_KEY=<your-publishable-or-anon-key>

# Backend (Node.js / Express)
SUPABASE_URL=https://<project-ref>.supabase.co
SUPABASE_PUBLISHABLE_KEY=<your-publishable-or-anon-key>
SUPABASE_SECRET_KEY=<your-secret-or-service-role-key>
```

> Never put `SUPABASE_SECRET_KEY` into any `VITE_*` variable.

## 4. Run the SQL Migration in Supabase
1. Open **SQL Editor** in your Supabase project dashboard and click **New query**.
2. Open `/supabase/COMPLETE_MIGRATION.sql` (which safely consolidates all tables, triggers, Row Level Security policies, and Storage rules from `supabase/migrations/`), paste its full contents into the editor, and click **Run**.
   - This idempotently creates `profiles`, `user_settings`, `scans`, `threat_reports`, `notifications`, `lab_progress`, `message_scans`, `qr_scans`, `audit_logs`, `sign_in_events`, and `checkout_orders`.
   - It also enables Row Level Security (`auth.uid()`) across all tables, adds privilege-escalation guards on `profiles.role` and `notifications`, configures the `avatars` Storage bucket with per-user folder policies, and creates `handle_new_user()` to automatically provision user profiles.

## 5. Configure Authentication & Redirect URLs
1. In Supabase Dashboard, go to **Authentication -> Providers -> Email**.
   - Ensure **Email** provider is enabled.
   - Keep **Confirm email** enabled for production email verification (users receive a verification link before signing in), or configure an SMTP provider under **Project Settings -> Authentication**.
2. Go to **Authentication -> URL Configuration**:
   - Set **Site URL** to your app URL (for local development: `http://localhost:3000`; for deployed preview: your `https://...` app URL).
   - Under **Redirect URLs**, add:
     - `http://localhost:3000/**`
     - Your deployed `https://<your-app-domain>/**` URL (used for email verification and password reset links).

## 6. Promote an Administrator (Optional)
Standard registrations always receive `role = 'user'`, and RLS/triggers block users from elevating their own role. To grant administrator privileges to a trusted user, run in the Supabase **SQL Editor**:

```sql
update public.profiles
set role = 'admin'
where email = 'admin@yourdomain.org';
```

## 7. Start the Application & Verify Database Connectivity
1. Install dependencies and start the server:
   ```bash
   npm install
   npm run dev
   ```
2. Verify live Supabase PostgreSQL connectivity from the CLI:
   ```bash
   npm run check:db
   ```
   Confirm `"mode": "supabase"`, `"configured": true`, and `"connected": true`.
3. Or call `GET /api/health` (`http://localhost:3000/api/health`) and verify `"database": { "mode": "supabase", "connected": true }`.
