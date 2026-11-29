-- ============================================================================
-- PhishShield Hardened, Non-Destructive Supabase Migration Script
-- Preserves all existing accounts, scan history, tables, and data while
-- enforcing strict Row Level Security, least-privilege grants, server-only
-- scoring/audit/login/moderation writes, and private avatar storage.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. Core Database Tables (Preserves Existing Tables & Data)
-- ----------------------------------------------------------------------------

-- 1.1 User Profiles (1:1 with auth.users)
CREATE TABLE IF NOT EXISTS public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  full_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  organization TEXT NOT NULL DEFAULT 'Security Analyst',
  avatar_url TEXT,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  last_sign_in_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS last_sign_in_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_profiles_email ON public.profiles (email);
CREATE INDEX IF NOT EXISTS idx_profiles_role ON public.profiles (role);

-- 1.2 User Settings (1:1 with auth.users)
CREATE TABLE IF NOT EXISTS public.user_settings (
  user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  theme TEXT NOT NULL DEFAULT 'dark' CHECK (theme IN ('dark', 'light')),
  notification_preferences JSONB NOT NULL DEFAULT '{"highRiskAlerts": true, "scanCompletions": true, "reportUpdates": true, "labMilestones": true}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1.3 Personal Phishing URL Scan History (Trusted Backend Writes Only)
CREATE TABLE IF NOT EXISTS public.scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  url TEXT NOT NULL CHECK (char_length(url) <= 2048),
  domain TEXT NOT NULL,
  root_domain TEXT NOT NULL DEFAULT '',
  scan_type TEXT NOT NULL DEFAULT 'standard' CHECK (scan_type IN ('standard', 'ecommerce', 'quick', 'qr', 'message')),
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  classification TEXT NOT NULL CHECK (classification IN ('low-risk', 'suspicious', 'high-risk', 'inconclusive')),
  indicators JSONB NOT NULL DEFAULT '[]'::jsonb,
  ml_prediction JSONB NOT NULL DEFAULT '{}'::jsonb,
  brand_impersonation JSONB NOT NULL DEFAULT '{}'::jsonb,
  reputation JSONB NOT NULL DEFAULT '{}'::jsonb,
  explanation TEXT NOT NULL DEFAULT '',
  explanation_details JSONB NOT NULL DEFAULT '{}'::jsonb,
  recommendations JSONB NOT NULL DEFAULT '[]'::jsonb,
  threat_categories JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_user_created ON public.scans (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_user_classification ON public.scans (user_id, classification);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON public.scans (domain);

-- 1.4 Threat Reports (Trusted Backend Writes & Admin Moderation Only)
CREATE TABLE IF NOT EXISTS public.threat_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  reporter_email TEXT NOT NULL DEFAULT '',
  reported_url TEXT NOT NULL CHECK (char_length(reported_url) <= 2048),
  normalized_domain TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('brand-impersonation', 'ecommerce-fraud', 'credential-harvesting', 'quishing', 'smishing', 'other')),
  description TEXT NOT NULL CHECK (char_length(description) <= 2000),
  evidence_note TEXT CHECK (evidence_note IS NULL OR char_length(evidence_note) <= 1000),
  severity TEXT NOT NULL DEFAULT 'high' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  status TEXT NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted', 'under-review', 'verified', 'dismissed')),
  admin_notes TEXT CHECK (admin_notes IS NULL OR char_length(admin_notes) <= 1000),
  reviewed_by TEXT,
  duplicate_count INTEGER NOT NULL DEFAULT 0 CHECK (duplicate_count >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_reports_user_created ON public.threat_reports (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_threat_reports_domain ON public.threat_reports (normalized_domain);
CREATE INDEX IF NOT EXISTS idx_threat_reports_status ON public.threat_reports (status);

-- 1.5 Security Notifications (Trusted Backend Inserts; Users Only Toggle is_read)
CREATE TABLE IF NOT EXISTS public.notifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'scan-completed' CHECK (type IN ('high-risk-url', 'scan-completed', 'report-status', 'lab-completed', 'account-security')),
  severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'low', 'medium', 'high')),
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  related_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON public.notifications (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_user_unread ON public.notifications (user_id, is_read);

-- 1.6 E-Commerce Security Lab Progress (Trusted Backend Scoring Only)
CREATE TABLE IF NOT EXISTS public.lab_progress (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  challenge_id TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  identified BOOLEAN NOT NULL DEFAULT FALSE,
  mitigated BOOLEAN NOT NULL DEFAULT FALSE,
  completion_status TEXT NOT NULL DEFAULT 'not_started' CHECK (completion_status IN ('not_started', 'identified', 'mitigated', 'completed')),
  security_score INTEGER NOT NULL DEFAULT 0 CHECK (security_score >= 0 AND security_score <= 100),
  completed_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (user_id, challenge_id)
);

CREATE INDEX IF NOT EXISTS idx_lab_progress_user ON public.lab_progress (user_id);

-- 1.7 Privacy-Preserving Message Scan Metadata (Trusted Backend Writes Only)
CREATE TABLE IF NOT EXISTS public.message_scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  channel TEXT NOT NULL DEFAULT 'email' CHECK (channel IN ('email', 'sms')),
  message_length INTEGER NOT NULL CHECK (message_length >= 0),
  stored_content_redacted BOOLEAN NOT NULL DEFAULT TRUE,
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  classification TEXT NOT NULL CHECK (classification IN ('low-risk', 'suspicious', 'high-risk', 'inconclusive')),
  extracted_urls_count INTEGER NOT NULL DEFAULT 0,
  matched_categories JSONB NOT NULL DEFAULT '[]'::jsonb,
  recommendations JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_message_scans_user_created ON public.message_scans (user_id, created_at DESC);

-- 1.8 QuishGuard QR Scan Metadata (Trusted Backend Writes Only)
CREATE TABLE IF NOT EXISTS public.qr_scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  file_size INTEGER NOT NULL,
  mime_type TEXT NOT NULL,
  decoded_payload_preview TEXT NOT NULL CHECK (char_length(decoded_payload_preview) <= 2048),
  payload_type TEXT NOT NULL DEFAULT 'url' CHECK (payload_type IN ('url', 'text')),
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  classification TEXT NOT NULL CHECK (classification IN ('low-risk', 'suspicious', 'high-risk', 'inconclusive')),
  linked_url_scan_id UUID REFERENCES public.scans(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_qr_scans_user_created ON public.qr_scans (user_id, created_at DESC);

-- 1.9 Security Audit Trail (Trusted Backend Inserts Only; Admin Read Only)
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  actor_email TEXT,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_address TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON public.audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON public.audit_logs (action);

-- 1.10 Sign-In Events (Trusted Backend Inserts Only)
CREATE TABLE IF NOT EXISTS public.sign_in_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  full_name TEXT NOT NULL DEFAULT '',
  organization TEXT NOT NULL DEFAULT 'Security Analyst',
  user_agent TEXT,
  signed_in_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sign_in_events_user_time
  ON public.sign_in_events (user_id, signed_in_at DESC);

-- 1.11 ShieldMart Customer Checkout Orders (Trusted Backend Inserts Only)
CREATE TABLE IF NOT EXISTS public.checkout_orders (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  order_code TEXT NOT NULL UNIQUE,
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  customer_name TEXT NOT NULL CHECK (char_length(customer_name) BETWEEN 2 AND 100),
  customer_email TEXT,
  shipping_address TEXT NOT NULL CHECK (char_length(shipping_address) BETWEEN 5 AND 300),
  items JSONB NOT NULL DEFAULT '[]'::jsonb,
  total INTEGER NOT NULL CHECK (total >= 0),
  status TEXT NOT NULL DEFAULT 'Order Confirmed',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_checkout_orders_user_created
  ON public.checkout_orders (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_checkout_orders_code
  ON public.checkout_orders (order_code);

-- ----------------------------------------------------------------------------
-- 2. Trigger Functions & Triggers
--    IMPORTANT: Guard triggers MUST use SECURITY INVOKER so CURRENT_USER
--    cannot spoof the function owner's superuser privileges.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.handle_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.profiles (id, full_name, email, organization, role)
  VALUES (
    NEW.id,
    COALESCE(NULLIF(NEW.raw_user_meta_data->>'full_name', ''), split_part(COALESCE(NEW.email, ''), '@', 1)),
    COALESCE(NEW.email, ''),
    COALESCE(NULLIF(NEW.raw_user_meta_data->>'organization', ''), 'Security Analyst'),
    'user'
  )
  ON CONFLICT (id) DO UPDATE
  SET email = EXCLUDED.email;

  INSERT INTO public.user_settings (user_id)
  VALUES (NEW.id)
  ON CONFLICT (user_id) DO NOTHING;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.profiles
    WHERE id = auth.uid()
      AND role = 'admin'
  );
$$;

-- SECURITY INVOKER: Checks real caller identity (service_role or direct SQL
-- console where auth.uid() IS NULL and SESSION_USER is postgres/supabase_admin).
-- Ordinary authenticated users (even admins on browser clients) cannot alter
-- role, email, created_at, or last_sign_in_at directly.
CREATE OR REPLACE FUNCTION public.protect_profile_role_escalation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public
AS $$
DECLARE
  is_trusted_server BOOLEAN :=
    auth.role() = 'service_role'
    OR (
      auth.uid() IS NULL
      AND auth.role() IS NULL
      AND CURRENT_USER IN ('postgres', 'supabase_admin')
      AND SESSION_USER IN ('postgres', 'supabase_admin')
    );
BEGIN
  IF NOT is_trusted_server THEN
    IF NEW.role IS DISTINCT FROM OLD.role THEN
      RAISE EXCEPTION 'Forbidden: role changes require trusted server service_role';
    END IF;
    NEW.id := OLD.id;
    NEW.email := OLD.email;
    NEW.role := OLD.role;
    NEW.last_sign_in_at := OLD.last_sign_in_at;
    NEW.created_at := OLD.created_at;
  END IF;
  RETURN NEW;
END;
$$;

-- SECURITY INVOKER: Ordinary users may ONLY toggle notifications.is_read.
CREATE OR REPLACE FUNCTION public.protect_notification_fields()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public
AS $$
DECLARE
  is_trusted_server BOOLEAN :=
    auth.role() = 'service_role'
    OR (
      auth.uid() IS NULL
      AND auth.role() IS NULL
      AND CURRENT_USER IN ('postgres', 'supabase_admin')
      AND SESSION_USER IN ('postgres', 'supabase_admin')
    );
BEGIN
  IF NOT is_trusted_server THEN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.title IS DISTINCT FROM OLD.title
       OR NEW.message IS DISTINCT FROM OLD.message
       OR NEW.type IS DISTINCT FROM OLD.type
       OR NEW.severity IS DISTINCT FROM OLD.severity
       OR NEW.related_id IS DISTINCT FROM OLD.related_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'Forbidden: ordinary users may only change notification read status';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

-- SECURITY INVOKER: Prevent tampering with moderator fields on threat_reports.
CREATE OR REPLACE FUNCTION public.protect_threat_report_moderation_fields()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public
AS $$
DECLARE
  is_trusted_server BOOLEAN :=
    auth.role() = 'service_role'
    OR (
      auth.uid() IS NULL
      AND auth.role() IS NULL
      AND CURRENT_USER IN ('postgres', 'supabase_admin')
      AND SESSION_USER IN ('postgres', 'supabase_admin')
    );
BEGIN
  IF NOT is_trusted_server THEN
    RAISE EXCEPTION 'Forbidden: threat reports and moderation fields are managed by trusted server routes';
  END IF;
  RETURN NEW;
END;
$$;

DO $triggers$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND t.tgname = 'trg_profiles_updated_at' AND n.nspname = 'public' AND c.relname = 'profiles'
  ) THEN
    CREATE TRIGGER trg_profiles_updated_at
      BEFORE UPDATE ON public.profiles
      FOR EACH ROW EXECUTE FUNCTION public.handle_updated_at();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND t.tgname = 'trg_user_settings_updated_at' AND n.nspname = 'public' AND c.relname = 'user_settings'
  ) THEN
    CREATE TRIGGER trg_user_settings_updated_at
      BEFORE UPDATE ON public.user_settings
      FOR EACH ROW EXECUTE FUNCTION public.handle_updated_at();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND t.tgname = 'trg_threat_reports_updated_at' AND n.nspname = 'public' AND c.relname = 'threat_reports'
  ) THEN
    CREATE TRIGGER trg_threat_reports_updated_at
      BEFORE UPDATE ON public.threat_reports
      FOR EACH ROW EXECUTE FUNCTION public.handle_updated_at();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND t.tgname = 'trg_lab_progress_updated_at' AND n.nspname = 'public' AND c.relname = 'lab_progress'
  ) THEN
    CREATE TRIGGER trg_lab_progress_updated_at
      BEFORE UPDATE ON public.lab_progress
      FOR EACH ROW EXECUTE FUNCTION public.handle_updated_at();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND t.tgname = 'on_auth_user_created' AND n.nspname = 'auth' AND c.relname = 'users'
  ) THEN
    CREATE TRIGGER on_auth_user_created
      AFTER INSERT ON auth.users
      FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND t.tgname = 'trg_protect_profile_role' AND n.nspname = 'public' AND c.relname = 'profiles'
  ) THEN
    CREATE TRIGGER trg_protect_profile_role
      BEFORE UPDATE ON public.profiles
      FOR EACH ROW EXECUTE FUNCTION public.protect_profile_role_escalation();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND t.tgname = 'trg_protect_notification_fields' AND n.nspname = 'public' AND c.relname = 'notifications'
  ) THEN
    CREATE TRIGGER trg_protect_notification_fields
      BEFORE UPDATE ON public.notifications
      FOR EACH ROW EXECUTE FUNCTION public.protect_notification_fields();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND t.tgname = 'trg_protect_threat_reports' AND n.nspname = 'public' AND c.relname = 'threat_reports'
  ) THEN
    CREATE TRIGGER trg_protect_threat_reports
      BEFORE INSERT OR UPDATE ON public.threat_reports
      FOR EACH ROW EXECUTE FUNCTION public.protect_threat_report_moderation_fields();
  END IF;
END
$triggers$;

-- ----------------------------------------------------------------------------
-- 3. Least-Privilege Database Table & Function Grants
-- ----------------------------------------------------------------------------

-- Revoke broad default grants from anon and authenticated across all tables
REVOKE ALL ON TABLE public.profiles FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.user_settings FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.scans FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.threat_reports FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.notifications FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.lab_progress FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.message_scans FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.qr_scans FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.audit_logs FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.sign_in_events FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.checkout_orders FROM PUBLIC, anon, authenticated;

-- Trusted backend service_role retains full access
GRANT ALL ON TABLE
  public.profiles,
  public.user_settings,
  public.scans,
  public.threat_reports,
  public.notifications,
  public.lab_progress,
  public.message_scans,
  public.qr_scans,
  public.audit_logs,
  public.sign_in_events,
  public.checkout_orders
TO service_role;

-- Authenticated user grants (minimum privilege per column/operation; RLS enforces auth.uid())
GRANT SELECT, DELETE ON TABLE public.profiles TO authenticated;
GRANT UPDATE (full_name, organization, avatar_url) ON TABLE public.profiles TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE public.user_settings TO authenticated;
GRANT UPDATE (theme, notification_preferences) ON TABLE public.user_settings TO authenticated;

-- Scan tables: read & remove own only (NO client INSERT/UPDATE — server scoring only)
GRANT SELECT, DELETE ON TABLE public.scans TO authenticated;
GRANT SELECT, DELETE ON TABLE public.message_scans TO authenticated;
GRANT SELECT, DELETE ON TABLE public.qr_scans TO authenticated;

-- Threat reports: read & withdraw own submitted only (server inserts & admin moderates)
GRANT SELECT, DELETE ON TABLE public.threat_reports TO authenticated;

-- Notifications: read, remove, and update is_read only (server inserts alerts)
GRANT SELECT, DELETE ON TABLE public.notifications TO authenticated;
GRANT UPDATE (is_read) ON TABLE public.notifications TO authenticated;

-- Lab progress: read & reset own only (server computes verification & scores)
GRANT SELECT, DELETE ON TABLE public.lab_progress TO authenticated;

-- Audit logs, sign-in events, and orders: read-only for authorized owners/admins (server inserts only)
GRANT SELECT ON TABLE public.audit_logs TO authenticated;
GRANT SELECT ON TABLE public.sign_in_events TO authenticated;
GRANT SELECT ON TABLE public.checkout_orders TO authenticated;

-- Restrict helper function execution
REVOKE ALL ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_profile_role_escalation() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_notification_fields() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_threat_report_moderation_fields() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_admin() TO authenticated, service_role;

-- ----------------------------------------------------------------------------
-- 4. Row Level Security (RLS) Enablement & Strict Isolation Policies
-- ----------------------------------------------------------------------------

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.lab_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.message_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.qr_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sign_in_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.checkout_orders ENABLE ROW LEVEL SECURITY;

DO $policies$
BEGIN
  -- Profiles (users read/update/remove own; admins may read directory)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'profiles' AND policyname = 'profiles_select_own_or_admin') THEN
    CREATE POLICY "profiles_select_own_or_admin"
      ON public.profiles FOR SELECT TO authenticated
      USING (auth.uid() = id OR public.is_admin());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'profiles' AND policyname = 'profiles_update_own') THEN
    CREATE POLICY "profiles_update_own"
      ON public.profiles FOR UPDATE TO authenticated
      USING (auth.uid() = id)
      WITH CHECK (auth.uid() = id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'profiles' AND policyname = 'profiles_delete_own') THEN
    CREATE POLICY "profiles_delete_own"
      ON public.profiles FOR DELETE TO authenticated
      USING (auth.uid() = id);
  END IF;

  -- User Settings
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'user_settings' AND policyname = 'user_settings_select_own') THEN
    CREATE POLICY "user_settings_select_own"
      ON public.user_settings FOR SELECT TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'user_settings' AND policyname = 'user_settings_insert_own') THEN
    CREATE POLICY "user_settings_insert_own"
      ON public.user_settings FOR INSERT TO authenticated
      WITH CHECK (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'user_settings' AND policyname = 'user_settings_update_own') THEN
    CREATE POLICY "user_settings_update_own"
      ON public.user_settings FOR UPDATE TO authenticated
      USING (auth.uid() = user_id)
      WITH CHECK (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'user_settings' AND policyname = 'user_settings_delete_own') THEN
    CREATE POLICY "user_settings_delete_own"
      ON public.user_settings FOR DELETE TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  -- Scans (strict owner isolation; NO authenticated INSERT/UPDATE policy)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'scans' AND policyname = 'scans_select_own') THEN
    CREATE POLICY "scans_select_own"
      ON public.scans FOR SELECT TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'scans' AND policyname = 'scans_delete_own') THEN
    CREATE POLICY "scans_delete_own"
      ON public.scans FOR DELETE TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  -- Threat Reports (NO authenticated INSERT/UPDATE policy; server handles submission & admin review)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'threat_reports' AND policyname = 'threat_reports_select_own_or_admin') THEN
    CREATE POLICY "threat_reports_select_own_or_admin"
      ON public.threat_reports FOR SELECT TO authenticated
      USING (auth.uid() = user_id OR public.is_admin());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'threat_reports' AND policyname = 'threat_reports_delete_own_submitted') THEN
    CREATE POLICY "threat_reports_delete_own_submitted"
      ON public.threat_reports FOR DELETE TO authenticated
      USING (auth.uid() = user_id AND status = 'submitted');
  END IF;

  -- Notifications (users read, mark read, and remove own only)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notifications' AND policyname = 'notifications_select_own') THEN
    CREATE POLICY "notifications_select_own"
      ON public.notifications FOR SELECT TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notifications' AND policyname = 'notifications_update_own') THEN
    CREATE POLICY "notifications_update_own"
      ON public.notifications FOR UPDATE TO authenticated
      USING (auth.uid() = user_id)
      WITH CHECK (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notifications' AND policyname = 'notifications_delete_own') THEN
    CREATE POLICY "notifications_delete_own"
      ON public.notifications FOR DELETE TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  -- Lab Progress (NO authenticated INSERT/UPDATE policy; backend computes scores)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'lab_progress' AND policyname = 'lab_progress_select_own') THEN
    CREATE POLICY "lab_progress_select_own"
      ON public.lab_progress FOR SELECT TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'lab_progress' AND policyname = 'lab_progress_delete_own') THEN
    CREATE POLICY "lab_progress_delete_own"
      ON public.lab_progress FOR DELETE TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  -- Message Scans (strict owner isolation; server writes only)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'message_scans' AND policyname = 'message_scans_select_own') THEN
    CREATE POLICY "message_scans_select_own"
      ON public.message_scans FOR SELECT TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'message_scans' AND policyname = 'message_scans_delete_own') THEN
    CREATE POLICY "message_scans_delete_own"
      ON public.message_scans FOR DELETE TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  -- QR Scans (strict owner isolation; server writes only)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'qr_scans' AND policyname = 'qr_scans_select_own') THEN
    CREATE POLICY "qr_scans_select_own"
      ON public.qr_scans FOR SELECT TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'qr_scans' AND policyname = 'qr_scans_delete_own') THEN
    CREATE POLICY "qr_scans_delete_own"
      ON public.qr_scans FOR DELETE TO authenticated
      USING (auth.uid() = user_id);
  END IF;

  -- Audit Logs (Admin read-only; backend writes via service_role)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'audit_logs' AND policyname = 'audit_logs_select_admin') THEN
    CREATE POLICY "audit_logs_select_admin"
      ON public.audit_logs FOR SELECT TO authenticated
      USING (public.is_admin());
  END IF;

  -- Sign-In Events (owner or admin read-only; backend writes via service_role)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'sign_in_events' AND policyname = 'sign_in_events_select_own_or_admin') THEN
    CREATE POLICY "sign_in_events_select_own_or_admin"
      ON public.sign_in_events FOR SELECT TO authenticated
      USING (auth.uid() = user_id OR public.is_admin());
  END IF;

  -- Customer Checkout Orders (owner or admin read-only; backend calculates total & writes via service_role)
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'checkout_orders' AND policyname = 'checkout_orders_select_own_or_admin') THEN
    CREATE POLICY "checkout_orders_select_own_or_admin"
      ON public.checkout_orders FOR SELECT TO authenticated
      USING (auth.uid() = user_id OR public.is_admin());
  END IF;

  -- Non-destructive lockdown of any legacy permissive write policies from earlier runs
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'profiles' AND policyname = 'profiles_insert_own') THEN
    ALTER POLICY "profiles_insert_own" ON public.profiles TO authenticated WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'profiles' AND policyname = 'profiles_update_own_or_admin') THEN
    ALTER POLICY "profiles_update_own_or_admin" ON public.profiles TO authenticated USING (auth.uid() = id) WITH CHECK (auth.uid() = id);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'scans' AND policyname = 'scans_insert_own') THEN
    ALTER POLICY "scans_insert_own" ON public.scans TO authenticated WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'message_scans' AND policyname = 'message_scans_insert_own') THEN
    ALTER POLICY "message_scans_insert_own" ON public.message_scans TO authenticated WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'qr_scans' AND policyname = 'qr_scans_insert_own') THEN
    ALTER POLICY "qr_scans_insert_own" ON public.qr_scans TO authenticated WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'threat_reports' AND policyname = 'threat_reports_insert_own') THEN
    ALTER POLICY "threat_reports_insert_own" ON public.threat_reports TO authenticated WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'threat_reports' AND policyname = 'threat_reports_update_admin_only') THEN
    ALTER POLICY "threat_reports_update_admin_only" ON public.threat_reports TO authenticated USING (FALSE) WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'lab_progress' AND policyname = 'lab_progress_insert_own') THEN
    ALTER POLICY "lab_progress_insert_own" ON public.lab_progress TO authenticated WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'lab_progress' AND policyname = 'lab_progress_update_own') THEN
    ALTER POLICY "lab_progress_update_own" ON public.lab_progress TO authenticated USING (FALSE) WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'sign_in_events' AND policyname = 'sign_in_events_insert_own') THEN
    ALTER POLICY "sign_in_events_insert_own" ON public.sign_in_events TO authenticated WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'checkout_orders' AND policyname = 'checkout_orders_insert_authenticated') THEN
    ALTER POLICY "checkout_orders_insert_authenticated" ON public.checkout_orders TO authenticated WITH CHECK (FALSE);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'checkout_orders' AND policyname = 'checkout_orders_insert_guest') THEN
    ALTER POLICY "checkout_orders_insert_guest" ON public.checkout_orders TO anon WITH CHECK (FALSE);
  END IF;
END
$policies$;

-- ----------------------------------------------------------------------------
-- 5. Private Avatar Storage Bucket & Per-User Access Policies
-- ----------------------------------------------------------------------------

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'avatars',
  'avatars',
  FALSE,
  2097152,
  ARRAY['image/png', 'image/jpeg', 'image/webp']
)
ON CONFLICT (id) DO UPDATE
SET public = FALSE,
    file_size_limit = 2097152,
    allowed_mime_types = ARRAY['image/png', 'image/jpeg', 'image/webp'];

DO $storage_policies$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects' AND policyname = 'avatars_public_read') THEN
    ALTER POLICY "avatars_public_read"
      ON storage.objects TO authenticated
      USING (
        bucket_id = 'avatars'
        AND (storage.foldername(name))[1] = auth.uid()::text
      );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects' AND policyname = 'avatars_user_read_own') THEN
    CREATE POLICY "avatars_user_read_own"
      ON storage.objects FOR SELECT TO authenticated
      USING (
        bucket_id = 'avatars'
        AND (storage.foldername(name))[1] = auth.uid()::text
      );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects' AND policyname = 'avatars_user_upload') THEN
    CREATE POLICY "avatars_user_upload"
      ON storage.objects FOR INSERT TO authenticated
      WITH CHECK (
        bucket_id = 'avatars'
        AND (storage.foldername(name))[1] = auth.uid()::text
      );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects' AND policyname = 'avatars_user_update') THEN
    CREATE POLICY "avatars_user_update"
      ON storage.objects FOR UPDATE TO authenticated
      USING (
        bucket_id = 'avatars'
        AND (storage.foldername(name))[1] = auth.uid()::text
      )
      WITH CHECK (
        bucket_id = 'avatars'
        AND (storage.foldername(name))[1] = auth.uid()::text
      );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects' AND policyname = 'avatars_user_delete') THEN
    CREATE POLICY "avatars_user_delete"
      ON storage.objects FOR DELETE TO authenticated
      USING (
        bucket_id = 'avatars'
        AND (storage.foldername(name))[1] = auth.uid()::text
      );
  END IF;
END
$storage_policies$;

-- ----------------------------------------------------------------------------
-- 6. Safe Backfill for Any Pre-Existing auth.users Accounts
-- ----------------------------------------------------------------------------

INSERT INTO public.profiles (id, full_name, email, organization, role)
SELECT
  u.id,
  COALESCE(NULLIF(u.raw_user_meta_data->>'full_name', ''), split_part(COALESCE(u.email, ''), '@', 1)),
  COALESCE(u.email, ''),
  COALESCE(NULLIF(u.raw_user_meta_data->>'organization', ''), 'Security Analyst'),
  'user'
FROM auth.users u
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.user_settings (user_id)
SELECT u.id
FROM auth.users u
ON CONFLICT (user_id) DO NOTHING;
