-- PhishShield Supabase PostgreSQL Schema Migration
-- Creates core user profiles, scans, threat reports, notifications, lab progress,
-- user settings, and privacy-preserving telemetry/audit tables with automatic
-- profile provisioning on auth.users signup.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Profiles (1:1 with auth.users)
CREATE TABLE IF NOT EXISTS public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  full_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  organization TEXT NOT NULL DEFAULT 'Security Analyst',
  avatar_url TEXT,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_profiles_email ON public.profiles (email);
CREATE INDEX IF NOT EXISTS idx_profiles_role ON public.profiles (role);

-- 2. User Settings (1:1 with auth.users)
CREATE TABLE IF NOT EXISTS public.user_settings (
  user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  theme TEXT NOT NULL DEFAULT 'dark' CHECK (theme IN ('dark', 'light')),
  notification_preferences JSONB NOT NULL DEFAULT '{"highRiskAlerts": true, "scanCompletions": true, "reportUpdates": true, "labMilestones": true}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Authoritative Phishing URL Scans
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

-- 4. Threat Reports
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

-- 5. Security Notifications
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

-- 6. E-Commerce Security Lab Progress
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

-- 7. Privacy-Preserving Message Scan Metadata (never stores raw private body)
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

-- 8. QuishGuard QR Scan Metadata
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

-- 9. Security Audit Trail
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

-- Updated-at timestamp trigger function
CREATE OR REPLACE FUNCTION public.handle_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_profiles_updated_at ON public.profiles;
CREATE TRIGGER trg_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.handle_updated_at();

DROP TRIGGER IF EXISTS trg_user_settings_updated_at ON public.user_settings;
CREATE TRIGGER trg_user_settings_updated_at
  BEFORE UPDATE ON public.user_settings
  FOR EACH ROW EXECUTE FUNCTION public.handle_updated_at();

DROP TRIGGER IF EXISTS trg_threat_reports_updated_at ON public.threat_reports;
CREATE TRIGGER trg_threat_reports_updated_at
  BEFORE UPDATE ON public.threat_reports
  FOR EACH ROW EXECUTE FUNCTION public.handle_updated_at();

DROP TRIGGER IF EXISTS trg_lab_progress_updated_at ON public.lab_progress;
CREATE TRIGGER trg_lab_progress_updated_at
  BEFORE UPDATE ON public.lab_progress
  FOR EACH ROW EXECUTE FUNCTION public.handle_updated_at();

-- Automatic Profile & Default Settings provisioning on new auth.users signup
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
    COALESCE(NEW.raw_user_meta_data->>'full_name', split_part(COALESCE(NEW.email, ''), '@', 1)),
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

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();
