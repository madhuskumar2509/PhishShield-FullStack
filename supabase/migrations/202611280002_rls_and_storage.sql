-- PhishShield Row Level Security (RLS), Privilege Escalation Guards & Storage Policies

-- Helper function to check administrator role safely without recursive RLS issues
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

-- Prevent users from escalating their own role via direct table updates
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

DROP TRIGGER IF EXISTS trg_protect_profile_role ON public.profiles;
CREATE TRIGGER trg_protect_profile_role
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.protect_profile_role_escalation();

-- Prevent users from tampering with notification payload fields other than is_read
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

DROP TRIGGER IF EXISTS trg_protect_notification_fields ON public.notifications;
CREATE TRIGGER trg_protect_notification_fields
  BEFORE UPDATE ON public.notifications
  FOR EACH ROW EXECUTE FUNCTION public.protect_notification_fields();

-- Prevent tampering with moderator fields on threat_reports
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

DROP TRIGGER IF EXISTS trg_protect_threat_reports ON public.threat_reports;
CREATE TRIGGER trg_protect_threat_reports
  BEFORE INSERT OR UPDATE ON public.threat_reports
  FOR EACH ROW EXECUTE FUNCTION public.protect_threat_report_moderation_fields();

-- Least-privilege table & column grants
REVOKE ALL ON TABLE public.profiles FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.user_settings FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.scans FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.threat_reports FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.notifications FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.lab_progress FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.message_scans FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.qr_scans FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.audit_logs FROM PUBLIC, anon, authenticated;

GRANT ALL ON TABLE
  public.profiles,
  public.user_settings,
  public.scans,
  public.threat_reports,
  public.notifications,
  public.lab_progress,
  public.message_scans,
  public.qr_scans,
  public.audit_logs
TO service_role;

GRANT SELECT, DELETE ON TABLE public.profiles TO authenticated;
GRANT UPDATE (full_name, organization, avatar_url) ON TABLE public.profiles TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE public.user_settings TO authenticated;
GRANT UPDATE (theme, notification_preferences) ON TABLE public.user_settings TO authenticated;

GRANT SELECT, DELETE ON TABLE public.scans TO authenticated;
GRANT SELECT, DELETE ON TABLE public.message_scans TO authenticated;
GRANT SELECT, DELETE ON TABLE public.qr_scans TO authenticated;
GRANT SELECT, DELETE ON TABLE public.threat_reports TO authenticated;
GRANT SELECT, DELETE ON TABLE public.notifications TO authenticated;
GRANT UPDATE (is_read) ON TABLE public.notifications TO authenticated;
GRANT SELECT, DELETE ON TABLE public.lab_progress TO authenticated;
GRANT SELECT ON TABLE public.audit_logs TO authenticated;

REVOKE ALL ON FUNCTION public.protect_profile_role_escalation() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_notification_fields() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_threat_report_moderation_fields() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_admin() TO authenticated, service_role;

-- Enable RLS on all user-specific and administrative tables
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.lab_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.message_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.qr_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- Profiles policies
DROP POLICY IF EXISTS "profiles_select_own_or_admin" ON public.profiles;
CREATE POLICY "profiles_select_own_or_admin"
  ON public.profiles FOR SELECT
  TO authenticated
  USING (auth.uid() = id OR public.is_admin());

DROP POLICY IF EXISTS "profiles_insert_own" ON public.profiles;

DROP POLICY IF EXISTS "profiles_update_own_or_admin" ON public.profiles;
DROP POLICY IF EXISTS "profiles_update_own" ON public.profiles;
CREATE POLICY "profiles_update_own"
  ON public.profiles FOR UPDATE
  TO authenticated
  USING (auth.uid() = id)
  WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_delete_own" ON public.profiles;
CREATE POLICY "profiles_delete_own"
  ON public.profiles FOR DELETE
  TO authenticated
  USING (auth.uid() = id);

-- User Settings policies
DROP POLICY IF EXISTS "user_settings_select_own" ON public.user_settings;
CREATE POLICY "user_settings_select_own"
  ON public.user_settings FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "user_settings_insert_own" ON public.user_settings;
CREATE POLICY "user_settings_insert_own"
  ON public.user_settings FOR INSERT
  TO authenticated
  WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "user_settings_update_own" ON public.user_settings;
CREATE POLICY "user_settings_update_own"
  ON public.user_settings FOR UPDATE
  TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "user_settings_delete_own" ON public.user_settings;
CREATE POLICY "user_settings_delete_own"
  ON public.user_settings FOR DELETE
  TO authenticated
  USING (auth.uid() = user_id);

-- Scans policies (strict personal isolation; trusted server scoring only)
DROP POLICY IF EXISTS "scans_select_own" ON public.scans;
CREATE POLICY "scans_select_own"
  ON public.scans FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "scans_insert_own" ON public.scans;

DROP POLICY IF EXISTS "scans_delete_own" ON public.scans;
CREATE POLICY "scans_delete_own"
  ON public.scans FOR DELETE
  TO authenticated
  USING (auth.uid() = user_id);

-- Threat Reports policies (trusted server submission & admin moderation only)
DROP POLICY IF EXISTS "threat_reports_select_own_or_admin" ON public.threat_reports;
CREATE POLICY "threat_reports_select_own_or_admin"
  ON public.threat_reports FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id OR public.is_admin());

DROP POLICY IF EXISTS "threat_reports_insert_own" ON public.threat_reports;
DROP POLICY IF EXISTS "threat_reports_update_admin_only" ON public.threat_reports;

DROP POLICY IF EXISTS "threat_reports_delete_own_submitted" ON public.threat_reports;
CREATE POLICY "threat_reports_delete_own_submitted"
  ON public.threat_reports FOR DELETE
  TO authenticated
  USING (auth.uid() = user_id AND status = 'submitted');

-- Notifications policies (users may only read, update is_read, or delete own)
DROP POLICY IF EXISTS "notifications_select_own" ON public.notifications;
CREATE POLICY "notifications_select_own"
  ON public.notifications FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "notifications_update_own" ON public.notifications;
CREATE POLICY "notifications_update_own"
  ON public.notifications FOR UPDATE
  TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "notifications_delete_own" ON public.notifications;
CREATE POLICY "notifications_delete_own"
  ON public.notifications FOR DELETE
  TO authenticated
  USING (auth.uid() = user_id);

-- Lab Progress policies (trusted server scoring only)
DROP POLICY IF EXISTS "lab_progress_select_own" ON public.lab_progress;
CREATE POLICY "lab_progress_select_own"
  ON public.lab_progress FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "lab_progress_insert_own" ON public.lab_progress;
DROP POLICY IF EXISTS "lab_progress_update_own" ON public.lab_progress;

DROP POLICY IF EXISTS "lab_progress_delete_own" ON public.lab_progress;
CREATE POLICY "lab_progress_delete_own"
  ON public.lab_progress FOR DELETE
  TO authenticated
  USING (auth.uid() = user_id);

-- Message Scans & QR Scans policies (trusted server writes only)
DROP POLICY IF EXISTS "message_scans_select_own" ON public.message_scans;
CREATE POLICY "message_scans_select_own"
  ON public.message_scans FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "message_scans_insert_own" ON public.message_scans;

DROP POLICY IF EXISTS "message_scans_delete_own" ON public.message_scans;
CREATE POLICY "message_scans_delete_own"
  ON public.message_scans FOR DELETE
  TO authenticated
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "qr_scans_select_own" ON public.qr_scans;
CREATE POLICY "qr_scans_select_own"
  ON public.qr_scans FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "qr_scans_insert_own" ON public.qr_scans;

DROP POLICY IF EXISTS "qr_scans_delete_own" ON public.qr_scans;
CREATE POLICY "qr_scans_delete_own"
  ON public.qr_scans FOR DELETE
  TO authenticated
  USING (auth.uid() = user_id);

-- Audit Logs (Admin read-only; inserts performed by backend service_role)
DROP POLICY IF EXISTS "audit_logs_select_admin" ON public.audit_logs;
CREATE POLICY "audit_logs_select_admin"
  ON public.audit_logs FOR SELECT
  TO authenticated
  USING (public.is_admin());

-- Supabase Storage: Private Profile Avatars Bucket & Per-User Folder Policies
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

DROP POLICY IF EXISTS "avatars_public_read" ON storage.objects;
DROP POLICY IF EXISTS "avatars_user_read_own" ON storage.objects;
CREATE POLICY "avatars_user_read_own"
  ON storage.objects FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'avatars'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "avatars_user_upload" ON storage.objects;
CREATE POLICY "avatars_user_upload"
  ON storage.objects FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'avatars'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "avatars_user_update" ON storage.objects;
CREATE POLICY "avatars_user_update"
  ON storage.objects FOR UPDATE
  TO authenticated
  USING (
    bucket_id = 'avatars'
    AND (storage.foldername(name))[1] = auth.uid()::text
  )
  WITH CHECK (
    bucket_id = 'avatars'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "avatars_user_delete" ON storage.objects;
CREATE POLICY "avatars_user_delete"
  ON storage.objects FOR DELETE
  TO authenticated
  USING (
    bucket_id = 'avatars'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );
