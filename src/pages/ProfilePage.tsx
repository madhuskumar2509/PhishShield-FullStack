import React, { useEffect, useState } from 'react';
import { Download, KeyRound, Trash2, Upload, User } from 'lucide-react';
import { AppRoute } from '../components/WorkspaceShell';
import { useAuth } from '../context/AuthContext';
import { apiDownload, apiFetch } from '../lib/api';
import { supabase } from '../lib/supabase';

export function ProfilePage({ onNavigate }: { onNavigate: (route: AppRoute) => void }) {
  const {
    user,
    theme,
    setThemePreference,
    refreshAuth,
    updatePassword,
    requestPasswordReset,
    logout,
  } = useAuth();

  const [name, setName] = useState(user?.name || '');
  const [organization, setOrganization] = useState(user?.organization || '');
  const [avatarUrl, setAvatarUrl] = useState<string | null>(user?.avatarUrl || null);
  const [prefs, setPrefs] = useState(
    user?.notificationPreferences || {
      highRiskAlerts: true,
      scanCompletions: true,
      reportUpdates: true,
      labMilestones: true,
    }
  );
  const [saving, setSaving] = useState(false);
  const [uploadingAvatar, setUploadingAvatar] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordBusy, setPasswordBusy] = useState(false);

  const [deleteConfirmText, setDeleteConfirmText] = useState('');
  const [deletingAccount, setDeletingAccount] = useState(false);

  useEffect(() => {
    if (user) {
      setName(user.name);
      setOrganization(user.organization);
      setAvatarUrl(user.avatarUrl || null);
      setPrefs(user.notificationPreferences);
    }
  }, [user]);

  if (!user) {
    return (
      <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] max-w-lg mx-auto text-center space-y-4">
        <h2 className="font-display text-xl font-bold">Sign in to Manage Profile</h2>
        <button
          onClick={() => onNavigate('login')}
          className="px-5 py-2 rounded-md bg-blue-600 text-white text-sm font-semibold"
        >
          Sign In
        </button>
      </div>
    );
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSavedMsg(null);
    setErrorMsg(null);
    try {
      await apiFetch('/api/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({
          name,
          organization,
          theme,
          notificationPreferences: prefs,
        }),
      });
      await refreshAuth();
      setSavedMsg('Profile, theme, and notification preferences updated.');
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleAvatarUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setErrorMsg(null);
    setSavedMsg(null);

    const allowedTypes = ['image/png', 'image/jpeg', 'image/webp'];
    if (!allowedTypes.includes(file.type)) {
      setErrorMsg('Profile picture must be a PNG, JPEG, or WebP image.');
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      setErrorMsg('Profile picture must be 2MB or smaller.');
      return;
    }
    if (!supabase) {
      setErrorMsg('Supabase client is not configured.');
      return;
    }

    setUploadingAvatar(true);
    try {
      const ext = file.type === 'image/png' ? 'png' : file.type === 'image/webp' ? 'webp' : 'jpg';
      const storagePath = `${user._id}/avatar-${Date.now()}.${ext}`;
      const { error: uploadError } = await supabase.storage
        .from('avatars')
        .upload(storagePath, file, { upsert: true, contentType: file.type });

      if (uploadError) {
        throw new Error(uploadError.message);
      }

      const { data: signed } = await supabase.storage
        .from('avatars')
        .createSignedUrl(storagePath, 3600);
      if (signed?.signedUrl) {
        setAvatarUrl(signed.signedUrl);
      }

      await apiFetch('/api/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({ avatarUrl: storagePath }),
      });
      await refreshAuth();
      setSavedMsg('Profile picture uploaded securely to private Supabase Storage.');
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setUploadingAvatar(false);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSavedMsg(null);
    if (newPassword.length < 8) {
      setErrorMsg('New password must be at least 8 characters long.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('New passwords do not match.');
      return;
    }
    setPasswordBusy(true);
    try {
      await updatePassword(newPassword);
      setNewPassword('');
      setConfirmPassword('');
      setSavedMsg('Account password updated.');
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setPasswordBusy(false);
    }
  };

  const handleSendResetEmail = async () => {
    setErrorMsg(null);
    setSavedMsg(null);
    setPasswordBusy(true);
    try {
      await requestPasswordReset(user.email);
      setSavedMsg(`Password reset email sent to ${user.email}.`);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setPasswordBusy(false);
    }
  };

  const handleExportData = async () => {
    setErrorMsg(null);
    try {
      await apiDownload(
        '/api/auth/export',
        `phishshield-personal-data-${user._id.slice(0, 8)}.json`
      );
    } catch (err) {
      setErrorMsg((err as Error).message);
    }
  };

  const handleDeleteAccount = async () => {
    if (deleteConfirmText !== 'DELETE') {
      setErrorMsg('Type DELETE in uppercase to confirm account deletion.');
      return;
    }
    setDeletingAccount(true);
    setErrorMsg(null);
    try {
      await apiFetch('/api/auth/account', {
        method: 'DELETE',
        body: JSON.stringify({ confirmation: 'DELETE' }),
      });
      await logout();
      onNavigate('landing');
    } catch (err) {
      setErrorMsg((err as Error).message);
      setDeletingAccount(false);
    }
  };

  return (
    <div className="max-w-2xl space-y-6">
      <form
        onSubmit={handleSave}
        className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-3">
            {avatarUrl ? (
              <img
                src={avatarUrl}
                alt={user.name}
                className="w-10 h-10 rounded-md object-cover border border-slate-200 dark:border-slate-700"
              />
            ) : (
              <div className="w-10 h-10 rounded-md bg-blue-600/10 text-blue-600 dark:text-cyan-400 flex items-center justify-center">
                <User className="w-5 h-5" />
              </div>
            )}
            <div>
              <h2 className="font-display text-base font-bold">Analyst Profile & Preferences</h2>
              <p className="text-xs text-slate-500">
                {user.email} · Role: {user.role.toUpperCase()} · Joined{' '}
                {new Date(user.createdAt).toLocaleDateString()}
              </p>
            </div>
          </div>

          <label className="cursor-pointer px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-semibold inline-flex items-center gap-1.5">
            <Upload className="w-3.5 h-3.5" />
            {uploadingAvatar ? 'Uploading...' : 'Upload Avatar'}
            <input
              type="file"
              accept="image/png,image/jpeg,image/webp"
              onChange={handleAvatarUpload}
              className="hidden"
            />
          </label>
        </div>

        {savedMsg && (
          <div className="p-3 rounded-md border border-emerald-300 bg-emerald-50 dark:bg-emerald-950/30 text-xs text-emerald-700 dark:text-emerald-300">
            {savedMsg}
          </div>
        )}

        {errorMsg && (
          <div className="p-3 rounded-md border border-red-300 dark:border-red-900/70 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
            {errorMsg}
          </div>
        )}

        <div className="grid sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium mb-1">Full Name</label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Organization / Team</label>
            <input
              type="text"
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
              className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm"
            />
          </div>
        </div>

        <div className="grid sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium mb-1">Email Address</label>
            <input
              type="email"
              readOnly
              value={user.email}
              className="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] text-sm text-slate-500"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Theme Preference</label>
            <select
              value={theme}
              onChange={(e) => setThemePreference(e.target.value as 'dark' | 'light')}
              className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm"
            >
              <option value="dark">Dark Mode (SOC Charcoal)</option>
              <option value="light">Light Mode</option>
            </select>
          </div>
        </div>

        <div className="space-y-2.5 pt-2">
          <div className="text-xs font-semibold text-slate-500">Notification Preferences</div>
          {[
            { key: 'highRiskAlerts', label: 'High-Risk URL Detection Alerts' },
            { key: 'scanCompletions', label: 'Completed Scan Notifications' },
            { key: 'reportUpdates', label: 'Threat Report Moderation Updates' },
            { key: 'labMilestones', label: 'Security Lab Completion Alerts' },
          ].map((item) => (
            <label key={item.key} className="flex items-center gap-2.5 text-xs">
              <input
                type="checkbox"
                checked={prefs[item.key as keyof typeof prefs]}
                onChange={(e) =>
                  setPrefs((p) => ({ ...p, [item.key]: e.target.checked }))
                }
              />
              <span>{item.label}</span>
            </label>
          ))}
        </div>

        <button
          type="submit"
          disabled={saving}
          className="px-5 py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-semibold"
        >
          {saving ? 'Saving...' : 'Save Changes'}
        </button>
      </form>

      {/* Password Management */}
      <form
        onSubmit={handlePasswordChange}
        className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4"
      >
        <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
            <h3 className="font-display text-sm font-bold">Password & Recovery</h3>
          </div>
          <button
            type="button"
            disabled={passwordBusy}
            onClick={handleSendResetEmail}
            className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline"
          >
            Send Reset Email
          </button>
        </div>

        <div className="grid sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium mb-1">New Password</label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Min 8 characters"
              className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Confirm New Password</label>
            <input
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Repeat password"
              className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={passwordBusy}
          className="px-4 py-2 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-semibold"
        >
          {passwordBusy ? 'Updating...' : 'Change Password'}
        </button>
      </form>

      {/* Personal Data Export & Account Deletion */}
      <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h3 className="font-display text-sm font-bold">Personal Data Export</h3>
            <p className="text-xs text-slate-500">
              Download a JSON archive of your profile, scan history, reports, alerts, and lab progress.
            </p>
          </div>
          <button
            type="button"
            onClick={handleExportData}
            className="px-3.5 py-2 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-semibold inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            Export My Data
          </button>
        </div>

        <div className="space-y-3">
          <div>
            <h3 className="font-display text-sm font-bold text-red-600 dark:text-red-400">
              Delete Account
            </h3>
            <p className="text-xs text-slate-500">
              Permanently deletes your Supabase Auth account, profile, personal scan history,
              notifications, and lab progress. Type <span className="font-mono font-semibold">DELETE</span>{' '}
              below to confirm.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <input
              type="text"
              value={deleteConfirmText}
              onChange={(e) => setDeleteConfirmText(e.target.value)}
              placeholder="Type DELETE to confirm"
              className="px-3 py-2 rounded-md border border-red-300 dark:border-red-900/70 bg-white dark:bg-[#0B0F17] font-mono text-xs"
            />
            <button
              type="button"
              disabled={deletingAccount || deleteConfirmText !== 'DELETE'}
              onClick={handleDeleteAccount}
              className="px-4 py-2 rounded-md bg-red-600 hover:bg-red-700 disabled:opacity-40 text-white text-xs font-semibold inline-flex items-center gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              {deletingAccount ? 'Deleting Account...' : 'Delete My Account'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
