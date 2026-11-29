import React, { useEffect, useRef, useState } from 'react';
import { ArrowLeft, Eye, EyeOff, KeyRound, MailCheck } from 'lucide-react';
import { PhishShieldLogo } from '../components/PhishShieldLogo';
import { AppRoute } from '../components/WorkspaceShell';
import { useAuth } from '../context/AuthContext';

export function AuthPage({
  initialMode,
  onNavigate,
}: {
  initialMode: 'login' | 'register' | 'reset' | 'update-password';
  onNavigate: (route: AppRoute) => void;
}) {
  const {
    login,
    register,
    requestPasswordReset,
    updatePassword,
    clearPasswordRecovery,
    recoveryStatus,
    recoveryError,
    authNotice,
    clearAuthNotice,
    supabaseConfigured,
  } = useAuth();
  const [mode, setMode] = useState<'login' | 'register' | 'reset' | 'update-password'>(initialMode);
  const pendingModeAfterRecoveryRef = useRef<'login' | 'reset' | null>(null);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [organization, setOrganization] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);

  useEffect(() => {
    if (pendingModeAfterRecoveryRef.current) {
      setMode(pendingModeAfterRecoveryRef.current);
      pendingModeAfterRecoveryRef.current = null;
      return;
    }
    setMode(initialMode);
  }, [initialMode]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfoMessage(null);
    clearAuthNotice();

    if (mode === 'reset') {
      if (!email.includes('@')) {
        setError('Enter a valid email address.');
        return;
      }
      setSubmitting(true);
      try {
        await requestPasswordReset(email);
        setInfoMessage(
          'Password reset instructions sent. Check your inbox and follow the recovery link.'
        );
      } catch (err) {
        setError((err as Error).message);
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (mode === 'update-password') {
      if (recoveryStatus === 'verifying') {
        setError('Please wait while your password recovery session is verified.');
        return;
      }
      if (recoveryStatus === 'error') {
        setError(
          recoveryError ||
            'This password reset link is invalid or has expired. Please request a new reset email.'
        );
        return;
      }
      if (password.length < 8) {
        setError('New password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
      setSubmitting(true);
      try {
        await updatePassword(password);
        setPassword('');
        setConfirmPassword('');
        setMode('login');
        onNavigate('login');
      } catch (err) {
        setError((err as Error).message);
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (!email.includes('@')) {
      setError('Enter a valid email address.');
      return;
    }
    if (mode === 'register' && password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }

    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(email, password);
        onNavigate('dashboard');
      } else {
        const res = await register(name, email, password, organization);
        if (res.emailVerificationRequired) {
          setInfoMessage(
            'Account created. Please check your email inbox to verify your address before signing in.'
          );
          setMode('login');
          setPassword('');
        } else {
          onNavigate('dashboard');
        }
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100 flex flex-col justify-center px-6 py-12">
      <div className="max-w-md w-full mx-auto">
        <button
          onClick={() => {
            clearPasswordRecovery();
            onNavigate('landing');
          }}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 mb-6"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to PhishShield
        </button>

        <div className="p-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="flex items-center gap-2.5 mb-6">
            <PhishShieldLogo className="w-7 h-7" />
            <div>
              <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-50">
                {mode === 'login'
                  ? 'Sign in to PhishShield'
                  : mode === 'register'
                  ? 'Create Analyst Account'
                  : mode === 'reset'
                  ? 'Reset Account Password'
                  : 'Set New Password'}
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Supabase Auth session security · Encrypted token verification
              </p>
            </div>
          </div>

          {mode !== 'update-password' && (
            <div className="flex gap-1 p-1 rounded-md bg-slate-100 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 mb-6">
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                  setInfoMessage(null);
                  clearAuthNotice();
                }}
                className={`flex-1 py-1.5 text-xs font-semibold rounded transition-colors ${
                  mode === 'login'
                    ? 'bg-white dark:bg-[#1E293B] text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setError(null);
                  setInfoMessage(null);
                  clearAuthNotice();
                }}
                className={`flex-1 py-1.5 text-xs font-semibold rounded transition-colors ${
                  mode === 'register'
                    ? 'bg-white dark:bg-[#1E293B] text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Register
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('reset');
                  setError(null);
                  setInfoMessage(null);
                  clearAuthNotice();
                }}
                className={`flex-1 py-1.5 text-xs font-semibold rounded transition-colors ${
                  mode === 'reset'
                    ? 'bg-white dark:bg-[#1E293B] text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Reset
              </button>
            </div>
          )}

          {!supabaseConfigured && (
            <div className="mb-4 p-3 rounded-md border border-amber-300 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 text-xs text-amber-800 dark:text-amber-200">
              Supabase client environment variables are not configured yet (`VITE_SUPABASE_URL`,
              `VITE_SUPABASE_PUBLISHABLE_KEY`).
            </div>
          )}

          {(error || (mode === 'update-password' && recoveryStatus === 'error' && recoveryError)) && (
            <div className="mb-4 p-3 rounded-md border border-red-300 dark:border-red-900/70 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300 space-y-2">
              <p>{error || recoveryError}</p>
              {mode === 'update-password' && recoveryStatus === 'error' && (
                <div className="flex flex-wrap gap-3 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      pendingModeAfterRecoveryRef.current = 'reset';
                      clearPasswordRecovery();
                      setError(null);
                      setMode('reset');
                      onNavigate('login');
                    }}
                    className="font-semibold text-blue-700 dark:text-cyan-400 hover:underline"
                  >
                    Request New Reset Link
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      clearPasswordRecovery();
                      setError(null);
                      setMode('login');
                      onNavigate('login');
                    }}
                    className="font-semibold text-slate-700 dark:text-slate-300 hover:underline"
                  >
                    Back to Sign In
                  </button>
                </div>
              )}
            </div>
          )}

          {(infoMessage || (mode === 'login' && authNotice)) && (
            <div className="mb-4 p-3 rounded-md border border-emerald-300 dark:border-emerald-900/70 bg-emerald-50 dark:bg-emerald-950/30 text-xs text-emerald-700 dark:text-emerald-300 flex items-start gap-2">
              <MailCheck className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{infoMessage || authNotice}</span>
            </div>
          )}

          {mode === 'update-password' && recoveryStatus === 'verifying' && (
            <div className="mb-4 p-3 rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 text-xs text-blue-800 dark:text-blue-200 flex items-start gap-2">
              <KeyRound className="w-4 h-4 shrink-0 mt-0.5" />
              <span>Verifying your password recovery link...</span>
            </div>
          )}

          {mode === 'update-password' && recoveryStatus === 'ready' && (
            <div className="mb-4 p-3 rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 text-xs text-blue-800 dark:text-blue-200 flex items-start gap-2">
              <KeyRound className="w-4 h-4 shrink-0 mt-0.5" />
              <span>Recovery session verified. Enter a new password for your account.</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Full Name
                </label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            {mode !== 'update-password' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Email Address
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@organization.org"
                  className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            {mode !== 'reset' && (
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    {mode === 'update-password' ? 'New Password' : 'Password'}{' '}
                    {(mode === 'register' || mode === 'update-password') && (
                      <span className="text-slate-400">(min 8 chars)</span>
                    )}
                  </label>
                  {mode === 'login' && (
                    <button
                      type="button"
                      onClick={() => {
                        setMode('reset');
                        setError(null);
                        setInfoMessage(null);
                      }}
                      className="text-xs text-blue-600 dark:text-cyan-400 hover:underline"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter password"
                    className="w-full pl-3 pr-10 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((s) => !s)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>
            )}

            {mode === 'update-password' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Confirm New Password
                </label>
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Confirm password"
                  className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Team / Organization (Optional)
                </label>
                <input
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  placeholder="Security Operations"
                  className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={
                submitting ||
                (mode === 'update-password' &&
                  (recoveryStatus === 'verifying' || recoveryStatus === 'error'))
              }
              className="w-full py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-semibold transition-colors"
            >
              {submitting
                ? 'Processing...'
                : mode === 'login'
                ? 'Sign In'
                : mode === 'register'
                ? 'Create Account'
                : mode === 'reset'
                ? 'Send Reset Email'
                : recoveryStatus === 'verifying'
                ? 'Verifying Recovery Session...'
                : 'Update Password'}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
