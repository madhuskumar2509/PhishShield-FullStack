import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';
import { apiFetch } from '../lib/api';
import {
  buildEmailConfirmRedirectUrl,
  buildPasswordResetRedirectUrl,
  formatRecoveryErrorMessage,
} from '../lib/recovery';
import {
  clearEarlyPasswordRecoveryEvent,
  hasEarlyPasswordRecoveryEvent,
  initialRecoverySnapshot,
  isSupabaseClientConfigured,
  supabase,
} from '../lib/supabase';
import { UserProfile } from '../types/phishshield';

export type RecoveryStatus = 'idle' | 'verifying' | 'ready' | 'error';

interface AuthContextValue {
  user: UserProfile | null;
  loading: boolean;
  supabaseConfigured: boolean;
  passwordRecoveryMode: boolean;
  recoveryStatus: RecoveryStatus;
  recoveryError: string | null;
  authNotice: string | null;
  clearAuthNotice: () => void;
  unreadNotifications: number;
  theme: 'dark' | 'light';
  toggleTheme: () => void;
  setThemePreference: (nextTheme: 'dark' | 'light') => Promise<void>;
  refreshAuth: () => Promise<void>;
  refreshNotificationsCount: () => Promise<void>;
  login: (email: string, password: string) => Promise<void>;
  register: (
    name: string,
    email: string,
    password: string,
    organization?: string
  ) => Promise<{ emailVerificationRequired: boolean }>;
  requestPasswordReset: (email: string) => Promise<void>;
  updatePassword: (newPassword: string) => Promise<void>;
  clearPasswordRecovery: () => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

function cleanRecoveryUrl() {
  if (typeof window === 'undefined') return;
  if (
    window.location.pathname === '/reset-password' ||
    window.location.pathname === '/reset-password/' ||
    window.location.hash ||
    window.location.search
  ) {
    window.history.replaceState(null, '', '/');
  }
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const initialRecoveryIntent =
    initialRecoverySnapshot.isRecoveryIntent || hasEarlyPasswordRecoveryEvent();

  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [passwordRecoveryMode, setPasswordRecoveryMode] = useState(initialRecoveryIntent);
  const [recoveryStatus, setRecoveryStatus] = useState<RecoveryStatus>(
    initialRecoveryIntent ? 'verifying' : 'idle'
  );
  const [recoveryError, setRecoveryError] = useState<string | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [unreadNotifications, setUnreadNotifications] = useState(0);
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');

  const passwordRecoveryRef = useRef(passwordRecoveryMode);
  useEffect(() => {
    passwordRecoveryRef.current = passwordRecoveryMode;
  }, [passwordRecoveryMode]);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [theme]);

  const refreshNotificationsCount = useCallback(async () => {
    try {
      const data = await apiFetch<{ unreadCount: number }>('/api/notifications');
      setUnreadNotifications(data.unreadCount || 0);
    } catch {
      setUnreadNotifications(0);
    }
  }, []);

  const syncProfileFromServer = useCallback(
    async (throwOnError = false) => {
      if (!supabase) {
        setUser(null);
        setUnreadNotifications(0);
        setLoading(false);
        return;
      }

      try {
        const { data: sessionData } = await withTimeout(
          supabase.auth.getSession(),
          8000,
          'Timed out waiting for authentication session.'
        );
        if (!sessionData.session) {
          setUser(null);
          setUnreadNotifications(0);
          return;
        }

        const data = await apiFetch<{ user: UserProfile | null }>('/api/auth/me');
        if (!data.user) {
          throw new Error(
            'Unable to verify your user profile. Please confirm the Supabase database migration has been executed.'
          );
        }
        setUser(data.user);
        if (data.user.theme === 'light' || data.user.theme === 'dark') {
          setTheme(data.user.theme);
        }
        await refreshNotificationsCount();
      } catch (err) {
        setUser(null);
        setUnreadNotifications(0);
        if (throwOnError) {
          throw err;
        }
      } finally {
        setLoading(false);
      }
    },
    [refreshNotificationsCount]
  );

  useEffect(() => {
    let active = true;

    if (!supabase) {
      if (initialRecoveryIntent) {
        setRecoveryStatus('error');
        setRecoveryError(
          'Supabase Auth is not configured. Please check your environment settings.'
        );
      }
      setLoading(false);
      return;
    }

    const client = supabase;

    const {
      data: { subscription },
    } = client.auth.onAuthStateChange((event, session) => {
      if (!active) return;

      if (event === 'PASSWORD_RECOVERY') {
        passwordRecoveryRef.current = true;
        setPasswordRecoveryMode(true);
        if (session) {
          setRecoveryStatus('ready');
          setRecoveryError(null);
          if (typeof window !== 'undefined' && (window.location.hash || window.location.search)) {
            window.history.replaceState(null, '', '/reset-password');
          }
        }
        setLoading(false);
        return;
      }

      if (event === 'SIGNED_OUT' || !session) {
        setUser(null);
        setUnreadNotifications(0);
        setLoading(false);
        return;
      }

      if (passwordRecoveryRef.current) {
        setRecoveryStatus('ready');
        setRecoveryError(null);
        setLoading(false);
        return;
      }

      if (event === 'SIGNED_IN' || event === 'TOKEN_REFRESHED' || event === 'USER_UPDATED') {
        void syncProfileFromServer();
      }
    });

    const initializeAuth = async () => {
      const hasExplicitRecoverySignal =
        initialRecoverySnapshot.isRecoveryIntent || hasEarlyPasswordRecoveryEvent();

      if (!hasExplicitRecoverySignal) {
        await syncProfileFromServer();
        return;
      }

      passwordRecoveryRef.current = true;
      setPasswordRecoveryMode(true);
      setRecoveryStatus('verifying');
      setRecoveryError(null);

      try {
        // 1. Handle explicit Supabase error redirects (expired, reused, or invalid links)
        if (
          initialRecoverySnapshot.error ||
          initialRecoverySnapshot.errorCode ||
          initialRecoverySnapshot.errorDescription
        ) {
          if (!active) return;
          setRecoveryStatus('error');
          setRecoveryError(formatRecoveryErrorMessage(initialRecoverySnapshot));
          setLoading(false);
          if (typeof window !== 'undefined' && (window.location.hash || window.location.search)) {
            window.history.replaceState(null, '', '/reset-password');
          }
          return;
        }

        // 2. Handle token_hash + type=recovery flow (custom email templates)
        if (initialRecoverySnapshot.tokenHash && initialRecoverySnapshot.type === 'recovery') {
          const { data, error } = await withTimeout(
            client.auth.verifyOtp({
              token_hash: initialRecoverySnapshot.tokenHash,
              type: 'recovery',
            }),
            10000,
            'Timed out verifying your password recovery link. Please try requesting a new one.'
          );
          if (!active) return;
          if (error || !data.session) {
            setRecoveryStatus('error');
            setRecoveryError(
              error?.message ||
                'This password reset link is invalid or has expired. Please request a new password reset email.'
            );
          } else {
            setRecoveryStatus('ready');
            setRecoveryError(null);
          }
          setLoading(false);
          if (typeof window !== 'undefined') {
            window.history.replaceState(null, '', '/reset-password');
          }
          return;
        }

        // 3. Reject direct visits to /reset-password without any recovery token or event
        const hasAnyRecoveryCredential =
          initialRecoverySnapshot.hasAccessToken ||
          Boolean(initialRecoverySnapshot.code) ||
          Boolean(initialRecoverySnapshot.tokenHash) ||
          hasEarlyPasswordRecoveryEvent();

        if (initialRecoverySnapshot.isResetRoute && !hasAnyRecoveryCredential) {
          if (!active) return;
          setRecoveryStatus('error');
          setRecoveryError(
            'No valid password recovery token was found in this link. Please request a new password reset email.'
          );
          setLoading(false);
          if (typeof window !== 'undefined' && (window.location.hash || window.location.search)) {
            window.history.replaceState(null, '', '/reset-password');
          }
          return;
        }

        // 4. Wait for GoTrueClient URL initialization (implicit hash or PKCE code)
        let sessionResult = await withTimeout(
          client.auth.getSession(),
          8000,
          'Timed out validating your recovery session. Please request a new password reset link.'
        );

        // If PKCE ?code= was present and GoTrueClient hasn't exchanged it yet, attempt exchange
        if (!sessionResult.data.session && initialRecoverySnapshot.code) {
          const exchange = await withTimeout(
            client.auth.exchangeCodeForSession(initialRecoverySnapshot.code),
            10000,
            'Timed out exchanging the password recovery code.'
          );
          if (!active) return;
          if (exchange.error || !exchange.data.session) {
            setRecoveryStatus('error');
            setRecoveryError(
              exchange.error?.message ||
                'This password reset link is invalid, expired, or must be opened in the same browser where it was requested. Please request a new reset email.'
            );
            setLoading(false);
            return;
          }
          sessionResult = { data: { session: exchange.data.session }, error: null };
        }

        if (!active) return;

        if (sessionResult.error || !sessionResult.data.session) {
          setRecoveryStatus('error');
          setRecoveryError(
            sessionResult.error?.message ||
              'Your password recovery session is invalid or has expired. Please request a new password reset email.'
          );
        } else {
          setRecoveryStatus('ready');
          setRecoveryError(null);
          if (typeof window !== 'undefined' && (window.location.hash || window.location.search)) {
            window.history.replaceState(null, '', '/reset-password');
          }
        }
      } catch (err) {
        if (!active) return;
        setRecoveryStatus('error');
        setRecoveryError(
          (err as Error).message ||
            'Unable to validate your password reset link. Please request a new one.'
        );
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    void initializeAuth();

    return () => {
      active = false;
      subscription.unsubscribe();
    };
  }, [initialRecoveryIntent, syncProfileFromServer]);

  const setThemePreference = useCallback(
    async (nextTheme: 'dark' | 'light') => {
      setTheme(nextTheme);
      if (user) {
        await apiFetch('/api/auth/profile', {
          method: 'PATCH',
          body: JSON.stringify({ theme: nextTheme }),
        }).catch(() => undefined);
      }
    },
    [user]
  );

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark';
      if (user) {
        void apiFetch('/api/auth/profile', {
          method: 'PATCH',
          body: JSON.stringify({ theme: next }),
        }).catch(() => undefined);
      }
      return next;
    });
  }, [user]);

  const ensureSupabaseClient = () => {
    if (!supabase) {
      throw new Error(
        'Supabase Auth is not configured. Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in your environment.'
      );
    }
    return supabase;
  };

  const login = async (email: string, password: string) => {
    setAuthNotice(null);
    const client = ensureSupabaseClient();
    const { data, error } = await client.auth.signInWithPassword({
      email: email.trim().toLowerCase(),
      password,
    });
    if (error) {
      throw new Error(error.message);
    }
    if (!data.session) {
      throw new Error('Unable to establish an active authentication session.');
    }
    await syncProfileFromServer(true);
    await apiFetch('/api/auth/record-signin', { method: 'POST' }).catch(() => undefined);
  };

  const resolvePublicRedirectUrls = async () => {
    let serverPublicAppUrl: string | null = null;
    let serverExplicitPublicUrl: string | null = null;
    try {
      const health = await withTimeout(
        apiFetch<{ publicAppUrl?: string | null; explicitPublicAppUrl?: string | null }>('/api/health'),
        2500,
        'Health check timeout'
      );
      serverPublicAppUrl = health.publicAppUrl ?? null;
      serverExplicitPublicUrl = health.explicitPublicAppUrl ?? null;
    } catch {
      // Fall back to client-side origin mapping if /api/health is unavailable
    }

    const opts = {
      currentOrigin: typeof window !== 'undefined' ? window.location.origin : undefined,
      explicitPublicUrl: import.meta.env.VITE_PUBLIC_APP_URL || serverExplicitPublicUrl,
      fallbackAppUrl: serverPublicAppUrl,
    };
    return {
      emailConfirmUrl: buildEmailConfirmRedirectUrl(opts),
      passwordResetUrl: buildPasswordResetRedirectUrl(opts),
    };
  };

  const register = async (
    name: string,
    email: string,
    password: string,
    organization?: string
  ): Promise<{ emailVerificationRequired: boolean }> => {
    setAuthNotice(null);
    const client = ensureSupabaseClient();
    const { emailConfirmUrl } = await resolvePublicRedirectUrls();
    const { data, error } = await client.auth.signUp({
      email: email.trim().toLowerCase(),
      password,
      options: {
        emailRedirectTo: emailConfirmUrl,
        data: {
          full_name: name.trim(),
          organization: (organization || '').trim(),
        },
      },
    });
    if (error) {
      throw new Error(error.message);
    }
    const emailVerificationRequired = !data.session;
    if (data.session) {
      await syncProfileFromServer(true);
      await apiFetch('/api/auth/record-signin', { method: 'POST' }).catch(() => undefined);
    }
    return { emailVerificationRequired };
  };

  const requestPasswordReset = async (email: string) => {
    const client = ensureSupabaseClient();
    const { passwordResetUrl } = await resolvePublicRedirectUrls();
    const { error } = await client.auth.resetPasswordForEmail(
      email.trim().toLowerCase(),
      { redirectTo: passwordResetUrl }
    );
    if (error) {
      throw new Error(error.message);
    }
  };

  const updatePassword = async (newPassword: string) => {
    const client = ensureSupabaseClient();
    const { data: sessionData, error: sessionErr } = await withTimeout(
      client.auth.getSession(),
      8000,
      'Timed out checking your recovery session.'
    );
    if (sessionErr || !sessionData.session) {
      throw new Error(
        'Your password recovery session is missing or has expired. Please request a new password reset email.'
      );
    }

    const { error } = await withTimeout(
      client.auth.updateUser({ password: newPassword }),
      10000,
      'Timed out updating your password. Please try again.'
    );
    if (error) {
      throw new Error(error.message);
    }

    // Sign out temporary recovery session so user signs in fresh with the new password
    await client.auth.signOut().catch(() => undefined);
    clearEarlyPasswordRecoveryEvent();
    passwordRecoveryRef.current = false;
    setUser(null);
    setUnreadNotifications(0);
    setPasswordRecoveryMode(false);
    setRecoveryStatus('idle');
    setRecoveryError(null);
    setAuthNotice('Password updated successfully. Please sign in with your new password.');
    cleanRecoveryUrl();
  };

  const clearPasswordRecovery = useCallback(() => {
    clearEarlyPasswordRecoveryEvent();
    passwordRecoveryRef.current = false;
    setPasswordRecoveryMode(false);
    setRecoveryStatus('idle');
    setRecoveryError(null);
    cleanRecoveryUrl();
  }, []);

  const clearAuthNotice = useCallback(() => {
    setAuthNotice(null);
  }, []);

  const logout = async () => {
    await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => undefined);
    if (supabase) {
      await supabase.auth.signOut().catch(() => undefined);
    }
    clearEarlyPasswordRecoveryEvent();
    passwordRecoveryRef.current = false;
    setUser(null);
    setUnreadNotifications(0);
    setPasswordRecoveryMode(false);
    setRecoveryStatus('idle');
    setRecoveryError(null);
  };

  const refreshAuth = useCallback(async () => {
    await syncProfileFromServer(false);
  }, [syncProfileFromServer]);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        supabaseConfigured: isSupabaseClientConfigured,
        passwordRecoveryMode,
        recoveryStatus,
        recoveryError,
        authNotice,
        clearAuthNotice,
        unreadNotifications,
        theme,
        toggleTheme,
        setThemePreference,
        refreshAuth,
        refreshNotificationsCount,
        login,
        register,
        requestPasswordReset,
        updatePassword,
        clearPasswordRecovery,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
