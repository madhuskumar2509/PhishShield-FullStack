import { useCallback, useEffect, useState } from 'react';
import { Bell, CheckCheck } from 'lucide-react';
import { AppRoute } from '../components/WorkspaceShell';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import { NotificationItem } from '../types/phishshield';

export function AlertsPage({ onNavigate }: { onNavigate: (route: AppRoute) => void }) {
  const { user, refreshNotificationsCount } = useAuth();
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [loading, setLoading] = useState(true);

  const loadAlerts = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    try {
      const res = await apiFetch<{ notifications: NotificationItem[] }>('/api/notifications');
      setNotifications(res.notifications);
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  if (!user) {
    return (
      <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] max-w-lg mx-auto text-center space-y-4">
        <h2 className="font-display text-xl font-bold">Sign in to View Security Alerts</h2>
        <button
          onClick={() => onNavigate('login')}
          className="px-5 py-2 rounded-md bg-blue-600 text-white text-sm font-semibold"
        >
          Sign In
        </button>
      </div>
    );
  }

  const handleMarkRead = async (id: string) => {
    await apiFetch(`/api/notifications/${id}/read`, { method: 'PATCH' });
    await Promise.all([loadAlerts(), refreshNotificationsCount()]);
  };

  const handleMarkAllRead = async () => {
    await apiFetch('/api/notifications/read-all', { method: 'POST' });
    await Promise.all([loadAlerts(), refreshNotificationsCount()]);
  };

  const filtered = notifications.filter(
    (n) => severityFilter === 'all' || n.severity === severityFilter
  );

  return (
    <div className="space-y-5">
      <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Bell className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
          <div className="inline-flex p-1 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
            {(['all', 'high', 'medium', 'info'] as const).map((sev) => (
              <button
                key={sev}
                onClick={() => setSeverityFilter(sev)}
                className={`px-3 py-1 rounded text-xs font-semibold capitalize ${
                  severityFilter === sev
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>

        <button
          onClick={handleMarkAllRead}
          className="px-3.5 py-2 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-semibold inline-flex items-center gap-1.5"
        >
          <CheckCheck className="w-3.5 h-3.5" />
          Mark All Read
        </button>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] divide-y divide-slate-100 dark:divide-slate-800">
        {loading ? (
          <div className="p-8 text-center text-xs text-slate-500">Loading security alerts...</div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No alerts match the selected severity filter.
          </div>
        ) : (
          filtered.map((item) => (
            <div
              key={item._id}
              className={`p-4 flex items-start justify-between gap-4 ${
                !item.read ? 'bg-blue-50/40 dark:bg-blue-950/15' : ''
              }`}
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs">
                  <span
                    className={`font-mono uppercase font-semibold ${
                      item.severity === 'high'
                        ? 'text-red-600 dark:text-red-400'
                        : item.severity === 'medium'
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-blue-600 dark:text-cyan-400'
                    }`}
                  >
                    {item.severity}
                  </span>
                  <span className="text-slate-400">·</span>
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    {item.title}
                  </span>
                  {!item.read && (
                    <>
                      <span className="text-slate-400">·</span>
                      <span className="text-blue-600 dark:text-cyan-400 font-semibold">Unread</span>
                    </>
                  )}
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300">{item.message}</p>
                <div className="text-[11px] font-mono text-slate-400">
                  {new Date(item.createdAt).toLocaleString()}
                </div>
              </div>

              {!item.read && (
                <button
                  onClick={() => handleMarkRead(item._id)}
                  className="shrink-0 text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline"
                >
                  Mark read
                </button>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
