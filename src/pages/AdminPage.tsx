import { useCallback, useEffect, useState } from 'react';
import { Database, Shield, Wrench } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import { ModelMetricsReport, ThreatReportItem, UserProfile } from '../types/phishshield';

interface AdminOverviewData {
  users: UserProfile[];
  stats: {
    totalUsers: number;
    realScansCount: number;
    pendingReportsCount: number;
    verifiedThreatsCount: number;
  };
  reports: ThreatReportItem[];
  auditLogs: Array<{
    _id: string;
    actorEmail?: string;
    action: string;
    targetType: string;
    createdAt: string;
  }>;
  mlMetrics: ModelMetricsReport;
  health: {
    database: {
      mode: string;
      provider: string;
      configured: boolean;
      connected: boolean;
      statusDetail: string;
    };
    geminiConfigured: boolean;
    virusTotalConfigured: boolean;
    mlServiceUrlConfigured: boolean;
  };
}

export function AdminPage() {
  const { user } = useAuth();
  const [data, setData] = useState<AdminOverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<AdminOverviewData>('/api/admin/overview');
      setData(res);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  if (!user || user.role !== 'admin') {
    return (
      <div className="p-8 rounded-lg border border-red-200 dark:border-red-900/60 bg-white dark:bg-[#111827] max-w-lg mx-auto text-center space-y-2">
        <Shield className="w-8 h-8 text-red-500 mx-auto" />
        <h2 className="font-display text-lg font-bold">Administrator Authorization Required</h2>
        <p className="text-xs text-slate-500">
          Access to user management, report moderation, and audit logs is enforced on the backend.
        </p>
      </div>
    );
  }

  const handleRoleToggle = async (targetUser: UserProfile) => {
    const nextRole = targetUser.role === 'admin' ? 'user' : 'admin';
    try {
      await apiFetch(`/api/admin/users/${targetUser._id}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role: nextRole }),
      });
      await loadOverview();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleReportStatus = async (reportId: string, status: ThreatReportItem['status']) => {
    await apiFetch(`/api/admin/reports/${reportId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
    await loadOverview();
  };

  if (loading) {
    return <div className="h-64 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] animate-pulse" />;
  }

  if (error || !data) {
    return (
      <div className="p-4 rounded-md border border-red-300 bg-red-50 dark:bg-red-950/30 text-sm text-red-700 dark:text-red-300">
        {error || 'Unable to load admin overview.'}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* KPI & API Health */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs text-slate-500">Registered Users</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums">{data.stats.totalUsers}</div>
        </div>
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs text-slate-500">Persisted Scans</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums">{data.stats.realScansCount}</div>
        </div>
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs text-slate-500">Verified Threats</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums">{data.stats.verifiedThreatsCount}</div>
        </div>
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs text-slate-500">Pending Reports</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-amber-600 dark:text-amber-400">
            {data.stats.pendingReportsCount}
          </div>
        </div>
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <div className="text-xs text-slate-500">RF Model Accuracy</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-blue-600 dark:text-cyan-400">
            {(data.mlMetrics.models.randomForest.accuracy * 100).toFixed(1)}%
          </div>
        </div>
      </div>

      {/* API Health */}
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1 text-xs">
          <div className="font-display font-semibold text-sm flex items-center gap-2">
            <Database className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
            Service & Integration Health
          </div>
          <div className="font-mono text-slate-600 dark:text-slate-300 flex flex-wrap gap-x-4 gap-y-1">
            <span>
              Storage:{' '}
              {data.health.database.connected
                ? 'Supabase PostgreSQL (Connected)'
                : data.health.database.configured
                ? 'Supabase Configured (Check Migrations)'
                : 'Supabase Unconfigured'}
            </span>
            <span>· Gemini AI: {data.health.geminiConfigured ? 'Configured' : 'Rule-based fallback'}</span>
            <span>· VirusTotal: {data.health.virusTotalConfigured ? 'Configured' : 'Unconfigured'}</span>
            <span>· ML Engine: {data.mlMetrics.runtimeEngine}</span>
          </div>
        </div>
      </div>

      {/* Report Moderation + User Management */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <h3 className="font-display text-sm font-semibold">Threat Report Moderation Queue</h3>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {data.reports.length === 0 ? (
              <div className="p-6 text-center text-slate-500">No submitted reports.</div>
            ) : (
              data.reports.map((rep) => (
                <div key={rep._id} className="p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="font-mono font-semibold truncate">{rep.normalizedDomain}</div>
                    <div className="text-slate-500 truncate">{rep.description}</div>
                  </div>
                  <select
                    value={rep.status}
                    onChange={(e) =>
                      handleReportStatus(rep._id, e.target.value as ThreatReportItem['status'])
                    }
                    className="px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] text-xs"
                  >
                    <option value="submitted">Submitted</option>
                    <option value="under-review">Under Review</option>
                    <option value="verified">Verified</option>
                    <option value="dismissed">Dismissed</option>
                  </select>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
            <Wrench className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
            <h3 className="font-display text-sm font-semibold">User Accounts</h3>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {data.users.map((u) => (
              <div key={u._id} className="p-4 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-semibold truncate">{u.name}</div>
                  <div className="font-mono text-slate-500 truncate">{u.email}</div>
                </div>
                <button
                  onClick={() => handleRoleToggle(u)}
                  disabled={u._id === user._id}
                  className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 font-mono text-[11px] disabled:opacity-40"
                >
                  {u.role}
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Audit Logs */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h3 className="font-display text-sm font-semibold">Security Audit Trail</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="py-2.5 px-4">Timestamp</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-4">Actor</th>
                <th className="py-2.5 px-4">Target</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono">
              {data.auditLogs.slice(0, 20).map((log) => (
                <tr key={log._id}>
                  <td className="py-2 px-4 tabular-nums text-slate-500">
                    {new Date(log.createdAt).toLocaleString()}
                  </td>
                  <td className="py-2 px-4 font-semibold">{log.action}</td>
                  <td className="py-2 px-4">{log.actorEmail || 'system'}</td>
                  <td className="py-2 px-4 text-slate-500">{log.targetType}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
