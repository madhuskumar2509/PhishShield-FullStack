import React, { useCallback, useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, Search } from 'lucide-react';
import { getClassificationMeta } from '../components/RiskGauge';
import { AppRoute } from '../components/WorkspaceShell';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import { NotificationItem, UrlScanResult } from '../types/phishshield';

interface DashboardStatsResponse {
  range: string;
  userName?: string;
  summary: {
    totalScanned: number;
    phishingDetected: number;
    lowRiskCount: number;
    suspiciousCount: number;
    highRiskCount: number;
    inconclusiveCount: number;
    weeklyCount: number;
    monthlyCount: number;
    labCompleted: number;
    labTotal: number;
  };
  severityDistribution: Array<{ name: string; value: number; color: string }>;
  activitySeries: Array<{ date: string; total: number; threats: number }>;
  topCategories: Array<{ category: string; count: number }>;
  recentScans: UrlScanResult[];
  recentAlerts: NotificationItem[];
  mlAnalytics?: {
    serviceStatus: 'connected' | 'unavailable' | 'unconfigured';
    serviceNote: string;
    runtimeEngine: string;
    selectedModel: string;
    modelVersion: string;
    selectedModelMetrics?: {
      accuracy: number;
      precision: number;
      recall: number;
      f1Score: number;
      rocAuc?: number;
      falseNegativeRate?: number;
    };
    mlFlaggedCount: number;
    averageConfidence: number;
    topFeatureImportance: Array<{ feature: string; importance: number }>;
    recentMlDetections: Array<{
      _id?: string;
      hostname: string;
      url: string;
      prediction: string;
      probability: number;
      confidence: number;
      modelUsed: string;
      classification: string;
      createdAt: string;
    }>;
  };
}

export function DashboardPage({
  onNavigate,
  onOpenScanInWorkspace,
}: {
  onNavigate: (route: AppRoute) => void;
  onOpenScanInWorkspace: (url: string) => void;
}) {
  const { user, refreshNotificationsCount } = useAuth();
  const [range, setRange] = useState<'7d' | '30d' | 'all'>('30d');
  const [stats, setStats] = useState<DashboardStatsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [quickInput, setQuickInput] = useState('');
  const [quickBusy, setQuickBusy] = useState(false);

  const loadStats = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError(null);
    try {
      const data = await apiFetch<DashboardStatsResponse>(
        `/api/dashboard/stats?range=${range}`
      );
      setStats(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [user, range]);

  useEffect(() => {
    loadStats();
  }, [loadStats]);

  const handleQuickScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickInput.trim()) return;
    setQuickBusy(true);
    try {
      await apiFetch('/api/scans/url', {
        method: 'POST',
        body: JSON.stringify({ url: quickInput.trim() }),
      });
      setQuickInput('');
      await Promise.all([loadStats(), refreshNotificationsCount()]);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setQuickBusy(false);
    }
  };

  if (!user) {
    return (
      <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] max-w-xl mx-auto text-center space-y-4">
        <h2 className="font-display text-xl font-bold">Sign in to view your Security Command Centre</h2>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Dashboard metrics are computed directly from your persisted URL scans, alerts, and lab
          progress.
        </p>
        <button
          onClick={() => onNavigate('login')}
          className="px-5 py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold"
        >
          Sign In
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Personalized Welcome + Weekly / Monthly Summary */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-1">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900 dark:text-slate-50">
            Welcome back, {stats?.userName || user.name}
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Personal security workspace · Statistics isolated to your account
          </p>
        </div>
        {stats && (
          <div className="flex items-center gap-4 text-xs font-mono text-slate-600 dark:text-slate-300">
            <span>
              Weekly: <strong className="tabular-nums text-slate-900 dark:text-white">{stats.summary.weeklyCount}</strong>
            </span>
            <span>
              Monthly: <strong className="tabular-nums text-slate-900 dark:text-white">{stats.summary.monthlyCount}</strong>
            </span>
          </div>
        )}
      </div>

      {/* Toolbar: Quick Scan + Date Range */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <form onSubmit={handleQuickScan} className="flex-1 max-w-xl flex gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={quickInput}
              onChange={(e) => setQuickInput(e.target.value)}
              placeholder="Run live URL scan and update dashboard..."
              className="w-full pl-9 pr-3 py-2 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] font-mono text-xs sm:text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <button
            type="submit"
            disabled={quickBusy}
            className="px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-semibold whitespace-nowrap"
          >
            {quickBusy ? 'Scanning...' : 'Scan URL'}
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex p-1 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
            {(['7d', '30d', 'all'] as const).map((r) => (
              <button
                key={r}
                onClick={() => setRange(r)}
                className={`px-2.5 py-1 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                  range === r
                    ? 'bg-slate-900 text-white dark:bg-slate-700'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {r === '7d' ? '7 Days' : r === '30d' ? '30 Days' : 'All Time'}
              </button>
            ))}
          </div>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-md border border-red-300 dark:border-red-900/70 bg-red-50 dark:bg-red-950/30 text-sm text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {/* KPI Row */}
      {loading ? (
        <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
          {Array.from({ length: 6 }).map((_, idx) => (
            <div
              key={idx}
              className="h-24 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] animate-pulse"
            />
          ))}
        </div>
      ) : (
        stats && (
          <>
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                <div className="text-xs text-slate-500 dark:text-slate-400">Total URLs Scanned</div>
                <div className="mt-2 font-mono text-2xl font-bold tabular-nums">
                  {stats.summary.totalScanned}
                </div>
              </div>
              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                <div className="text-xs text-slate-500 dark:text-slate-400">Phishing Flagged</div>
                <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-red-600 dark:text-red-400">
                  {stats.summary.phishingDetected}
                </div>
              </div>
              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                <div className="text-xs text-slate-500 dark:text-slate-400">High-Risk Threats</div>
                <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-red-600 dark:text-red-400">
                  {stats.summary.highRiskCount}
                </div>
              </div>
              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                <div className="text-xs text-slate-500 dark:text-slate-400">Suspicious URLs</div>
                <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-amber-600 dark:text-amber-400">
                  {stats.summary.suspiciousCount}
                </div>
              </div>
              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                <div className="text-xs text-slate-500 dark:text-slate-400">Low-Risk URLs</div>
                <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
                  {stats.summary.lowRiskCount}
                </div>
              </div>
              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                <div className="text-xs text-slate-500 dark:text-slate-400">Security Lab</div>
                <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-blue-600 dark:text-cyan-400">
                  {stats.summary.labCompleted}/{stats.summary.labTotal}
                </div>
              </div>
            </div>

            {stats.summary.totalScanned === 0 ? (
              <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-center space-y-3">
                <h3 className="font-display text-lg font-semibold">No Personal Scan Records Yet</h3>
                <p className="text-sm text-slate-600 dark:text-slate-400 max-w-lg mx-auto">
                  Scan a URL above or open the URL Investigation Workspace to save real threat
                  assessments to your personal Supabase history.
                </p>
                <div className="pt-1 flex justify-center gap-3">
                  <button
                    onClick={() => onNavigate('scanner')}
                    className="px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold"
                  >
                    Open URL Scanner
                  </button>
                </div>
              </div>
            ) : (
              <>
                {/* Charts Row */}
                <div className="grid lg:grid-cols-12 gap-6">
                  <div className="lg:col-span-5 p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                    <h3 className="font-display text-sm font-semibold mb-4">Scan Activity Over Time</h3>
                    <div className="h-60">
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={stats.activitySeries}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                          <XAxis dataKey="date" tick={{ fontSize: 11 }} />
                          <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                          <Tooltip />
                          <Area
                            type="monotone"
                            dataKey="total"
                            name="Total Scans"
                            stroke="#2563EB"
                            fill="#2563EB"
                            fillOpacity={0.18}
                          />
                          <Area
                            type="monotone"
                            dataKey="threats"
                            name="Threats"
                            stroke="#DC2626"
                            fill="#DC2626"
                            fillOpacity={0.18}
                          />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  </div>

                  <div className="lg:col-span-3 p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                    <h3 className="font-display text-sm font-semibold mb-4">Threat Severity</h3>
                    <div className="h-44">
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={stats.severityDistribution.filter((d) => d.value > 0)}
                            dataKey="value"
                            nameKey="name"
                            innerRadius={42}
                            outerRadius={68}
                            paddingAngle={2}
                          >
                            {stats.severityDistribution
                              .filter((d) => d.value > 0)
                              .map((entry) => (
                                <Cell key={entry.name} fill={entry.color} />
                              ))}
                          </Pie>
                          <Tooltip />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>
                    <div className="mt-2 grid grid-cols-2 gap-1.5 text-xs">
                      {stats.severityDistribution.map((item) => (
                        <div key={item.name} className="flex items-center justify-between">
                          <span className="text-slate-600 dark:text-slate-400">{item.name}</span>
                          <span className="font-mono tabular-nums font-semibold">{item.value}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="lg:col-span-4 p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                    <h3 className="font-display text-sm font-semibold mb-4">Top Threat Categories</h3>
                    {stats.topCategories.length === 0 ? (
                      <div className="h-52 flex items-center justify-center text-xs text-slate-500">
                        No elevated threat categories in current filter.
                      </div>
                    ) : (
                      <div className="h-52">
                        <ResponsiveContainer width="100%" height="100%">
                          <BarChart data={stats.topCategories} layout="vertical">
                            <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} />
                            <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                            <YAxis dataKey="category" type="category" width={125} tick={{ fontSize: 11 }} />
                            <Tooltip />
                            <Bar dataKey="count" fill="#06B6D4" radius={[0, 4, 4, 0]} />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    )}
                  </div>
                </div>
              </>
            )}

            {/* Recent Scans & Recent Alerts */}
            <div className="grid lg:grid-cols-12 gap-6">
              <div className="lg:col-span-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                  <h3 className="font-display text-sm font-semibold">Recent Scan History</h3>
                  <button
                    onClick={() => onNavigate('history')}
                    className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
                  >
                    View all
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                      <tr>
                        <th className="py-2.5 px-4 font-medium">Target Host</th>
                        <th className="py-2.5 px-4 font-medium">Classification</th>
                        <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                        <th className="py-2.5 px-4 font-medium text-right">Scanned</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                      {stats.recentScans.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="py-6 text-center text-slate-500">
                            No scan records in this view.
                          </td>
                        </tr>
                      ) : (
                        stats.recentScans.map((scan) => {
                          const meta = getClassificationMeta(scan.classification);
                          return (
                            <tr
                              key={scan._id || scan.url}
                              onClick={() => onOpenScanInWorkspace(scan.url)}
                              className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                            >
                              <td className="py-2.5 px-4 font-mono max-w-[260px] truncate">
                                {scan.hostname}
                              </td>
                              <td className={`py-2.5 px-4 font-medium ${meta.textClass}`}>
                                {meta.label}
                              </td>
                              <td className="py-2.5 px-4 font-mono tabular-nums text-right">
                                {scan.riskScore}/100
                              </td>
                              <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-500">
                                {scan.createdAt ? new Date(scan.createdAt).toLocaleDateString() : '—'}
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="lg:col-span-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
                <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                  <h3 className="font-display text-sm font-semibold">Recent Security Alerts</h3>
                  <button
                    onClick={() => onNavigate('alerts')}
                    className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline"
                  >
                    Alert Centre
                  </button>
                </div>
                <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {stats.recentAlerts.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-500">
                      No security alerts recorded yet.
                    </div>
                  ) : (
                    stats.recentAlerts.map((alert) => (
                      <div key={alert._id} className="p-4 space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-semibold text-slate-800 dark:text-slate-100">
                            {alert.title}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                            {new Date(alert.createdAt).toLocaleDateString()}
                          </span>
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                          {alert.message}
                        </p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>

            {stats.mlAnalytics && (
              <div className="grid lg:grid-cols-12 gap-6">
                <div className="lg:col-span-5 p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="font-display text-sm font-semibold">ML Engine & Confidence</h3>
                    <span className="font-mono text-[11px] text-slate-500">
                      {stats.mlAnalytics.runtimeEngine === 'python-fastapi'
                        ? 'Python FastAPI · Connected'
                        : stats.mlAnalytics.serviceStatus === 'unavailable'
                        ? 'FastAPI Unavailable · Local Fallback'
                        : 'Local TS Ensemble'}
                    </span>
                  </div>

                  <div className="grid grid-cols-3 gap-3 text-xs">
                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
                      <div className="text-slate-500 text-[11px]">ML Flagged</div>
                      <div className="font-mono text-lg font-bold tabular-nums mt-0.5 text-red-600 dark:text-red-400">
                        {stats.mlAnalytics.mlFlaggedCount}
                      </div>
                    </div>
                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
                      <div className="text-slate-500 text-[11px]">Avg Confidence</div>
                      <div className="font-mono text-lg font-bold tabular-nums mt-0.5 text-blue-600 dark:text-cyan-400">
                        {Math.round(stats.mlAnalytics.averageConfidence * 100)}%
                      </div>
                    </div>
                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
                      <div className="text-slate-500 text-[11px]">Measured AUC</div>
                      <div className="font-mono text-lg font-bold tabular-nums mt-0.5">
                        {stats.mlAnalytics.selectedModelMetrics?.rocAuc
                          ? `${(stats.mlAnalytics.selectedModelMetrics.rocAuc * 100).toFixed(1)}%`
                          : '—'}
                      </div>
                    </div>
                  </div>

                  <div className="text-[11px] text-slate-500 leading-relaxed">
                    Best Model: <span className="font-mono">{stats.mlAnalytics.selectedModel}</span> ·{' '}
                    {stats.mlAnalytics.serviceNote}
                  </div>

                  {stats.mlAnalytics.recentMlDetections.length > 0 && (
                    <div className="h-36">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={stats.mlAnalytics.recentMlDetections}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} />
                          <XAxis dataKey="hostname" tick={{ fontSize: 10 }} />
                          <YAxis domain={[0, 100]} tick={{ fontSize: 10 }} />
                          <Tooltip />
                          <Bar dataKey="confidence" name="Confidence %" fill="#2563EB" radius={[3, 3, 0, 0]} />
                          <Bar dataKey="probability" name="Phish Prob %" fill="#06B6D4" radius={[3, 3, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>

                <div className="lg:col-span-7 p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="font-display text-sm font-semibold">
                      Recent ML Predictions & Feature Drivers
                    </h3>
                    <button
                      onClick={() => onNavigate('model-intel')}
                      className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline"
                    >
                      View Model Metrics
                    </button>
                  </div>

                  {stats.mlAnalytics.recentMlDetections.length === 0 ? (
                    <div className="py-6 text-center text-xs text-slate-500">
                      Scan a URL to populate live ML confidence and prediction history.
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                          <tr>
                            <th className="py-2 font-medium">Host</th>
                            <th className="py-2 font-medium">ML Verdict</th>
                            <th className="py-2 font-medium text-right">Phish Prob.</th>
                            <th className="py-2 font-medium text-right">Confidence</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono">
                          {stats.mlAnalytics.recentMlDetections.map((det) => (
                            <tr
                              key={det._id || det.url}
                              onClick={() => onOpenScanInWorkspace(det.url)}
                              className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                            >
                              <td className="py-2 truncate max-w-[200px]">{det.hostname}</td>
                              <td
                                className={`py-2 font-semibold ${
                                  det.prediction === 'phishing'
                                    ? 'text-red-600 dark:text-red-400'
                                    : 'text-emerald-600 dark:text-emerald-400'
                                }`}
                              >
                                {det.prediction}
                              </td>
                              <td className="py-2 text-right tabular-nums">{det.probability}%</td>
                              <td className="py-2 text-right tabular-nums">{det.confidence}%</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="text-[11px] font-semibold text-slate-500 mb-2">
                      Top Global Feature Drivers (Impurity Gain)
                    </div>
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[11px] font-mono">
                      {stats.mlAnalytics.topFeatureImportance.map((fi) => (
                        <div
                          key={fi.feature}
                          className="flex items-center justify-between px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]"
                        >
                          <span className="truncate">{fi.feature}</span>
                          <span className="text-blue-600 dark:text-cyan-400 font-semibold ml-1">
                            {(fi.importance * 100).toFixed(1)}%
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </>
        )
      )}
    </div>
  );
}
