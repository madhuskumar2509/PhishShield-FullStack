import { useCallback, useEffect, useState } from 'react';
import { Download, Search, Trash2 } from 'lucide-react';
import { getClassificationMeta } from '../components/RiskGauge';
import { AppRoute } from '../components/WorkspaceShell';
import { useAuth } from '../context/AuthContext';
import { apiDownload, apiFetch } from '../lib/api';
import { UrlScanResult } from '../types/phishshield';

export function HistoryPage({
  onNavigate,
  onOpenScanInWorkspace,
}: {
  onNavigate: (route: AppRoute) => void;
  onOpenScanInWorkspace: (url: string) => void;
}) {
  const { user } = useAuth();
  const [scans, setScans] = useState<UrlScanResult[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [classification, setClassification] = useState('all');
  const [dateRange, setDateRange] = useState<'all' | '7d' | '30d' | '90d'>('all');
  const [sortBy, setSortBy] = useState<'date' | 'score'>('date');
  const [page, setPage] = useState(1);
  const [selectedScan, setSelectedScan] = useState<UrlScanResult | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const pageSize = 8;

  const loadHistory = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setActionError(null);
    try {
      const params = new URLSearchParams({
        classification,
        search,
        range: dateRange,
        sortBy,
      });
      const res = await apiFetch<{ scans: UrlScanResult[] }>(`/api/scans/history?${params}`);
      setScans(res.scans);
      setPage(1);
    } catch (err) {
      setActionError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [user, classification, search, dateRange, sortBy]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  if (!user) {
    return (
      <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] max-w-lg mx-auto text-center space-y-4">
        <h2 className="font-display text-xl font-bold">Sign in to Access Scan History</h2>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          View past URL assessments, filter threat classifications, and download PDF or CSV reports.
        </p>
        <button
          onClick={() => onNavigate('login')}
          className="px-5 py-2 rounded-md bg-blue-600 text-white text-sm font-semibold"
        >
          Sign In
        </button>
      </div>
    );
  }

  const sorted = [...scans].sort((a, b) => {
    if (sortBy === 'score') return b.riskScore - a.riskScore;
    return (b.createdAt || '').localeCompare(a.createdAt || '');
  });

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const paged = sorted.slice((page - 1) * pageSize, page * pageSize);

  const handleDelete = async (id: string) => {
    setActionError(null);
    try {
      await apiFetch(`/api/scans/${id}`, { method: 'DELETE' });
      setSelectedScan(null);
      await loadHistory();
    } catch (err) {
      setActionError((err as Error).message);
    }
  };

  const handleClearHistory = async () => {
    setClearing(true);
    setActionError(null);
    try {
      await apiFetch('/api/scans/history?confirm=true', {
        method: 'DELETE',
        body: JSON.stringify({ confirm: true }),
      });
      setConfirmClear(false);
      setSelectedScan(null);
      await loadHistory();
    } catch (err) {
      setActionError((err as Error).message);
    } finally {
      setClearing(false);
    }
  };

  const handleDownloadCsv = async () => {
    setActionError(null);
    try {
      await apiDownload('/api/scans/export/csv', 'phishshield-scan-history.csv');
    } catch (err) {
      setActionError((err as Error).message);
    }
  };

  const handleDownloadPdf = async (scanId: string) => {
    setActionError(null);
    try {
      await apiDownload(`/api/scans/${scanId}/pdf`, `phishshield-report-${scanId}.pdf`);
    } catch (err) {
      setActionError((err as Error).message);
    }
  };

  return (
    <div className="space-y-5">
      {/* Toolbar */}
      <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 flex-1 min-w-[240px]">
          <div className="relative flex-1 max-w-xs">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search URL or hostname..."
              className="w-full pl-9 pr-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] text-xs"
            />
          </div>

          <select
            value={classification}
            onChange={(e) => setClassification(e.target.value)}
            className="px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] text-xs"
          >
            <option value="all">All Classifications</option>
            <option value="high-risk">High Risk</option>
            <option value="suspicious">Suspicious</option>
            <option value="low-risk">Low Risk</option>
            <option value="inconclusive">Inconclusive</option>
          </select>

          <select
            value={dateRange}
            onChange={(e) => setDateRange(e.target.value as 'all' | '7d' | '30d' | '90d')}
            className="px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] text-xs"
          >
            <option value="all">Date: All Time</option>
            <option value="7d">Date: Last 7 Days</option>
            <option value="30d">Date: Last 30 Days</option>
            <option value="90d">Date: Last 90 Days</option>
          </select>

          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'date' | 'score')}
            className="px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F17] text-xs"
          >
            <option value="date">Sort: Newest</option>
            <option value="score">Sort: Highest Risk</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {scans.length > 0 && !confirmClear && (
            <button
              type="button"
              onClick={() => setConfirmClear(true)}
              className="px-3.5 py-2 rounded-md border border-red-300 dark:border-red-900/70 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 text-xs font-semibold inline-flex items-center gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear History
            </button>
          )}
          {confirmClear && (
            <div className="inline-flex items-center gap-2">
              <button
                type="button"
                disabled={clearing}
                onClick={handleClearHistory}
                className="px-3 py-2 rounded-md bg-red-600 hover:bg-red-700 disabled:opacity-60 text-white text-xs font-semibold"
              >
                {clearing ? 'Clearing...' : 'Confirm Clear All'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmClear(false)}
                className="px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-semibold"
              >
                Cancel
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={handleDownloadCsv}
            className="px-3.5 py-2 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-semibold inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {actionError && (
        <div className="p-3 rounded-md border border-red-300 dark:border-red-900/70 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
          {actionError}
        </div>
      )}

      {/* Table */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="py-3 px-4 font-medium">URL / Host</th>
                <th className="py-3 px-4 font-medium">Mode</th>
                <th className="py-3 px-4 font-medium">Classification</th>
                <th className="py-3 px-4 font-medium text-right">Score</th>
                <th className="py-3 px-4 font-medium text-right">Timestamp</th>
                <th className="py-3 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    Loading scan records...
                  </td>
                </tr>
              ) : paged.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No matching scans found.
                  </td>
                </tr>
              ) : (
                paged.map((s) => {
                  const meta = getClassificationMeta(s.classification);
                  return (
                    <tr
                      key={s._id || s.url}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40"
                    >
                      <td className="py-3 px-4 font-mono max-w-[280px] truncate">
                        <button
                          onClick={() => setSelectedScan(s)}
                          className="text-left hover:text-blue-600 dark:hover:text-cyan-400 truncate w-full"
                        >
                          {s.url}
                        </button>
                      </td>
                      <td className="py-3 px-4 text-slate-500">{s.scanMode}</td>
                      <td className={`py-3 px-4 font-semibold ${meta.textClass}`}>{meta.label}</td>
                      <td className="py-3 px-4 font-mono tabular-nums text-right">
                        {s.riskScore}/100
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-500">
                        {s.createdAt ? new Date(s.createdAt).toLocaleString() : '—'}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                        {s._id && (
                          <>
                            <button
                              type="button"
                              onClick={() => handleDownloadPdf(s._id!)}
                              className="text-blue-600 dark:text-cyan-400 hover:underline font-medium"
                            >
                              PDF
                            </button>
                            <button
                              onClick={() => handleDelete(s._id!)}
                              className="text-slate-400 hover:text-red-500 inline-flex items-center"
                              aria-label="Delete scan"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
            <span className="font-mono text-slate-500 tabular-nums">
              Page {page} of {totalPages} ({sorted.length} records)
            </span>
            <div className="flex gap-2">
              <button
                disabled={page === 1}
                onClick={() => setPage((p) => p - 1)}
                className="px-3 py-1 rounded border border-slate-300 dark:border-slate-700 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                disabled={page === totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="px-3 py-1 rounded border border-slate-300 dark:border-slate-700 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Detail Modal */}
      {selectedScan && (
        <div className="fixed inset-0 z-50 bg-black/55 flex items-center justify-center p-4">
          <div className="max-w-xl w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] p-6 space-y-4 max-h-[85vh] overflow-y-auto">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="text-xs font-mono text-slate-500">{selectedScan.hostname}</div>
                <h3 className="font-display text-lg font-bold">
                  Assessment · {selectedScan.riskScore}/100
                </h3>
              </div>
              <button
                onClick={() => setSelectedScan(null)}
                className="text-xs font-semibold text-slate-500"
              >
                Close
              </button>
            </div>
            <div className="p-3 rounded bg-slate-100 dark:bg-[#0B0F17] font-mono text-xs break-all">
              {selectedScan.url}
            </div>
            <p className="text-sm text-slate-700 dark:text-slate-300">
              {selectedScan.explanation.summary}
            </p>
            <div className="space-y-1.5 text-xs">
              <div className="font-semibold">Indicators</div>
              {selectedScan.indicators.map((i) => (
                <div key={i.id} className="text-slate-600 dark:text-slate-400">
                  • <span className="font-medium text-slate-800 dark:text-slate-200">{i.label}:</span>{' '}
                  {i.detail}
                </div>
              ))}
            </div>
            {selectedScan.explanation.recommendations.length > 0 && (
              <div className="space-y-1.5 text-xs">
                <div className="font-semibold">Recommended Protective Actions</div>
                {selectedScan.explanation.recommendations.map((rec) => (
                  <div key={rec} className="text-slate-600 dark:text-slate-400">
                    • {rec}
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-end gap-3 pt-2">
              <button
                onClick={() => {
                  const target = selectedScan.url;
                  setSelectedScan(null);
                  onOpenScanInWorkspace(target);
                }}
                className="px-4 py-2 rounded-md bg-blue-600 text-white text-xs font-semibold"
              >
                Re-Inspect Live
              </button>
              {selectedScan._id && (
                <button
                  type="button"
                  onClick={() => handleDownloadPdf(selectedScan._id!)}
                  className="px-4 py-2 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-semibold"
                >
                  Download PDF
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
