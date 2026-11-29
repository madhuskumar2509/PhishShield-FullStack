import React, { useCallback, useEffect, useState } from 'react';
import { FileWarning } from 'lucide-react';
import { AppRoute } from '../components/WorkspaceShell';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import { ThreatReportItem } from '../types/phishshield';

export function ReportsPage({ onNavigate }: { onNavigate: (route: AppRoute) => void }) {
  const { user } = useAuth();
  const [reports, setReports] = useState<ThreatReportItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [url, setUrl] = useState('');
  const [category, setCategory] = useState('brand-impersonation');
  const [severity, setSeverity] = useState('high');
  const [description, setDescription] = useState('');
  const [evidenceNote, setEvidenceNote] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'warn' | 'err'; text: string } | null>(
    null
  );

  const loadReports = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    try {
      const res = await apiFetch<{ reports: ThreatReportItem[] }>('/api/reports');
      setReports(res.reports);
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  if (!user) {
    return (
      <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] max-w-lg mx-auto text-center space-y-4">
        <h2 className="font-display text-xl font-bold">Sign in to Submit Threat Reports</h2>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Authenticated reporting prevents spam submissions and lets you track administrator
          verification status.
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

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{
        duplicateDetected: boolean;
        message?: string;
      }>('/api/reports', {
        method: 'POST',
        body: JSON.stringify({ url, category, severity, description, evidenceNote }),
      });
      if (res.duplicateDetected) {
        setFeedback({ type: 'warn', text: res.message || 'Duplicate domain report recorded.' });
      } else {
        setFeedback({ type: 'ok', text: 'Report submitted for analyst review.' });
        setUrl('');
        setDescription('');
        setEvidenceNote('');
      }
      await loadReports();
    } catch (err) {
      setFeedback({ type: 'err', text: (err as Error).message });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="grid lg:grid-cols-12 gap-6">
      <form
        onSubmit={handleSubmit}
        className="lg:col-span-5 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4"
      >
        <div>
          <h2 className="font-display text-base font-bold flex items-center gap-2">
            <FileWarning className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
            Report Suspicious Website
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Submitted reports undergo administrator review before verification. Duplicate domains are
            automatically grouped.
          </p>
        </div>

        {feedback && (
          <div
            className={`p-3 rounded-md border text-xs ${
              feedback.type === 'ok'
                ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/30 dark:text-emerald-200'
                : feedback.type === 'warn'
                ? 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-200'
                : 'border-red-300 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/30 dark:text-red-200'
            }`}
          >
            {feedback.text}
          </div>
        )}

        <div>
          <label className="block text-xs font-medium mb-1">Suspicious URL</label>
          <input
            type="text"
            required
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example-phish.xyz/login"
            className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] font-mono text-xs"
          />
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium mb-1">Threat Category</label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-xs"
            >
              <option value="brand-impersonation">Brand Impersonation</option>
              <option value="ecommerce-fraud">E-Commerce Fraud</option>
              <option value="credential-harvesting">Credential Harvesting</option>
              <option value="quishing">QR Phishing</option>
              <option value="smishing">SMS Phishing</option>
              <option value="other">Other</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Severity</label>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-xs"
            >
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium mb-1">Description (min 10 chars)</label>
          <textarea
            rows={4}
            required
            minLength={10}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Describe where the link was encountered and what brand or payment flow it mimics..."
            className="w-full p-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-xs"
          />
        </div>

        <div>
          <label className="block text-xs font-medium mb-1">Optional Evidence / Notes</label>
          <input
            type="text"
            value={evidenceNote}
            onChange={(e) => setEvidenceNote(e.target.value)}
            placeholder="Message subject, header domain, or reference ID"
            className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-xs"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="w-full py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold"
        >
          {submitting ? 'Submitting...' : 'Submit Threat Report'}
        </button>
      </form>

      <div className="lg:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h3 className="font-display text-sm font-semibold">
            Submitted Reports & Investigation Status
          </h3>
        </div>
        {loading ? (
          <div className="p-6 text-xs text-slate-500">Loading reports...</div>
        ) : reports.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No threat reports submitted yet.
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {reports.map((rep) => (
              <div key={rep._id} className="p-4 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {rep.normalizedDomain}
                  </span>
                  <span className="font-mono uppercase font-semibold text-blue-600 dark:text-cyan-400">
                    {rep.status}
                  </span>
                </div>
                <p className="text-slate-600 dark:text-slate-300">{rep.description}</p>
                <div className="text-[11px] text-slate-500 font-mono">
                  {rep.category} · {rep.severity} · {new Date(rep.createdAt).toLocaleString()}
                  {rep.duplicateCount > 0 && ` · +${rep.duplicateCount} duplicate(s)`}
                </div>
                {rep.adminNotes && (
                  <div className="text-[11px] text-slate-500">
                    Reviewer note: {rep.adminNotes}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
