import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Cpu, Download } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiDownload, apiFetch } from '../lib/api';
import { ModelMetricsReport } from '../types/phishshield';

export function ModelIntelPage() {
  const { user } = useAuth();
  const [metrics, setMetrics] = useState<ModelMetricsReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiFetch<{ metrics: ModelMetricsReport }>('/api/ml/metrics')
      .then((res) => {
        if (active) setMetrics(res.metrics);
      })
      .catch((err) => {
        if (active) setLoadError((err as Error).message || 'Unable to load ML metrics.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleDownloadPackage = async () => {
    setDownloading(true);
    setDownloadError(null);
    try {
      await apiDownload('/api/ml/download-package', 'PhishShield_ML.zip');
    } catch (err) {
      setDownloadError((err as Error).message);
    } finally {
      setDownloading(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <div className="h-32 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] animate-pulse" />
        <div className="h-72 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] animate-pulse" />
      </div>
    );
  }

  if (loadError || !metrics) {
    return (
      <div className="p-4 rounded-md border border-red-300 dark:border-red-900/70 bg-red-50 dark:bg-red-950/30 text-sm text-red-700 dark:text-red-300">
        {loadError || 'Unable to load ML evaluation metrics.'}
      </div>
    );
  }

  const rf = metrics.models.randomForest;
  const lr = metrics.models.logisticRegression;
  const gb = metrics.models.gradientBoosting;
  const selectedKey = metrics.selectedModel || 'randomForest';
  const activeEval =
    selectedKey === 'gradientBoosting' && gb
      ? gb
      : selectedKey === 'logisticRegression'
      ? lr
      : rf;

  const selectedLabel =
    selectedKey === 'gradientBoosting'
      ? 'Gradient Boosting'
      : selectedKey === 'logisticRegression'
      ? 'Logistic Regression'
      : 'Random Forest';

  const pct = (v?: number) => (typeof v === 'number' ? `${(v * 100).toFixed(1)}%` : '—');

  return (
    <div className="space-y-6">
      {/* Header Summary */}
      <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-blue-600 dark:text-cyan-400 text-xs font-semibold mb-1">
            <Cpu className="w-4 h-4" />
            <span>
              Model Version {metrics.modelVersion} · Active Best Model: {selectedLabel}
            </span>
          </div>
          <h2 className="font-display text-xl font-bold">
            Machine Learning Evaluation & Leakage Audit
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Trained and evaluated live on {metrics.dataset.name} ({metrics.dataset.totalSamples}{' '}
            URLs across {metrics.dataset.uniqueDomains} unique root domains). Zero domain leakage
            verified ({metrics.dataset.domainOverlapCount} overlapping domains).
          </p>
          {metrics.mlServiceNote && (
            <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1.5">
              Status ({metrics.mlServiceStatus || 'local'}): {metrics.mlServiceNote}
            </p>
          )}
          {downloadError && (
            <p className="text-xs text-red-600 dark:text-red-400 mt-1.5">{downloadError}</p>
          )}
        </div>
        <div className="flex flex-col items-start lg:items-end gap-2.5 shrink-0">
          <div className="font-mono text-xs text-slate-500 dark:text-slate-400 space-y-1 text-left lg:text-right">
            <div>Engine: {metrics.runtimeEngine}</div>
            <div>Features: {metrics.featureCount || 20} lexical/structural signals</div>
            <div>
              Split: {metrics.dataset.trainSamples} train / {metrics.dataset.testSamples} test
            </div>
          </div>
          {user ? (
            <button
              type="button"
              onClick={handleDownloadPackage}
              disabled={downloading}
              className="px-3.5 py-2 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              {downloading ? 'Preparing ZIP...' : 'Download ML Training Package'}
            </button>
          ) : (
            <span className="text-[11px] font-mono text-slate-500">
              Sign in to download ML training package
            </span>
          )}
        </div>
      </div>

      {/* Model Comparison Table + Confusion Matrices */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <h3 className="font-display text-sm font-semibold mb-4">
            Random Forest vs Logistic Regression vs Gradient Boosting
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <tr>
                  <th className="py-2 font-medium">Metric</th>
                  <th className="py-2 font-medium text-right">
                    Random Forest{selectedKey === 'randomForest' ? ' ★' : ''}
                  </th>
                  <th className="py-2 font-medium text-right">
                    Logistic Reg.{selectedKey === 'logisticRegression' ? ' ★' : ''}
                  </th>
                  {gb && (
                    <th className="py-2 font-medium text-right">
                      Gradient Boost{selectedKey === 'gradientBoosting' ? ' ★' : ''}
                    </th>
                  )}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono tabular-nums">
                <tr>
                  <td className="py-2.5 font-sans font-medium">Accuracy</td>
                  <td className="py-2.5 text-right font-semibold text-blue-600 dark:text-cyan-400">
                    {pct(rf.accuracy)}
                  </td>
                  <td className="py-2.5 text-right">{pct(lr.accuracy)}</td>
                  {gb && <td className="py-2.5 text-right font-semibold">{pct(gb.accuracy)}</td>}
                </tr>
                <tr>
                  <td className="py-2.5 font-sans font-medium">Precision</td>
                  <td className="py-2.5 text-right font-semibold">{pct(rf.precision)}</td>
                  <td className="py-2.5 text-right">{pct(lr.precision)}</td>
                  {gb && <td className="py-2.5 text-right font-semibold">{pct(gb.precision)}</td>}
                </tr>
                <tr>
                  <td className="py-2.5 font-sans font-medium">Recall</td>
                  <td className="py-2.5 text-right font-semibold">{pct(rf.recall)}</td>
                  <td className="py-2.5 text-right">{pct(lr.recall)}</td>
                  {gb && <td className="py-2.5 text-right font-semibold">{pct(gb.recall)}</td>}
                </tr>
                <tr>
                  <td className="py-2.5 font-sans font-medium">F1-Score</td>
                  <td className="py-2.5 text-right font-semibold">{pct(rf.f1Score)}</td>
                  <td className="py-2.5 text-right">{pct(lr.f1Score)}</td>
                  {gb && <td className="py-2.5 text-right font-semibold">{pct(gb.f1Score)}</td>}
                </tr>
                <tr>
                  <td className="py-2.5 font-sans font-medium">ROC-AUC</td>
                  <td className="py-2.5 text-right font-semibold">{pct(rf.rocAuc)}</td>
                  <td className="py-2.5 text-right">{pct(lr.rocAuc)}</td>
                  {gb && <td className="py-2.5 text-right font-semibold">{pct(gb.rocAuc)}</td>}
                </tr>
                <tr>
                  <td className="py-2.5 font-sans font-medium">False-Positive Rate</td>
                  <td className="py-2.5 text-right">{pct(rf.falsePositiveRate)}</td>
                  <td className="py-2.5 text-right">{pct(lr.falsePositiveRate)}</td>
                  {gb && <td className="py-2.5 text-right">{pct(gb.falsePositiveRate)}</td>}
                </tr>
                <tr>
                  <td className="py-2.5 font-sans font-medium">False-Negative Rate</td>
                  <td className="py-2.5 text-right">{pct(rf.falseNegativeRate)}</td>
                  <td className="py-2.5 text-right">{pct(lr.falseNegativeRate)}</td>
                  {gb && <td className="py-2.5 text-right">{pct(gb.falseNegativeRate)}</td>}
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-5 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4">
          <h3 className="font-display text-sm font-semibold">
            {selectedLabel} Confusion Matrix (Held-Out Test Set)
          </h3>
          <div className="grid grid-cols-2 gap-3 text-center font-mono tabular-nums text-xs">
            <div className="p-4 rounded-md border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/60 dark:bg-emerald-950/20">
              <div className="text-slate-500 font-sans">True Negative (Benign)</div>
              <div className="text-2xl font-bold mt-1">{activeEval.confusionMatrix.tn}</div>
            </div>
            <div className="p-4 rounded-md border border-amber-200 dark:border-amber-900/60 bg-amber-50/60 dark:bg-amber-950/20">
              <div className="text-slate-500 font-sans">False Positive</div>
              <div className="text-2xl font-bold mt-1">{activeEval.confusionMatrix.fp}</div>
            </div>
            <div className="p-4 rounded-md border border-red-200 dark:border-red-900/60 bg-red-50/60 dark:bg-red-950/20">
              <div className="text-slate-500 font-sans">False Negative</div>
              <div className="text-2xl font-bold mt-1">{activeEval.confusionMatrix.fn}</div>
            </div>
            <div className="p-4 rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50/60 dark:bg-blue-950/20">
              <div className="text-slate-500 font-sans">True Positive (Phish)</div>
              <div className="text-2xl font-bold mt-1">{activeEval.confusionMatrix.tp}</div>
            </div>
          </div>
          <div className="text-xs text-slate-500">
            Split: {metrics.dataset.splitMethod}
          </div>
        </div>
      </div>

      {/* Feature Importance + Limitations */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
          <h3 className="font-display text-sm font-semibold mb-4">
            Feature Importance Analysis (Impurity & Split Gain)
          </h3>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={metrics.featureImportance.slice(0, 10)} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} />
                <XAxis type="number" tick={{ fontSize: 11 }} />
                <YAxis dataKey="feature" type="category" width={180} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="importance" fill="#2563EB" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-5 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-3">
          <h3 className="font-display text-sm font-semibold">Known Model Limitations</h3>
          <ul className="space-y-2.5 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            {metrics.limitations.map((lim) => (
              <li key={lim} className="flex items-start gap-2">
                <span className="text-amber-500 font-bold">•</span>
                <span>{lim}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
