import React, { useEffect, useState } from 'react';
import {
  Download,
  ExternalLink,
  MessageSquare,
  Search,
  Send,
  ShieldAlert,
  ShoppingBag,
} from 'lucide-react';
import { getClassificationMeta, RiskGauge } from '../components/RiskGauge';
import { useAuth } from '../context/AuthContext';
import { apiDownload, apiFetch } from '../lib/api';
import { UrlScanResult } from '../types/phishshield';

export function UrlScannerPage({
  prefillUrl,
  onClearPrefill,
}: {
  prefillUrl: string | null;
  onClearPrefill: () => void;
}) {
  const { user, refreshNotificationsCount } = useAuth();
  const [urlInput, setUrlInput] = useState(prefillUrl || '');
  const [scanMode, setScanMode] = useState<'standard' | 'ecommerce'>('standard');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlScanResult | null>(null);
  const [consumerNote, setConsumerNote] = useState<string | null>(null);

  const [chatQuestion, setChatQuestion] = useState('');
  const [chatHistory, setChatHistory] = useState<Array<{ q: string; a: string; source: string }>>([]);
  const [chatBusy, setChatBusy] = useState(false);

  const executeScan = async (target: string, mode: 'standard' | 'ecommerce') => {
    setLoading(true);
    setError(null);
    setConsumerNote(null);
    setChatHistory([]);
    try {
      const endpoint = mode === 'ecommerce' ? '/api/scans/ecommerce' : '/api/scans/url';
      const res = await apiFetch<{ scan: UrlScanResult; consumerGuidance?: string }>(endpoint, {
        method: 'POST',
        body: JSON.stringify({ url: target, mode }),
      });
      setResult(res.scan);
      if (res.consumerGuidance) setConsumerNote(res.consumerGuidance);
      if (user) await refreshNotificationsCount();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (prefillUrl) {
      setUrlInput(prefillUrl);
      executeScan(prefillUrl, scanMode);
      onClearPrefill();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [prefillUrl]);

  const handleScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    executeScan(urlInput.trim(), scanMode);
  };

  const handleAskAi = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!result || !chatQuestion.trim()) return;
    const q = chatQuestion.trim();
    setChatBusy(true);
    setChatQuestion('');
    try {
      const res = await apiFetch<{ answer: string; source: string }>('/api/ai/chat', {
        method: 'POST',
        body: JSON.stringify({
          question: q,
          scanContext: {
            url: result.url,
            riskScore: result.riskScore,
            classification: result.classification,
            indicators: result.indicators.map((i) => ({
              label: i.label,
              severity: i.severity,
              detail: i.detail,
            })),
            mlPrediction: result.mlPrediction,
            brandImpersonation: result.brandImpersonation,
            reputation: result.reputation,
          },
        }),
      });
      setChatHistory((prev) => [...prev, { q, a: res.answer, source: res.source }]);
    } catch (err) {
      setChatHistory((prev) => [
        ...prev,
        { q, a: `Unable to query analyst: ${(err as Error).message}`, source: 'error' },
      ]);
    } finally {
      setChatBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Scanner Input Card */}
      <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-lg font-bold">
              {scanMode === 'ecommerce'
                ? 'E-Commerce Link Verification'
                : 'Intelligent Phishing URL Scanner'}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Links are inspected statically and via ML without opening or redirecting your browser.
            </p>
          </div>
          <div className="inline-flex p-1 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] self-start">
            <button
              type="button"
              onClick={() => setScanMode('standard')}
              className={`px-3 py-1.5 rounded text-xs font-semibold transition-colors whitespace-nowrap ${
                scanMode === 'standard'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              SOC URL Scan
            </button>
            <button
              type="button"
              onClick={() => setScanMode('ecommerce')}
              className={`px-3 py-1.5 rounded text-xs font-semibold transition-colors whitespace-nowrap inline-flex items-center gap-1.5 ${
                scanMode === 'ecommerce'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              <ShoppingBag className="w-3.5 h-3.5" />
              E-Commerce Check
            </button>
          </div>
        </div>

        <form onSubmit={handleScanSubmit} className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example-merchant-verify.xyz/checkout/login"
              className="w-full pl-9 pr-3 py-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] font-mono text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-semibold whitespace-nowrap"
          >
            {loading ? 'Analyzing...' : 'Inspect URL'}
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-500 dark:text-slate-400">
          <span>Test vectors:</span>
          <button
            type="button"
            onClick={() => {
              const u = 'http://amaz0n-security-verify-billing.xyz/account/login?session=89312';
              setUrlInput(u);
              executeScan(u, scanMode);
            }}
            className="font-mono hover:text-blue-600 dark:hover:text-cyan-400 underline"
          >
            amaz0n-security-verify-billing.xyz
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => {
              const u = 'https://xn--pypal-4ve.com/cgi-bin/webscr?cmd=_login-run';
              setUrlInput(u);
              executeScan(u, scanMode);
            }}
            className="font-mono hover:text-blue-600 dark:hover:text-cyan-400 underline"
          >
            xn--pypal-4ve.com (Punycode)
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => {
              const u = 'https://www.shopify.com/pricing';
              setUrlInput(u);
              executeScan(u, scanMode);
            }}
            className="font-mono hover:text-blue-600 dark:hover:text-cyan-400 underline"
          >
            shopify.com/pricing
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-md border border-red-300 dark:border-red-900/70 bg-red-50 dark:bg-red-950/30 text-sm text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {loading && (
        <div className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-4 h-72 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] animate-pulse" />
          <div className="lg:col-span-8 h-72 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] animate-pulse" />
        </div>
      )}

      {!loading && result && (
        <div className="space-y-6">
          {consumerNote && (
            <div className="p-3.5 rounded-md border border-amber-300 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 text-xs text-amber-800 dark:text-amber-200">
              {consumerNote}
            </div>
          )}

          {/* Top Verdict Row */}
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-4 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-col items-center justify-between gap-4">
              <RiskGauge score={result.riskScore} classification={result.classification} />

              <div className="w-full pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                <div className="flex justify-between">
                  <span className="text-slate-500">Root Domain</span>
                  <span className="font-mono font-semibold">{result.rootDomain}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Selected ML Confidence</span>
                  <span className="font-mono tabular-nums font-semibold">
                    {Math.round(
                      (result.mlPrediction.confidence ??
                        Math.max(
                          result.mlPrediction.randomForestProbability,
                          1 - result.mlPrediction.randomForestProbability
                        )) * 100
                    )}
                    % ({result.mlPrediction.prediction})
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Random Forest Prob.</span>
                  <span className="font-mono tabular-nums font-semibold">
                    {Math.round(result.mlPrediction.randomForestProbability * 100)}%
                  </span>
                </div>
                {typeof result.mlPrediction.gradientBoostingProbability === 'number' && (
                  <div className="flex justify-between">
                    <span className="text-slate-500">Gradient Boosting Prob.</span>
                    <span className="font-mono tabular-nums font-semibold">
                      {Math.round(result.mlPrediction.gradientBoostingProbability * 100)}%
                    </span>
                  </div>
                )}
                <div className="flex justify-between">
                  <span className="text-slate-500">Logistic Reg. Baseline</span>
                  <span className="font-mono tabular-nums font-semibold">
                    {Math.round(result.mlPrediction.logisticRegressionProbability * 100)}%
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">ML Runtime</span>
                  <span className="font-mono text-right">
                    {result.mlPrediction.runtimeEngine === 'python-fastapi'
                      ? 'Python FastAPI'
                      : 'Local TS Ensemble'}
                    {typeof result.mlPrediction.executionTimeMs === 'number'
                      ? ` · ${result.mlPrediction.executionTimeMs} ms`
                      : ''}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Scanned At</span>
                  <span className="font-mono tabular-nums">
                    {result.createdAt ? new Date(result.createdAt).toLocaleTimeString() : 'Live'}
                  </span>
                </div>
              </div>

              {result.mlPrediction.serviceStatus &&
                result.mlPrediction.serviceStatus !== 'connected' &&
                result.mlPrediction.serviceNote && (
                  <div className="w-full p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] text-[11px] text-slate-600 dark:text-slate-400">
                    <span className="font-semibold">ML Service Note: </span>
                    {result.mlPrediction.serviceNote}
                  </div>
                )}

              {result._id && (
                <button
                  type="button"
                  onClick={() =>
                    apiDownload(`/api/scans/${result._id}/pdf`, `phishshield-report-${result._id}.pdf`).catch(
                      (err) => setError((err as Error).message)
                    )
                  }
                  className="w-full py-2 px-3 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-semibold flex items-center justify-center gap-2 transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download PDF Assessment
                </button>
              )}
            </div>

            <div className="lg:col-span-8 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-5">
              <div>
                <div className="flex items-center justify-between gap-2 mb-2">
                  <h3 className="font-display text-sm font-semibold">
                    Explainable Security Assessment
                  </h3>
                  <span className="text-xs font-mono text-slate-500">
                    Source: {result.explanation.source === 'gemini' ? 'Gemini AI Analyst' : 'Rule-Based Engine'}
                  </span>
                </div>
                <p className="text-sm text-slate-700 dark:text-slate-200 leading-relaxed">
                  {result.explanation.summary}
                </p>
              </div>

              <div className="p-3 rounded-md bg-slate-100 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 font-mono text-xs break-all text-slate-700 dark:text-slate-300 flex items-center justify-between gap-3">
                <span>{result.url}</span>
                <span className="text-[11px] text-slate-500 shrink-0 inline-flex items-center gap-1">
                  <ExternalLink className="w-3 h-3" />
                  Sandboxed (not visited)
                </span>
              </div>

              {result.explanation.hybridContributions && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2">
                    Hybrid Detection Contributions
                  </h4>
                  <div className="grid sm:grid-cols-3 gap-3 text-xs">
                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] space-y-1">
                      <div className="flex justify-between font-semibold">
                        <span>ML Classifier</span>
                        <span className="font-mono tabular-nums text-blue-600 dark:text-cyan-400">
                          +{result.explanation.hybridContributions.ml.weightedPoints} pts
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-500">
                        Weight {Math.round(result.explanation.hybridContributions.ml.weight * 100)}% ·{' '}
                        {result.explanation.hybridContributions.ml.modelUsed}
                      </div>
                      <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-snug">
                        {result.explanation.hybridContributions.ml.detail}
                      </p>
                    </div>

                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] space-y-1">
                      <div className="flex justify-between font-semibold">
                        <span>VirusTotal / Intel</span>
                        <span className="font-mono tabular-nums text-amber-600 dark:text-amber-400">
                          {result.explanation.hybridContributions.reputation.status === 'verified'
                            ? `+${result.explanation.hybridContributions.reputation.weightedPoints} pts`
                            : 'Unavailable'}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-500">
                        Weight {Math.round(result.explanation.hybridContributions.reputation.weight * 100)}% ·{' '}
                        {result.explanation.hybridContributions.reputation.status}
                      </div>
                      <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-snug">
                        {result.explanation.hybridContributions.reputation.detail}
                      </p>
                    </div>

                    <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] space-y-1">
                      <div className="flex justify-between font-semibold">
                        <span>Heuristics & BrandGuard</span>
                        <span className="font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                          +{result.explanation.hybridContributions.heuristics.weightedPoints} pts
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-500">
                        Weight {Math.round(result.explanation.hybridContributions.heuristics.weight * 100)}% · Brand:{' '}
                        {result.explanation.hybridContributions.heuristics.brandStatus}
                      </div>
                      <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-snug">
                        {result.explanation.hybridContributions.heuristics.detail}
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {(result.mlPrediction.shapContributions?.length ||
                result.mlPrediction.suspiciousComponents?.length) ? (
                <div className="grid sm:grid-cols-2 gap-4">
                  {result.mlPrediction.shapContributions &&
                    result.mlPrediction.shapContributions.length > 0 && (
                      <div>
                        <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2">
                          SHAP Feature Attribution (Top Factors)
                        </h4>
                        <div className="space-y-1.5 text-xs">
                          {result.mlPrediction.shapContributions.slice(0, 5).map((item) => (
                            <div
                              key={item.feature}
                              className="flex items-center justify-between gap-2 p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]"
                            >
                              <div className="min-w-0">
                                <div className="font-mono text-[11px] font-semibold truncate">
                                  {item.feature} = {item.value}
                                </div>
                                <div className="text-[11px] text-slate-500 truncate">
                                  {item.description}
                                </div>
                              </div>
                              <span
                                className={`font-mono text-[11px] shrink-0 font-semibold ${
                                  item.shapValue >= 0
                                    ? 'text-red-600 dark:text-red-400'
                                    : 'text-emerald-600 dark:text-emerald-400'
                                }`}
                              >
                                {item.shapValue >= 0 ? `+${item.shapValue}` : item.shapValue}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                  {result.mlPrediction.suspiciousComponents &&
                    result.mlPrediction.suspiciousComponents.length > 0 && (
                      <div>
                        <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2">
                          Extracted URL Components Flagged
                        </h4>
                        <div className="space-y-1.5 text-xs">
                          {result.mlPrediction.suspiciousComponents.slice(0, 5).map((comp, idx) => (
                            <div
                              key={`${comp.component}-${idx}`}
                              className="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono text-[11px] uppercase text-amber-600 dark:text-amber-400 font-semibold">
                                  {comp.component}
                                </span>
                                <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300 truncate max-w-[180px]">
                                  {comp.value}
                                </span>
                              </div>
                              <div className="text-[11px] text-slate-500 mt-0.5">{comp.reason}</div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                </div>
              ) : null}

              <div className="grid sm:grid-cols-2 gap-5">
                <div>
                  <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2">
                    Recommended Protective Actions
                  </h4>
                  <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
                    {result.explanation.recommendations.map((rec) => (
                      <li key={rec} className="flex items-start gap-2">
                        <span className="text-blue-500 font-bold">•</span>
                        <span>{rec}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2">
                    External Reputation & Registration
                  </h4>
                  <div className="text-xs space-y-1.5 text-slate-700 dark:text-slate-300">
                    <div>
                      <span className="text-slate-500">Provider: </span>
                      <span className="font-medium">{result.reputation.provider}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Status: </span>
                      <span className="font-mono">{result.reputation.status}</span>
                      {result.reputation.status === 'verified' && (
                        <span className="font-mono ml-2">
                          ({result.reputation.maliciousCount} malicious · {result.reputation.harmlessCount} clean)
                        </span>
                      )}
                    </div>
                    {result.reputation.registrar && (
                      <div>
                        <span className="text-slate-500">Registrar: </span>
                        <span>{result.reputation.registrar}</span>
                        {result.reputation.createdDate && (
                          <span className="font-mono text-slate-500"> · Reg {result.reputation.createdDate}</span>
                        )}
                      </div>
                    )}
                    <p className="text-[11px] text-slate-500 leading-relaxed">{result.reputation.note}</p>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Indicators + Interactive AI Analyst Chat */}
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-sm font-semibold">
                  Technical Risk Indicators ({result.indicators.length})
                </h3>
                <span className="text-xs font-mono text-slate-500">
                  {getClassificationMeta(result.classification).label}
                </span>
              </div>

              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {result.indicators.map((ind) => (
                  <div key={ind.id} className="py-3 first:pt-0 last:pb-0 flex items-start justify-between gap-4">
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {ind.label}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{ind.detail}</p>
                    </div>
                    <span
                      className={`font-mono text-[11px] uppercase shrink-0 font-semibold ${
                        ind.severity === 'high'
                          ? 'text-red-600 dark:text-red-400'
                          : ind.severity === 'medium'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-slate-500'
                      }`}
                    >
                      {ind.severity}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-5 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-col justify-between space-y-4">
              <div>
                <div className="flex items-center gap-2 mb-3">
                  <MessageSquare className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
                  <h3 className="font-display text-sm font-semibold">Ask AI Security Analyst</h3>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
                  Ask follow-up questions grounded strictly in this scan’s telemetry.
                </p>

                <div className="space-y-3 max-h-60 overflow-y-auto pr-1">
                  {chatHistory.length === 0 ? (
                    <div className="p-3 rounded-md bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                      Example: “Why did the Random Forest model flag this domain?” or “What should I
                      do if I already clicked this link?”
                    </div>
                  ) : (
                    chatHistory.map((item, idx) => (
                      <div key={idx} className="space-y-1.5 text-xs">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          Q: {item.q}
                        </div>
                        <div className="p-2.5 rounded-md bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 leading-relaxed">
                          {item.a}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <form onSubmit={handleAskAi} className="flex gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                <input
                  type="text"
                  value={chatQuestion}
                  onChange={(e) => setChatQuestion(e.target.value)}
                  placeholder="Ask about detected threats..."
                  className="flex-1 px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-xs focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
                <button
                  type="submit"
                  disabled={chatBusy}
                  className="px-3 py-2 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center gap-1"
                >
                  <Send className="w-3.5 h-3.5" />
                  Ask
                </button>
              </form>
            </div>
          </div>

          {!user && (
            <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-xs text-slate-500 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-blue-500 shrink-0" />
              <span>Sign in to save scan history, generate PDF reports, and receive security alerts.</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
