import React, { useState } from 'react';
import { Lock, MailWarning } from 'lucide-react';
import { getClassificationMeta, RiskGauge } from '../components/RiskGauge';
import { apiFetch } from '../lib/api';
import { UrlScanResult } from '../types/phishshield';

interface HighlightSpan {
  start: number;
  end: number;
  text: string;
  category: string;
  reason: string;
}

interface MessageAssessment {
  channel: 'email' | 'sms';
  riskScore: number;
  classification: 'low-risk' | 'suspicious' | 'high-risk';
  privacyNotice: string;
  highlights: HighlightSpan[];
  senderNotes: string[];
  extractedUrls: UrlScanResult[];
  matchedCategories: string[];
  recommendations: string[];
}

const SAMPLE_EMAIL = `Dear valued user,

Urgent notice: Your PayPal account has been suspended due to unusual activity. Within 24 hours you must confirm your OTP and verify your password to avoid permanent restriction.

Review and unlock here: https://paypal.com.verify-account-update-982.top/webapps/mpp/signin

Sincerely,
Security Department`;

const SAMPLE_SMS = `[DHL Express] Final notice: Your parcel has a $1.99 customs fee pending. Act now to avoid return: http://dhl-express-customs-fee-payment.click/track/parcel-9941/pay`;

export function MessageAnalyzerPage({
  onOpenScanInWorkspace,
}: {
  onOpenScanInWorkspace: (url: string) => void;
}) {
  const [channel, setChannel] = useState<'email' | 'sms'>('email');
  const [sender, setSender] = useState('security@paypal-support-desk.top');
  const [content, setContent] = useState(SAMPLE_EMAIL);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [assessment, setAssessment] = useState<MessageAssessment | null>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (content.trim().length < 5) {
      setError('Paste at least 5 characters of email or SMS text.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ assessment: MessageAssessment }>('/api/scans/message', {
        method: 'POST',
        body: JSON.stringify({ channel, sender, content }),
      });
      setAssessment(res.assessment);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  const renderHighlightedText = () => {
    if (!assessment) return null;
    const spans = assessment.highlights;
    if (spans.length === 0) {
      return <p className="whitespace-pre-wrap text-sm leading-relaxed">{content}</p>;
    }

    const parts: React.ReactNode[] = [];
    let cursor = 0;
    for (let i = 0; i < spans.length; i++) {
      const sp = spans[i];
      if (sp.start > cursor) {
        parts.push(<span key={`t-${i}`}>{content.slice(cursor, sp.start)}</span>);
      }
      parts.push(
        <mark
          key={`m-${i}`}
          title={`${sp.category}: ${sp.reason}`}
          className="px-1 py-0.5 rounded bg-red-100 text-red-800 dark:bg-red-950/80 dark:text-red-200 border border-red-300 dark:border-red-800/80"
        >
          {content.slice(sp.start, sp.end)}
        </mark>
      );
      cursor = sp.end;
    }
    if (cursor < content.length) {
      parts.push(<span key="tail">{content.slice(cursor)}</span>);
    }
    return <div className="whitespace-pre-wrap text-sm leading-relaxed">{parts}</div>;
  };

  return (
    <div className="space-y-6">
      <div className="p-4 rounded-lg border border-blue-200 dark:border-blue-900/60 bg-blue-50/70 dark:bg-blue-950/20 flex items-center gap-3 text-xs text-blue-900 dark:text-blue-200">
        <Lock className="w-4 h-4 shrink-0" />
        <span>
          Privacy protection enabled: submitted email and SMS text is inspected in memory and is
          never persisted in the database by default.
        </span>
      </div>

      <div className="grid lg:grid-cols-12 gap-6">
        <form
          onSubmit={handleAnalyze}
          className="lg:col-span-6 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4"
        >
          <div className="flex items-center justify-between gap-3">
            <h2 className="font-display text-base font-bold flex items-center gap-2">
              <MailWarning className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
              Email & SMS Phishing Analyzer
            </h2>
            <div className="inline-flex p-1 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]">
              {(['email', 'sms'] as const).map((ch) => (
                <button
                  key={ch}
                  type="button"
                  onClick={() => setChannel(ch)}
                  className={`px-3 py-1 rounded text-xs font-semibold uppercase ${
                    channel === ch
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {ch}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
              Sender Address or Phone (Optional)
            </label>
            <input
              type="text"
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder="e.g. billing@amaz0n-support.xyz"
              className="w-full px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] font-mono text-xs focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="text-xs font-medium text-slate-600 dark:text-slate-400">
                Message Content
              </label>
              <div className="flex items-center gap-3 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setChannel('email');
                    setSender('security@paypal-support-desk.top');
                    setContent(SAMPLE_EMAIL);
                  }}
                  className="text-blue-600 dark:text-cyan-400 hover:underline"
                >
                  Load Email Sample
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setChannel('sms');
                    setSender('+1-555-0199');
                    setContent(SAMPLE_SMS);
                  }}
                  className="text-blue-600 dark:text-cyan-400 hover:underline"
                >
                  Load SMS Sample
                </button>
              </div>
            </div>
            <textarea
              rows={9}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Paste suspicious email or SMS text..."
              className="w-full p-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>

          {error && (
            <div className="p-3 rounded-md border border-red-300 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-semibold"
          >
            {loading ? 'Analyzing Message...' : 'Analyze Message & Extract URLs'}
          </button>
        </form>

        {/* Results Pane */}
        <div className="lg:col-span-6 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-5">
          {!assessment ? (
            <div className="h-full min-h-[320px] flex flex-col items-center justify-center text-center text-sm text-slate-500 space-y-2">
              <MailWarning className="w-8 h-8 text-slate-400" />
              <p className="max-w-xs">
                Submit an email or SMS message to highlight social-engineering triggers and inspect
                embedded links.
              </p>
            </div>
          ) : (
            <>
              <div className="flex flex-col sm:flex-row items-center gap-6 pb-4 border-b border-slate-200 dark:border-slate-800">
                <RiskGauge
                  score={assessment.riskScore}
                  classification={assessment.classification}
                  size={150}
                />
                <div className="space-y-2 text-xs flex-1">
                  <div className="font-semibold text-sm">
                    Matched Vectors: {assessment.matchedCategories.length}
                  </div>
                  <div className="text-slate-600 dark:text-slate-400">
                    {assessment.matchedCategories.join(' · ') || 'No social-engineering cues flagged'}
                  </div>
                  {assessment.senderNotes.map((n) => (
                    <div key={n} className="text-amber-600 dark:text-amber-400 font-medium">
                      {n}
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-500 mb-2">
                  Highlighted Suspicious Content ({assessment.highlights.length} spans)
                </h3>
                <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] max-h-56 overflow-y-auto">
                  {renderHighlightedText()}
                </div>
              </div>

              {assessment.extractedUrls.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-slate-500">
                    Extracted URLs ({assessment.extractedUrls.length})
                  </h3>
                  <div className="space-y-2">
                    {assessment.extractedUrls.map((u) => {
                      const meta = getClassificationMeta(u.classification);
                      return (
                        <div
                          key={u.url}
                          className="p-3 rounded-md border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="font-mono truncate">{u.url}</div>
                            <div className={`${meta.textClass} font-medium mt-0.5`}>
                              {meta.label} · {u.riskScore}/100
                            </div>
                          </div>
                          <button
                            onClick={() => onOpenScanInWorkspace(u.url)}
                            className="shrink-0 text-blue-600 dark:text-cyan-400 font-semibold hover:underline"
                          >
                            Inspect
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              <div>
                <h3 className="text-xs font-semibold text-slate-500 mb-1.5">Recommendations</h3>
                <ul className="space-y-1 text-xs text-slate-600 dark:text-slate-300">
                  {assessment.recommendations.map((r) => (
                    <li key={r}>• {r}</li>
                  ))}
                </ul>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
