import React, { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../lib/api';

interface BrandGuardResponse {
  analysis: {
    inputHostname: string;
    inputRootDomain: string;
    isOfficialVerified: boolean;
    suspectedBrand: string | null;
    officialDomain: string | null;
    category: string | null;
    similarityScore: number;
    status: 'none' | 'suspected' | 'high-similarity';
    differences: string[];
    disclaimer: string;
  };
  officialRegistryCount: number;
}

interface VerifiedBrandItem {
  brand: string;
  category: string;
  officialDomains: string[];
}

export function BrandGuardPage() {
  const [target, setTarget] = useState('amaz0n-security-verify-billing.xyz');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<BrandGuardResponse['analysis'] | null>(null);
  const [registry, setRegistry] = useState<VerifiedBrandItem[]>([]);
  const [registryFilter, setRegistryFilter] = useState('');

  useEffect(() => {
    apiFetch<{ brands: VerifiedBrandItem[] }>('/api/brandguard/registry')
      .then((res) => setRegistry(res.brands))
      .catch(() => undefined);
    runCheck('amaz0n-security-verify-billing.xyz');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const runCheck = async (val?: string) => {
    const query = (val ?? target).trim();
    if (!query) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<BrandGuardResponse>('/api/brandguard/analyze', {
        method: 'POST',
        body: JSON.stringify({ target: query }),
      });
      setResult(res.analysis);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runCheck();
  };

  const renderCharDiff = (suspect: string, official: string) => {
    return (
      <div className="font-mono text-sm tracking-wide flex flex-wrap gap-0.5">
        {suspect.split('').map((ch, idx) => {
          const differs = official[idx] !== ch;
          return (
            <span
              key={`${ch}-${idx}`}
              className={
                differs
                  ? 'px-1 py-0.5 rounded bg-red-100 text-red-700 dark:bg-red-950/70 dark:text-red-300 font-semibold'
                  : 'px-0.5 py-0.5 text-slate-800 dark:text-slate-200'
              }
            >
              {ch}
            </span>
          );
        })}
      </div>
    );
  };

  const filteredBrands = registry.filter(
    (b) =>
      b.brand.toLowerCase().includes(registryFilter.toLowerCase()) ||
      b.officialDomains.some((d) => d.includes(registryFilter.toLowerCase()))
  );

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4">
        <div>
          <h2 className="font-display text-lg font-bold">BrandGuard Impersonation Detector</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Compares submitted hostnames against verified e-commerce, banking, and payment domains
            using edit-distance similarity, subdomain spoofing checks, and lookalike normalization.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="Enter domain or URL (e.g. paypa1-resolution-center.com)"
              className="w-full pl-9 pr-3 py-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] font-mono text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold whitespace-nowrap"
          >
            {loading ? 'Comparing...' : 'Compare Domain'}
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-500">
          <span>Samples:</span>
          {[
            'amaz0n-security-verify-billing.xyz',
            'paypal.com.verify-account-update-982.top',
            'paypa1-resolution-center-case-4410.com',
            'www.chase.com',
          ].map((sample) => (
            <button
              key={sample}
              type="button"
              onClick={() => {
                setTarget(sample);
                runCheck(sample);
              }}
              className="font-mono underline hover:text-blue-600 dark:hover:text-cyan-400"
            >
              {sample}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-md border border-red-300 bg-red-50 dark:bg-red-950/30 dark:border-red-900 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {result && (
        <div className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mb-1">
                  Impersonation Assessment
                </div>
                <h3 className="font-display text-xl font-bold flex items-center gap-2">
                  {result.isOfficialVerified ? (
                    <>
                      <CheckCircle2 className="w-5 h-5 text-emerald-500" />
                      <span>Verified Official Domain ({result.suspectedBrand})</span>
                    </>
                  ) : result.status !== 'none' ? (
                    <>
                      <ShieldAlert className="w-5 h-5 text-amber-500" />
                      <span>
                        Suspected {result.suspectedBrand} Impersonation (
                        {Math.round(result.similarityScore * 100)}% Match)
                      </span>
                    </>
                  ) : (
                    <>
                      <ShieldCheck className="w-5 h-5 text-slate-400" />
                      <span>No Major Brand Impersonation Detected</span>
                    </>
                  )}
                </h3>
              </div>
              <div className="font-mono text-right tabular-nums">
                <div className="text-xs text-slate-500">Similarity</div>
                <div className="text-lg font-bold">
                  {Math.round(result.similarityScore * 100)}%
                </div>
              </div>
            </div>

            {/* Side-by-side comparison */}
            <div className="grid sm:grid-cols-2 gap-4 pt-2">
              <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] space-y-2">
                <div className="text-[11px] font-semibold text-slate-500">Submitted Hostname</div>
                {result.officialDomain
                  ? renderCharDiff(result.inputHostname, result.officialDomain)
                  : <div className="font-mono text-sm break-all">{result.inputHostname}</div>}
                <div className="text-xs text-slate-500 font-mono">
                  Root: {result.inputRootDomain}
                </div>
              </div>

              <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] space-y-2">
                <div className="text-[11px] font-semibold text-slate-500">
                  Official Reference Domain
                </div>
                <div className="font-mono text-sm font-semibold text-emerald-600 dark:text-emerald-400 flex items-center gap-2">
                  <span>{result.officialDomain || 'No closely matched brand'}</span>
                </div>
                <div className="text-xs text-slate-500">
                  {result.category ? `Category: ${result.category}` : 'Unlisted domain'}
                </div>
              </div>
            </div>

            <div className="space-y-2">
              <h4 className="text-xs font-semibold text-slate-500">Detected Differences</h4>
              {result.differences.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No character substitutions or brand tokens matched protected brands.
                </p>
              ) : (
                <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
                  {result.differences.map((d) => (
                    <li key={d} className="flex items-start gap-2">
                      <ArrowRight className="w-3.5 h-3.5 text-blue-500 shrink-0 mt-0.5" />
                      <span>{d}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] text-xs text-slate-600 dark:text-slate-400">
              {result.disclaimer}
            </div>
          </div>

          {/* Verified Official Domain Directory */}
          <div className="lg:col-span-5 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-col">
            <div className="flex items-center justify-between gap-3 mb-3">
              <h3 className="font-display text-sm font-semibold">
                Verified Official Domain Registry ({registry.length})
              </h3>
            </div>
            <input
              type="text"
              value={registryFilter}
              onChange={(e) => setRegistryFilter(e.target.value)}
              placeholder="Filter protected brands..."
              className="w-full px-3 py-2 mb-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] text-xs focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
            <div className="flex-1 max-h-80 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
              {filteredBrands.map((item) => (
                <div key={item.brand} className="py-2.5 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-slate-800 dark:text-slate-100">
                      {item.brand}
                    </div>
                    <div className="text-[11px] text-slate-500">{item.category}</div>
                  </div>
                  <div className="font-mono text-right text-slate-600 dark:text-slate-300">
                    {item.officialDomains[0]}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
