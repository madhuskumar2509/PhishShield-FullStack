import React, { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { Globe2, Search } from 'lucide-react';
import { apiFetch } from '../lib/api';

interface ThreatIntelData {
  domain: string;
  rootDomain: string;
  provider: string;
  status: 'verified' | 'unavailable' | 'inconclusive' | 'rate-limited';
  maliciousCount: number;
  suspiciousCount: number;
  harmlessCount: number;
  undetectedCount: number;
  categories: string[];
  registrar?: string;
  createdDate?: string;
  resolvedIps: string[];
  checkedAt: string;
  note: string;
  vendorFindings: Array<{ engine: string; category: string; result: string }>;
  graph: {
    nodes: Array<{ id: string; label: string; type: string; risk?: string }>;
    edges: Array<{ source: string; target: string; label: string }>;
  };
}

export function ThreatIntelPage() {
  const [target, setTarget] = useState('paypal.com.verify-account-update-982.top');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [intel, setIntel] = useState<ThreatIntelData | null>(null);
  const [selectedNode, setSelectedNode] = useState<{ label: string; type: string } | null>(null);
  const cyContainerRef = useRef<HTMLDivElement | null>(null);

  const runLookup = async (val?: string) => {
    const q = (val ?? target).trim();
    if (!q) return;
    setLoading(true);
    setError(null);
    setSelectedNode(null);
    try {
      const res = await apiFetch<{ intel: ThreatIntelData }>('/api/threat-intel/lookup', {
        method: 'POST',
        body: JSON.stringify({ target: q }),
      });
      setIntel(res.intel);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runLookup('paypal.com.verify-account-update-982.top');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!intel || !cyContainerRef.current) return;

    const elements = [
      ...intel.graph.nodes.map((n) => ({
        data: { id: n.id, label: n.label, type: n.type, risk: n.risk || 'neutral' },
      })),
      ...intel.graph.edges.map((e, idx) => ({
        data: { id: `edge-${idx}`, source: e.source, target: e.target, label: e.label },
      })),
    ];

    const cy = cytoscape({
      container: cyContainerRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': '#2563EB',
            label: 'data(label)',
            color: '#94A3B8',
            'font-size': '10px',
            'font-family': 'JetBrains Mono, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 6,
            width: 28,
            height: 28,
          },
        },
        {
          selector: 'node[type="brand-target"], node[type="vendor-flag"]',
          style: { 'background-color': '#DC2626' },
        },
        {
          selector: 'node[type="ip"]',
          style: { 'background-color': '#06B6D4' },
        },
        {
          selector: 'node[type="registrar"]',
          style: { 'background-color': '#D97706' },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': '#475569',
            'target-arrow-color': '#475569',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(label)',
            'font-size': '9px',
            color: '#64748B',
            'text-rotation': 'autorotate',
          },
        },
      ],
      layout: { name: 'cose', padding: 30, animate: false },
    });

    cy.on('tap', 'node', (evt) => {
      const data = evt.target.data();
      setSelectedNode({ label: data.label, type: data.type });
    });

    return () => {
      cy.destroy();
    };
  }, [intel]);

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4">
        <div>
          <h2 className="font-display text-lg font-bold flex items-center gap-2">
            <Globe2 className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
            Threat Intelligence & Infrastructure Graph
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Inspects VirusTotal domain reputation (when configured), public RDAP registration
            records, DNS resolution, and BrandGuard relationships using Cytoscape.js.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            runLookup();
          }}
          className="flex flex-col sm:flex-row gap-2.5"
        >
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="Enter domain or URL..."
              className="w-full pl-9 pr-3 py-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0F17] font-mono text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold whitespace-nowrap"
          >
            {loading ? 'Querying...' : 'Lookup Intelligence'}
          </button>
        </form>
      </div>

      {error && (
        <div className="p-3 rounded-md border border-red-300 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {intel && (
        <div className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-display font-semibold text-sm">
                Domain Relationship Graph
              </span>
              <span className="font-mono text-slate-500">
                {intel.graph.nodes.length} nodes · {intel.graph.edges.length} edges
              </span>
            </div>
            <div
              ref={cyContainerRef}
              className="h-80 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17]"
            />
            {selectedNode && (
              <div className="text-xs font-mono text-slate-600 dark:text-slate-300">
                Selected [{selectedNode.type}]: {selectedNode.label}
              </div>
            )}
          </div>

          <div className="lg:col-span-5 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-4">
            <div>
              <div className="text-xs text-slate-500">Reputation Provider</div>
              <div className="font-display font-semibold text-sm mt-0.5">{intel.provider}</div>
              <div className="text-xs font-mono text-slate-500 mt-1">
                Status: {intel.status} · Checked {new Date(intel.checkedAt).toLocaleTimeString()}
              </div>
            </div>

            <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] text-xs text-slate-600 dark:text-slate-300">
              {intel.note}
            </div>

            <div className="grid grid-cols-3 gap-3 text-center">
              <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800">
                <div className="text-[11px] text-slate-500">Malicious</div>
                <div className="font-mono text-lg font-bold tabular-nums text-red-600 dark:text-red-400">
                  {intel.maliciousCount}
                </div>
              </div>
              <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800">
                <div className="text-[11px] text-slate-500">Suspicious</div>
                <div className="font-mono text-lg font-bold tabular-nums text-amber-600 dark:text-amber-400">
                  {intel.suspiciousCount}
                </div>
              </div>
              <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800">
                <div className="text-[11px] text-slate-500">Harmless</div>
                <div className="font-mono text-lg font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
                  {intel.harmlessCount}
                </div>
              </div>
            </div>

            <div className="space-y-1.5 text-xs">
              <div>
                <span className="text-slate-500">Root Domain: </span>
                <span className="font-mono">{intel.rootDomain}</span>
              </div>
              <div>
                <span className="text-slate-500">Registrar: </span>
                <span>{intel.registrar || 'Unavailable'}</span>
              </div>
              <div>
                <span className="text-slate-500">Registration Date: </span>
                <span className="font-mono">{intel.createdDate || 'Unavailable'}</span>
              </div>
              <div>
                <span className="text-slate-500">Resolved Public IPs: </span>
                <span className="font-mono">
                  {intel.resolvedIps.length > 0 ? intel.resolvedIps.join(', ') : 'None resolved'}
                </span>
              </div>
            </div>

            {intel.vendorFindings.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold text-slate-500 mb-2">Flagging Engines</h4>
                <div className="space-y-1 text-xs font-mono">
                  {intel.vendorFindings.map((vf) => (
                    <div key={vf.engine} className="flex justify-between">
                      <span>{vf.engine}</span>
                      <span className="text-red-500">{vf.result}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
