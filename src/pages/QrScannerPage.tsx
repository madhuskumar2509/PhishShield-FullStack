import React, { useState } from 'react';
import { AlertTriangle, Download, QrCode, Upload } from 'lucide-react';
import { RiskGauge } from '../components/RiskGauge';
import { apiFetch } from '../lib/api';
import { UrlScanResult } from '../types/phishshield';

interface QrScanResponse {
  result: {
    ok: boolean;
    payload: string;
    payloadType: 'url' | 'text';
    riskScore: number;
    classification: 'low-risk' | 'suspicious' | 'high-risk' | 'inconclusive';
    warning?: string;
    urlAssessment: UrlScanResult | null;
  };
}

export function QrScannerPage({
  onOpenScanInWorkspace,
}: {
  onOpenScanInWorkspace: (url: string) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [qrResult, setQrResult] = useState<QrScanResponse['result'] | null>(null);

  const handleFileChange = (selected: File | null) => {
    setError(null);
    setQrResult(null);
    if (!selected) return;
    if (!['image/png', 'image/jpeg', 'image/jpg'].includes(selected.type)) {
      setError('Only PNG and JPEG images are accepted.');
      return;
    }
    if (selected.size > 2 * 1024 * 1024) {
      setError('File exceeds the 2MB security upload limit.');
      return;
    }
    setFile(selected);
    const reader = new FileReader();
    reader.onload = () => setPreviewUrl(String(reader.result));
    reader.readAsDataURL(selected);
  };

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError('Select a PNG or JPEG QR code image first.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const formData = new FormData();
      formData.append('qrImage', file);
      const res = await apiFetch<QrScanResponse>('/api/scans/qr', {
        method: 'POST',
        body: formData,
      });
      setQrResult(res.result);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  const downloadReportJson = () => {
    if (!qrResult) return;
    const blob = new Blob([JSON.stringify(qrResult, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'quishguard-qr-report.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="grid lg:grid-cols-12 gap-6">
      <form
        onSubmit={handleScan}
        className="lg:col-span-5 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] space-y-5"
      >
        <div>
          <h2 className="font-display text-lg font-bold flex items-center gap-2">
            <QrCode className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
            QuishGuard QR Threat Scanner
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Extracts QR payloads safely on the server without ever opening or redirecting your
            browser. Accepts PNG/JPEG up to 2MB.
          </p>
        </div>

        <label className="block border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-blue-500 dark:hover:border-cyan-400 rounded-lg p-6 text-center cursor-pointer transition-colors">
          <input
            type="file"
            accept="image/png,image/jpeg"
            onChange={(e) => handleFileChange(e.target.files?.[0] || null)}
            className="hidden"
          />
          {previewUrl ? (
            <div className="space-y-2">
              <img
                src={previewUrl}
                alt="Uploaded QR code preview"
                className="max-h-44 mx-auto rounded border border-slate-200 dark:border-slate-700"
              />
              <div className="text-xs font-mono text-slate-500">{file?.name}</div>
            </div>
          ) : (
            <div className="space-y-2">
              <Upload className="w-7 h-7 mx-auto text-slate-400" />
              <div className="text-sm font-medium">Choose QR Code PNG or JPEG</div>
              <div className="text-xs text-slate-500">Magic-byte & size validated on upload</div>
            </div>
          )}
        </label>

        {error && (
          <div className="p-3 rounded-md border border-red-300 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !file}
          className="w-full py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white text-sm font-semibold"
        >
          {loading ? 'Decoding & Inspecting...' : 'Decode QR Safely'}
        </button>
      </form>

      <div className="lg:col-span-7 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
        {!qrResult ? (
          <div className="h-full min-h-[300px] flex flex-col items-center justify-center text-center text-sm text-slate-500 space-y-2">
            <QrCode className="w-9 h-9 text-slate-400" />
            <p className="max-w-sm">
              Upload a QR code image to inspect its decoded destination URL, BrandGuard score, and
              ML threat verdict without visiting the link.
            </p>
          </div>
        ) : (
          <div className="space-y-5">
            <div className="flex flex-col sm:flex-row items-center gap-6 pb-4 border-b border-slate-200 dark:border-slate-800">
              <RiskGauge
                score={qrResult.riskScore}
                classification={qrResult.classification}
                size={155}
              />
              <div className="flex-1 space-y-2 min-w-0">
                <div className="text-xs font-semibold text-slate-500">
                  Decoded Payload ({qrResult.payloadType.toUpperCase()} — Preview Only)
                </div>
                <div className="p-3 rounded-md bg-slate-100 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 font-mono text-xs break-all">
                  {qrResult.payload}
                </div>
                {qrResult.warning && (
                  <div className="flex items-center gap-1.5 text-xs text-amber-600 dark:text-amber-400">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{qrResult.warning}</span>
                  </div>
                )}
              </div>
            </div>

            {qrResult.urlAssessment && (
              <div className="space-y-3 text-xs">
                <p className="text-sm text-slate-700 dark:text-slate-300">
                  {qrResult.urlAssessment.explanation.summary}
                </p>
                <div className="flex flex-wrap gap-3">
                  <button
                    onClick={() => onOpenScanInWorkspace(qrResult.payload)}
                    className="px-3.5 py-2 rounded-md bg-blue-600 hover:bg-blue-700 text-white font-semibold"
                  >
                    Open in Full URL Scanner
                  </button>
                  <button
                    onClick={downloadReportJson}
                    className="px-3.5 py-2 rounded-md border border-slate-300 dark:border-slate-700 font-semibold inline-flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download QR Report
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
