import React, { useState } from 'react';
import {
  ArrowRight,
  Cpu,
  Globe2,
  Lock,
  MailWarning,
  QrCode,
  Search,
  ShieldCheck,
  ShoppingBag,
} from 'lucide-react';
import { PhishShieldLogo } from '../components/PhishShieldLogo';
import { getClassificationMeta, RiskGauge } from '../components/RiskGauge';
import { AppRoute } from '../components/WorkspaceShell';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../lib/api';
import { UrlScanResult } from '../types/phishshield';

export function LandingPage({
  onNavigate,
  onOpenScanInWorkspace,
}: {
  onNavigate: (route: AppRoute) => void;
  onOpenScanInWorkspace: (url: string) => void;
}) {
  const { user, theme, toggleTheme } = useAuth();
  const [quickUrl, setQuickUrl] = useState('');
  const [scanning, setScanning] = useState(false);
  const [quickError, setQuickError] = useState<string | null>(null);
  const [quickResult, setQuickResult] = useState<UrlScanResult | null>(null);
  const [demoCase, setDemoCase] = useState<'phishing' | 'legitimate'>('phishing');
  const [heroImgError, setHeroImgError] = useState(false);

  const runQuickScan = async (targetUrl?: string) => {
    const target = (targetUrl ?? quickUrl).trim();
    if (!target) {
      setQuickError('Enter a URL to run a live assessment.');
      return;
    }
    setScanning(true);
    setQuickError(null);
    try {
      const res = await apiFetch<{ scan: UrlScanResult }>('/api/scans/quick', {
        method: 'POST',
        body: JSON.stringify({ url: target }),
      });
      setQuickResult(res.scan);
    } catch (err) {
      setQuickError((err as Error).message);
    } finally {
      setScanning(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runQuickScan();
  };

  const demoData =
    demoCase === 'phishing'
      ? {
          url: 'https://paypal.com.verify-account-update-982.top/webapps/mpp/signin',
          score: 91,
          classification: 'high-risk' as const,
          signals: [
            'Brand token "paypal.com" embedded inside an unverified subdomain',
            'Registrable host verify-account-update-982.top uses elevated-risk .top TLD',
            'Random Forest phishing probability: 94% · Logistic Regression: 89%',
          ],
        }
      : {
          url: 'https://www.stripe.com/docs/payments/checkout',
          score: 6,
          classification: 'low-risk' as const,
          signals: [
            'Exact root domain match against verified BrandGuard registry (stripe.com)',
            'No Punycode, IP host, @ obfuscation, or suspicious TLD anomalies',
            'Random Forest phishing probability: 4% · Logistic Regression: 6%',
          ],
        };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100">
      {/* Strict 3-Zone Top Bar */}
      <header className="sticky top-0 z-40 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#0B0F17]/95 backdrop-blur-sm">
        <div className="max-w-[1200px] mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <button
            onClick={() => onNavigate('landing')}
            className="flex items-center gap-2.5 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded-md"
          >
            <PhishShieldLogo className="w-7 h-7 shrink-0" />
            <span className="font-display font-bold text-lg tracking-tight text-slate-900 dark:text-slate-50">
              PhishShield
            </span>
          </button>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600 dark:text-slate-300">
            <a
              href="#quick-scanner"
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Scanner
            </a>
            <a
              href="#capabilities"
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Capabilities
            </a>
            <button
              onClick={() => onNavigate('lab')}
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Security Lab
            </button>
            <button
              onClick={() => onNavigate('model-intel')}
              className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Model Intel
            </button>
          </nav>

          <div className="flex items-center shrink-0">
            <button
              onClick={() => onNavigate(user ? 'dashboard' : 'login')}
              className="px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
            >
              {user ? 'Open Console' : 'Sign In'}
            </button>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section id="quick-scanner" className="relative soc-grid-bg border-b border-slate-200 dark:border-slate-800/80">
        <div className="max-w-[1200px] mx-auto px-6 py-16 lg:py-20 grid lg:grid-cols-12 gap-10 items-stretch">
          <div className="lg:col-span-7 flex flex-col justify-center">
            <p className="text-xs font-medium tracking-wide text-blue-600 dark:text-cyan-400 mb-3">
              Explainable Phishing Defense · E-Commerce Security Engineering
            </p>
            <h1
              className="font-display font-extrabold tracking-tight text-slate-900 dark:text-slate-50 leading-[1.08] mb-5"
              style={{ fontSize: 'clamp(2.25rem, 4.2vw, 3.75rem)', textWrap: 'balance' }}
            >
              Detect. Defend. Stay Ahead.
            </h1>
            <p className="text-base sm:text-lg text-slate-600 dark:text-slate-300 leading-relaxed max-w-2xl mb-8">
              Inspect suspicious URLs, detect brand impersonation and QR lures, trace domain
              infrastructure, and practice remediation inside an isolated e-commerce security lab.
            </p>

            {/* Live Quick Scanner Form */}
            <form
              onSubmit={handleSubmit}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-col sm:flex-row gap-2"
            >
              <div className="relative flex-1 flex items-center">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 pointer-events-none" />
                <input
                  type="text"
                  value={quickUrl}
                  onChange={(e) => setQuickUrl(e.target.value)}
                  placeholder="Enter a suspicious URL (e.g. https://amaz0n-billing.xyz/login)"
                  aria-label="URL to scan"
                  className="w-full pl-9 pr-3 py-2.5 bg-transparent font-mono text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={scanning}
                className="px-5 py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-60 text-white text-sm font-semibold transition-colors whitespace-nowrap shrink-0 flex items-center justify-center gap-2"
              >
                {scanning ? 'Analyzing...' : 'Analyze URL'}
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>

            <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-500 dark:text-slate-400">
              <span>Try sample:</span>
              <button
                type="button"
                onClick={() => {
                  const sample = 'https://paypal.com.verify-account-update-982.top/webapps/mpp/signin';
                  setQuickUrl(sample);
                  runQuickScan(sample);
                }}
                className="font-mono underline decoration-slate-300 dark:decoration-slate-700 hover:text-blue-600 dark:hover:text-cyan-400 transition-colors"
              >
                paypal.com.verify-account-update-982.top
              </button>
              <span aria-hidden="true">·</span>
              <button
                type="button"
                onClick={() => {
                  const sample = 'https://www.stripe.com/docs/payments/checkout';
                  setQuickUrl(sample);
                  runQuickScan(sample);
                }}
                className="font-mono underline decoration-slate-300 dark:decoration-slate-700 hover:text-blue-600 dark:hover:text-cyan-400 transition-colors"
              >
                stripe.com/docs/payments
              </button>
            </div>

            {quickError && (
              <div className="mt-4 p-3 rounded-md border border-red-300 dark:border-red-900/70 bg-red-50 dark:bg-red-950/30 text-sm text-red-700 dark:text-red-300">
                {quickError}
              </div>
            )}

            {quickResult && (
              <div className="mt-6 p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] grid sm:grid-cols-12 gap-5 items-center">
                <div className="sm:col-span-5 flex justify-center">
                  <RiskGauge
                    score={quickResult.riskScore}
                    classification={quickResult.classification}
                    size={165}
                  />
                </div>
                <div className="sm:col-span-7 space-y-2.5">
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                    {quickResult.hostname}
                  </div>
                  <p className="text-sm text-slate-700 dark:text-slate-200 leading-relaxed">
                    {quickResult.explanation.summary}
                  </p>
                  <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                    Random Forest: {Math.round(quickResult.mlPrediction.randomForestProbability * 100)}%
                    {' · '}
                    Indicators: {quickResult.indicators.length}
                  </div>
                  <button
                    type="button"
                    onClick={() => onOpenScanInWorkspace(quickResult.url)}
                    className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
                  >
                    Open full investigation workspace
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Right Hero Anchor */}
          <div className="lg:col-span-5 flex flex-col">
            <div className="relative flex-1 min-h-[300px] rounded-lg overflow-hidden border border-slate-200 dark:border-slate-800 bg-[#0F1522]">
              {!heroImgError ? (
                <img
                  src="/src/assets/images/phishshield_hero_soc_1795843969332.jpg"
                  alt="PhishShield interlocking metallic security shield visual"
                  referrerPolicy="no-referrer"
                  onError={() => setHeroImgError(true)}
                  className="w-full h-full object-cover"
                />
              ) : (
                <div className="w-full h-full flex items-center justify-center p-8 bg-gradient-to-br from-slate-900 to-[#0B0F17]">
                  <PhishShieldLogo className="w-24 h-24" />
                </div>
              )}
              <div className="absolute inset-x-0 bottom-0 p-5 bg-gradient-to-t from-black/85 via-black/45 to-transparent text-white">
                <div className="text-xs font-mono text-cyan-300 mb-1">
                  Zero-SSRF Static & ML Inspection
                </div>
                <p className="text-sm text-slate-200">
                  Evaluates lexical signals, Punycode homographs, BrandGuard similarity, and
                  machine learning predictions without executing untrusted target pages.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Interactive Threat Assessment Demonstration */}
      <section className="max-w-[1200px] mx-auto px-6 py-16 border-b border-slate-200 dark:border-slate-800/80">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 mb-8">
          <div>
            <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
              How PhishShield Explains Threats
            </h2>
            <p className="mt-2 text-slate-600 dark:text-slate-400 max-w-2xl text-sm sm:text-base">
              Every verdict combines deterministic structural analysis, BrandGuard similarity, and
              calibrated Random Forest probabilities with transparent reasoning.
            </p>
          </div>

          <div className="inline-flex p-1 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] self-start">
            <button
              onClick={() => setDemoCase('phishing')}
              className={`px-3 py-1.5 rounded text-xs font-semibold transition-colors whitespace-nowrap ${
                demoCase === 'phishing'
                  ? 'bg-red-600 text-white'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Phishing Impersonation
            </button>
            <button
              onClick={() => setDemoCase('legitimate')}
              className={`px-3 py-1.5 rounded text-xs font-semibold transition-colors whitespace-nowrap ${
                demoCase === 'legitimate'
                  ? 'bg-emerald-600 text-white'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Verified Official URL
            </button>
          </div>
        </div>

        <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] grid md:grid-cols-12 gap-8 items-center">
          <div className="md:col-span-4 flex justify-center">
            <RiskGauge score={demoData.score} classification={demoData.classification} />
          </div>
          <div className="md:col-span-8 space-y-4">
            <div className="p-3 rounded-md bg-slate-100 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 font-mono text-xs sm:text-sm break-all text-slate-800 dark:text-slate-200">
              {demoData.url}
            </div>
            <ul className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
              {demoData.signals.map((sig) => (
                <li key={sig} className="flex items-start gap-2.5">
                  <span
                    className={`mt-1.5 w-1.5 h-1.5 rounded-sm shrink-0 ${
                      demoCase === 'phishing' ? 'bg-red-500' : 'bg-emerald-500'
                    }`}
                  />
                  <span>{sig}</span>
                </li>
              ))}
            </ul>
            <div className="pt-1 flex items-center gap-4 text-xs">
              <span className={getClassificationMeta(demoData.classification).textClass}>
                Classification: {getClassificationMeta(demoData.classification).label}
              </span>
              <span className="text-slate-400">·</span>
              <button
                onClick={() => onOpenScanInWorkspace(demoData.url)}
                className="font-semibold text-blue-600 dark:text-cyan-400 hover:underline"
              >
                Inspect live in URL Scanner
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Capabilities Bento Grid */}
      <section id="capabilities" className="max-w-[1200px] mx-auto px-6 py-16 border-b border-slate-200 dark:border-slate-800/80">
        <div className="mb-10">
          <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Integrated Threat & AppSec Modules
          </h2>
          <p className="mt-2 text-slate-600 dark:text-slate-400 max-w-2xl text-sm sm:text-base">
            Built for security analysts, shoppers, and software engineers to investigate phishing
            vectors end to end.
          </p>
        </div>

        <div className="grid md:grid-cols-3 gap-6">
          <div className="md:col-span-2 p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] flex flex-col justify-between">
            <div>
              <div className="flex items-center gap-2 text-blue-600 dark:text-cyan-400 mb-3">
                <Cpu className="w-5 h-5" />
                <span className="text-xs font-semibold tracking-wide">01. Machine Learning Engine</span>
              </div>
              <h3 className="font-display text-xl font-semibold text-slate-900 dark:text-slate-50 mb-2">
                Random Forest & Logistic Regression Diagnostics
              </h3>
              <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                Evaluates 18 lexical and structural URL features using a domain-grouped train/test
                split that prevents duplicate-domain leakage, paired with transparent confusion
                matrices and feature importance rankings.
              </p>
            </div>
            <div className="mt-6">
              <button
                onClick={() => onNavigate('model-intel')}
                className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
              >
                View Model Intelligence
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
            <div className="flex items-center gap-2 text-blue-600 dark:text-cyan-400 mb-3">
              <ShieldCheck className="w-5 h-5" />
              <span className="text-xs font-semibold tracking-wide">02. BrandGuard</span>
            </div>
            <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50 mb-2">
              Typosquatting & Homograph Detection
            </h3>
            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed mb-4">
              Side-by-side comparison against verified official e-commerce and banking domains,
              flagging Punycode and lookalike character substitutions.
            </p>
            <button
              onClick={() => onNavigate('brandguard')}
              className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
            >
              Launch BrandGuard
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
            <div className="flex items-center gap-2 text-blue-600 dark:text-cyan-400 mb-3">
              <MailWarning className="w-5 h-5" />
              <span className="text-xs font-semibold tracking-wide">03. Email & SMS</span>
            </div>
            <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50 mb-2">
              Inline Phishing Phrase Highlighting
            </h3>
            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed mb-4">
              Detects OTP requests, urgent account lockouts, and embedded URLs without storing
              private message bodies by default.
            </p>
            <button
              onClick={() => onNavigate('messages')}
              className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
            >
              Analyze Message
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
            <div className="flex items-center gap-2 text-blue-600 dark:text-cyan-400 mb-3">
              <QrCode className="w-5 h-5" />
              <span className="text-xs font-semibold tracking-wide">04. QuishGuard</span>
            </div>
            <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50 mb-2">
              Safe QR Payload Inspection
            </h3>
            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed mb-4">
              Decodes uploaded PNG/JPEG QR codes server-side and previews destination URLs without
              ever auto-redirecting your browser.
            </p>
            <button
              onClick={() => onNavigate('qr')}
              className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
            >
              Scan QR Image
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]">
            <div className="flex items-center gap-2 text-blue-600 dark:text-cyan-400 mb-3">
              <Globe2 className="w-5 h-5" />
              <span className="text-xs font-semibold tracking-wide">05. Threat Intel</span>
            </div>
            <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50 mb-2">
              Domain Reputation & Graph Explorer
            </h3>
            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed mb-4">
              Interactive Cytoscape.js relationship graphs connecting hosts, registrars, DNS IPs,
              and optional VirusTotal vendor telemetry.
            </p>
            <button
              onClick={() => onNavigate('threat-intel')}
              className="text-xs font-semibold text-blue-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1"
            >
              Explore Threat Graph
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </section>

      {/* ShieldMart Security Lab Introduction */}
      <section className="max-w-[1200px] mx-auto px-6 py-16">
        <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] grid lg:grid-cols-12 gap-8 items-center">
          <div className="lg:col-span-7 space-y-4">
            <div className="inline-flex items-center gap-2 text-xs font-semibold text-blue-600 dark:text-cyan-400">
              <ShoppingBag className="w-4 h-4" />
              <span>Isolated E-Commerce Security Lab</span>
            </div>
            <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
              ShieldMart Storefront & 7-Vulnerability Workbench
            </h2>
            <p className="text-sm sm:text-base text-slate-600 dark:text-slate-300 leading-relaxed">
              Explore a realistic hardware storefront alongside a controlled local simulator
              demonstrating Cross-Site Scripting, NoSQL Injection, Broken Access Control, Weak Auth,
              Insecure Sessions, Price Tampering, and Security Misconfiguration — with live
              vulnerable-versus-secured verification tests.
            </p>
            <div className="pt-2 flex flex-wrap items-center gap-3">
              <button
                onClick={() => onNavigate('lab')}
                className="px-4 py-2.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold transition-colors"
              >
                Open ShieldMart Lab
              </button>
              {!user && (
                <>
                  <button
                    onClick={() => onNavigate('register')}
                    className="px-4 py-2.5 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-sm font-semibold transition-colors"
                  >
                    Create Analyst Account
                  </button>
                  <button
                    onClick={() => onNavigate('login')}
                    className="px-4 py-2.5 text-sm font-semibold text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
                  >
                    Sign In
                  </button>
                </>
              )}
            </div>
          </div>
          <div className="lg:col-span-5">
            <div className="rounded-lg overflow-hidden border border-slate-200 dark:border-slate-800 aspect-[16/10] bg-slate-900">
              <img
                src="/src/assets/images/shieldmart_hero_desk_1795843969306.jpg"
                alt="ShieldMart minimalist hardware storefront preview"
                referrerPolicy="no-referrer"
                className="w-full h-full object-cover"
              />
            </div>
          </div>
        </div>
      </section>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0B0F17]">
        <div className="max-w-[1200px] mx-auto px-6 py-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400">
          <div className="flex items-center gap-2">
            <Lock className="w-3.5 h-3.5" />
            <span>PhishShield · Intelligent Phishing Detection & E-Commerce Security Platform</span>
          </div>
          <div className="flex items-center gap-5">
            <button onClick={toggleTheme} className="hover:text-slate-900 dark:hover:text-slate-200">
              {theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            </button>
            <button onClick={() => onNavigate('scanner')} className="hover:text-slate-900 dark:hover:text-slate-200">
              URL Scanner
            </button>
            <button onClick={() => onNavigate('lab')} className="hover:text-slate-900 dark:hover:text-slate-200">
              Security Lab
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
