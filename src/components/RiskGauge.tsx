import { AlertOctagon, AlertTriangle, CheckCircle2, HelpCircle } from 'lucide-react';
import { Classification } from '../types/phishshield';

export function getClassificationMeta(classification: Classification) {
  switch (classification) {
    case 'high-risk':
      return {
        label: 'High Risk',
        colorHex: '#DC2626',
        textClass: 'text-red-600 dark:text-red-400',
        surfaceClass: 'bg-red-50 border-red-200 dark:bg-red-950/40 dark:border-red-900/70',
        Icon: AlertOctagon,
      };
    case 'suspicious':
      return {
        label: 'Suspicious',
        colorHex: '#D97706',
        textClass: 'text-amber-600 dark:text-amber-400',
        surfaceClass: 'bg-amber-50 border-amber-200 dark:bg-amber-950/40 dark:border-amber-900/70',
        Icon: AlertTriangle,
      };
    case 'inconclusive':
      return {
        label: 'Unknown / Insufficient Evidence',
        colorHex: '#64748B',
        textClass: 'text-slate-600 dark:text-slate-400',
        surfaceClass: 'bg-slate-100 border-slate-300 dark:bg-slate-800/60 dark:border-slate-700',
        Icon: HelpCircle,
      };
    default:
      return {
        label: 'Low Risk',
        colorHex: '#16A34A',
        textClass: 'text-emerald-600 dark:text-emerald-400',
        surfaceClass: 'bg-emerald-50 border-emerald-200 dark:bg-emerald-950/40 dark:border-emerald-900/70',
        Icon: CheckCircle2,
      };
  }
}

export function RiskGauge({
  score,
  classification,
  size = 180,
}: {
  score: number;
  classification: Classification;
  size?: number;
}) {
  const clamped = Math.max(0, Math.min(100, score));
  const meta = getClassificationMeta(classification);
  const Icon = meta.Icon;

  const radius = 72;
  const circumference = Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  return (
    <div className="flex flex-col items-center">
      <div className="relative" style={{ width: size, height: size * 0.62 }}>
        <svg viewBox="0 0 180 110" className="w-full h-full overflow-visible">
          <path
            d="M 18 96 A 72 72 0 0 1 162 96"
            fill="none"
            stroke="currentColor"
            strokeWidth="12"
            strokeLinecap="round"
            className="text-slate-200 dark:text-slate-800"
          />
          <path
            d="M 18 96 A 72 72 0 0 1 162 96"
            fill="none"
            stroke={meta.colorHex}
            strokeWidth="12"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            style={{ transition: 'stroke-dashoffset 600ms cubic-bezier(0.16, 1, 0.3, 1)' }}
          />
        </svg>
        <div className="absolute inset-x-0 bottom-1 flex flex-col items-center">
          <span className="font-mono text-3xl font-bold tabular-nums text-slate-900 dark:text-slate-50">
            {clamped}
          </span>
          <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Risk Score / 100
          </span>
        </div>
      </div>

      <div
        className={`mt-2 inline-flex items-center gap-1.5 px-3 py-1 rounded-md border text-xs font-semibold ${meta.surfaceClass} ${meta.textClass}`}
      >
        <Icon className="w-3.5 h-3.5 shrink-0" />
        <span>{meta.label}</span>
      </div>
    </div>
  );
}
