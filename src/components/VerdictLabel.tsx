import { AlertTriangle, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { ScanVerdict, ThreatSeverity } from '../shared/types.ts';

/**
 * Verdict as a coloured pill. Colour + icon + word are all used, so the
 * meaning never depends on colour alone (good for colour-blind users).
 */
export function VerdictLabel({ verdict }: { verdict: ScanVerdict }) {
  if (verdict === 'MALICIOUS') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-red-50 px-2.5 py-1 text-xs font-semibold text-red-700 ring-1 ring-inset ring-red-200 whitespace-nowrap shrink-0">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Malicious
      </span>
    );
  }
  if (verdict === 'SUSPICIOUS') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-50 px-2.5 py-1 text-xs font-semibold text-amber-800 ring-1 ring-inset ring-amber-200 whitespace-nowrap shrink-0">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Suspicious
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2.5 py-1 text-xs font-semibold text-emerald-800 ring-1 ring-inset ring-emerald-200 whitespace-nowrap shrink-0">
      <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      Safe
    </span>
  );
}

export function SeverityText({ severity }: { severity: ThreatSeverity }) {
  const styleMap: Record<ThreatSeverity, string> = {
    CRITICAL: 'bg-red-600 text-white',
    HIGH: 'bg-red-50 text-red-700 ring-1 ring-inset ring-red-200',
    MEDIUM: 'bg-amber-50 text-amber-800 ring-1 ring-inset ring-amber-200',
    LOW: 'bg-slate-100 text-slate-600 ring-1 ring-inset ring-slate-200',
  };
  const labelMap: Record<ThreatSeverity, string> = {
    CRITICAL: 'Critical',
    HIGH: 'High',
    MEDIUM: 'Medium',
    LOW: 'Low',
  };
  return (
    <span
      className={`inline-flex rounded-full px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${styleMap[severity]}`}
    >
      {labelMap[severity]}
    </span>
  );
}

/** Horizontal 0-100 risk bar. Green below 30, amber below 70, red above. */
export function RiskMeter({
  score,
  onDark = false,
}: {
  score: number;
  onDark?: boolean;
}) {
  const safeScore = Math.max(0, Math.min(100, score));
  const color = safeScore >= 70 ? 'bg-red-500' : safeScore >= 30 ? 'bg-amber-500' : 'bg-emerald-500';
  return (
    <div
      role="meter"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={safeScore}
      aria-label="Risk score"
      className={`h-2 w-full overflow-hidden rounded-full ${onDark ? 'bg-white/15' : 'bg-slate-200'}`}
    >
      <div
        key={safeScore}
        className={`meter-fill h-full rounded-full ${color}`}
        style={{ width: `${safeScore}%` }}
      />
    </div>
  );
}

export function formatShortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatFullTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}
