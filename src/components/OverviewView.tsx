import { useState, type FormEvent } from 'react';
import { ArrowRight, CheckCheck, ExternalLink, Search, ShieldAlert } from 'lucide-react';
import type {
  ClickedLinkRecord,
  DashboardStats,
  ScanResponsePayload,
  SecurityAlert,
} from '../shared/types.ts';
import { RiskMeter, SeverityText, VerdictLabel, formatShortTime } from './VerdictLabel.tsx';

interface OverviewViewProps {
  stats: DashboardStats | null;
  recentLinks: ClickedLinkRecord[];
  alerts: SecurityAlert[];
  loading: boolean;
  onScanUrl: (url: string) => Promise<ScanResponsePayload>;
  onSelectRecord: (record: ClickedLinkRecord) => void;
  onAcknowledgeAlert: (id: number) => Promise<void>;
  onNavigateTab: (tab: 'history' | 'sandbox' | 'threats' | 'setup') => void;
}

const SAMPLE_TEST_URLS = [
  { label: 'Known Phishing', url: 'https://paypal-secure-verify-account.tk/login' },
  { label: 'Raw IP Harvester', url: 'http://198.51.100.42/portal/invoice-login.php' },
  { label: 'Typosquatting', url: 'https://paypa1-resolution-center.com/dispute' },
  { label: 'Django Docs (Safe)', url: 'https://www.django-rest-framework.org/' },
];

export function OverviewView({
  stats,
  recentLinks,
  alerts,
  loading,
  onScanUrl,
  onSelectRecord,
  onAcknowledgeAlert,
  onNavigateTab,
}: OverviewViewProps) {
  const [urlInput, setUrlInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [lastResult, setLastResult] = useState<ScanResponsePayload | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  const unackAlerts = alerts.filter((a) => !a.acknowledged);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setScanning(true);
    setScanError(null);
    try {
      const res = await onScanUrl(urlInput.trim());
      setLastResult(res);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setScanning(false);
    }
  };

  const handleQuickSample = async (sampleUrl: string) => {
    setUrlInput(sampleUrl);
    setScanning(true);
    setScanError(null);
    try {
      const res = await onScanUrl(sampleUrl);
      setLastResult(res);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Metric strip: the coloured left rail tells you the category at a glance */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          {
            label: 'Links checked',
            value: stats?.total_links_scanned ?? 0,
            note: `Average scan ${stats?.avg_scan_duration_ms?.toFixed(1) ?? '0.0'} ms`,
            rail: 'border-l-brand-600',
            valueColor: 'text-slate-900',
          },
          {
            label: 'Threats blocked',
            value: stats?.malicious_blocked ?? 0,
            note: 'Stopped before the page loaded',
            rail: 'border-l-red-600',
            valueColor: 'text-red-700',
          },
          {
            label: 'Warnings shown',
            value: stats?.suspicious_warned ?? 0,
            note: 'Flagged as suspicious',
            rail: 'border-l-amber-500',
            valueColor: 'text-amber-700',
          },
          {
            label: 'Known threats',
            value: stats?.active_threat_signatures ?? 0,
            note: 'Active signatures in the database',
            rail: 'border-l-slate-400',
            valueColor: 'text-slate-900',
          },
        ].map((m) => (
          <div
            key={m.label}
            className={`bg-white border border-slate-200 border-l-4 ${m.rail} rounded-lg p-5`}
          >
            <div className="text-sm font-medium text-slate-600">{m.label}</div>
            <div className={`mt-2 text-3xl font-display font-bold tabular-nums ${m.valueColor}`}>
              {loading && !stats ? '—' : m.value}
            </div>
            <div className="mt-1 text-xs text-slate-500">{m.note}</div>
          </div>
        ))}
      </div>

      {/* Scanner: the one dark, memorable block on an otherwise quiet page */}
      <section className="bg-ink-900 text-white rounded-xl p-6 sm:p-8">
        <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-3 mb-6">
          <div>
            <h2 className="text-xl sm:text-2xl font-display font-bold">Is this link safe?</h2>
            <p className="text-sm text-slate-300 mt-1 max-w-xl">
              Paste any link. RiskWise checks it against known threats and common scam tricks, then saves the result in your history.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigateTab('sandbox')}
            className="inline-flex items-center gap-1.5 text-sm font-semibold text-teal-300 hover:text-teal-200 whitespace-nowrap shrink-0"
          >
            Try the click sandbox
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <label htmlFor="quick-url-scanner-input" className="sr-only">
              URL to scan
            </label>
            <Search className="w-5 h-5 text-slate-400 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              id="quick-url-scanner-input"
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste a link, e.g. https://login-microsoftonline-verify.com/auth"
              className="w-full h-14 pl-12 pr-4 text-sm font-mono bg-ink-800 border border-white/15 rounded-lg text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-teal-400/40 focus:border-teal-400"
            />
          </div>
          <button
            type="submit"
            disabled={scanning || !urlInput.trim()}
            className="h-14 px-8 text-base font-semibold text-ink-900 bg-teal-300 hover:bg-teal-200 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            {scanning ? 'Checking…' : 'Check link'}
          </button>
        </form>

        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>Try an example:</span>
          {SAMPLE_TEST_URLS.map((item) => (
            <button
              key={item.url}
              type="button"
              onClick={() => handleQuickSample(item.url)}
              className="rounded-full border border-white/15 bg-white/5 px-3 py-1.5 text-slate-200 hover:bg-white/15 transition-colors whitespace-nowrap"
            >
              {item.label}
            </button>
          ))}
        </div>

        {scanError && (
          <div className="mt-5 p-3 border border-red-400/40 bg-red-500/10 rounded-lg text-sm text-red-200">
            {scanError}
          </div>
        )}

        {lastResult && (
          <div className="mt-6 pt-6 border-t border-white/10 grid gap-5 md:grid-cols-[1fr_auto] md:items-center">
            <div className="space-y-3 min-w-0">
              <div className="flex items-center gap-3 flex-wrap">
                <VerdictLabel verdict={lastResult.record.verdict} />
                <span className="text-sm text-slate-300">
                  Action taken: <span className="font-semibold text-white">{lastResult.record.action_taken}</span>
                </span>
                <span className="text-xs text-slate-400 tabular-nums">
                  {lastResult.record.scan_duration_ms.toFixed(2)} ms
                </span>
              </div>

              <div className="max-w-md">
                <div className="flex items-baseline justify-between mb-1.5">
                  <span className="text-xs text-slate-400">Risk score</span>
                  <span className="font-display text-2xl font-bold tabular-nums">
                    {lastResult.record.risk_score}
                    <span className="text-sm font-medium text-slate-400"> / 100</span>
                  </span>
                </div>
                <RiskMeter score={lastResult.record.risk_score} onDark />
              </div>

              <div className="font-mono text-xs text-slate-300 truncate">
                {lastResult.record.normalized_url}
              </div>
              {lastResult.record.matched_threats.length > 0 && (
                <div className="text-sm text-red-300">
                  Matches a known threat: {lastResult.record.matched_threats[0].indicator} (from {lastResult.record.matched_threats[0].source_feed})
                </div>
              )}
              {lastResult.record.matched_threats.length === 0 && lastResult.record.heuristic_flags.length > 0 && (
                <div className="text-sm text-amber-300">
                  Warning sign: {lastResult.record.heuristic_flags[0].detail}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => onSelectRecord(lastResult.record)}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-sm font-medium text-white border border-white/20 hover:bg-white/10 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              See why
              <ExternalLink className="w-4 h-4" />
            </button>
          </div>
        )}
      </section>

      {/* Active Real-Time Threat Alerts */}
      {unackAlerts.length > 0 && (
        <section className="bg-white border border-red-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-red-100 bg-red-50/50 flex items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-red-600 shrink-0" />
              <h2 className="text-sm font-semibold text-slate-900">
                Threat alerts needing review ({unackAlerts.length})
              </h2>
            </div>
          </div>
          <div className="divide-y divide-slate-200">
            {unackAlerts.slice(0, 5).map((alert) => (
              <div
                key={alert.id}
                className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-slate-50/60 transition-colors"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2 text-xs">
                    <SeverityText severity={alert.severity} />
                    <span className="text-slate-300" aria-hidden="true">·</span>
                    <span className="text-slate-600">{alert.threat_type}</span>
                    <span className="text-slate-300" aria-hidden="true">·</span>
                    <span className="font-mono text-slate-500 tabular-nums">
                      {formatShortTime(alert.created_at)}
                    </span>
                  </div>
                  <div className="text-sm font-medium text-slate-900">{alert.title}</div>
                  <div className="text-xs text-slate-600 font-mono truncate">{alert.url}</div>
                </div>
                <button
                  type="button"
                  onClick={() => onAcknowledgeAlert(alert.id)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-200 bg-white hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <CheckCheck className="w-3.5 h-3.5 text-slate-500" />
                  Acknowledge
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Recent Click Audit Table */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Recent links</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Every link your extension or scanner has checked, newest first.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigateTab('history')}
            className="text-xs font-semibold text-brand-700 hover:text-brand-800 whitespace-nowrap shrink-0"
          >
            View all history
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-6">Time</th>
                <th className="py-2.5 px-4">Link</th>
                <th className="py-2.5 px-4">Source</th>
                <th className="py-2.5 px-4">Verdict</th>
                <th className="py-2.5 px-4 text-right">Risk</th>
                <th className="py-2.5 px-6 text-right">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {loading && recentLinks.length === 0 ? (
                Array.from({ length: 4 }).map((_, i) => (
                  <tr key={i} className="h-11">
                    <td className="px-6 py-2.5" colSpan={6}>
                      <div className="h-4 bg-slate-100 rounded w-full animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : recentLinks.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 px-6 text-center text-sm text-slate-500">
                    Nothing checked yet. Paste a link above to run your first scan.
                  </td>
                </tr>
              ) : (
                recentLinks.slice(0, 8).map((rec) => (
                  <tr
                    key={rec.id}
                    onClick={() => onSelectRecord(rec)}
                    className="h-11 hover:bg-slate-50 cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-6 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                      {formatShortTime(rec.clicked_at)}
                    </td>
                    <td className="py-2.5 px-4 max-w-md">
                      <div className="font-mono text-xs font-medium text-slate-900 truncate">
                        {rec.domain}
                      </div>
                      <div className="font-mono text-xs text-slate-500 truncate">{rec.url}</div>
                    </td>
                    <td className="py-2.5 px-4 text-xs text-slate-600 whitespace-nowrap">
                      {rec.client_source === 'browser_extension'
                        ? 'Extension'
                        : rec.client_source === 'web_sandbox'
                          ? 'Sandbox'
                          : 'Manual'}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <VerdictLabel verdict={rec.verdict} />
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono text-xs font-medium text-slate-900 tabular-nums whitespace-nowrap">
                      {rec.risk_score}
                    </td>
                    <td className="py-2.5 px-6 text-right text-xs font-medium text-slate-700 whitespace-nowrap">
                      {rec.action_taken}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
