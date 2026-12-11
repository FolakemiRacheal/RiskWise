import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Globe,
  Plus,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  ClickedLinkRecord,
  DashboardStats,
  ScanResponsePayload,
} from '../shared/types.ts';
import { VerdictLabel, formatShortTime } from './VerdictLabel.tsx';

interface ExtensionSandboxViewProps {
  stats: DashboardStats | null;
  recentLogs: ClickedLinkRecord[];
  onInterceptClick: (
    url: string,
    sourcePageUrl: string,
    anchorText: string,
  ) => Promise<ScanResponsePayload>;
  onOverrideBlocked: (recordId: number) => Promise<void>;
  onToggleProtection: (enabled: boolean) => Promise<void>;
}

interface SimulatedLinkItem {
  id: string;
  sender: string;
  subject: string;
  anchorText: string;
  url: string;
  hint: string;
}

const INITIAL_SIMULATED_LINKS: SimulatedLinkItem[] = [
  {
    id: 'sim-1',
    sender: 'Django Software Foundation',
    subject: 'Django REST Framework 3.15 Serializer Reference',
    anchorText: 'Read Official DRF ViewSets Documentation',
    url: 'https://www.django-rest-framework.org/api-guide/viewsets/',
    hint: 'Trusted documentation domain',
  },
  {
    id: 'sim-2',
    sender: 'IT Security Support <noreply@m365-alert.example>',
    subject: 'Urgent: Your Microsoft 365 session token has expired',
    anchorText: 'Re-authenticate Corporate Account Immediately',
    url: 'https://login-microsoftonline-verify.com/oauth2/authorize?tenant=corp',
    hint: 'Known OpenPhish credential harvester',
  },
  {
    id: 'sim-3',
    sender: 'Accounts Payable',
    subject: 'Wire Receipt #8841 — Review Required',
    anchorText: 'Open Invoice Portal (198.51.100.42)',
    url: 'http://198.51.100.42/portal/invoice-login.php',
    hint: 'Unencrypted raw IPv4 credential lure',
  },
  {
    id: 'sim-4',
    sender: 'Browser Runtime Updater',
    subject: 'Critical Media Codec Patch Available',
    anchorText: 'Download Runtime Installer (v9.4)',
    url: 'https://cdn-update-flashplayer.xyz/downloads/codec_setup.exe',
    hint: 'Known malware dropper + .exe binary',
  },
  {
    id: 'sim-5',
    sender: 'Partner Workspace',
    subject: 'Confirm shared document access',
    anchorText: 'Verify Account Session',
    url: 'https://secure-auth-session.top/account/verify',
    hint: 'Suspicious heuristic score (high-risk TLD + auth path)',
  },
  {
    id: 'sim-6',
    sender: 'GitHub',
    subject: 'New pull request merged in encode/django-rest-framework',
    anchorText: 'View Repository on GitHub',
    url: 'https://github.com/encode/django-rest-framework',
    hint: 'Trusted developer platform',
  },
];

export function ExtensionSandboxView({
  stats,
  recentLogs,
  onInterceptClick,
  onOverrideBlocked,
  onToggleProtection,
}: ExtensionSandboxViewProps) {
  const [links, setLinks] = useState<SimulatedLinkItem[]>(INITIAL_SIMULATED_LINKS);
  const [customUrl, setCustomUrl] = useState('');
  const [customLabel, setCustomLabel] = useState('');
  const [scanningId, setScanningId] = useState<string | null>(null);
  const [browserState, setBrowserState] = useState<{
    mode: 'inbox' | 'safe_page' | 'suspicious_banner' | 'blocked_interstitial';
    activeUrl: string;
    lastScan: ScanResponsePayload | null;
  }>({
    mode: 'inbox',
    activeUrl: 'https://mail.workspace.local/inbox',
    lastScan: null,
  });

  const handleLinkClick = async (item: SimulatedLinkItem) => {
    setScanningId(item.id);
    try {
      const result = await onInterceptClick(
        item.url,
        'https://mail.workspace.local/inbox',
        item.anchorText,
      );

      if (result.should_block) {
        setBrowserState({
          mode: 'blocked_interstitial',
          activeUrl: `chrome-extension://riskwise/blocked.html?url=${encodeURIComponent(item.url)}`,
          lastScan: result,
        });
      } else if (result.record.verdict === 'SUSPICIOUS') {
        setBrowserState({
          mode: 'suspicious_banner',
          activeUrl: item.url,
          lastScan: result,
        });
      } else {
        setBrowserState({
          mode: 'safe_page',
          activeUrl: item.url,
          lastScan: result,
        });
      }
    } finally {
      setScanningId(null);
    }
  };

  const handleAddCustomLink = (e: FormEvent) => {
    e.preventDefault();
    if (!customUrl.trim()) return;
    const normalized = /^https?:\/\//i.test(customUrl.trim())
      ? customUrl.trim()
      : `https://${customUrl.trim()}`;
    const newItem: SimulatedLinkItem = {
      id: `custom-${Date.now()}`,
      sender: 'Custom Test Message',
      subject: 'User-injected test link',
      anchorText: customLabel.trim() || normalized,
      url: normalized,
      hint: 'Custom link tested via Extension Sandbox',
    };
    setLinks((prev) => [newItem, ...prev]);
    setCustomUrl('');
    setCustomLabel('');
  };

  const handleProceedOverride = async () => {
    if (!browserState.lastScan) return;
    await onOverrideBlocked(browserState.lastScan.record.id);
    setBrowserState((prev) => ({
      ...prev,
      mode: 'safe_page',
      activeUrl: prev.lastScan?.record.normalized_url || prev.activeUrl,
    }));
  };

  const protectionOn = stats?.protection_enabled ?? true;

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      {/* Simulated Browser Tab + Content Script Interception */}
      <div className="xl:col-span-8 bg-white border border-slate-200 rounded-xl overflow-hidden">
        {/* Browser Chrome Address Bar */}
        <div className="px-4 py-3 bg-slate-100 border-b border-slate-200 flex items-center gap-3">
          <button
            type="button"
            onClick={() =>
              setBrowserState({
                mode: 'inbox',
                activeUrl: 'https://mail.workspace.local/inbox',
                lastScan: browserState.lastScan,
              })
            }
            disabled={browserState.mode === 'inbox'}
            className="p-1.5 rounded-md text-slate-600 hover:bg-slate-200 disabled:opacity-40 transition-colors"
            aria-label="Back to simulated inbox"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div className="flex-1 flex items-center gap-2 px-3 py-1.5 bg-white border border-slate-200 rounded-lg min-w-0">
            <Globe className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span className="font-mono text-xs text-slate-700 truncate">
              {browserState.activeUrl}
            </span>
          </div>
          <span className="text-xs font-medium text-slate-600 whitespace-nowrap shrink-0">
            {protectionOn ? 'Extension Active' : 'Protection Paused'}
          </span>
        </div>

        {/* Browser Viewport */}
        {browserState.mode === 'blocked_interstitial' && browserState.lastScan ? (
          <div className="p-8 bg-red-50/60 min-h-[460px] flex items-center justify-center">
            <div className="max-w-lg w-full bg-white border border-red-200 rounded-xl p-7 space-y-5">
              <div className="flex items-center gap-2.5 text-red-700 text-xs font-semibold">
                <ShieldAlert className="w-4 h-4" />
                <span>
                  {browserState.lastScan.record.verdict} · Risk{' '}
                  {browserState.lastScan.record.risk_score}/100 · Intercepted before page load
                </span>
              </div>
              <h3 className="text-xl font-display font-semibold text-slate-900">
                Navigation blocked for your safety
              </h3>
              <p className="text-sm text-slate-600 leading-relaxed">
                {browserState.lastScan.record.matched_threats[0]?.description ||
                  browserState.lastScan.record.heuristic_flags[0]?.detail ||
                  'This destination matched high-risk indicators in your threat database.'}
              </p>
              <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg font-mono text-xs text-red-700 break-all">
                {browserState.lastScan.record.url}
              </div>
              <div className="flex flex-wrap items-center gap-3 pt-2">
                <button
                  type="button"
                  onClick={() =>
                    setBrowserState({
                      mode: 'inbox',
                      activeUrl: 'https://mail.workspace.local/inbox',
                      lastScan: browserState.lastScan,
                    })
                  }
                  className="px-4 py-2 text-xs font-semibold text-white bg-brand-700 hover:bg-brand-800 rounded-lg transition-colors whitespace-nowrap"
                >
                  Go Back to Safety
                </button>
                <button
                  type="button"
                  onClick={handleProceedOverride}
                  className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap"
                >
                  Proceed Anyway (Log Override)
                </button>
              </div>
            </div>
          </div>
        ) : browserState.mode === 'safe_page' && browserState.lastScan ? (
          <div className="p-8 min-h-[460px] space-y-5">
            <div className="p-4 border border-emerald-200 bg-emerald-50/50 rounded-lg flex items-center justify-between gap-4">
              <div className="flex items-center gap-2.5 text-xs text-emerald-800">
                <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" />
                <span>
                  RiskWise cleared navigation in{' '}
                  <strong className="font-mono tabular-nums">
                    {browserState.lastScan.record.scan_duration_ms.toFixed(2)} ms
                  </strong>{' '}
                  (Action: {browserState.lastScan.record.action_taken})
                </span>
              </div>
              <button
                type="button"
                onClick={() =>
                  setBrowserState({
                    mode: 'inbox',
                    activeUrl: 'https://mail.workspace.local/inbox',
                    lastScan: browserState.lastScan,
                  })
                }
                className="text-xs font-semibold text-slate-900 hover:underline whitespace-nowrap"
              >
                Return to Inbox
              </button>
            </div>
            <div className="border border-slate-200 rounded-lg p-6 space-y-2">
              <div className="text-xs text-slate-500 font-mono">
                {browserState.lastScan.record.domain}
              </div>
              <h3 className="text-lg font-semibold text-slate-900">
                Simulated Safe Destination Loaded
              </h3>
              <p className="text-sm text-slate-600">
                The click event was captured by content.js, scanned via POST /api/links/scan/, and logged to your persistent click history ledger.
              </p>
            </div>
          </div>
        ) : (
          <div className="p-6 space-y-5">
            {browserState.mode === 'suspicious_banner' && browserState.lastScan && (
              <div className="p-4 border border-amber-200 bg-amber-50 rounded-lg flex items-start justify-between gap-4">
                <div className="flex items-start gap-2.5">
                  <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
                  <div className="space-y-1">
                    <div className="text-xs font-semibold text-amber-900">
                      Suspicious URL Warning — Risk {browserState.lastScan.record.risk_score}/100
                    </div>
                    <div className="text-xs text-amber-800">
                      {browserState.lastScan.record.heuristic_flags[0]?.detail ||
                        'Unusual URL structure detected.'}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    setBrowserState({
                      mode: 'inbox',
                      activeUrl: 'https://mail.workspace.local/inbox',
                      lastScan: browserState.lastScan,
                    })
                  }
                  className="text-xs font-medium text-amber-900 hover:underline whitespace-nowrap shrink-0"
                >
                  Dismiss
                </button>
              </div>
            )}

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-4 border-b border-slate-200">
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  Interactive Click-Interception Sandbox
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Click any link below to execute the extension interception flow against the live threat database.
                </p>
              </div>
            </div>

            {/* Add Custom Link Form */}
            <form onSubmit={handleAddCustomLink} className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
              <input
                type="text"
                value={customUrl}
                onChange={(e) => setCustomUrl(e.target.value)}
                placeholder="Add custom URL to test (e.g. https://evil-payload-dropper.test/bin)"
                className="sm:col-span-6 px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-brand-600 focus:bg-white"
              />
              <input
                type="text"
                value={customLabel}
                onChange={(e) => setCustomLabel(e.target.value)}
                placeholder="Link label (optional)"
                className="sm:col-span-4 px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-brand-600 focus:bg-white"
              />
              <button
                type="submit"
                disabled={!customUrl.trim()}
                className="sm:col-span-2 inline-flex items-center justify-center gap-1 px-3 py-2 text-xs font-semibold text-white bg-brand-700 hover:bg-brand-800 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" />
                Add Link
              </button>
            </form>

            {/* Simulated Inbox Rows */}
            <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg">
              {links.map((item) => (
                <div
                  key={item.id}
                  className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-50/70 transition-colors"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="text-xs text-slate-500">
                      {item.sender} · {item.hint}
                    </div>
                    <div className="text-sm font-medium text-slate-900">{item.subject}</div>
                    <button
                      type="button"
                      disabled={scanningId === item.id}
                      onClick={() => handleLinkClick(item)}
                      className="text-left text-xs font-medium text-brand-700 hover:text-brand-800 underline underline-offset-4 break-all"
                    >
                      {scanningId === item.id ? 'Scanning link in real time...' : item.anchorText}
                    </button>
                    <div className="font-mono text-[11px] text-slate-400 truncate">{item.url}</div>
                  </div>

                  <button
                    type="button"
                    disabled={scanningId === item.id}
                    onClick={() => handleLinkClick(item)}
                    className="px-3.5 py-2 text-xs font-semibold text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 self-start sm:self-center"
                  >
                    {scanningId === item.id ? 'Scanning...' : 'Click Link'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Live Browser Extension Popup Companion */}
      <div className="xl:col-span-4 bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-3 bg-slate-50/60">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-slate-900" />
            <h3 className="text-sm font-semibold text-slate-900">Extension Popup Preview</h3>
          </div>
          <button
            type="button"
            onClick={() => onToggleProtection(!protectionOn)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
              protectionOn
                ? 'bg-brand-700 text-white hover:bg-brand-800'
                : 'bg-slate-200 text-slate-700 hover:bg-slate-300'
            }`}
          >
            {protectionOn ? 'Protection On' : 'Paused'}
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="grid grid-cols-2 gap-3 pb-4 border-b border-slate-200">
            <div>
              <div className="text-xs text-slate-500">Tracked Clicks</div>
              <div className="text-lg font-display font-semibold text-slate-900 tabular-nums">
                {stats?.total_links_scanned ?? 0}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500">Threats Blocked</div>
              <div className="text-lg font-display font-semibold text-red-700 tabular-nums">
                {stats?.malicious_blocked ?? 0}
              </div>
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-500 mb-2">
              Latest Extension Intercepts
            </div>
            <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg max-h-[340px] overflow-y-auto">
              {recentLogs.slice(0, 8).map((log) => (
                <div key={log.id} className="p-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-medium text-slate-900 truncate">
                      {log.domain}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                      {formatShortTime(log.clicked_at)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <VerdictLabel verdict={log.verdict} />
                    <span className="font-mono text-xs text-slate-500 tabular-nums">
                      Score {log.risk_score} · {log.action_taken}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
