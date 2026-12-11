import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  CheckCheck,
  Code2,
  Database,
  History,
  Menu,
  MousePointerClick,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { ClickHistoryView } from './components/ClickHistoryView.tsx';
import { ExtensionSandboxView } from './components/ExtensionSandboxView.tsx';
import { LinkInspectionDrawer } from './components/LinkInspectionDrawer.tsx';
import { OverviewView } from './components/OverviewView.tsx';
import { SetupAndCodeView } from './components/SetupAndCodeView.tsx';
import { ThreatDatabaseView } from './components/ThreatDatabaseView.tsx';
import { formatShortTime } from './components/VerdictLabel.tsx';
import { api } from './lib/api.ts';
import type {
  ClickedLinkRecord,
  DashboardStats,
  MatchType,
  ScanResponsePayload,
  ScanVerdict,
  SecurityAlert,
  ThreatSeverity,
  ThreatSignature,
  ThreatType,
} from './shared/types.ts';

type ActiveTab = 'overview' | 'history' | 'sandbox' | 'threats' | 'setup';

interface ToastNotification {
  id: string;
  title: string;
  url: string;
  verdict: ScanVerdict;
  riskScore: number;
  record: ClickedLinkRecord;
}

const ANALYST_AVATAR_PATH = '/src/assets/images/security_analyst_avatar_1795171572313.jpg';

const TAB_TITLES: Record<ActiveTab, string> = {
  overview: 'Security Overview',
  history: 'Link Click Audit Ledger',
  sandbox: 'Extension Click Sandbox',
  threats: 'Threat Signatures Database',
  setup: 'Extension & Django DRF Setup',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [history, setHistory] = useState<ClickedLinkRecord[]>([]);
  const [threats, setThreats] = useState<ThreatSignature[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);

  const [historyVerdictFilter, setHistoryVerdictFilter] = useState<'ALL' | ScanVerdict>('ALL');
  const [historySearch, setHistorySearch] = useState('');
  const [threatTypeFilter, setThreatTypeFilter] = useState('ALL');
  const [threatSearch, setThreatSearch] = useState('');

  const [inspectedRecord, setInspectedRecord] = useState<ClickedLinkRecord | null>(null);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastNotification[]>([]);
  const [avatarFailed, setAvatarFailed] = useState(false);

  const notificationsRef = useRef<HTMLDivElement | null>(null);

  const refreshCoreData = useCallback(async () => {
    try {
      const [nextStats, nextHistory, nextAlerts] = await Promise.all([
        api.getStats(),
        api.getClickHistory({
          verdict: historyVerdictFilter,
          q: historySearch,
          limit: 120,
        }),
        api.getAlerts(false),
      ]);
      setStats(nextStats);
      setHistory(nextHistory);
      setAlerts(nextAlerts);
    } finally {
      setLoading(false);
    }
  }, [historyVerdictFilter, historySearch]);

  const refreshThreats = useCallback(async () => {
    const nextThreats = await api.getThreats({
      threat_type: threatTypeFilter,
      q: threatSearch,
    });
    setThreats(nextThreats);
  }, [threatTypeFilter, threatSearch]);

  useEffect(() => {
    refreshCoreData();
  }, [refreshCoreData]);

  useEffect(() => {
    refreshThreats();
  }, [refreshThreats]);

  const pushToast = useCallback((scan: ScanResponsePayload) => {
    if (!scan.should_notify) return;
    const toastId = `${scan.record.id}-${Date.now()}`;
    const title =
      scan.alert?.title ??
      `${scan.record.verdict === 'MALICIOUS' ? 'Malicious Threat Blocked' : 'Suspicious Link Detected'} — ${scan.record.domain}`;
    setToasts((prev) =>
      [
        {
          id: toastId,
          title,
          url: scan.record.url,
          verdict: scan.record.verdict,
          riskScore: scan.record.risk_score,
          record: scan.record,
        },
        ...prev,
      ].slice(0, 4),
    );
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== toastId));
    }, 8000);
  }, []);

  // Subscribe to real-time SSE alerts (receives events from external browser extension & sandbox)
  useEffect(() => {
    const es = new EventSource('/api/alerts/stream/');
    es.addEventListener('link_scanned', (event) => {
      try {
        const data = JSON.parse(event.data) as ScanResponsePayload;
        pushToast(data);
        refreshCoreData();
        refreshThreats();
      } catch {
        // ignore malformed SSE frame
      }
    });
    es.addEventListener('record_updated', () => {
      refreshCoreData();
    });
    return () => {
      es.close();
    };
  }, [pushToast, refreshCoreData, refreshThreats]);

  // Close notification dropdown on outside click
  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (
        notificationsOpen &&
        notificationsRef.current &&
        !notificationsRef.current.contains(e.target as Node)
      ) {
        setNotificationsOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [notificationsOpen]);

  const handleScanUrl = async (
    url: string,
    sourcePageUrl = '',
    anchorText = '',
    clientSource: 'manual_scanner' | 'web_sandbox' = 'manual_scanner',
  ) => {
    const res = await api.scanUrl({
      url,
      source_page_url: sourcePageUrl,
      anchor_text: anchorText,
      client_source: clientSource,
    });
    await Promise.all([refreshCoreData(), refreshThreats()]);
    return res;
  };

  const handleAcknowledgeAlert = async (id: number) => {
    await api.acknowledgeAlert(id);
    await refreshCoreData();
  };

  const handleAcknowledgeAll = async () => {
    await api.acknowledgeAllAlerts();
    await refreshCoreData();
  };

  const handleToggleProtection = async (enabled: boolean) => {
    await api.updateSettings({ protection_enabled: enabled });
    await refreshCoreData();
  };

  const handleToggleAutoBlock = async (enabled: boolean) => {
    await api.updateSettings({ auto_block_malicious: enabled });
    await refreshCoreData();
  };

  const handleBlockDomainFromDrawer = async (domain: string) => {
    try {
      await api.createThreat({
        indicator: domain,
        match_type: 'domain_suffix',
        threat_type: 'Phishing',
        severity: 'HIGH',
        source_feed: 'Analyst Blocklist',
        description: `Manually blocked from RiskWise scan inspection on ${new Date().toLocaleDateString()}.`,
      });
    } catch {
      // Domain may already exist
    }
    await Promise.all([refreshCoreData(), refreshThreats()]);
  };

  const handleDeleteRecord = async (id: number) => {
    await api.deleteClickRecord(id);
    if (inspectedRecord?.id === id) {
      setInspectedRecord(null);
    }
    await refreshCoreData();
  };

  const handleOverrideBlocked = async (recordId: number) => {
    await api.overrideClickRecord(recordId);
    await refreshCoreData();
  };

  const handleCreateThreat = async (payload: {
    indicator: string;
    match_type: MatchType;
    threat_type: ThreatType;
    severity: ThreatSeverity;
    source_feed: string;
    description: string;
  }) => {
    await api.createThreat(payload);
    await Promise.all([refreshThreats(), refreshCoreData()]);
  };

  const handleToggleThreat = async (id: number, active: boolean) => {
    await api.updateThreat(id, { is_active: active });
    await Promise.all([refreshThreats(), refreshCoreData()]);
  };

  const handleDeleteThreat = async (id: number) => {
    await api.deleteThreat(id);
    await Promise.all([refreshThreats(), refreshCoreData()]);
  };

  const handleFocusScanner = () => {
    setActiveTab('overview');
    setTimeout(() => {
      document.getElementById('quick-url-scanner-input')?.focus();
    }, 50);
  };

  const unackCount = alerts.filter((a) => !a.acknowledged).length;

  const navItems: Array<{ id: ActiveTab; label: string; icon: typeof Activity }> = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'history', label: 'Click History', icon: History },
    { id: 'sandbox', label: 'Extension Sandbox', icon: MousePointerClick },
    { id: 'threats', label: 'Threat Database', icon: Database },
    { id: 'setup', label: 'Extension & DRF', icon: Code2 },
  ];

  return (
    <div className="min-h-screen bg-paper text-slate-900 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-900/30 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Left Workspace Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-ink-900 text-slate-300 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-white/10 flex items-center justify-between">
          <a
            href="#overview"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('overview');
            }}
            className="flex items-center gap-2.5 text-lg font-display font-bold tracking-tight text-white whitespace-nowrap shrink-0"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-brand-600 shrink-0"><Shield className="w-4 h-4 text-white" /></span>
            <span>RiskWise</span>
          </a>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="p-1.5 text-slate-400 hover:text-white lg:hidden"
            aria-label="Close navigation"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-white/10 text-white shadow-[inset_3px_0_0_0_var(--color-brand-600)]'
                    : 'text-slate-400 hover:text-white hover:bg-white/5'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {item.id === 'history' && stats && (
                  <span
                    className={`font-mono text-xs tabular-nums ${
                      active ? 'text-slate-200' : 'text-slate-500'
                    }`}
                  >
                    {stats.total_links_scanned}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Real-Time Guard Controls */}
        <div className="px-4 py-4 border-t border-white/10 space-y-3">
          <div className="text-xs font-semibold text-slate-400">Guard Controls</div>
          <label className="flex items-center justify-between gap-2 cursor-pointer">
            <span className="text-xs text-slate-300">Real-time scanning</span>
            <input
              type="checkbox"
              checked={stats?.protection_enabled ?? true}
              onChange={(e) => handleToggleProtection(e.target.checked)}
              className="h-4 w-4 rounded border-slate-500 bg-ink-700 accent-teal-500"
            />
          </label>
          <label className="flex items-center justify-between gap-2 cursor-pointer">
            <span className="text-xs text-slate-300">Auto-block malicious</span>
            <input
              type="checkbox"
              checked={stats?.auto_block_malicious ?? true}
              onChange={(e) => handleToggleAutoBlock(e.target.checked)}
              className="h-4 w-4 rounded border-slate-500 bg-ink-700 accent-teal-500"
            />
          </label>
        </div>

        {/* Analyst Profile */}
        <div className="px-4 py-3.5 border-t border-white/10 flex items-center gap-3">
          {!avatarFailed ? (
            <img
              src={ANALYST_AVATAR_PATH}
              alt="Security analyst profile"
              referrerPolicy="no-referrer"
              onError={() => setAvatarFailed(true)}
              className="w-8 h-8 rounded-full object-cover border border-white/20 shrink-0"
            />
          ) : (
            <div className="w-8 h-8 rounded-full bg-brand-700 text-white text-xs font-semibold flex items-center justify-center shrink-0">
              SA
            </div>
          )}
          <div className="min-w-0">
            <div className="text-xs font-semibold text-white truncate">Security Console</div>
            <div className="text-[11px] text-slate-400 truncate">DRF + Extension Sync</div>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Header Bar (SaaS Breadcrumb Contract) */}
        <header className="h-16 bg-white/80 backdrop-blur border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="p-2 -ml-2 text-slate-600 hover:text-slate-900 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 hidden sm:inline whitespace-nowrap">Workspace</span>
              <span className="text-slate-300 hidden sm:inline" aria-hidden="true">/</span>
              <h1 className="font-display font-semibold text-slate-900 truncate">
                {TAB_TITLES[activeTab]}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {/* Real-Time Notifications Popover */}
            <div className="relative" ref={notificationsRef}>
              <button
                type="button"
                onClick={() => setNotificationsOpen((prev) => !prev)}
                className="relative p-2 text-slate-600 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors"
                aria-label="Threat notifications"
              >
                <Bell className="w-4 h-4" />
                {unackCount > 0 && (
                  <span className="absolute -top-0.5 -right-0.5 min-w-[18px] h-[18px] px-1 bg-red-600 text-white text-[10px] font-mono font-semibold rounded-full flex items-center justify-center tabular-nums">
                    {unackCount}
                  </span>
                )}
              </button>

              {notificationsOpen && (
                <div className="absolute right-0 mt-2 w-80 sm:w-96 bg-white border border-slate-200 rounded-xl shadow-lg z-50 overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900">
                      Real-Time Threat Alerts ({unackCount} unread)
                    </span>
                    {unackCount > 0 && (
                      <button
                        type="button"
                        onClick={handleAcknowledgeAll}
                        className="inline-flex items-center gap-1 text-xs font-medium text-brand-700 hover:text-brand-800"
                      >
                        <CheckCheck className="w-3.5 h-3.5" />
                        Mark all read
                      </button>
                    )}
                  </div>
                  <div className="max-h-80 overflow-y-auto divide-y divide-slate-200">
                    {alerts.length === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-500">
                        No threat notifications yet.
                      </div>
                    ) : (
                      alerts.slice(0, 12).map((alert) => (
                        <div
                          key={alert.id}
                          className={`p-3.5 space-y-1 ${
                            alert.acknowledged ? 'bg-white' : 'bg-red-50/40'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-900 truncate">
                              {alert.title}
                            </span>
                            <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                              {formatShortTime(alert.created_at)}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 truncate">
                            {alert.url}
                          </div>
                          <div className="flex items-center justify-between pt-1">
                            <span className="text-[11px] text-slate-500">
                              {alert.severity} · Risk {alert.risk_score}/100
                            </span>
                            {!alert.acknowledged && (
                              <button
                                type="button"
                                onClick={() => handleAcknowledgeAlert(alert.id)}
                                className="text-[11px] font-medium text-brand-700 hover:underline"
                              >
                                Acknowledge
                              </button>
                            )}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={handleFocusScanner}
              className="px-4 py-2 text-xs font-semibold text-white bg-brand-700 hover:bg-brand-800 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Scan URL
            </button>
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewView
              stats={stats}
              recentLinks={history}
              alerts={alerts}
              loading={loading}
              onScanUrl={(url) => handleScanUrl(url, '', '', 'manual_scanner')}
              onSelectRecord={(rec) => setInspectedRecord(rec)}
              onAcknowledgeAlert={handleAcknowledgeAlert}
              onNavigateTab={(tab) => setActiveTab(tab)}
            />
          )}

          {activeTab === 'history' && (
            <ClickHistoryView
              records={history}
              loading={loading}
              verdictFilter={historyVerdictFilter}
              searchQuery={historySearch}
              onVerdictFilterChange={setHistoryVerdictFilter}
              onSearchQueryChange={setHistorySearch}
              onSelectRecord={(rec) => setInspectedRecord(rec)}
              onDeleteRecord={handleDeleteRecord}
            />
          )}

          {activeTab === 'sandbox' && (
            <ExtensionSandboxView
              stats={stats}
              recentLogs={history}
              onInterceptClick={(url, sourcePageUrl, anchorText) =>
                handleScanUrl(url, sourcePageUrl, anchorText, 'web_sandbox')
              }
              onOverrideBlocked={handleOverrideBlocked}
              onToggleProtection={handleToggleProtection}
            />
          )}

          {activeTab === 'threats' && (
            <ThreatDatabaseView
              threats={threats}
              loading={loading}
              typeFilter={threatTypeFilter}
              searchQuery={threatSearch}
              onTypeFilterChange={setThreatTypeFilter}
              onSearchQueryChange={setThreatSearch}
              onCreateThreat={handleCreateThreat}
              onToggleThreat={handleToggleThreat}
              onDeleteThreat={handleDeleteThreat}
            />
          )}

          {activeTab === 'setup' && <SetupAndCodeView />}
        </main>
      </div>

      {/* Real-Time Threat Alert Toasts */}
      {toasts.length > 0 && (
        <div
          className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none"
          aria-live="assertive"
        >
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className={`pointer-events-auto bg-white border border-slate-200 border-l-4 shadow-lg rounded-xl p-4 flex items-start gap-3 ${toast.verdict === 'MALICIOUS' ? 'border-l-red-600' : 'border-l-amber-500'}`}
            >
              {toast.verdict === 'MALICIOUS' ? (
                <ShieldAlert className="w-4 h-4 text-red-600 mt-0.5 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
              )}
              <div className="flex-1 min-w-0 space-y-1">
                <div className="text-xs font-semibold text-slate-900">{toast.title}</div>
                <div className="font-mono text-[11px] text-slate-600 truncate">{toast.url}</div>
                <div className="flex items-center gap-3 pt-1">
                  <span className="font-mono text-[11px] text-red-700 font-medium tabular-nums">
                    Risk {toast.riskScore}/100
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setInspectedRecord(toast.record);
                      setToasts((prev) => prev.filter((t) => t.id !== toast.id));
                    }}
                    className="text-[11px] font-semibold text-brand-700 hover:underline"
                  >
                    Inspect Details
                  </button>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setToasts((prev) => prev.filter((t) => t.id !== toast.id))}
                className="p-1 text-slate-400 hover:text-slate-700"
                aria-label="Dismiss notification"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}

      {/* Forensic Link Inspection Drawer */}
      <LinkInspectionDrawer
        record={inspectedRecord}
        onClose={() => setInspectedRecord(null)}
        onBlockDomain={handleBlockDomainFromDrawer}
        onDeleteRecord={handleDeleteRecord}
      />
    </div>
  );
}
