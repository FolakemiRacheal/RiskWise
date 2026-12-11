import { useState, type FormEvent } from 'react';
import { Plus, Search, Trash2, X } from 'lucide-react';
import type {
  MatchType,
  ThreatSeverity,
  ThreatSignature,
  ThreatType,
} from '../shared/types.ts';
import { SeverityText } from './VerdictLabel.tsx';

interface ThreatDatabaseViewProps {
  threats: ThreatSignature[];
  loading: boolean;
  typeFilter: string;
  searchQuery: string;
  onTypeFilterChange: (val: string) => void;
  onSearchQueryChange: (val: string) => void;
  onCreateThreat: (payload: {
    indicator: string;
    match_type: MatchType;
    threat_type: ThreatType;
    severity: ThreatSeverity;
    source_feed: string;
    description: string;
  }) => Promise<void>;
  onToggleThreat: (id: number, active: boolean) => Promise<void>;
  onDeleteThreat: (id: number) => Promise<void>;
}

const THREAT_TYPES: Array<{ value: string; label: string }> = [
  { value: 'ALL', label: 'All Signatures' },
  { value: 'Phishing', label: 'Phishing' },
  { value: 'Credential Harvester', label: 'Credential Harvester' },
  { value: 'Malware', label: 'Malware' },
  { value: 'Dropper / Payload', label: 'Dropper' },
  { value: 'Typosquatting', label: 'Typosquatting' },
  { value: 'C2 / Botnet', label: 'C2 / Botnet' },
];

export function ThreatDatabaseView({
  threats,
  loading,
  typeFilter,
  searchQuery,
  onTypeFilterChange,
  onSearchQueryChange,
  onCreateThreat,
  onToggleThreat,
  onDeleteThreat,
}: ThreatDatabaseViewProps) {
  const [showModal, setShowModal] = useState(false);
  const [indicator, setIndicator] = useState('');
  const [matchType, setMatchType] = useState<MatchType>('domain_suffix');
  const [threatType, setThreatType] = useState<ThreatType>('Phishing');
  const [severity, setSeverity] = useState<ThreatSeverity>('HIGH');
  const [sourceFeed, setSourceFeed] = useState('Analyst Blocklist');
  const [description, setDescription] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!indicator.trim()) return;
    setSubmitting(true);
    setFormError(null);
    try {
      await onCreateThreat({
        indicator: indicator.trim(),
        match_type: matchType,
        threat_type: threatType,
        severity,
        source_feed: sourceFeed.trim() || 'Analyst Blocklist',
        description: description.trim() || 'Added manually in RiskWise threat database.',
      });
      setIndicator('');
      setDescription('');
      setShowModal(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to add threat indicator');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-white border border-slate-200 rounded-xl p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg self-start">
          {THREAT_TYPES.map((tab) => (
            <button
              key={tab.value}
              type="button"
              onClick={() => onTypeFilterChange(tab.value)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                typeFilter === tab.value
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 flex-1 xl:max-w-md justify-end">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchQueryChange(e.target.value)}
              placeholder="Search indicator, feed, or description..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-brand-600/20 focus:border-brand-600 focus:bg-white"
            />
          </div>
          <button
            type="button"
            onClick={() => setShowModal(true)}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-brand-700 hover:bg-brand-800 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            Add Threat Indicator
          </button>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-6">Indicator &amp; Description</th>
                <th className="py-2.5 px-4">Match Mode</th>
                <th className="py-2.5 px-4">Classification</th>
                <th className="py-2.5 px-4">Severity</th>
                <th className="py-2.5 px-4">Feed</th>
                <th className="py-2.5 px-4 text-right">Hits</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {loading && threats.length === 0 ? (
                Array.from({ length: 6 }).map((_, i) => (
                  <tr key={i} className="h-12">
                    <td className="px-6 py-2.5" colSpan={8}>
                      <div className="h-4 bg-slate-100 rounded w-full animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : threats.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 px-6 text-center text-sm text-slate-500">
                    No threat signatures match your query.
                  </td>
                </tr>
              ) : (
                threats.map((threat) => (
                  <tr key={threat.id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-3 px-6 max-w-md">
                      <div className="font-mono text-xs font-semibold text-slate-900 break-all">
                        {threat.indicator}
                      </div>
                      <div className="text-xs text-slate-500 mt-0.5 line-clamp-1">
                        {threat.description}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                      {threat.match_type}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-800 whitespace-nowrap">
                      {threat.threat_type}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <SeverityText severity={threat.severity} />
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-600 whitespace-nowrap">
                      {threat.source_feed}
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-xs text-slate-900 tabular-nums whitespace-nowrap">
                      {threat.hit_count}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onToggleThreat(threat.id, !threat.is_active)}
                        className={`text-xs font-medium underline underline-offset-4 ${
                          threat.is_active
                            ? 'text-emerald-700 hover:text-emerald-800'
                            : 'text-slate-400 hover:text-slate-600'
                        }`}
                      >
                        {threat.is_active ? 'Active' : 'Disabled'}
                      </button>
                    </td>
                    <td className="py-3 px-6 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onDeleteThreat(threat.id)}
                        className="p-1.5 text-slate-400 hover:text-red-600 rounded transition-colors"
                        aria-label={`Delete signature ${threat.indicator}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add Threat Signature Modal */}
      {showModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
          onClick={() => setShowModal(false)}
          role="dialog"
          aria-modal="true"
          aria-label="Add Threat Indicator"
        >
          <div
            className="bg-white border border-slate-200 rounded-xl max-w-lg w-full overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">
                Add Threat Signature to Database
              </h3>
              <button
                type="button"
                onClick={() => setShowModal(false)}
                className="p-1.5 text-slate-500 hover:text-slate-900 rounded-lg"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="p-6 space-y-4">
              {formError && (
                <div className="p-3 border border-red-200 bg-red-50 rounded-lg text-xs text-red-700">
                  {formError}
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Indicator (Domain, IP, URL Regex, or SHA-256)
                </label>
                <input
                  type="text"
                  required
                  value={indicator}
                  onChange={(e) => setIndicator(e.target.value)}
                  placeholder="e.g. malicious-login-portal.com"
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-brand-600 focus:bg-white"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Match Mode
                  </label>
                  <select
                    value={matchType}
                    onChange={(e) => setMatchType(e.target.value as MatchType)}
                    className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-brand-600 focus:bg-white"
                  >
                    <option value="domain_suffix">Domain Suffix</option>
                    <option value="exact_domain">Exact Domain</option>
                    <option value="url_pattern">URL Regex Pattern</option>
                    <option value="ip_address">IP Address</option>
                    <option value="sha256_hash">SHA-256 Hash</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Threat Classification
                  </label>
                  <select
                    value={threatType}
                    onChange={(e) => setThreatType(e.target.value as ThreatType)}
                    className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-brand-600 focus:bg-white"
                  >
                    <option value="Phishing">Phishing</option>
                    <option value="Credential Harvester">Credential Harvester</option>
                    <option value="Malware">Malware</option>
                    <option value="Dropper / Payload">Dropper / Payload</option>
                    <option value="Typosquatting">Typosquatting</option>
                    <option value="C2 / Botnet">C2 / Botnet</option>
                    <option value="Cryptojacking">Cryptojacking</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Severity
                  </label>
                  <select
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value as ThreatSeverity)}
                    className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-brand-600 focus:bg-white"
                  >
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Source Feed
                  </label>
                  <input
                    type="text"
                    value={sourceFeed}
                    onChange={(e) => setSourceFeed(e.target.value)}
                    className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-brand-600 focus:bg-white"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Description
                </label>
                <textarea
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Describe why this indicator is blocked..."
                  className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-brand-600 focus:bg-white"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  className="px-4 py-2 text-xs font-medium text-slate-600 hover:text-slate-900 rounded-lg"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting || !indicator.trim()}
                  className="px-4 py-2 text-xs font-semibold text-white bg-brand-700 hover:bg-brand-800 disabled:opacity-50 rounded-lg transition-colors"
                >
                  {submitting ? 'Saving...' : 'Save Threat Signature'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
