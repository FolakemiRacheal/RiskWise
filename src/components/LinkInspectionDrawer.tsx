import { useState } from 'react';
import { Ban, Check, Copy, Trash2, X } from 'lucide-react';
import type { ClickedLinkRecord } from '../shared/types.ts';
import { VerdictLabel, formatFullTimestamp } from './VerdictLabel.tsx';

interface LinkInspectionDrawerProps {
  record: ClickedLinkRecord | null;
  onClose: () => void;
  onBlockDomain: (domain: string) => Promise<void>;
  onDeleteRecord: (id: number) => Promise<void>;
}

export function LinkInspectionDrawer({
  record,
  onClose,
  onBlockDomain,
  onDeleteRecord,
}: LinkInspectionDrawerProps) {
  const [copiedSha, setCopiedSha] = useState(false);
  const [blocking, setBlocking] = useState(false);

  if (!record) return null;

  const handleCopySha = () => {
    navigator.clipboard.writeText(record.sha256_url);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 1500);
  };

  const handleBlock = async () => {
    setBlocking(true);
    try {
      await onBlockDomain(record.domain);
    } finally {
      setBlocking(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/30"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Link scan inspection"
    >
      <div
        className="w-full max-w-xl bg-white h-full border-l border-slate-200 flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-slate-900 truncate">
              Scan Inspection — {record.domain}
            </h2>
            <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
              {formatFullTimestamp(record.clicked_at)} · {record.scan_duration_ms.toFixed(2)} ms scan
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors"
            aria-label="Close inspection drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* Summary Metadata Row */}
          <div className="grid grid-cols-3 gap-4 pb-5 border-b border-slate-200">
            <div>
              <div className="text-xs text-slate-500 mb-1">Verdict</div>
              <VerdictLabel verdict={record.verdict} />
            </div>
            <div>
              <div className="text-xs text-slate-500 mb-1">Risk Score</div>
              <div className="text-sm font-mono font-semibold text-slate-900 tabular-nums">
                {record.risk_score} / 100
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 mb-1">Action Taken</div>
              <div className="text-sm font-medium text-slate-900">{record.action_taken}</div>
            </div>
          </div>

          {/* Target & Referrer */}
          <div className="space-y-4 pb-5 border-b border-slate-200">
            <div>
              <div className="text-xs font-medium text-slate-500 mb-1.5">Clicked URL</div>
              <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg font-mono text-xs text-slate-800 break-all">
                {record.url}
              </div>
            </div>

            {record.source_page_url && (
              <div>
                <div className="text-xs font-medium text-slate-500 mb-1">Source Page Referrer</div>
                <div className="font-mono text-xs text-slate-700 break-all">
                  {record.source_page_url}
                </div>
              </div>
            )}

            {record.anchor_text && (
              <div>
                <div className="text-xs font-medium text-slate-500 mb-1">Link Anchor Text</div>
                <div className="text-sm text-slate-800">{record.anchor_text}</div>
              </div>
            )}

            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-medium text-slate-500">URL SHA-256 Digest</span>
                <button
                  type="button"
                  onClick={handleCopySha}
                  className="inline-flex items-center gap-1 text-xs text-brand-700 hover:text-brand-800 font-medium"
                >
                  {copiedSha ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copiedSha ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div className="font-mono text-xs text-slate-600 break-all tabular-nums">
                {record.sha256_url}
              </div>
            </div>
          </div>

          {/* Matched Threat Signatures */}
          <div className="space-y-3 pb-5 border-b border-slate-200">
            <h3 className="text-sm font-semibold text-slate-900">
              Database Threat Matches ({record.matched_threats.length})
            </h3>
            {record.matched_threats.length === 0 ? (
              <p className="text-sm text-slate-500">
                No direct signature matches found in the threat intelligence database.
              </p>
            ) : (
              <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg bg-red-50/40">
                {record.matched_threats.map((threat, idx) => (
                  <div key={`${threat.id}-${idx}`} className="p-3.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-red-700">
                        {threat.indicator}
                      </span>
                      <span className="text-xs text-slate-600">
                        {threat.threat_type} · {threat.severity} · {threat.source_feed}
                      </span>
                    </div>
                    <p className="text-xs text-slate-700 leading-relaxed">{threat.description}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Heuristic Flags */}
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">
              Real-Time Heuristic Findings ({record.heuristic_flags.length})
            </h3>
            {record.heuristic_flags.length === 0 ? (
              <p className="text-sm text-slate-500">
                No suspicious lexical or structural URL anomalies triggered.
              </p>
            ) : (
              <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg">
                {record.heuristic_flags.map((flag, idx) => (
                  <div key={`${flag.code}-${idx}`} className="p-3.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-900">{flag.label}</span>
                      <span className="text-xs font-mono text-amber-700 tabular-nums">
                        +{flag.points} risk · {flag.severity}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 leading-relaxed">{flag.detail}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="px-6 py-4 border-t border-slate-200 bg-slate-50 flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => onDeleteRecord(record.id)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-600 hover:text-red-700 hover:bg-red-50 rounded-lg transition-colors whitespace-nowrap"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Remove Entry
          </button>
          <button
            type="button"
            disabled={blocking}
            onClick={handleBlock}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-brand-700 hover:bg-brand-800 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
          >
            <Ban className="w-3.5 h-3.5" />
            {blocking ? 'Adding...' : 'Add Domain to Blocklist'}
          </button>
        </div>
      </div>
    </div>
  );
}
