import { useState } from 'react';
import { Download, Search, Trash2 } from 'lucide-react';
import type { ClickedLinkRecord, ScanVerdict } from '../shared/types.ts';
import { VerdictLabel, formatFullTimestamp } from './VerdictLabel.tsx';

interface ClickHistoryViewProps {
  records: ClickedLinkRecord[];
  loading: boolean;
  verdictFilter: 'ALL' | ScanVerdict;
  searchQuery: string;
  onVerdictFilterChange: (verdict: 'ALL' | ScanVerdict) => void;
  onSearchQueryChange: (q: string) => void;
  onSelectRecord: (record: ClickedLinkRecord) => void;
  onDeleteRecord: (id: number) => Promise<void>;
}

const FILTER_TABS: Array<{ value: 'ALL' | ScanVerdict; label: string }> = [
  { value: 'ALL', label: 'All Clicks' },
  { value: 'MALICIOUS', label: 'Malicious' },
  { value: 'SUSPICIOUS', label: 'Suspicious' },
  { value: 'SAFE', label: 'Safe' },
];

export function ClickHistoryView({
  records,
  loading,
  verdictFilter,
  searchQuery,
  onVerdictFilterChange,
  onSearchQueryChange,
  onSelectRecord,
  onDeleteRecord,
}: ClickHistoryViewProps) {
  const [deletingId, setDeletingId] = useState<number | null>(null);

  const handleExportCsv = () => {
    const header = [
      'ID',
      'Timestamp',
      'Verdict',
      'Risk Score',
      'Action Taken',
      'Domain',
      'URL',
      'Source Page',
      'Client Source',
      'Scan Latency (ms)',
    ];
    const rows = records.map((r) =>
      [
        r.id,
        r.clicked_at,
        r.verdict,
        r.risk_score,
        r.action_taken,
        r.domain,
        r.url,
        r.source_page_url,
        r.client_source,
        r.scan_duration_ms,
      ]
        .map((cell) => `"${String(cell).replace(/"/g, '""')}"`)
        .join(','),
    );
    const csv = [header.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `riskwise-click-history-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  const handleDelete = async (e: React.MouseEvent, id: number) => {
    e.stopPropagation();
    setDeletingId(id);
    try {
      await onDeleteRecord(id);
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-white border border-slate-200 rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg self-start">
          {FILTER_TABS.map((tab) => (
            <button
              key={tab.value}
              type="button"
              onClick={() => onVerdictFilterChange(tab.value)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                verdictFilter === tab.value
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 flex-1 lg:max-w-lg justify-end">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchQueryChange(e.target.value)}
              placeholder="Filter by URL, domain, or source page..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-brand-600/20 focus:border-brand-600 focus:bg-white"
            />
          </div>
          <button
            type="button"
            onClick={handleExportCsv}
            disabled={records.length === 0}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-6">Timestamp</th>
                <th className="py-2.5 px-4">Clicked URL</th>
                <th className="py-2.5 px-4">Source Context</th>
                <th className="py-2.5 px-4">Verdict</th>
                <th className="py-2.5 px-4 text-right">Risk</th>
                <th className="py-2.5 px-4 text-right">Latency</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-6 text-right">Manage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {loading && records.length === 0 ? (
                Array.from({ length: 6 }).map((_, i) => (
                  <tr key={i} className="h-11">
                    <td className="px-6 py-2.5" colSpan={8}>
                      <div className="h-4 bg-slate-100 rounded w-full animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : records.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 px-6 text-center text-sm text-slate-500">
                    No link records match the current filter.
                  </td>
                </tr>
              ) : (
                records.map((rec) => (
                  <tr
                    key={rec.id}
                    onClick={() => onSelectRecord(rec)}
                    className="h-11 hover:bg-slate-50 cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-6 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                      {formatFullTimestamp(rec.clicked_at)}
                    </td>
                    <td className="py-2.5 px-4 max-w-sm">
                      <div className="font-mono text-xs font-semibold text-slate-900 truncate">
                        {rec.domain}
                      </div>
                      <div className="font-mono text-xs text-slate-500 truncate">{rec.url}</div>
                    </td>
                    <td className="py-2.5 px-4 max-w-[200px]">
                      <div className="text-xs text-slate-700 truncate">
                        {rec.anchor_text || 'Direct navigation'}
                      </div>
                      <div className="font-mono text-[11px] text-slate-400 truncate">
                        {rec.source_page_url || rec.client_source}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <VerdictLabel verdict={rec.verdict} />
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono text-xs font-semibold text-slate-900 tabular-nums whitespace-nowrap">
                      {rec.risk_score}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {rec.scan_duration_ms.toFixed(1)} ms
                    </td>
                    <td className="py-2.5 px-4 text-xs font-medium text-slate-700 whitespace-nowrap">
                      {rec.action_taken}
                    </td>
                    <td className="py-2.5 px-6 text-right whitespace-nowrap">
                      <button
                        type="button"
                        disabled={deletingId === rec.id}
                        onClick={(e) => handleDelete(e, rec.id)}
                        className="p-1.5 text-slate-400 hover:text-red-600 rounded transition-colors"
                        aria-label={`Delete record ${rec.id}`}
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
    </div>
  );
}
