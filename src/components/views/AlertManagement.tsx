import React, { useEffect, useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, Bot, ChevronLeft, ChevronRight, CloudDownload, Download, FileUp, Search } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { AlertStatus, Severity } from '../../types/soc';
import {
  AlertStatusLabel,
  EmptyState,
  Panel,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { SecuronixImportModal } from '../shared/SecuronixImportModal';
import { SecuronixAiAnalysisModal } from '../shared/SecuronixAiAnalysisModal';
import { SecuronixApiSyncModal } from '../shared/SecuronixApiSyncModal';
import {
  SEVERITY_ORDER,
  exportToCsv,
  formatTimestamp,
} from '../../utils/socHelpers';

const FILTER_OPTIONS = [
  'All',
  'Critical',
  'High',
  'Medium',
  'Low',
  'New',
  'Investigating',
  'False Positive',
  'True Positive',
  'Escalated',
  'Resolved',
] as const;

type FilterOption = (typeof FILTER_OPTIONS)[number];
type SortField = 'timestamp' | 'severity' | 'id' | 'title' | 'status';

const PAGE_SIZE = 7;

export const AlertManagement: React.FC = () => {
  const {
    state,
    pendingAlertFilter,
    setPendingAlertFilter,
    openAlertInvestigation,
    lookupIocAndNavigate,
    pushToast,
  } = useSoc();

  const [query, setQuery] = useState('');
  const [activeFilter, setActiveFilter] = useState<FilterOption>('All');
  const [sortField, setSortField] = useState<SortField>('timestamp');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [importOpen, setImportOpen] = useState(false);
  const [syncOpen, setSyncOpen] = useState(false);
  const [aiAnalysisOpen, setAiAnalysisOpen] = useState(false);

  useEffect(() => {
    if (pendingAlertFilter) {
      if (FILTER_OPTIONS.includes(pendingAlertFilter as FilterOption)) {
        setActiveFilter(pendingAlertFilter as FilterOption);
      }
      setPage(1);
      setPendingAlertFilter(null);
    }
  }, [pendingAlertFilter, setPendingAlertFilter]);

  const filteredAndSorted = useMemo(() => {
    const q = query.trim().toLowerCase();
    const filtered = state.alerts.filter((a) => {
      if (activeFilter !== 'All') {
        const isSeverity = ['Critical', 'High', 'Medium', 'Low'].includes(activeFilter);
        if (isSeverity && a.severity !== (activeFilter as Severity)) return false;
        if (!isSeverity && a.status !== (activeFilter as AlertStatus)) return false;
      }
      if (!q) return true;
      return (
        a.id.toLowerCase().includes(q) ||
        a.title.toLowerCase().includes(q) ||
        a.detectionRule.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q) ||
        a.sourceIp.toLowerCase().includes(q) ||
        a.destinationIp.toLowerCase().includes(q) ||
        a.username.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.processName.toLowerCase().includes(q) ||
        a.mitreTechniqueId.toLowerCase().includes(q) ||
        (a.integratedService || '').toLowerCase().includes(q)
      );
    });

    return filtered.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'timestamp') {
        cmp = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
      } else if (sortField === 'severity') {
        cmp = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      } else {
        cmp = String(a[sortField]).localeCompare(String(b[sortField]));
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
  }, [state.alerts, query, activeFilter, sortField, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filteredAndSorted.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageItems = filteredAndSorted.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) return null;
    return sortDir === 'asc' ? (
      <ArrowUp className="w-3 h-3 inline ml-1" />
    ) : (
      <ArrowDown className="w-3 h-3 inline ml-1" />
    );
  };

  const handleExport = () => {
    exportToCsv(
      `meridian-soc-alerts-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        'Alert ID',
        'Title',
        'Detection Rule',
        'Severity',
        'Status',
        'Source IP',
        'Destination IP',
        'Username',
        'Hostname',
        'Process',
        'MITRE ATT&CK',
        'Timestamp',
        'Data Mode',
      ],
      filteredAndSorted.map((a) => [
        a.id,
        a.title,
        a.detectionRule,
        a.severity,
        a.status,
        a.sourceIp,
        a.destinationIp,
        a.username,
        a.hostname,
        a.processName,
        `${a.mitreTechniqueId} ${a.mitreTechniqueName}`,
        a.timestamp,
        a.imported ? `IMPORTED (Securonix / ${a.integratedService || 'Unknown'})` : 'SIMULATED DATA',
      ])
    );
    pushToast(`Exported ${filteredAndSorted.length} alerts to CSV`, 'success');
  };

  return (
    <div className="space-y-4">
      <Panel className="p-4 space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-lg">
            <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search alert ID, title, rule, IP, username, hostname, process, MITRE ID..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            <SimulatedNotice compact />
            <button
              type="button"
              onClick={() => setSyncOpen(true)}
              className="px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <CloudDownload className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>Sync API</span>
            </button>
            <button
              type="button"
              onClick={() => setAiAnalysisOpen(true)}
              className="px-3 py-2 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>Analyze Securonix</span>
            </button>
            <button
              type="button"
              onClick={() => setImportOpen(true)}
              className="px-3 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <FileUp className="w-3.5 h-3.5" />
              <span>Import Securonix</span>
            </button>
            <button
              type="button"
              onClick={handleExport}
              className="px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {/* Interactive Filter Tabs */}
        <div className="flex items-center gap-1.5 flex-wrap pt-2 border-t border-[#1F2A3F]">
          {FILTER_OPTIONS.map((opt) => {
            const active = activeFilter === opt;
            const count =
              opt === 'All'
                ? state.alerts.length
                : state.alerts.filter((a) => a.severity === opt || a.status === opt).length;
            return (
              <button
                key={opt}
                type="button"
                onClick={() => {
                  setActiveFilter(opt);
                  setPage(1);
                }}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#3B82F6] text-white'
                    : 'bg-[#0E1524] text-[#94A3B8] hover:text-[#F1F5F9] hover:bg-[#172033]'
                }`}
              >
                {opt}{' '}
                <span className={`font-mono tabular-nums ml-1 ${active ? 'text-blue-100' : 'text-[#64748B]'}`}>
                  {count}
                </span>
              </button>
            );
          })}
        </div>
      </Panel>

      <Panel className="overflow-hidden">
        {pageItems.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No alerts match the current criteria"
              description="Clear the search box or switch to All alerts to inspect every simulated detection."
              actionLabel="Reset Filters"
              onAction={() => {
                setQuery('');
                setActiveFilter('All');
                setPage(1);
              }}
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th
                      onClick={() => toggleSort('id')}
                      className="py-2.5 pl-5 pr-3 font-medium cursor-pointer hover:text-[#E2E8F0] whitespace-nowrap"
                    >
                      Alert ID{renderSortIcon('id')}
                    </th>
                    <th
                      onClick={() => toggleSort('title')}
                      className="py-2.5 pr-3 font-medium cursor-pointer hover:text-[#E2E8F0]"
                    >
                      Alert Title & Rule{renderSortIcon('title')}
                    </th>
                    <th
                      onClick={() => toggleSort('severity')}
                      className="py-2.5 pr-3 font-medium cursor-pointer hover:text-[#E2E8F0] whitespace-nowrap"
                    >
                      Severity{renderSortIcon('severity')}
                    </th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Src / Dst IP</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">User / Host</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Process</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">MITRE</th>
                    <th
                      onClick={() => toggleSort('status')}
                      className="py-2.5 pr-3 font-medium cursor-pointer hover:text-[#E2E8F0] whitespace-nowrap"
                    >
                      Status{renderSortIcon('status')}
                    </th>
                    <th
                      onClick={() => toggleSort('timestamp')}
                      className="py-2.5 pr-5 font-medium text-right cursor-pointer hover:text-[#E2E8F0] whitespace-nowrap"
                    >
                      Timestamp{renderSortIcon('timestamp')}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {pageItems.map((alert) => (
                    <tr
                      key={alert.id}
                      onClick={() => openAlertInvestigation(alert.id)}
                      className="hover:bg-[#172033] cursor-pointer transition-colors align-top"
                    >
                      <td className="py-3 pl-5 pr-3 font-mono text-[#60A5FA] whitespace-nowrap">
                        {alert.id}
                      </td>
                      <td className="py-3 pr-3 max-w-[290px]">
                        <p className="text-[#F1F5F9] font-medium truncate">{alert.title}</p>
                        <p className="font-mono text-[11px] text-[#64748B] truncate mt-0.5">
                          {alert.detectionRule}
                          {alert.imported && alert.integratedService
                            ? ` · Securonix (${alert.integratedService})`
                            : ''}
                        </p>
                      </td>
                      <td className="py-3 pr-3 whitespace-nowrap">
                        <SeverityLabel severity={alert.severity} />
                      </td>
                      <td className="py-3 pr-3 font-mono text-[11px] whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            lookupIocAndNavigate(alert.sourceIp);
                          }}
                          className="text-[#60A5FA] hover:text-[#93C5FD] block"
                        >
                          {alert.sourceIp}
                        </button>
                        <span className="text-[#64748B]">→ {alert.destinationIp}</span>
                      </td>
                      <td className="py-3 pr-3 text-[11px] whitespace-nowrap">
                        <p className="text-[#E2E8F0]">{alert.username}</p>
                        <p className="font-mono text-[#94A3B8]">{alert.hostname}</p>
                      </td>
                      <td className="py-3 pr-3 font-mono text-[11px] text-[#CBD5E1] whitespace-nowrap">
                        {alert.processName}
                      </td>
                      <td className="py-3 pr-3 font-mono text-[11px] text-[#94A3B8] whitespace-nowrap">
                        {alert.mitreTechniqueId}
                      </td>
                      <td className="py-3 pr-3 whitespace-nowrap">
                        <AlertStatusLabel status={alert.status} />
                      </td>
                      <td className="py-3 pr-5 font-mono text-[11px] text-[#94A3B8] text-right tabular-nums whitespace-nowrap">
                        {formatTimestamp(alert.timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="px-5 py-3 border-t border-[#1F2A3F] flex items-center justify-between text-xs text-[#94A3B8]">
              <span className="tabular-nums">
                Showing {(safePage - 1) * PAGE_SIZE + 1}–
                {Math.min(safePage * PAGE_SIZE, filteredAndSorted.length)} of{' '}
                {filteredAndSorted.length} alerts
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="p-1.5 rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033] disabled:opacity-40 disabled:cursor-not-allowed"
                  aria-label="Previous page"
                >
                  <ChevronLeft className="w-4 h-4" />
                </button>
                <span className="font-mono tabular-nums px-1 text-[#E2E8F0]">
                  {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="p-1.5 rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033] disabled:opacity-40 disabled:cursor-not-allowed"
                  aria-label="Next page"
                >
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          </>
        )}
      </Panel>

      <SecuronixImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
      />

      <SecuronixAiAnalysisModal
        open={aiAnalysisOpen}
        onClose={() => setAiAnalysisOpen(false)}
      />

      <SecuronixApiSyncModal
        open={syncOpen}
        onClose={() => setSyncOpen(false)}
      />
    </div>
  );
};
