import React, { useMemo, useState } from 'react';
import {
  Bot,
  ChevronDown,
  ChevronUp,
  CloudDownload,
  FilePlus2,
  FileUp,
  Pause,
  Play,
  Plus,
  Search,
  SearchCode,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { EventSourceType, IntegratedService, Severity, SiemPlatform } from '../../types/soc';
import {
  EmptyState,
  Panel,
  SectionHeader,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { SecuronixImportModal } from '../shared/SecuronixImportModal';
import { SecuronixAiAnalysisModal } from '../shared/SecuronixAiAnalysisModal';
import { SecuronixApiSyncModal } from '../shared/SecuronixApiSyncModal';
import { EventInvestigationModal } from '../shared/EventInvestigationModal';
import { eventVerdictTextClass, formatTimestamp } from '../../utils/socHelpers';

const SIEM_PLATFORMS: Array<SiemPlatform | 'All'> = [
  'All',
  'Microsoft Sentinel',
  'Wazuh',
  'Splunk',
  'IBM QRadar',
  'Securonix',
];

const INTEGRATED_SERVICES: IntegratedService[] = [
  'Huawei WAF',
  'GCP',
  'SentinelOne',
];

const SOURCE_TYPES: Array<EventSourceType | 'All'> = [
  'All',
  'Endpoint',
  'Windows Server',
  'Linux Server',
  'Firewall',
  'Network Device',
  'Authentication',
  'Huawei WAF',
  'GCP',
  'SentinelOne',
];

const SEVERITIES: Array<Severity | 'All'> = ['All', 'Critical', 'High', 'Medium', 'Low'];

export const SecurityMonitoring: React.FC = () => {
  const {
    state,
    updateSettings,
    injectSimulatedEvent,
    promoteEventToAlert,
    openAlertInvestigation,
    lookupIocAndNavigate,
    askAiWithContext,
  } = useSoc();

  const [query, setQuery] = useState('');
  const [platform, setPlatform] = useState<SiemPlatform | 'All'>(
    state.settings.defaultSiemFilter
  );
  const [sourceType, setSourceType] = useState<EventSourceType | 'All'>('All');
  const [severity, setSeverity] = useState<Severity | 'All'>('All');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [investigatingEventId, setInvestigatingEventId] = useState<string | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [syncOpen, setSyncOpen] = useState(false);
  const [importDefaultService, setImportDefaultService] = useState<IntegratedService | 'Auto'>('Auto');
  const [aiAnalysisOpen, setAiAnalysisOpen] = useState(false);
  const [aiDefaultScope, setAiDefaultScope] = useState<
    'All Securonix' | 'Imported Only' | IntegratedService
  >('All Securonix');

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return state.siemEvents.filter((evt) => {
      if (platform !== 'All' && evt.platform !== platform) return false;
      if (sourceType !== 'All' && evt.sourceType !== sourceType) return false;
      if (severity !== 'All' && evt.severity !== severity) return false;
      if (!q) return true;
      return (
        evt.id.toLowerCase().includes(q) ||
        evt.summary.toLowerCase().includes(q) ||
        evt.hostname.toLowerCase().includes(q) ||
        evt.username.toLowerCase().includes(q) ||
        evt.sourceIp.toLowerCase().includes(q) ||
        evt.destinationIp.toLowerCase().includes(q) ||
        evt.rawLog.toLowerCase().includes(q)
      );
    });
  }, [state.siemEvents, query, platform, sourceType, severity]);

  const sourceCounts = useMemo(() => {
    const map: Record<string, number> = {};
    SOURCE_TYPES.slice(1).forEach((s) => {
      map[s] = state.siemEvents.filter((e) => e.sourceType === s).length;
    });
    return map;
  }, [state.siemEvents]);

  const clearFilters = () => {
    setQuery('');
    setPlatform('All');
    setSourceType('All');
    setSeverity('All');
  };

  return (
    <div className="space-y-5">
      {/* Telemetry Source Breakdown */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {SOURCE_TYPES.slice(1, 7).map((src) => {
          const active = sourceType === src;
          return (
            <button
              key={src}
              type="button"
              onClick={() => setSourceType(active ? 'All' : src)}
              className={`text-left p-3.5 rounded-lg border transition-colors ${
                active
                  ? 'bg-[#172540] border-[#3B82F6] text-[#F8FAFC]'
                  : 'bg-[#111827] border-[#1F2A3F] hover:border-[#2D3C59] text-[#CBD5E1]'
              }`}
            >
              <p className="text-[11px] font-medium text-[#94A3B8] truncate">{src}</p>
              <p className="font-mono text-xl font-semibold tabular-nums text-[#F1F5F9] mt-1">
                {sourceCounts[src] ?? 0}
              </p>
            </button>
          );
        })}
      </div>

      {/* Securonix Integrated Services Strip */}
      <Panel className="p-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-3">
          <div>
            <p className="text-xs font-semibold text-[#F1F5F9]">
              Securonix Integrated Services
            </p>
            <p className="text-[11px] text-[#94A3B8] mt-0.5">
              Manually import Securonix JSON, CSV, or CEF/Key-Value exports from Huawei WAF, GCP, and SentinelOne
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            <button
              type="button"
              onClick={() => setSyncOpen(true)}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <CloudDownload className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>Sync API</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setAiDefaultScope('All Securonix');
                setAiAnalysisOpen(true);
              }}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>Analyze All with AI</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setImportDefaultService('Auto');
                setImportOpen(true);
              }}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <FileUp className="w-3.5 h-3.5" />
              <span>Import Securonix</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {INTEGRATED_SERVICES.map((svc) => {
            const active = sourceType === svc;
            const count = sourceCounts[svc] ?? 0;
            return (
              <div
                key={svc}
                className={`p-3 rounded-md border transition-colors flex items-center justify-between gap-3 ${
                  active
                    ? 'bg-[#172540] border-[#3B82F6]'
                    : 'bg-[#0E1524] border-[#1F2A3F] hover:border-[#2D3C59]'
                }`}
              >
                <button
                  type="button"
                  onClick={() => setSourceType(active ? 'All' : svc)}
                  className="text-left min-w-0 flex-1"
                >
                  <p className="text-xs font-medium text-[#E2E8F0] truncate">{svc}</p>
                  <p className="text-[11px] text-[#94A3B8] mt-0.5 font-mono tabular-nums">
                    {count} imported event{count === 1 ? '' : 's'}
                  </p>
                </button>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => {
                      setAiDefaultScope(svc);
                      setAiAnalysisOpen(true);
                    }}
                    title={`Analyze ${svc} events with AI`}
                    className="px-2 py-1.5 text-[11px] font-medium rounded border border-[#1F2A3F] hover:border-[#3B82F6] bg-[#172540] text-[#CBD5E1] hover:text-white inline-flex items-center gap-1 whitespace-nowrap shrink-0"
                  >
                    <Bot className="w-3 h-3 text-[#60A5FA]" />
                    <span>AI</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setImportDefaultService(svc);
                      setImportOpen(true);
                    }}
                    className="px-2.5 py-1.5 text-[11px] font-medium rounded border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] whitespace-nowrap shrink-0"
                  >
                    Import
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </Panel>

      {/* Controls */}
      <Panel className="p-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search host, IP, user, event ID, or raw log..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <select
              aria-label="Filter by SIEM platform"
              value={platform}
              onChange={(e) => setPlatform(e.target.value as SiemPlatform | 'All')}
              className="px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] focus:border-[#3B82F6]"
            >
              {SIEM_PLATFORMS.map((p) => (
                <option key={p} value={p}>
                  SIEM: {p}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by severity"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as Severity | 'All')}
              className="px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] focus:border-[#3B82F6]"
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  Severity: {s}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={injectSimulatedEvent}
              className="px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Inject Event</span>
            </button>

            <button
              type="button"
              onClick={() => updateSettings({ streamEnabled: !state.settings.streamEnabled })}
              className={`px-3 py-2 text-xs font-medium rounded-md inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
                state.settings.streamEnabled
                  ? 'bg-[#3B82F6] hover:bg-[#2563EB] text-white'
                  : 'bg-[#172033] hover:bg-[#1E2B45] text-[#E2E8F0] border border-[#2D3C59]'
              }`}
            >
              {state.settings.streamEnabled ? (
                <>
                  <Pause className="w-3.5 h-3.5" />
                  <span>Pause Stream</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5" />
                  <span>Start Live Stream</span>
                </>
              )}
            </button>
          </div>
        </div>

        <div className="flex items-center justify-between gap-4 mt-3 pt-3 border-t border-[#1F2A3F] text-[11px] text-[#94A3B8]">
          <span>
            Showing <span className="font-mono text-[#E2E8F0] tabular-nums">{filteredEvents.length}</span> of{' '}
            <span className="font-mono text-[#E2E8F0] tabular-nums">{state.siemEvents.length}</span> ingested events
          </span>
          <SimulatedNotice compact text="SIMULATED SIEM TELEMETRY (Wazuh · Splunk · QRadar · Sentinel · Securonix)" />
        </div>
      </Panel>

      {/* Event Stream Table */}
      <Panel className="overflow-hidden">
        <div className="px-5 pt-4">
          <SectionHeader
            title="Unified SIEM Event Log"
            subtitle="Expand any row to inspect raw log syntax, enrich IPs, jump to linked alerts, or analyze with AI"
          />
        </div>

        {filteredEvents.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No SIEM events match your filters"
              description="Try clearing the search term or broadening the SIEM platform, asset source, or severity filters."
              actionLabel="Clear Filters"
              onAction={clearFilters}
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-y border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                  <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">Event ID</th>
                  <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Timestamp</th>
                  <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Platform</th>
                  <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Source</th>
                  <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Severity</th>
                  <th className="py-2.5 pr-3 font-medium">Summary</th>
                  <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Host</th>
                  <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">Raw</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2A3F]">
                {filteredEvents.map((evt) => {
                  const isOpen = expandedId === evt.id;
                  return (
                    <React.Fragment key={evt.id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : evt.id)}
                        className="hover:bg-[#172033] cursor-pointer transition-colors"
                      >
                        <td className="py-2.5 pl-5 pr-3 font-mono text-[#60A5FA] whitespace-nowrap">
                          {evt.id}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[#94A3B8] tabular-nums whitespace-nowrap">
                          {formatTimestamp(evt.timestamp)}
                        </td>
                        <td className="py-2.5 pr-3 text-[#CBD5E1] whitespace-nowrap">
                          {evt.platform}
                        </td>
                        <td className="py-2.5 pr-3 text-[#94A3B8] whitespace-nowrap">
                          {evt.sourceType}
                          {evt.imported && (
                            <span className="ml-1.5 font-mono text-[10px] text-[#60A5FA]">
                              · Imported
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 whitespace-nowrap">
                          <SeverityLabel severity={evt.severity} />
                        </td>
                        <td className="py-2.5 pr-3 text-[#E2E8F0] max-w-[340px] truncate">
                          {evt.summary}
                          {evt.verdict && evt.verdict !== 'Unreviewed' && (
                            <span
                              className={`ml-2 font-mono text-[10px] font-medium ${eventVerdictTextClass(
                                evt.verdict
                              )}`}
                            >
                              · {evt.verdict}
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[#CBD5E1] whitespace-nowrap">
                          {evt.hostname}
                        </td>
                        <td className="py-2.5 pr-5 text-right whitespace-nowrap">
                          {isOpen ? (
                            <ChevronUp className="w-4 h-4 text-[#94A3B8] inline" />
                          ) : (
                            <ChevronDown className="w-4 h-4 text-[#64748B] inline" />
                          )}
                        </td>
                      </tr>

                      {isOpen && (
                        <tr className="bg-[#0B101B]">
                          <td colSpan={8} className="px-5 py-4 border-t border-[#1F2A3F]">
                            <div className="space-y-3">
                              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-[#94A3B8]">
                                <span>
                                  User: <span className="font-mono text-[#E2E8F0]">{evt.username}</span>
                                </span>
                                <span>
                                  Source IP:{' '}
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      lookupIocAndNavigate(evt.sourceIp);
                                    }}
                                    className="font-mono text-[#60A5FA] hover:text-[#93C5FD]"
                                  >
                                    {evt.sourceIp}
                                  </button>
                                </span>
                                <span>
                                  Destination IP:{' '}
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      lookupIocAndNavigate(evt.destinationIp);
                                    }}
                                    className="font-mono text-[#60A5FA] hover:text-[#93C5FD]"
                                  >
                                    {evt.destinationIp}
                                  </button>
                                </span>
                                <span>
                                  Event Type: <span className="font-mono text-[#CBD5E1]">{evt.eventType}</span>
                                </span>
                              </div>

                              <pre className="font-mono text-[11px] bg-[#111827] border border-[#1F2A3F] rounded-md p-3 overflow-x-auto text-[#CBD5E1]">
                                {evt.rawLog}
                              </pre>

                              <div className="flex items-center gap-2 flex-wrap">
                                <button
                                  type="button"
                                  onClick={() => setInvestigatingEventId(evt.id)}
                                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/60 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5"
                                >
                                  <SearchCode className="w-3.5 h-3.5 text-[#60A5FA]" />
                                  <span>Investigate Event</span>
                                </button>
                                {evt.linkedAlertId ? (
                                  <button
                                    type="button"
                                    onClick={() => openAlertInvestigation(evt.linkedAlertId!)}
                                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white"
                                  >
                                    Investigate Linked Alert ({evt.linkedAlertId})
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => promoteEventToAlert(evt.id)}
                                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5"
                                  >
                                    <FilePlus2 className="w-3.5 h-3.5" />
                                    <span>Promote to Alert</span>
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() =>
                                    askAiWithContext(
                                      `SIEM Event ${evt.id}`,
                                      `Event ID: ${evt.id}\nPlatform: ${evt.platform}\nSource Type: ${evt.sourceType}\nSeverity: ${evt.severity}\nVerdict: ${evt.verdict || 'Unreviewed'}\nTimestamp: ${evt.timestamp}\nHost: ${evt.hostname}\nUser: ${evt.username}\nSrc IP: ${evt.sourceIp}\nDst IP: ${evt.destinationIp}\nSummary: ${evt.summary}\nRaw Log: ${evt.rawLog}`
                                    )
                                  }
                                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172033] border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5"
                                >
                                  <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
                                  <span>Analyze Log with AI</span>
                                </button>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <SecuronixImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        defaultService={importDefaultService}
      />

      <SecuronixAiAnalysisModal
        open={aiAnalysisOpen}
        onClose={() => setAiAnalysisOpen(false)}
        defaultScope={aiDefaultScope}
      />

      <SecuronixApiSyncModal
        open={syncOpen}
        onClose={() => setSyncOpen(false)}
      />

      <EventInvestigationModal
        eventId={investigatingEventId}
        onClose={() => setInvestigatingEventId(null)}
        onSelectEvent={(id) => setInvestigatingEventId(id)}
      />
    </div>
  );
};
