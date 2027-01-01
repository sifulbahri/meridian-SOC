import React, { useMemo, useRef, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertTriangle,
  Bot,
  Check,
  Copy,
  Download,
  Filter,
  Globe,
  Link2,
  Loader2,
  RotateCcw,
  Save,
  Search,
  SearchCode,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { ModalDialog, Panel, SectionHeader, SeverityLabel } from '../shared/SocPrimitives';
import { EventInvestigationModal } from '../shared/EventInvestigationModal';
import {
  HuaweiWafEventRecord,
  MAX_WAF_IMPORT_BYTES,
  SAMPLE_HUAWEI_WAF_CSV,
  SAMPLE_HUAWEI_WAF_EVENTS_JSON,
  WafActionCategory,
  WafSortMode,
  buildHuaweiWafSpotterQueries,
  computeHuaweiWafSummary,
  extractWorkspaceHuaweiWafEvents,
  parseHuaweiWafInput,
} from '../../utils/huaweiWafAnalyzer';
import { neutralizeCsvCell } from '../../utils/ipFileParser';
import { defangUrl } from '../../utils/urlInvestigationHelpers';
import { exportToCsv, formatTimestamp, severityTextClass } from '../../utils/socHelpers';

type DataScope = 'workspace' | 'combined' | 'imported';

function truncateLabel(value: string, maxLen = 28): string {
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen - 1)}…`;
}

function downloadFile(filename: string, content: string, mime = 'text/plain;charset=utf-8;') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.setAttribute('download', filename);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function actionColorClass(action: WafActionCategory): string {
  switch (action) {
    case 'BLOCK':
      return 'text-[#34D399]';
    case 'CAPTCHA':
      return 'text-[#60A5FA]';
    case 'ALLOW':
    case 'LOG_ONLY':
      return 'text-[#F87171]';
    default:
      return 'text-[#94A3B8]';
  }
}

function actionBarColor(action: WafActionCategory): string {
  switch (action) {
    case 'BLOCK':
      return '#10B981';
    case 'CAPTCHA':
      return '#3B82F6';
    case 'ALLOW':
      return '#EF4444';
    case 'LOG_ONLY':
      return '#F59E0B';
    default:
      return '#64748B';
  }
}

export const HuaweiWafAnalytics: React.FC = () => {
  const {
    state,
    analyzeUrlAndNavigate,
    lookupIocAndNavigate,
    saveSpotterQuery,
    openAlertInvestigation,
    deleteSiemEvents,
    clearHuaweiWafWorkspaceData,
    askAiWithContext,
    pushToast,
  } = useSoc();

  const [scope, setScope] = useState<DataScope>('workspace');
  const [sortMode, setSortMode] = useState<WafSortMode>('hits');
  const [importedEvents, setImportedEvents] = useState<HuaweiWafEventRecord[]>([]);
  const [importedLabel, setImportedLabel] = useState<string | null>(null);
  const [importPanelOpen, setImportPanelOpen] = useState(false);
  const [pasteInput, setPasteInput] = useState('');
  const [importError, setImportError] = useState<string | null>(null);

  // Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [domainFilter, setDomainFilter] = useState('All');
  const [actionFilter, setActionFilter] = useState<'All' | 'BLOCK' | 'BYPASS' | 'CAPTCHA'>('All');
  const [attackFilter, setAttackFilter] = useState('All');
  const [focusPath, setFocusPath] = useState<string | null>(null);

  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [investigatingEventId, setInvestigatingEventId] = useState<string | null>(null);
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [alsoDeleteWafAlerts, setAlsoDeleteWafAlerts] = useState(false);

  // One-click AI analysis state
  const [aiLoading, setAiLoading] = useState(false);
  const [aiReply, setAiReply] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiAnalyzedCount, setAiAnalyzedCount] = useState(0);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const spotterRef = useRef<HTMLDivElement | null>(null);
  const aiReportRef = useRef<HTMLDivElement | null>(null);

  const workspaceEvents = useMemo(
    () => extractWorkspaceHuaweiWafEvents(state.siemEvents, state.alerts),
    [state.siemEvents, state.alerts]
  );

  const activeSourceEvents = useMemo(() => {
    if (scope === 'workspace') return workspaceEvents;
    if (scope === 'imported') return importedEvents;
    return [...workspaceEvents, ...importedEvents];
  }, [scope, workspaceEvents, importedEvents]);

  // Overall unfiltered list options (for filter dropdowns)
  const baseSummary = useMemo(
    () => computeHuaweiWafSummary(activeSourceEvents, sortMode),
    [activeSourceEvents, sortMode]
  );

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return activeSourceEvents.filter((evt) => {
      if (domainFilter !== 'All' && evt.domain !== domainFilter) return false;
      if (attackFilter !== 'All' && evt.attackType !== attackFilter) return false;
      if (focusPath && evt.urlPath !== focusPath) return false;
      if (actionFilter === 'BLOCK' && evt.action !== 'BLOCK') return false;
      if (actionFilter === 'CAPTCHA' && evt.action !== 'CAPTCHA') return false;
      if (actionFilter === 'BYPASS' && !evt.isPotentialBypass) return false;
      if (q) {
        const hay = `${evt.domain} ${evt.urlPath} ${evt.rawUrl} ${evt.attackType} ${evt.ruleName} ${evt.sourceIp} ${evt.action}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [activeSourceEvents, domainFilter, attackFilter, actionFilter, focusPath, searchQuery]);

  const summary = useMemo(
    () => computeHuaweiWafSummary(filteredEvents, sortMode),
    [filteredEvents, sortMode]
  );

  const hasActiveFilters =
    domainFilter !== 'All' ||
    actionFilter !== 'All' ||
    attackFilter !== 'All' ||
    Boolean(focusPath) ||
    searchQuery.trim().length > 0;

  const resetFilters = () => {
    setSearchQuery('');
    setDomainFilter('All');
    setActionFilter('All');
    setAttackFilter('All');
    setFocusPath(null);
  };

  const copyText = async (id: string, value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      pushToast(`Copied ${label}`, 'success');
      window.setTimeout(() => {
        setCopiedId((curr) => (curr === id ? null : curr));
      }, 1800);
    } catch {
      pushToast(`Unable to copy ${label}`, 'warning');
    }
  };

  const ingestWafText = (text: string, label?: string) => {
    setImportError(null);
    const parsed = parseHuaweiWafInput(text, label);
    if (parsed.events.length === 0) {
      setImportError(
        'No valid Huawei WAF events detected. Provide JSON/NDJSON, CSV with domain/url columns, or HTTP log lines.'
      );
      return;
    }
    setImportedEvents(parsed.events);
    setImportedLabel(
      `${label || `Pasted ${parsed.format.toUpperCase()}`} (${parsed.events.length} events${
        parsed.skippedLines ? `, ${parsed.skippedLines} skipped` : ''
      }${parsed.truncatedCount ? `, ${parsed.truncatedCount} truncated` : ''})`
    );
    setScope('combined');
    setImportPanelOpen(false);
    resetFilters();
    pushToast(`Imported ${parsed.events.length} Huawei WAF events for Top-5 analysis`, 'success');
  };

  const handleFileUpload = (file: File) => {
    setImportError(null);
    const lower = file.name.toLowerCase();
    if (
      !lower.endsWith('.json') &&
      !lower.endsWith('.jsonl') &&
      !lower.endsWith('.csv') &&
      !lower.endsWith('.txt') &&
      !lower.endsWith('.log')
    ) {
      setImportError('Unsupported file format. Upload .json, .jsonl, .csv, .txt, or .log.');
      return;
    }
    if (file.size > MAX_WAF_IMPORT_BYTES) {
      setImportError('File exceeds the 2 MB limit.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      ingestWafText(content, file.name);
    };
    reader.onerror = () => setImportError('Failed to read uploaded file.');
    reader.readAsText(file);
  };

  const handleExportTop5Csv = () => {
    const rows: Array<Array<string | number>> = [];
    summary.topDomains.forEach((d) => {
      rows.push([
        'Top Domain',
        d.rank,
        neutralizeCsvCell(d.domain),
        d.totalHits,
        d.blockedHits + d.captchaHits,
        d.bypassHits,
        `${d.blockRate}%`,
        `${d.sharePct}%`,
        neutralizeCsvCell(d.highestSeverity),
        neutralizeCsvCell(d.topAttackTypes.join('; ')),
      ]);
    });
    summary.topPaths.forEach((p) => {
      rows.push([
        'Top URL Path',
        p.rank,
        neutralizeCsvCell(p.urlPath),
        p.totalHits,
        p.blockedHits + p.captchaHits,
        p.bypassHits,
        `${p.blockRate}%`,
        `${p.sharePct}%`,
        neutralizeCsvCell(p.severity),
        neutralizeCsvCell(p.attackTypes.join('; ')),
      ]);
    });
    exportToCsv(
      `meridian-huawei-waf-top5-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        'Dimension',
        'Rank',
        'Domain / URL Path',
        'Total Hits',
        'Mitigated Hits',
        'Bypass / Allowed Hits',
        'Block Rate',
        'Traffic Share',
        'Highest Severity',
        'Attack Types',
      ],
      rows
    );
    pushToast('Exported Huawei WAF Top-5 domains & URL paths CSV', 'success');
  };

  const domainChartData = useMemo(
    () =>
      summary.topDomains.map((d) => ({
        name: truncateLabel(d.domain, 24),
        fullDomain: d.domain,
        Blocked: d.blockedHits + d.captchaHits,
        Bypass: d.bypassHits,
      })),
    [summary.topDomains]
  );

  const pathChartData = useMemo(
    () =>
      summary.topPaths.map((p) => ({
        name: truncateLabel(p.urlPath, 26),
        fullPath: p.urlPath,
        Blocked: p.blockedHits + p.captchaHits,
        Bypass: p.bypassHits,
      })),
    [summary.topPaths]
  );

  const spotterQueries = useMemo(
    () =>
      buildHuaweiWafSpotterQueries(
        domainFilter !== 'All' ? domainFilter : undefined,
        focusPath || undefined
      ),
    [domainFilter, focusPath]
  );

  const mostTargetedDomain = summary.topDomains[0]?.domain || '—';
  const topAttackLabel = summary.attackTypeBreakdown[0]?.label || '—';

  const linkedWafAlertsCount = useMemo(
    () =>
      state.alerts.filter(
        (a) =>
          a.integratedService === 'Huawei WAF' ||
          a.eventSourceType === 'Huawei WAF' ||
          a.title.toLowerCase().includes('huawei waf')
      ).length,
    [state.alerts]
  );

  const handleDeleteSingleEvent = (evt: HuaweiWafEventRecord) => {
    if (evt.origin === 'Imported') {
      setImportedEvents((prev) => prev.filter((item) => item.id !== evt.id));
      pushToast(`Deleted imported event ${evt.id}`, 'info');
      return;
    }
    if (evt.linkedEventId) {
      deleteSiemEvents([evt.linkedEventId]);
    }
  };

  const handleDeleteFilteredEvents = () => {
    const importedIds = new Set(
      filteredEvents.filter((e) => e.origin === 'Imported').map((e) => e.id)
    );
    const workspaceIds = filteredEvents
      .filter((e) => e.origin === 'Workspace' && e.linkedEventId)
      .map((e) => e.linkedEventId as string);

    if (importedIds.size > 0) {
      setImportedEvents((prev) => prev.filter((item) => !importedIds.has(item.id)));
      pushToast(`Deleted ${importedIds.size} imported WAF event(s)`, 'info');
    }
    if (workspaceIds.length > 0) {
      deleteSiemEvents(workspaceIds);
    }
    resetFilters();
    setDeleteModalOpen(false);
  };

  const handleClearImportedBatch = () => {
    const count = importedEvents.length;
    setImportedEvents([]);
    setImportedLabel(null);
    if (scope === 'imported') setScope('workspace');
    setDeleteModalOpen(false);
    pushToast(`Cleared ${count} imported Huawei WAF event(s)`, 'info');
  };

  const handleClearWorkspaceData = () => {
    clearHuaweiWafWorkspaceData(alsoDeleteWafAlerts);
    setAlsoDeleteWafAlerts(false);
    resetFilters();
    setDeleteModalOpen(false);
  };

  const totalAvailableEvents = workspaceEvents.length + importedEvents.length;

  const buildAllEventsAiContext = () => {
    const maxDigestRows = 60;
    const digestLines = filteredEvents.slice(0, maxDigestRows).map(
      (e) =>
        `- ${e.id} | ${e.domain} | ${e.method} HTTP ${e.statusCode} ${e.action}${
          e.isPotentialBypass ? ' [BYPASS?]' : ''
        } | ${e.attackType} | IP:${e.sourceIp} | Hits:${e.hitCount} | ${defangUrl(e.rawUrl).slice(0, 140)}`
    );

    return [
      `Dataset Scope: ${scope.toUpperCase()}${hasActiveFilters ? ' (filtered view)' : ' (all loaded events)'}`,
      `Totals: ${summary.totalEvents} events | ${summary.totalHits} total hits | ${summary.uniqueDomains} unique domains | ${summary.uniquePaths} unique URL paths | ${summary.uniqueIps} unique source IPs`,
      `Mitigation Split: ${summary.blockedHits + summary.captchaHits} mitigated hits (Block/CAPTCHA rate ${summary.blockRate}%) | ${summary.bypassHits} unblocked / ALLOW / LOG_ONLY hits | ${summary.criticalHighEvents} High/Critical events`,
      `Top 5 Attacked Domains:\n${summary.topDomains
        .map(
          (d) =>
            `- #${d.rank} ${defangUrl(d.domain)} — ${d.totalHits} hits (${d.sharePct}%), Blocked/CAPTCHA: ${
              d.blockedHits + d.captchaHits
            }, Bypass: ${d.bypassHits}, Paths: ${d.uniquePaths}, IPs: ${d.uniqueIps}, Types: ${d.topAttackTypes.join(
              ', '
            )}, Severity: ${d.highestSeverity}`
        )
        .join('\n')}`,
      `Top 5 Attacked URL Paths:\n${summary.topPaths
        .map(
          (p) =>
            `- #${p.rank} ${p.urlPath} (Primary: ${defangUrl(p.topDomain)}) — ${p.totalHits} hits (${
              p.sharePct
            }%), Blocked/CAPTCHA: ${p.blockedHits + p.captchaHits}, Bypass: ${p.bypassHits}, Statuses: ${
              p.statuses.join('/') || 'Unknown'
            }, Risk: ${p.riskScore}/100 (${p.severity}), Types: ${p.attackTypes.join(', ')}`
        )
        .join('\n')}`,
      `Attack Type Breakdown: ${summary.attackTypeBreakdown
        .map((a) => `${a.label}: ${a.hits} (${a.sharePct}%)`)
        .join(' | ')}`,
      `WAF Action Breakdown: ${summary.actionBreakdown
        .map((a) => `${a.action}: ${a.hits} (${a.sharePct}%)`)
        .join(' | ')}`,
      summary.topSourceIps.length
        ? `Top Source IPs: ${summary.topSourceIps
            .map((ip) => `${ip.ip} (${ip.hits} hits, ${ip.bypassHits} bypass, ${ip.topAttack})`)
            .join(' | ')}`
        : '',
      `Event Digest (${Math.min(filteredEvents.length, maxDigestRows)} of ${filteredEvents.length} events${
        filteredEvents.length > maxDigestRows ? ', truncated for context window' : ''
      }):\n${digestLines.join('\n')}`,
    ]
      .filter(Boolean)
      .join('\n\n');
  };

  const handleAnalyzeAllWithAi = async () => {
    if (filteredEvents.length === 0) {
      pushToast('No Huawei WAF events available to analyze', 'warning');
      return;
    }
    setAiLoading(true);
    setAiError(null);
    setAiAnalyzedCount(filteredEvents.length);
    try {
      const res = await fetch('/api/assistant', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prompt:
            'Perform a comprehensive SOC L1 executive and technical triage across ALL provided Huawei WAF events. Include: (1) Executive Verdict & Overall Risk Posture, (2) Analysis of the Top 5 Attacked Domains (highlighting which domains have unblocked/LOG_ONLY bypass exposure), (3) Analysis of the Top 5 Attacked URL Paths (identifying likely exploit types, bot scraping, or reconnaissance), (4) Priority Source IPs & Coordinated Patterns, (5) Confirmed Bypass / HTTP 200 or 500 Risks requiring immediate backend verification, (6) Concrete Remediation & WAF Rule Tuning Steps, and (7) SOC L2 Escalation Decision with rationale. Separate confirmed log facts from hypotheses.',
          context: buildAllEventsAiContext(),
        }),
      });
      const data = (await res.json()) as { reply?: string; error?: string };
      if (!res.ok || !data.reply) {
        setAiError(data.error || `AI analysis failed (HTTP ${res.status}).`);
        return;
      }
      setAiReply(data.reply);
      pushToast(`AI analysis completed across ${filteredEvents.length} Huawei WAF events`, 'success');
      window.setTimeout(() => {
        aiReportRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 60);
    } catch {
      setAiError('Unable to reach backend AI assistant endpoint.');
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Control & Data Source Panel */}
      <Panel className="p-5 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-3">
          <SectionHeader
            title="Huawei WAF — Top 5 Domain & URL Path Attack Analytics"
            subtitle="Aggregates Huawei WAF hits across workspace alerts/events or imported JSON/CSV/log exports to surface the top 5 targeted domains, top 5 URL paths, and unblocked bypasses."
          />
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.jsonl,.csv,.txt,.log,application/json,text/csv,text/plain"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleFileUpload(file);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>Import WAF Logs</span>
            </button>
            <button
              type="button"
              onClick={() => setImportPanelOpen((v) => !v)}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
            >
              {importPanelOpen ? 'Hide Paste Box' : 'Paste JSON / CSV'}
            </button>
            <button
              type="button"
              onClick={() => ingestWafText(SAMPLE_HUAWEI_WAF_EVENTS_JSON, 'sample-huawei-waf-multi-domain.json')}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] whitespace-nowrap"
            >
              Load Sample Dataset
            </button>
            <button
              type="button"
              disabled={summary.totalEvents === 0 || aiLoading}
              onClick={() => void handleAnalyzeAllWithAi()}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/70 hover:bg-[#1E3154] disabled:opacity-40 text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              {aiLoading ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[#60A5FA]" />
              ) : (
                <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
              )}
              <span>
                {aiLoading
                  ? `Analyzing ${filteredEvents.length}...`
                  : `Analyze All with Gemini AI (${filteredEvents.length})`}
              </span>
            </button>
            <button
              type="button"
              disabled={summary.totalEvents === 0}
              onClick={handleExportTop5Csv}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] disabled:opacity-40 text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Top-5 CSV</span>
            </button>
            <button
              type="button"
              disabled={totalAvailableEvents === 0 && linkedWafAlertsCount === 0}
              onClick={() => setDeleteModalOpen(true)}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#EF4444]/70 hover:text-[#FCA5A5] disabled:opacity-40 text-[#94A3B8] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Delete Data</span>
            </button>
          </div>
        </div>

        {/* Paste / Sample Import Drawer */}
        {importPanelOpen && (
          <div className="p-4 rounded-md bg-[#0B101B] border border-[#1F2A3F] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-[#94A3B8]">
                Supports Huawei Cloud WAF JSON arrays/NDJSON, CSV (<span className="font-mono text-[#CBD5E1]">domain, url, status, action, attack_type, sip, hit_count</span>), and access logs (2 MB cap).
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() =>
                    downloadFile(
                      'sample-huawei-waf.json',
                      SAMPLE_HUAWEI_WAF_EVENTS_JSON,
                      'application/json;charset=utf-8;'
                    )
                  }
                  className="text-[11px] text-[#60A5FA] hover:text-[#93C5FD] whitespace-nowrap"
                >
                  Download Sample .json
                </button>
                <span className="text-[#334155]">·</span>
                <button
                  type="button"
                  onClick={() =>
                    downloadFile(
                      'sample-huawei-waf.csv',
                      SAMPLE_HUAWEI_WAF_CSV,
                      'text/csv;charset=utf-8;'
                    )
                  }
                  className="text-[11px] text-[#60A5FA] hover:text-[#93C5FD] whitespace-nowrap"
                >
                  Download Sample .csv
                </button>
              </div>
            </div>
            <textarea
              rows={5}
              value={pasteInput}
              onChange={(e) => setPasteInput(e.target.value)}
              placeholder='[{"domain":"api.example.com","url":"/api/v1/search?q=...","status":403,"action":"BLOCK","attack_type":"SQLi","sip":"185.220.101.47","hit_count":120}]'
              className="w-full px-3 py-2 text-xs font-mono bg-[#111827] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setImportPanelOpen(false)}
                className="px-3 py-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => ingestWafText(pasteInput)}
                className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white"
              >
                Parse &amp; Analyze
              </button>
            </div>
          </div>
        )}

        {importError && (
          <div className="p-3 rounded-md bg-[#2A1418] border border-[#EF4444]/60 text-xs text-[#FCA5A5] flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
            <p>{importError}</p>
          </div>
        )}

        {/* Source Scope, Ranking & Filters Bar */}
        <div className="pt-3 border-t border-[#1F2A3F] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-md bg-[#0B101B] border border-[#1F2A3F] p-0.5">
              {(
                [
                  { id: 'workspace', label: `Workspace (${workspaceEvents.length})` },
                  { id: 'combined', label: `Combined (${workspaceEvents.length + importedEvents.length})` },
                  { id: 'imported', label: `Imported (${importedEvents.length})` },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setScope(opt.id)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap transition-colors ${
                    scope === opt.id
                      ? 'bg-[#1D4ED8] text-white'
                      : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <div className="inline-flex rounded-md bg-[#0B101B] border border-[#1F2A3F] p-0.5">
              <button
                type="button"
                onClick={() => setSortMode('hits')}
                className={`px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap ${
                  sortMode === 'hits'
                    ? 'bg-[#172540] text-[#F1F5F9]'
                    : 'text-[#94A3B8] hover:text-[#E2E8F0]'
                }`}
              >
                Rank: Total Hits
              </button>
              <button
                type="button"
                onClick={() => setSortMode('bypass')}
                className={`px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap ${
                  sortMode === 'bypass'
                    ? 'bg-[#2A1418] text-[#FCA5A5]'
                    : 'text-[#94A3B8] hover:text-[#E2E8F0]'
                }`}
              >
                Rank: Bypass First
              </button>
            </div>

            {importedLabel && (
              <div className="flex items-center gap-2 text-[11px] text-[#94A3B8]">
                <span className="truncate max-w-[260px]">{importedLabel}</span>
                <button
                  type="button"
                  onClick={() => {
                    setImportedEvents([]);
                    setImportedLabel(null);
                    setScope('workspace');
                  }}
                  className="text-[#F87171] hover:underline whitespace-nowrap"
                >
                  Clear
                </button>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search domain, path, IP..."
                className="pl-8 pr-3 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none w-48"
              />
            </div>

            <select
              aria-label="Filter domain"
              value={domainFilter}
              onChange={(e) => setDomainFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            >
              <option value="All">All Domains ({baseSummary.allDomains.length})</option>
              {baseSummary.allDomains.map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter action"
              value={actionFilter}
              onChange={(e) =>
                setActionFilter(e.target.value as 'All' | 'BLOCK' | 'BYPASS' | 'CAPTCHA')
              }
              className="px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            >
              <option value="All">All Actions</option>
              <option value="BLOCK">Blocked Only</option>
              <option value="BYPASS">Bypass / Allow / LOG_ONLY</option>
              <option value="CAPTCHA">CAPTCHA / Challenge</option>
            </select>

            <select
              aria-label="Filter attack type"
              value={attackFilter}
              onChange={(e) => setAttackFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            >
              <option value="All">All Attack Types</option>
              {baseSummary.allAttackTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>

            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="px-2.5 py-1.5 text-xs text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1 whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Reset</span>
              </button>
            )}
          </div>
        </div>

        {focusPath && (
          <div className="flex items-center gap-2 text-xs text-[#93C5FD]">
            <Filter className="w-3.5 h-3.5" />
            <span>Focused URL Path:</span>
            <span className="font-mono break-all">{focusPath}</span>
            <button
              type="button"
              onClick={() => setFocusPath(null)}
              className="text-[#F87171] hover:underline ml-1"
            >
              Clear
            </button>
          </div>
        )}
      </Panel>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8]">Total Attack Hits</p>
          <p className="font-mono text-2xl font-semibold text-[#F1F5F9] tabular-nums mt-1">
            {summary.totalHits.toLocaleString()}
          </p>
          <p className="text-[11px] text-[#64748B] mt-0.5 tabular-nums">
            {summary.totalEvents} event(s) · {summary.uniqueIps} unique source IP(s)
          </p>
        </Panel>

        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8]">Unblocked / Bypass Hits</p>
          <p
            className={`font-mono text-2xl font-semibold tabular-nums mt-1 ${
              summary.bypassHits > 0 ? 'text-[#F87171]' : 'text-[#34D399]'
            }`}
          >
            {summary.bypassHits.toLocaleString()}
          </p>
          <p className="text-[11px] text-[#64748B] mt-0.5 tabular-nums">
            Block/Challenge rate: {summary.blockRate}%
          </p>
        </Panel>

        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8]">Attacked Domains / Paths</p>
          <p className="font-mono text-2xl font-semibold text-[#60A5FA] tabular-nums mt-1">
            {summary.uniqueDomains} / {summary.uniquePaths}
          </p>
          <p className="text-[11px] text-[#64748B] mt-0.5 truncate">
            #1: {mostTargetedDomain}
          </p>
        </Panel>

        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8]">Dominant Attack Vector</p>
          <p className="text-lg font-semibold text-[#F1F5F9] truncate mt-1.5">
            {topAttackLabel}
          </p>
          <p className="text-[11px] text-[#64748B] mt-0.5 tabular-nums">
            {summary.criticalHighEvents} High/Critical event(s)
          </p>
        </Panel>
      </div>

      {/* Gemini AI Analysis Panel */}
      {(aiLoading || aiError || aiReply) && (
        <div ref={aiReportRef}>
          <Panel className="p-5 space-y-3 border-[#3B82F6]/40">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-[#1F2A3F]">
              <div className="flex items-center gap-2">
                {aiLoading ? (
                  <Loader2 className="w-4 h-4 animate-spin text-[#60A5FA] shrink-0" />
                ) : (
                  <Bot className="w-4 h-4 text-[#60A5FA] shrink-0" />
                )}
                <div>
                  <h3 className="text-xs font-semibold text-[#F1F5F9]">
                    Gemini AI Analysis — All Huawei WAF Events ({aiAnalyzedCount})
                  </h3>
                  <p className="text-[11px] text-[#94A3B8]">
                    {aiLoading
                      ? 'Evaluating Top 5 domains, Top 5 URL paths, bypass risks, and source IPs...'
                      : aiError
                        ? 'Analysis encountered an error.'
                        : 'Cross-event SOC L1 synthesis generated from your active Huawei WAF dataset.'}
                  </p>
                </div>
              </div>
              {!aiLoading && (
                <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                  {aiReply && (
                    <>
                      <button
                        type="button"
                        onClick={() => void copyText('ai-report', aiReply, 'AI report (Markdown)')}
                        className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1 whitespace-nowrap"
                      >
                        {copiedId === 'ai-report' ? (
                          <Check className="w-3 h-3 text-[#34D399]" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>Copy MD</span>
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          askAiWithContext(
                            `Huawei WAF Top-5 Analysis (${aiAnalyzedCount} events)`,
                            `${buildAllEventsAiContext()}\n\nPrevious AI Summary:\n${aiReply}`
                          )
                        }
                        className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] inline-flex items-center gap-1 whitespace-nowrap"
                      >
                        <Link2 className="w-3 h-3" />
                        <span>Continue in AI Chat</span>
                      </button>
                    </>
                  )}
                  <button
                    type="button"
                    onClick={() => void handleAnalyzeAllWithAi()}
                    disabled={summary.totalEvents === 0}
                    className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] disabled:opacity-40 text-[#F1F5F9] whitespace-nowrap"
                  >
                    Re-run
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setAiReply(null);
                      setAiError(null);
                    }}
                    aria-label="Close AI report"
                    className="p-1 text-[#94A3B8] hover:text-[#F1F5F9]"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>

            {aiError && (
              <div className="p-3 rounded-md bg-[#2A1418] border border-[#EF4444]/60 text-xs text-[#FCA5A5] flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
                <p>{aiError}</p>
              </div>
            )}

            {aiLoading && (
              <div className="py-6 flex items-center justify-center gap-2 text-xs text-[#94A3B8]">
                <Loader2 className="w-4 h-4 animate-spin text-[#60A5FA]" />
                <span>Synthesizing attack patterns across {aiAnalyzedCount} Huawei WAF event(s)...</span>
              </div>
            )}

            {!aiLoading && aiReply && (
              <div className="p-4 rounded-md bg-[#0B101B] border border-[#1F2A3F] soc-prose text-xs max-h-[32rem] overflow-y-auto">
                <ReactMarkdown>{aiReply}</ReactMarkdown>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* Empty state if filtered or no imported events */}
      {summary.totalEvents === 0 ? (
        <Panel className="p-8 text-center space-y-3">
          <ShieldCheck className="w-7 h-7 text-[#64748B] mx-auto" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-[#F1F5F9]">No Huawei WAF events in current view</p>
            <p className="text-xs text-[#94A3B8]">
              {scope === 'imported'
                ? 'Import a Huawei WAF JSON, CSV, or log file — or click "Load Sample Dataset" above to explore multi-domain Top-5 rankings.'
                : 'Reset your filters or switch to Combined / Imported data to inspect Huawei WAF attacks.'}
            </p>
          </div>
        </Panel>
      ) : (
        <>
          {/* Side-by-Side Top 5 Visual Charts */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {/* Top 5 Attacked Domains Chart */}
            <Panel className="p-5 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <SectionHeader
                  title="Top 5 Attacked Domains"
                  subtitle={`Mitigated (Block/CAPTCHA) vs Allowed/LOG_ONLY bypass hits · Ranked by ${
                    sortMode === 'bypass' ? 'bypass volume' : 'total hits'
                  }`}
                />
                <span className="text-[11px] text-[#64748B] shrink-0 whitespace-nowrap">
                  Click bar to filter
                </span>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={domainChartData}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 8, bottom: 4 }}
                  >
                    <CartesianGrid stroke="#1F2A3F" strokeDasharray="3 3" horizontal={false} />
                    <XAxis type="number" stroke="#64748B" tick={{ fill: '#94A3B8', fontSize: 11 }} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={160}
                      stroke="#64748B"
                      tick={{ fill: '#CBD5E1', fontSize: 11 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B101B',
                        borderColor: '#1F2A3F',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#F1F5F9',
                      }}
                    />
                    <Bar
                      dataKey="Blocked"
                      stackId="a"
                      fill="#10B981"
                      radius={[0, 0, 0, 0]}
                      cursor="pointer"
                      onClick={(data) => {
                        const dom = (data as { fullDomain?: string })?.fullDomain;
                        if (dom) setDomainFilter((curr) => (curr === dom ? 'All' : dom));
                      }}
                    />
                    <Bar
                      dataKey="Bypass"
                      stackId="a"
                      fill="#EF4444"
                      radius={[0, 4, 4, 0]}
                      cursor="pointer"
                      onClick={(data) => {
                        const dom = (data as { fullDomain?: string })?.fullDomain;
                        if (dom) setDomainFilter((curr) => (curr === dom ? 'All' : dom));
                      }}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            {/* Top 5 Attacked URL Paths Chart */}
            <Panel className="p-5 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <SectionHeader
                  title="Top 5 Attacked URL Paths"
                  subtitle={`Normalized URI paths aggregated without query strings · Ranked by ${
                    sortMode === 'bypass' ? 'bypass volume' : 'total hits'
                  }`}
                />
                <span className="text-[11px] text-[#64748B] shrink-0 whitespace-nowrap">
                  Click bar to focus
                </span>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={pathChartData}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 8, bottom: 4 }}
                  >
                    <CartesianGrid stroke="#1F2A3F" strokeDasharray="3 3" horizontal={false} />
                    <XAxis type="number" stroke="#64748B" tick={{ fill: '#94A3B8', fontSize: 11 }} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={165}
                      stroke="#64748B"
                      tick={{ fill: '#CBD5E1', fontSize: 11 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B101B',
                        borderColor: '#1F2A3F',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#F1F5F9',
                      }}
                    />
                    <Bar
                      dataKey="Blocked"
                      stackId="a"
                      fill="#3B82F6"
                      cursor="pointer"
                      onClick={(data) => {
                        const p = (data as { fullPath?: string })?.fullPath;
                        if (p) setFocusPath((curr) => (curr === p ? null : p));
                      }}
                    />
                    <Bar
                      dataKey="Bypass"
                      stackId="a"
                      fill="#EF4444"
                      radius={[0, 4, 4, 0]}
                      cursor="pointer"
                      onClick={(data) => {
                        const p = (data as { fullPath?: string })?.fullPath;
                        if (p) setFocusPath((curr) => (curr === p ? null : p));
                      }}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>
          </div>

          {/* Top 5 Attacked Domains Table */}
          <Panel className="overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1F2A3F] flex flex-wrap items-center justify-between gap-2">
              <SectionHeader
                title="Top 5 Attacked Domains — Breakdown"
                subtitle="Includes hit share, mitigated vs bypass split, unique targeted paths, and dominant attack categories"
              />
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">Rank</th>
                    <th className="py-2.5 pr-3 font-medium">Domain</th>
                    <th className="py-2.5 pr-3 font-medium text-right whitespace-nowrap">Hits (Share)</th>
                    <th className="py-2.5 pr-3 font-medium text-right whitespace-nowrap">Blocked / Bypass</th>
                    <th className="py-2.5 pr-3 font-medium text-right whitespace-nowrap">Paths / IPs</th>
                    <th className="py-2.5 pr-3 font-medium">Top Attack Types</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Severity</th>
                    <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {summary.topDomains.map((d) => (
                    <tr key={d.domain} className="hover:bg-[#151E2E] transition-colors">
                      <td className="py-2.5 pl-5 pr-3 font-mono font-semibold text-[#60A5FA] tabular-nums whitespace-nowrap">
                        #{d.rank}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[#F1F5F9] whitespace-nowrap">
                        {d.domain}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums whitespace-nowrap">
                        <span className="text-[#F1F5F9] font-semibold">
                          {d.totalHits.toLocaleString()}
                        </span>{' '}
                        <span className="text-[#64748B]">({d.sharePct}%)</span>
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums whitespace-nowrap">
                        <span className="text-[#34D399]">
                          {(d.blockedHits + d.captchaHits).toLocaleString()}
                        </span>
                        <span className="text-[#475569]"> / </span>
                        <span className={d.bypassHits > 0 ? 'text-[#F87171] font-semibold' : 'text-[#64748B]'}>
                          {d.bypassHits.toLocaleString()}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-[#CBD5E1] whitespace-nowrap">
                        {d.uniquePaths} / {d.uniqueIps}
                      </td>
                      <td className="py-2.5 pr-3 text-[#CBD5E1] max-w-[220px] truncate">
                        {d.topAttackTypes.join(', ')}
                      </td>
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        <SeverityLabel severity={d.highestSeverity} />
                      </td>
                      <td className="py-2.5 pr-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              setDomainFilter((curr) => (curr === d.domain ? 'All' : d.domain))
                            }
                            className="px-2 py-1 text-[11px] font-medium rounded border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                          >
                            {domainFilter === d.domain ? 'Unfilter' : 'Filter'}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setDomainFilter(d.domain);
                              spotterRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                            }}
                            className="px-2 py-1 text-[11px] font-medium rounded border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] whitespace-nowrap"
                          >
                            Spotter
                          </button>
                          <button
                            type="button"
                            title="Copy defanged domain"
                            onClick={() => void copyText(`dom-${d.domain}`, defangUrl(d.domain), 'defanged domain')}
                            className="p-1 text-[#94A3B8] hover:text-[#F1F5F9]"
                          >
                            {copiedId === `dom-${d.domain}` ? (
                              <Check className="w-3.5 h-3.5 text-[#34D399]" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          {/* Top 5 Attacked URL Paths Table */}
          <Panel className="overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1F2A3F]">
              <SectionHeader
                title="Top 5 Attacked URL Paths — Breakdown"
                subtitle="Normalized URI paths ranked by volume or bypass exposure — click Analyze URL to decode the sample payload"
              />
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">Rank</th>
                    <th className="py-2.5 pr-3 font-medium">Normalized URL Path</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Primary Domain</th>
                    <th className="py-2.5 pr-3 font-medium text-right whitespace-nowrap">Hits (Share)</th>
                    <th className="py-2.5 pr-3 font-medium text-right whitespace-nowrap">Blocked / Bypass</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Statuses</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Risk</th>
                    <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">Investigate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {summary.topPaths.map((p) => (
                    <tr key={p.urlPath} className="hover:bg-[#151E2E] transition-colors">
                      <td className="py-2.5 pl-5 pr-3 font-mono font-semibold text-[#60A5FA] tabular-nums whitespace-nowrap">
                        #{p.rank}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[#F1F5F9] max-w-xs truncate" title={p.urlPath}>
                        {p.urlPath}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-[#94A3B8] whitespace-nowrap">
                        {p.topDomain}
                        {p.domains.length > 1 ? ` +${p.domains.length - 1}` : ''}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums whitespace-nowrap">
                        <span className="text-[#F1F5F9] font-semibold">
                          {p.totalHits.toLocaleString()}
                        </span>{' '}
                        <span className="text-[#64748B]">({p.sharePct}%)</span>
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums whitespace-nowrap">
                        <span className="text-[#34D399]">
                          {(p.blockedHits + p.captchaHits).toLocaleString()}
                        </span>
                        <span className="text-[#475569]"> / </span>
                        <span className={p.bypassHits > 0 ? 'text-[#F87171] font-semibold' : 'text-[#64748B]'}>
                          {p.bypassHits.toLocaleString()}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-[#CBD5E1] whitespace-nowrap">
                        {p.statuses.length > 0 ? p.statuses.join(', ') : 'Unknown'}
                      </td>
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        <span className={`font-mono font-semibold tabular-nums ${severityTextClass(p.severity)}`}>
                          {p.riskScore}
                        </span>
                        <span className="text-[#475569]"> · </span>
                        <span className={`text-[11px] ${severityTextClass(p.severity)}`}>{p.severity}</span>
                      </td>
                      <td className="py-2.5 pr-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              analyzeUrlAndNavigate({
                                url: p.sampleUrl,
                                method: p.sampleMethod,
                                statusCode: p.sampleStatus,
                                sourceLabel: `Huawei WAF Top #${p.rank} Path (${p.topDomain})`,
                              })
                            }
                            className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] inline-flex items-center gap-1 whitespace-nowrap"
                          >
                            <Link2 className="w-3 h-3" />
                            <span>Analyze URL</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setFocusPath((curr) => (curr === p.urlPath ? null : p.urlPath));
                              spotterRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                            }}
                            className="px-2 py-1 text-[11px] font-medium rounded border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                          >
                            Spotter
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          {/* Secondary Distribution Row */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Attack Categories */}
            <Panel className="p-5 space-y-3">
              <SectionHeader title="Attack Categories" subtitle="Share of filtered Huawei WAF hits" />
              <div className="space-y-2.5">
                {summary.attackTypeBreakdown.slice(0, 6).map((item) => (
                  <div key={item.label} className="space-y-1 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          setAttackFilter((curr) => (curr === item.label ? 'All' : item.label))
                        }
                        className="text-left text-[#E2E8F0] hover:text-[#60A5FA] truncate"
                      >
                        {item.label}
                      </button>
                      <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums shrink-0">
                        {item.hits.toLocaleString()} ({item.sharePct}%)
                      </span>
                    </div>
                    <div className="h-1.5 rounded bg-[#0B101B] overflow-hidden">
                      <div
                        className="h-full bg-[#3B82F6] rounded"
                        style={{ width: `${Math.max(item.sharePct, 2)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </Panel>

            {/* WAF Actions */}
            <Panel className="p-5 space-y-3">
              <SectionHeader title="WAF Action Disposition" subtitle="Blocked vs allowed / log-only ratio" />
              <div className="space-y-2.5">
                {summary.actionBreakdown.map((item) => (
                  <div key={item.action} className="space-y-1 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className={`font-mono font-medium ${actionColorClass(item.action)}`}>
                        {item.action}
                      </span>
                      <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                        {item.hits.toLocaleString()} ({item.sharePct}%)
                      </span>
                    </div>
                    <div className="h-1.5 rounded bg-[#0B101B] overflow-hidden">
                      <div
                        className="h-full rounded"
                        style={{
                          width: `${Math.max(item.sharePct, 2)}%`,
                          backgroundColor: actionBarColor(item.action),
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </Panel>

            {/* Top Source IPs */}
            <Panel className="p-5 space-y-3">
              <SectionHeader
                title="Top Attacking Source IPs"
                subtitle="Click to enrich via VirusTotal & AbuseIPDB"
              />
              {summary.topSourceIps.length === 0 ? (
                <p className="text-xs text-[#64748B]">No source IPs extracted from current events.</p>
              ) : (
                <div className="divide-y divide-[#1F2A3F]">
                  {summary.topSourceIps.map((ip) => (
                    <div key={ip.ip} className="py-2 flex items-center justify-between gap-2 text-xs">
                      <div className="min-w-0">
                        <button
                          type="button"
                          onClick={() => lookupIocAndNavigate(ip.ip)}
                          className="font-mono text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1.5"
                        >
                          <Globe className="w-3 h-3 shrink-0" />
                          <span>{ip.ip}</span>
                        </button>
                        <p className="text-[11px] text-[#64748B] truncate">
                          {ip.topAttack} · {ip.domains} domain(s)
                        </p>
                      </div>
                      <div className="text-right font-mono tabular-nums shrink-0">
                        <p className="text-[#F1F5F9] font-medium">{ip.hits.toLocaleString()}</p>
                        {ip.bypassHits > 0 && (
                          <p className="text-[11px] text-[#F87171]">{ip.bypassHits} bypass</p>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>

          {/* Securonix Spotter Queries for Huawei WAF Top-5 */}
          <div ref={spotterRef}>
            <Panel className="p-5 space-y-3">
              <SectionHeader
                title="Securonix Spotter Queries — Huawei WAF Top-5"
                subtitle="Copy or save hunt queries tailored to your active domain/path filters to confirm live production counts in Securonix"
              />
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                {spotterQueries.map((sq) => (
                  <div
                    key={sq.id}
                    className="p-3.5 rounded-md bg-[#0B101B] border border-[#1F2A3F] space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <p className="text-xs font-semibold text-[#F1F5F9] inline-flex items-center gap-1.5">
                          <Terminal className="w-3.5 h-3.5 text-[#60A5FA] shrink-0" />
                          <span>{sq.title}</span>
                        </p>
                        <p className="text-[11px] text-[#94A3B8] mt-0.5">{sq.purpose}</p>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => {
                            saveSpotterQuery({
                              label: sq.title,
                              query: sq.query,
                              index: 'activity',
                            });
                            pushToast('Saved Spotter query to history', 'success');
                          }}
                          className="p-1.5 rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1]"
                          title="Save to Spotter history"
                        >
                          <Save className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void copyText(sq.id, sq.query, sq.title)}
                          className="px-2 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          {copiedId === sq.id ? (
                            <Check className="w-3 h-3 text-[#34D399]" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                          <span>{copiedId === sq.id ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                    </div>
                    <pre className="font-mono text-[11px] text-[#93C5FD] bg-[#0E1524] border border-[#1F2A3F] rounded px-3 py-2 overflow-x-auto whitespace-pre-wrap break-all">
                      {sq.query}
                    </pre>
                  </div>
                ))}
              </div>
            </Panel>
          </div>

          {/* Filtered Event Evidence Table */}
          <Panel className="overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1F2A3F] flex items-center justify-between gap-2">
              <SectionHeader
                title={`Filtered Huawei WAF Events (${Math.min(filteredEvents.length, 30)} of ${filteredEvents.length})`}
                subtitle="Inspect individual events, pivot into URL Path Analysis, or open linked alerts"
              />
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">Time</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Domain</th>
                    <th className="py-2.5 pr-3 font-medium">URL Path</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Action / HTTP</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Attack</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Source IP</th>
                    <th className="py-2.5 pr-3 font-medium text-right whitespace-nowrap">Hits</th>
                    <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">Pivot</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {filteredEvents.slice(0, 30).map((evt) => (
                    <tr key={evt.id} className="hover:bg-[#151E2E] transition-colors">
                      <td className="py-2.5 pl-5 pr-3 font-mono text-[11px] text-[#94A3B8] tabular-nums whitespace-nowrap">
                        {formatTimestamp(evt.timestamp).slice(5, 19)}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-[#CBD5E1] whitespace-nowrap">
                        {evt.domain}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-[#E2E8F0] max-w-xs truncate" title={evt.rawUrl}>
                        {evt.urlPath}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] whitespace-nowrap">
                        <span className={`font-medium ${actionColorClass(evt.action)}`}>
                          {evt.action}
                        </span>
                        <span className="text-[#475569]"> · </span>
                        <span className={evt.isPotentialBypass ? 'text-[#F87171]' : 'text-[#94A3B8]'}>
                          {evt.statusCode}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 text-[#CBD5E1] whitespace-nowrap">
                        {evt.attackType}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] whitespace-nowrap">
                        {evt.sourceIp !== 'Unknown' ? (
                          <button
                            type="button"
                            onClick={() => lookupIocAndNavigate(evt.sourceIp)}
                            className="text-[#60A5FA] hover:underline"
                          >
                            {evt.sourceIp}
                          </button>
                        ) : (
                          <span className="text-[#64748B]">Unknown</span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-[#F1F5F9] whitespace-nowrap">
                        {evt.hitCount.toLocaleString()}
                      </td>
                      <td className="py-2.5 pr-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            title="Analyze URL path"
                            onClick={() =>
                              analyzeUrlAndNavigate({
                                url: evt.rawUrl,
                                method: evt.method,
                                statusCode: evt.statusCode,
                                sourceLabel: `Huawei WAF ${evt.id} (${evt.domain})`,
                              })
                            }
                            className="p-1 text-[#60A5FA] hover:text-[#93C5FD]"
                          >
                            <SearchCode className="w-3.5 h-3.5" />
                          </button>
                          {evt.linkedEventId && (
                            <button
                              type="button"
                              title="Inspect event"
                              onClick={() => setInvestigatingEventId(evt.linkedEventId || null)}
                              className="px-2 py-0.5 text-[11px] rounded border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1]"
                            >
                              Event
                            </button>
                          )}
                          {evt.linkedAlertId && (
                            <button
                              type="button"
                              title="Open linked alert"
                              onClick={() => openAlertInvestigation(evt.linkedAlertId!)}
                              className="p-1 text-[#94A3B8] hover:text-[#F1F5F9]"
                            >
                              <ShieldAlert className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            title="Delete this event"
                            onClick={() => handleDeleteSingleEvent(evt)}
                            className="p-1 text-[#94A3B8] hover:text-[#F87171]"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </>
      )}

      <ModalDialog
        open={deleteModalOpen}
        title="Delete Huawei WAF Data"
        subtitle="Choose which Huawei WAF events to remove. This cannot be undone."
        onClose={() => {
          setDeleteModalOpen(false);
          setAlsoDeleteWafAlerts(false);
        }}
      >
        <div className="space-y-4 text-xs">
          <div className="grid grid-cols-3 gap-2.5">
            <div className="p-3 rounded-md bg-[#0B101B] border border-[#1F2A3F]">
              <p className="text-[11px] text-[#94A3B8]">Workspace Events</p>
              <p className="font-mono text-lg font-semibold text-[#F1F5F9] tabular-nums mt-0.5">
                {workspaceEvents.length}
              </p>
            </div>
            <div className="p-3 rounded-md bg-[#0B101B] border border-[#1F2A3F]">
              <p className="text-[11px] text-[#94A3B8]">Imported Events</p>
              <p className="font-mono text-lg font-semibold text-[#60A5FA] tabular-nums mt-0.5">
                {importedEvents.length}
              </p>
            </div>
            <div className="p-3 rounded-md bg-[#0B101B] border border-[#1F2A3F]">
              <p className="text-[11px] text-[#94A3B8]">Linked WAF Alerts</p>
              <p className="font-mono text-lg font-semibold text-[#FB923C] tabular-nums mt-0.5">
                {linkedWafAlertsCount}
              </p>
            </div>
          </div>

          <div className="space-y-2.5">
            {hasActiveFilters && filteredEvents.length > 0 && (
              <div className="p-3 rounded-md bg-[#0E1524] border border-[#1F2A3F] flex items-center justify-between gap-3">
                <div>
                  <p className="font-medium text-[#F1F5F9]">Delete filtered events only</p>
                  <p className="text-[11px] text-[#94A3B8]">
                    Removes the {filteredEvents.length} event(s) currently matching your search/filters.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleDeleteFilteredEvents}
                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#2A1418] border border-[#EF4444]/60 hover:bg-[#3A191F] text-[#FCA5A5] whitespace-nowrap shrink-0"
                >
                  Delete ({filteredEvents.length})
                </button>
              </div>
            )}

            {importedEvents.length > 0 && (
              <div className="p-3 rounded-md bg-[#0E1524] border border-[#1F2A3F] flex items-center justify-between gap-3">
                <div>
                  <p className="font-medium text-[#F1F5F9]">Clear imported batch</p>
                  <p className="text-[11px] text-[#94A3B8]">
                    Removes all {importedEvents.length} uploaded/pasted Huawei WAF event(s). Workspace alerts stay intact.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleClearImportedBatch}
                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#2A1418] border border-[#EF4444]/60 hover:bg-[#3A191F] text-[#FCA5A5] whitespace-nowrap shrink-0"
                >
                  Clear Imported
                </button>
              </div>
            )}

            {(workspaceEvents.length > 0 || linkedWafAlertsCount > 0) && (
              <div className="p-3 rounded-md bg-[#0E1524] border border-[#EF4444]/40 space-y-2.5">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <p className="font-medium text-[#FCA5A5]">Delete workspace Huawei WAF data</p>
                    <p className="text-[11px] text-[#94A3B8]">
                      Removes all {workspaceEvents.length} stored Huawei WAF SIEM event(s) from Meridian SOC.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleClearWorkspaceData}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#DC2626] hover:bg-[#B91C1C] text-white whitespace-nowrap shrink-0"
                  >
                    Delete Workspace Data
                  </button>
                </div>
                {linkedWafAlertsCount > 0 && (
                  <label className="flex items-center gap-2 text-[11px] text-[#CBD5E1] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={alsoDeleteWafAlerts}
                      onChange={(e) => setAlsoDeleteWafAlerts(e.target.checked)}
                      className="rounded border-[#2D3C59] bg-[#0B101B]"
                    />
                    <span>Also delete {linkedWafAlertsCount} linked Huawei WAF alert(s)</span>
                  </label>
                )}
              </div>
            )}
          </div>

          <div className="flex justify-end pt-2 border-t border-[#1F2A3F]">
            <button
              type="button"
              onClick={() => {
                setDeleteModalOpen(false);
                setAlsoDeleteWafAlerts(false);
              }}
              className="px-3.5 py-1.5 text-xs font-medium rounded-md border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1]"
            >
              Cancel
            </button>
          </div>
        </div>
      </ModalDialog>

      <EventInvestigationModal
        eventId={investigatingEventId}
        onClose={() => setInvestigatingEventId(null)}
        onSelectEvent={(id) => setInvestigatingEventId(id)}
      />
    </div>
  );
};
