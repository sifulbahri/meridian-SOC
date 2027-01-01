import React, { useEffect, useMemo, useRef, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import {
  AlertTriangle,
  Bot,
  Check,
  Copy,
  Download,
  FilePlus2,
  FileText,
  Globe,
  Link2,
  ListFilter,
  Loader2,
  Paperclip,
  Save,
  SearchCode,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { Panel, SectionHeader, SeverityLabel } from '../shared/SocPrimitives';
import { EventInvestigationModal } from '../shared/EventInvestigationModal';
import {
  SAMPLE_ATTACK_URLS,
  UrlAnalysisResult,
  analyzeUrlPath,
  extractUrlFromText,
} from '../../utils/urlPathAnalyzer';
import {
  BatchUrlAnalysisRow,
  BatchUrlParseSummary,
  MAX_BATCH_URL_COUNT,
  MAX_URL_IMPORT_FILE_BYTES,
  SAMPLE_BATCH_URLS_CSV,
  SAMPLE_BATCH_URLS_TXT,
  analyzeBatchUrls,
  assessHttpStatusImpact,
  buildSpotterQueriesForUrl,
  defangUrl,
  detectAttackCategories,
  formatUrlInvestigationBrief,
  parseBatchUrlInput,
} from '../../utils/urlInvestigationHelpers';
import { neutralizeCsvCell } from '../../utils/ipFileParser';
import { exportToCsv, formatTimestamp, severityTextClass } from '../../utils/socHelpers';
import { EscalationCategory, IncidentPriority, Severity } from '../../types/soc';

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD'];
const HTTP_STATUSES = ['Unknown', '200', '201', '302', '400', '401', '403', '404', '406', '429', '500'];

type WorkbenchMode = 'single' | 'batch';
type BatchFilter = 'all' | 'high' | 'bypass' | 'clean';

function mapRiskToSeverity(severity: Severity | 'Informational'): Severity {
  return severity === 'Informational' ? 'Low' : severity;
}

function mapSeverityToPriority(severity: Severity): IncidentPriority {
  if (severity === 'Critical') return 'P1 - Critical';
  if (severity === 'High') return 'P2 - High';
  if (severity === 'Medium') return 'P3 - Medium';
  return 'P4 - Low';
}

function mapCategoriesToEscalation(categories: string[]): EscalationCategory {
  const joined = categories.join(' ').toLowerCase();
  if (joined.includes('traversal') || joined.includes('ssrf') || joined.includes('auth') || joined.includes('admin')) {
    return 'Unauthorized Access';
  }
  if (joined.includes('sql') || joined.includes('command') || joined.includes('jndi') || joined.includes('rce') || joined.includes('log4')) {
    return 'Suspicious Network Activity';
  }
  return 'Other Security Incidents';
}

function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8;') {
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

export const UrlPathAnalysis: React.FC = () => {
  const {
    state,
    pendingUrlAnalysis,
    setPendingUrlAnalysis,
    saveUrlAnalysisRecord,
    clearUrlAnalysisHistory,
    saveSpotterQuery,
    openAlertInvestigation,
    openSpotterQueryForAlert,
    lookupIocAndNavigate,
    askAiWithContext,
    createIncident,
    addIncidentEvidence,
    setSelectedIncidentId,
    setActiveNav,
    pushToast,
  } = useSoc();

  const [mode, setMode] = useState<WorkbenchMode>('single');

  // Single URL analysis state
  const [urlInput, setUrlInput] = useState(SAMPLE_ATTACK_URLS[0].url);
  const [method, setMethod] = useState('GET');
  const [statusCode, setStatusCode] = useState('403');
  const [sourceLabel, setSourceLabel] = useState<string | undefined>(undefined);
  const [result, setResult] = useState<UrlAnalysisResult>(() =>
    analyzeUrlPath(SAMPLE_ATTACK_URLS[0].url, 'GET', '403')
  );
  const [aiLoading, setAiLoading] = useState(false);
  const [aiReply, setAiReply] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [investigatingEventId, setInvestigatingEventId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Attach-to-incident inline picker
  const [showAttachModal, setShowAttachModal] = useState(false);
  const [attachTargetId, setAttachTargetId] = useState('');

  // Batch triage state
  const [batchText, setBatchText] = useState('');
  const [batchFileName, setBatchFileName] = useState<string | undefined>(undefined);
  const [batchSummary, setBatchSummary] = useState<BatchUrlParseSummary | null>(null);
  const [batchRows, setBatchRows] = useState<BatchUrlAnalysisRow[]>([]);
  const [batchFilter, setBatchFilter] = useState<BatchFilter>('all');
  const [batchError, setBatchError] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const spotterSectionRef = useRef<HTMLDivElement | null>(null);

  const copyWithFeedback = async (id: string, text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      pushToast(`Copied ${label}`, 'success');
      window.setTimeout(() => {
        setCopiedId((curr) => (curr === id ? null : curr));
      }, 1800);
    } catch {
      pushToast(`Unable to copy ${label}`, 'warning');
    }
  };

  const runAnalysis = (
    targetUrl: string,
    targetMethod: string,
    targetStatus: string,
    saveToHistory: boolean,
    label?: string
  ) => {
    const clean = targetUrl.trim();
    if (!clean) {
      pushToast('Enter a URL or URI path to analyze', 'warning');
      return;
    }
    const analysis = analyzeUrlPath(clean, targetMethod, targetStatus);
    setResult(analysis);
    setAiReply(null);
    setAiError(null);
    setShowAttachModal(false);
    if (saveToHistory) {
      saveUrlAnalysisRecord({
        url: analysis.originalInput,
        method: targetMethod,
        statusCode: targetStatus,
        riskScore: analysis.riskScore,
        severity: analysis.severity,
        classification: analysis.classification,
        topCategories: detectAttackCategories(analysis).slice(0, 3),
        findingsCount: analysis.findings.length,
        sourceLabel: label,
      });
    }
  };

  useEffect(() => {
    if (pendingUrlAnalysis) {
      const nextMethod = pendingUrlAnalysis.method || 'GET';
      const nextStatus = pendingUrlAnalysis.statusCode || 'Unknown';
      setMode('single');
      setUrlInput(pendingUrlAnalysis.url);
      setMethod(nextMethod);
      setStatusCode(nextStatus);
      setSourceLabel(pendingUrlAnalysis.sourceLabel);
      runAnalysis(
        pendingUrlAnalysis.url,
        nextMethod,
        nextStatus,
        true,
        pendingUrlAnalysis.sourceLabel
      );
      setPendingUrlAnalysis(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingUrlAnalysis, setPendingUrlAnalysis]);

  // Derived investigation helpers for current URL
  const statusAssessment = useMemo(
    () => assessHttpStatusImpact(statusCode, result.findings.length, result.riskScore),
    [statusCode, result.findings.length, result.riskScore]
  );

  const spotterQueries = useMemo(
    () => buildSpotterQueriesForUrl(result, method, statusCode),
    [result, method, statusCode]
  );

  const openIncidents = useMemo(
    () => state.incidents.filter((i) => i.status !== 'Closed' && i.status !== 'Resolved'),
    [state.incidents]
  );

  // Discover URLs already present inside workspace alerts & SIEM events (e.g. Huawei WAF imports)
  const detectedWorkspaceUrls = useMemo(() => {
    const found: Array<{
      key: string;
      url: string;
      label: string;
      type: 'alert' | 'event';
      id: string;
      severity: Severity;
    }> = [];
    const seen = new Set<string>();

    for (const a of state.alerts) {
      const candidate =
        a.url || extractUrlFromText(a.commandLine) || extractUrlFromText(a.description);
      if (candidate && !seen.has(candidate.toLowerCase())) {
        seen.add(candidate.toLowerCase());
        found.push({
          key: `alert-${a.id}`,
          url: candidate,
          label: `${a.id} · ${a.title}`,
          type: 'alert',
          id: a.id,
          severity: a.severity,
        });
      }
    }
    for (const e of state.siemEvents) {
      const candidate = extractUrlFromText(e.rawLog) || extractUrlFromText(e.summary);
      if (candidate && !seen.has(candidate.toLowerCase())) {
        seen.add(candidate.toLowerCase());
        found.push({
          key: `evt-${e.id}`,
          url: candidate,
          label: `${e.id} · ${e.summary}`,
          type: 'event',
          id: e.id,
          severity: e.severity,
        });
      }
    }
    return found.slice(0, 8);
  }, [state.alerts, state.siemEvents]);

  // Correlate analyzed URL/path/IOCs against workspace alerts and SIEM events
  const correlations = useMemo(() => {
    const tokens = new Set<string>();
    if (result.host && result.host !== 'N/A' && result.host.length > 3) {
      tokens.add(result.host.toLowerCase());
    }
    if (result.normalizedPath && result.normalizedPath.length > 3) {
      tokens.add(result.normalizedPath.toLowerCase());
    }
    if (result.rawPath && result.rawPath.length > 3) {
      tokens.add(result.rawPath.toLowerCase());
    }
    for (const ioc of result.extractedIocs) {
      if (ioc.value.length > 4) tokens.add(ioc.value.toLowerCase());
    }

    const tokenList = Array.from(tokens);
    if (tokenList.length === 0) {
      return { alerts: [], events: [] };
    }

    const matchedAlerts = state.alerts
      .filter((a) => {
        const hay = `${a.url || ''} ${a.commandLine} ${a.description} ${a.hostname} ${a.sourceIp} ${a.destinationIp}`.toLowerCase();
        return tokenList.some((t) => hay.includes(t));
      })
      .slice(0, 6);

    const matchedEvents = state.siemEvents
      .filter((e) => {
        const hay = `${e.rawLog} ${e.summary} ${e.hostname} ${e.sourceIp} ${e.destinationIp}`.toLowerCase();
        return tokenList.some((t) => hay.includes(t));
      })
      .slice(0, 6);

    return { alerts: matchedAlerts, events: matchedEvents };
  }, [result, state.alerts, state.siemEvents]);

  const buildAiContext = () => {
    return [
      `HTTP Request: ${method} ${result.originalInput} (Status: ${statusCode})`,
      `HTTP Outcome Assessment: ${statusAssessment.label} — ${statusAssessment.summary}`,
      sourceLabel ? `Origin Record: ${sourceLabel}` : '',
      `Static Risk Score: ${result.riskScore}/100 (${result.severity}) — ${result.classification}`,
      `Normalized Path: ${result.normalizedPath} | Raw Path: ${result.rawPath} | Encoding Depth: ${result.encodingDepth} pass(es)`,
      `Decoding Chain:\n${result.decodingSteps.map((s) => `- ${s.label}: ${s.value}`).join('\n')}`,
      result.base64Snippets.length
        ? `Decoded Base64 Segments:\n${result.base64Snippets.map((b) => `- ${b.paramOrContext}: ${b.decoded}`).join('\n')}`
        : '',
      result.evasionIndicators.length
        ? `Evasion Indicators:\n${result.evasionIndicators.map((e) => `- ${e}`).join('\n')}`
        : '',
      result.findings.length
        ? `Matched Signatures (${result.findings.length}):\n${result.findings
            .map(
              (f) =>
                `- [${f.severity}] ${f.title} (${f.mitreId}) at ${f.location}: "${f.matchedText}"`
            )
            .join('\n')}`
        : 'Matched Signatures: None',
      result.extractedIocs.length
        ? `Extracted IOCs: ${result.extractedIocs.map((i) => `${i.value} (${i.type})`).join(', ')}`
        : '',
      `Correlated Workspace Records: ${correlations.alerts.length} alert(s), ${correlations.events.length} event(s)`,
    ]
      .filter(Boolean)
      .join('\n\n');
  };

  const handleRunInlineAi = async () => {
    setAiLoading(true);
    setAiError(null);
    try {
      const res = await fetch('/api/assistant', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prompt:
            'Perform a focused SOC L1 attack analysis of this URL/URI path request. Confirm whether it resembles a known attack pattern or benign traffic, explain any encoding/evasion tricks, separate confirmed facts from assumptions, note the significance of the HTTP status code (especially bypass risk on 200/302/500), and recommend concrete WAF/Spotter verification steps and whether SOC L2 escalation is warranted.',
          context: buildAiContext(),
        }),
      });
      const data = (await res.json()) as { reply?: string; error?: string };
      if (!res.ok || !data.reply) {
        setAiError(data.error || `AI analysis failed (HTTP ${res.status}).`);
        return;
      }
      setAiReply(data.reply);
      pushToast('AI URL path analysis ready', 'success');
    } catch {
      setAiError('Unable to reach backend AI assistant endpoint.');
    } finally {
      setAiLoading(false);
    }
  };

  const handleExportCsv = () => {
    exportToCsv(
      `meridian-url-analysis-${new Date().toISOString().slice(0, 10)}.csv`,
      ['Severity', 'Category', 'Finding Title', 'MITRE ID', 'Location', 'Matched Payload', 'Explanation'],
      result.findings.map((f) => [
        neutralizeCsvCell(f.severity),
        neutralizeCsvCell(f.category),
        neutralizeCsvCell(f.title),
        neutralizeCsvCell(f.mitreId),
        neutralizeCsvCell(f.location),
        neutralizeCsvCell(f.matchedText),
        neutralizeCsvCell(f.explanation),
      ])
    );
    pushToast('Exported URL attack findings to CSV', 'success');
  };

  const handleCreateIncidentFromUrl = () => {
    const categories = detectAttackCategories(result);
    const sev = mapRiskToSeverity(result.severity);
    const primaryAlert = correlations.alerts[0];
    const primaryFinding = result.findings[0];
    const embeddedIp = result.extractedIocs.find((i) => i.type === 'IP')?.value;

    const evidenceItems = [
      {
        id: `ev-url-${Date.now()}`,
        timestamp: new Date().toISOString(),
        type: 'Log Excerpt' as const,
        label: `URL / Path Analysis (${method} · HTTP ${statusCode})`,
        value: `Defanged URL: ${defangUrl(result.originalInput)}\nNormalized Path: ${result.normalizedPath}\nRisk Score: ${result.riskScore}/100 (${result.severity})\nStatus Assessment: ${statusAssessment.label}`,
        addedBy: state.settings.analystName,
      },
      ...result.findings.slice(0, 3).map((f, idx) => ({
        id: `ev-sig-${Date.now()}-${idx}`,
        timestamp: new Date().toISOString(),
        type: 'Threat Intel' as const,
        label: `${f.title} (${f.mitreId})`,
        value: `Location: ${f.location}\nMatched: ${f.matchedText}\nDetail: ${f.explanation}`,
        addedBy: state.settings.analystName,
      })),
    ];

    const created = createIncident({
      title: `URL Attack Investigation: ${categories[0] || result.classification} (${result.normalizedPath.slice(0, 48)})`,
      description: `Created from static URL & URI path analysis. Request: ${method} ${defangUrl(result.originalInput)} returning HTTP ${statusCode}. ${statusAssessment.summary}`,
      alertId: primaryAlert?.id || 'MANUAL-URL-ANALYSIS',
      category: mapCategoriesToEscalation(categories),
      severity: sev,
      priority: mapSeverityToPriority(sev),
      detectionTimestamp: new Date().toISOString(),
      sourceIp: primaryAlert?.sourceIp || embeddedIp || 'Unknown',
      destinationIp: primaryAlert?.destinationIp || (result.host !== 'N/A' ? result.host : 'Unknown'),
      affectedHostname: primaryAlert?.hostname || (result.host !== 'N/A' ? result.host : 'Unknown'),
      affectedUsername: primaryAlert?.username || 'Unauthenticated / Unknown',
      investigationFindings: formatUrlInvestigationBrief(result, method, statusCode, sourceLabel),
      evidence: evidenceItems,
      mitreTechnique: primaryFinding
        ? `${primaryFinding.mitreId} — ${primaryFinding.mitreName}`
        : 'T1190 — Exploit Public-Facing Application',
      status: 'Investigating',
      assignedAnalyst: state.settings.analystName,
    });

    setSelectedIncidentId(created.id);
    setActiveNav('incidents');
    pushToast(`Created incident ${created.id} from URL analysis`, 'success');
  };

  const handleAttachToIncident = () => {
    const targetId = attachTargetId || openIncidents[0]?.id;
    if (!targetId) {
      pushToast('No open incident available — create one instead', 'warning');
      return;
    }
    const categories = detectAttackCategories(result);
    addIncidentEvidence(targetId, {
      type: 'Log Excerpt',
      label: `URL Path Analysis · ${method} HTTP ${statusCode} (Score ${result.riskScore}/100)`,
      value: [
        `Defanged URL: ${defangUrl(result.originalInput)}`,
        `Normalized Path: ${result.normalizedPath} (Depth ${result.encodingDepth})`,
        `Categories: ${categories.join(', ') || 'None'}`,
        `Status Assessment: ${statusAssessment.label}`,
        result.findings.length
          ? `Signatures: ${result.findings.map((f) => `${f.title} (${f.mitreId})`).join('; ')}`
          : 'Signatures: None matched',
      ].join('\n'),
    });
    setShowAttachModal(false);
    pushToast(`Attached URL analysis evidence to ${targetId}`, 'success');
  };

  // Batch triage actions
  const runBatchAnalysis = (rawText: string, fileName?: string) => {
    setBatchError(null);
    const parsed = parseBatchUrlInput(rawText, method, statusCode, fileName);
    if (parsed.entries.length === 0) {
      setBatchSummary(parsed);
      setBatchRows([]);
      setBatchError(
        'No valid URLs, URI paths, or HTTP log lines found. Include full http(s):// URLs, paths starting with "/", or Apache/Nginx/CSV rows.'
      );
      return;
    }
    const analyzed = analyzeBatchUrls(parsed.entries);
    setBatchSummary(parsed);
    setBatchRows(analyzed);
    setBatchFilter('all');
    pushToast(`Analyzed ${analyzed.length} unique URL/path entr${analyzed.length === 1 ? 'y' : 'ies'}`, 'success');
  };

  const handleBatchFileUpload = (file: File) => {
    setBatchError(null);
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.txt') && !lower.endsWith('.csv') && !lower.endsWith('.log')) {
      setBatchError('Unsupported file type. Upload a .txt, .csv, or .log file.');
      return;
    }
    if (file.size > MAX_URL_IMPORT_FILE_BYTES) {
      setBatchError('File exceeds the 2 MB limit. Split large exports before importing.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      setBatchText(content);
      setBatchFileName(file.name);
      runBatchAnalysis(content, file.name);
    };
    reader.onerror = () => {
      setBatchError('Failed to read uploaded file.');
    };
    reader.readAsText(file);
  };

  const filteredBatchRows = useMemo(() => {
    if (batchFilter === 'high') {
      return batchRows.filter((r) => r.result.severity === 'Critical' || r.result.severity === 'High');
    }
    if (batchFilter === 'bypass') {
      return batchRows.filter((r) => r.isPotentialBypass);
    }
    if (batchFilter === 'clean') {
      return batchRows.filter((r) => r.result.findings.length === 0);
    }
    return batchRows;
  }, [batchRows, batchFilter]);

  const batchMetrics = useMemo(() => {
    const highCrit = batchRows.filter(
      (r) => r.result.severity === 'Critical' || r.result.severity === 'High'
    ).length;
    const bypass = batchRows.filter((r) => r.isPotentialBypass).length;
    const clean = batchRows.filter((r) => r.result.findings.length === 0).length;
    return { total: batchRows.length, highCrit, bypass, clean };
  }, [batchRows]);

  const handleExportBatchCsv = () => {
    exportToCsv(
      `meridian-url-batch-triage-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        'Risk Score',
        'Severity',
        'Potential Bypass',
        'Method',
        'HTTP Status',
        'Categories',
        'Encoding Depth',
        'Findings Count',
        'Normalized Path',
        'Defanged URL',
      ],
      filteredBatchRows.map((row) => [
        neutralizeCsvCell(row.result.riskScore),
        neutralizeCsvCell(row.result.severity),
        neutralizeCsvCell(row.isPotentialBypass ? 'Yes' : 'No'),
        neutralizeCsvCell(row.method),
        neutralizeCsvCell(row.statusCode),
        neutralizeCsvCell(row.categories.join('; ')),
        neutralizeCsvCell(row.result.encodingDepth),
        neutralizeCsvCell(row.result.findings.length),
        neutralizeCsvCell(row.result.normalizedPath),
        neutralizeCsvCell(defangUrl(row.url)),
      ])
    );
    pushToast(`Exported ${filteredBatchRows.length} batch URL triage rows`, 'success');
  };

  const statusToneClasses =
    statusAssessment.tone === 'danger'
      ? 'bg-[#2A1418] border-[#EF4444]/60 text-[#FCA5A5]'
      : statusAssessment.tone === 'warning'
      ? 'bg-[#271F10] border-[#F59E0B]/50 text-[#FDE68A]'
      : statusAssessment.tone === 'success'
      ? 'bg-[#0F241D] border-[#10B981]/50 text-[#A7F3D0]'
      : 'bg-[#0E1524] border-[#1F2A3F] text-[#CBD5E1]';

  const StatusIcon =
    statusAssessment.tone === 'danger'
      ? ShieldAlert
      : statusAssessment.tone === 'warning'
      ? AlertTriangle
      : statusAssessment.tone === 'success'
      ? ShieldCheck
      : Globe;

  const history = state.urlAnalysisHistory || [];

  return (
    <div className="space-y-5">
      {/* Mode Switcher + Input Workbench */}
      <Panel className="p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-start justify-between gap-3">
          <SectionHeader
            title="URL & URI Path Attack Investigation"
            subtitle="Offline static decoder, WAF bypass evaluator, batch log triage, Securonix Spotter pivots, and incident evidence handoff — never visits target URLs."
          />
          <div className="inline-flex rounded-md bg-[#0B101B] border border-[#1F2A3F] p-0.5 shrink-0 self-start">
            <button
              type="button"
              onClick={() => setMode('single')}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                mode === 'single'
                  ? 'bg-[#1D4ED8] text-white'
                  : 'text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              Single URL Analysis
            </button>
            <button
              type="button"
              onClick={() => setMode('batch')}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                mode === 'batch'
                  ? 'bg-[#1D4ED8] text-white'
                  : 'text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              Batch URL / Log Triage
            </button>
          </div>
        </div>

        {mode === 'single' ? (
          <>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setSourceLabel(undefined);
                runAnalysis(urlInput, method, statusCode, true);
              }}
              className="space-y-3"
            >
              <div className="flex flex-col lg:flex-row gap-2.5">
                <select
                  aria-label="HTTP Method"
                  value={method}
                  onChange={(e) => setMethod(e.target.value)}
                  className="px-3 py-2 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] shrink-0"
                >
                  {HTTP_METHODS.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>

                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="Paste full URL or raw path (e.g. /api/v1/users?id=1%20UNION%20SELECT%20--)"
                  className="flex-1 px-3 py-2 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                />

                <select
                  aria-label="HTTP Status Code"
                  value={statusCode}
                  onChange={(e) => setStatusCode(e.target.value)}
                  className="px-3 py-2 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] shrink-0"
                >
                  {HTTP_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      HTTP: {s}
                    </option>
                  ))}
                </select>

                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <SearchCode className="w-3.5 h-3.5" />
                  <span>Analyze Path</span>
                </button>
              </div>
            </form>

            {/* Quick Sample Presets */}
            <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-[#1F2A3F]">
              <span className="text-[11px] text-[#64748B] mr-1">Samples:</span>
              {SAMPLE_ATTACK_URLS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => {
                    setUrlInput(preset.url);
                    setMethod(preset.method);
                    setStatusCode(preset.statusCode);
                    setSourceLabel(`Preset: ${preset.label}`);
                    runAnalysis(
                      preset.url,
                      preset.method,
                      preset.statusCode,
                      true,
                      `Preset: ${preset.label}`
                    );
                  }}
                  className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-[#94A3B8]">
                Paste raw URLs, URI paths, Apache/Nginx/WAF access logs, or upload a <span className="font-mono text-[#CBD5E1]">.txt</span> / <span className="font-mono text-[#CBD5E1]">.csv</span> / <span className="font-mono text-[#CBD5E1]">.log</span> file (max {MAX_BATCH_URL_COUNT} unique entries per run, 2 MB limit).
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".txt,.csv,.log,text/plain,text/csv"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) handleBatchFileUpload(f);
                    e.target.value = '';
                  }}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Upload className="w-3.5 h-3.5" />
                  <span>Import File</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setBatchText(SAMPLE_BATCH_URLS_TXT);
                    setBatchFileName('sample-waf-logs.txt');
                    runBatchAnalysis(SAMPLE_BATCH_URLS_TXT, 'sample-waf-logs.txt');
                  }}
                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                >
                  Load Sample Logs
                </button>
                <button
                  type="button"
                  onClick={() => downloadTextFile('sample-waf-logs.txt', SAMPLE_BATCH_URLS_TXT)}
                  className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#0B101B] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#94A3B8] whitespace-nowrap"
                >
                  Sample .txt
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadTextFile('sample-waf-urls.csv', SAMPLE_BATCH_URLS_CSV, 'text/csv;charset=utf-8;')
                  }
                  className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#0B101B] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#94A3B8] whitespace-nowrap"
                >
                  Sample .csv
                </button>
              </div>
            </div>

            <textarea
              rows={6}
              value={batchText}
              onChange={(e) => {
                setBatchText(e.target.value);
                setBatchFileName(undefined);
              }}
              placeholder={
                'Paste one URL/path per line, CSV rows with url/method/status columns, or raw WAF access logs:\n185.220.101.47 - - [30/Dec/2026:07:22:14 +0000] "GET /v1/orders?id=1%20UNION%20SELECT... HTTP/1.1" 403 162'
              }
              className="w-full px-3 py-2.5 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />

            {batchError && (
              <div className="p-3 rounded-md bg-[#2A1418] border border-[#EF4444]/60 text-xs text-[#FCA5A5] flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
                <p>{batchError}</p>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-[11px] text-[#64748B]">
                {batchFileName ? `Loaded file: ${batchFileName}` : 'Default method/status apply when not found in logs.'}
              </div>
              <div className="flex items-center gap-2">
                {(batchText || batchRows.length > 0) && (
                  <button
                    type="button"
                    onClick={() => {
                      setBatchText('');
                      setBatchFileName(undefined);
                      setBatchSummary(null);
                      setBatchRows([]);
                      setBatchError(null);
                    }}
                    className="px-3 py-1.5 text-xs font-medium rounded-md border border-[#1F2A3F] hover:border-[#EF4444]/60 text-[#94A3B8] hover:text-[#FCA5A5] whitespace-nowrap"
                  >
                    Clear
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => runBatchAnalysis(batchText, batchFileName)}
                  className="px-4 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <SearchCode className="w-3.5 h-3.5" />
                  <span>Run Batch Analysis</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </Panel>

      {/* BATCH TRIAGE RESULTS VIEW */}
      {mode === 'batch' && batchRows.length > 0 && (
        <div className="space-y-4">
          {/* Batch KPI Summary */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Panel className="p-4">
              <p className="text-[11px] text-[#94A3B8]">Unique URLs Analyzed</p>
              <p className="font-mono text-2xl font-semibold text-[#F1F5F9] tabular-nums mt-1">
                {batchMetrics.total}
              </p>
              <p className="text-[11px] text-[#64748B] mt-0.5">
                Format: {batchSummary?.sourceFormat || 'lines'}
              </p>
            </Panel>
            <Panel className="p-4">
              <p className="text-[11px] text-[#94A3B8]">Potential Bypass (200/302/500)</p>
              <p className="font-mono text-2xl font-semibold text-[#F87171] tabular-nums mt-1">
                {batchMetrics.bypass}
              </p>
              <p className="text-[11px] text-[#64748B] mt-0.5">Prioritized first</p>
            </Panel>
            <Panel className="p-4">
              <p className="text-[11px] text-[#94A3B8]">Critical &amp; High Risk</p>
              <p className="font-mono text-2xl font-semibold text-[#FB923C] tabular-nums mt-1">
                {batchMetrics.highCrit}
              </p>
              <p className="text-[11px] text-[#64748B] mt-0.5">Signature matches</p>
            </Panel>
            <Panel className="p-4">
              <p className="text-[11px] text-[#94A3B8]">No Static Match</p>
              <p className="font-mono text-2xl font-semibold text-[#34D399] tabular-nums mt-1">
                {batchMetrics.clean}
              </p>
              <p className="text-[11px] text-[#64748B] mt-0.5">Verify rate / POST body</p>
            </Panel>
          </div>

          {batchSummary && (batchSummary.duplicateCount > 0 || batchSummary.skippedLines > 0 || batchSummary.truncatedCount > 0) && (
            <p className="text-[11px] text-[#94A3B8] px-1">
              Parsing notes: {batchSummary.duplicateCount} duplicate(s) removed ·{' '}
              {batchSummary.skippedLines} non-URL line(s) skipped
              {batchSummary.truncatedCount > 0
                ? ` · ${batchSummary.truncatedCount} entries truncated above cap (${MAX_BATCH_URL_COUNT})`
                : ''}
              .
            </p>
          )}

          {/* Ranked Batch Table */}
          <Panel className="overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1F2A3F] flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <ListFilter className="w-3.5 h-3.5 text-[#64748B] mr-1" />
                {(
                  [
                    { id: 'all', label: `All (${batchMetrics.total})` },
                    { id: 'bypass', label: `Bypass (${batchMetrics.bypass})` },
                    { id: 'high', label: `Critical/High (${batchMetrics.highCrit})` },
                    { id: 'clean', label: `No Match (${batchMetrics.clean})` },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setBatchFilter(tab.id)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap ${
                      batchFilter === tab.id
                        ? 'bg-[#172540] border border-[#3B82F6]/60 text-[#F1F5F9]'
                        : 'bg-[#0B101B] border border-[#1F2A3F] text-[#94A3B8] hover:text-[#E2E8F0]'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={handleExportBatchCsv}
                className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Batch CSV</span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">Score</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Severity</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Method / HTTP</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Categories</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Enc.</th>
                    <th className="py-2.5 pr-3 font-medium">Defanged URL / Path</th>
                    <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {filteredBatchRows.map((row) => (
                    <tr
                      key={row.id}
                      onClick={() => {
                        setMode('single');
                        setUrlInput(row.url);
                        setMethod(row.method);
                        setStatusCode(row.statusCode);
                        setSourceLabel(row.originNote || batchFileName || 'Batch Triage');
                        runAnalysis(
                          row.url,
                          row.method,
                          row.statusCode,
                          true,
                          row.originNote || batchFileName || 'Batch Triage'
                        );
                      }}
                      className="hover:bg-[#151E2E] cursor-pointer transition-colors"
                    >
                      <td
                        className={`py-2.5 pl-5 pr-3 font-mono font-semibold tabular-nums whitespace-nowrap ${severityTextClass(
                          row.result.severity
                        )}`}
                      >
                        {row.result.riskScore}
                      </td>
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        <SeverityLabel severity={row.result.severity} />
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] whitespace-nowrap">
                        <span className="text-[#CBD5E1]">{row.method}</span>{' '}
                        <span
                          className={
                            row.isPotentialBypass
                              ? 'text-[#F87171] font-semibold'
                              : row.statusCode === '403' || row.statusCode === '406'
                              ? 'text-[#34D399]'
                              : 'text-[#94A3B8]'
                          }
                        >
                          {row.statusCode}
                          {row.isPotentialBypass ? ' (Bypass?)' : ''}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 text-[#CBD5E1] max-w-[200px] truncate">
                        {row.categories.length > 0 ? row.categories.join(', ') : '—'}
                      </td>
                      <td className="py-2.5 pr-3 font-mono tabular-nums text-[#94A3B8] whitespace-nowrap">
                        {row.result.encodingDepth}x
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-[#E2E8F0] max-w-md truncate">
                        {defangUrl(row.url)}
                      </td>
                      <td className="py-2.5 pr-5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setMode('single');
                            setUrlInput(row.url);
                            setMethod(row.method);
                            setStatusCode(row.statusCode);
                            setSourceLabel(row.originNote || batchFileName || 'Batch Triage');
                            runAnalysis(
                              row.url,
                              row.method,
                              row.statusCode,
                              true,
                              row.originNote || batchFileName || 'Batch Triage'
                            );
                          }}
                          className="px-2.5 py-1 text-[11px] font-medium rounded border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] whitespace-nowrap"
                        >
                          Investigate
                        </button>
                      </td>
                    </tr>
                  ))}
                  {filteredBatchRows.length === 0 && (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-xs text-[#64748B]">
                        No entries match the selected filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* SINGLE URL ANALYSIS VIEW */}
      {mode === 'single' && (
        <>
          {/* URLs discovered inside Workspace Alerts / Events */}
          {detectedWorkspaceUrls.length > 0 && (
            <Panel className="p-4 space-y-2.5">
              <p className="text-xs font-semibold text-[#F1F5F9]">
                URLs Detected in Workspace Telemetry ({detectedWorkspaceUrls.length})
              </p>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {detectedWorkspaceUrls.map((item) => (
                  <div
                    key={item.key}
                    className="p-2.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="text-[11px] text-[#CBD5E1] truncate">
                        <span className="font-mono text-[#60A5FA]">{item.id}</span> ·{' '}
                        <span className={severityTextClass(item.severity)}>{item.severity}</span>
                      </p>
                      <p className="font-mono text-[11px] text-[#94A3B8] truncate mt-0.5">
                        {defangUrl(item.url)}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setUrlInput(item.url);
                        setMethod('GET');
                        setStatusCode('Unknown');
                        setSourceLabel(item.label);
                        runAnalysis(item.url, 'GET', 'Unknown', true, item.label);
                      }}
                      className="px-2.5 py-1 text-[11px] font-medium rounded border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] whitespace-nowrap shrink-0"
                    >
                      Inspect
                    </button>
                  </div>
                ))}
              </div>
            </Panel>
          )}

          {/* Results Grid */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            {/* Main Analysis Column */}
            <div className="xl:col-span-8 space-y-4">
              {/* Risk Verdict Summary */}
              <Panel className="p-5 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
                      <SeverityLabel severity={result.severity} />
                      <span>·</span>
                      <span className="font-medium text-[#F1F5F9]">{result.classification}</span>
                      <span>·</span>
                      <span className="font-mono tabular-nums text-[#CBD5E1]">
                        {method} · HTTP {statusCode}
                      </span>
                    </div>
                    <p className="font-mono text-xs text-[#E2E8F0] break-all">
                      {result.originalInput}
                    </p>
                    {sourceLabel && (
                      <p className="text-[11px] text-[#64748B]">Source: {sourceLabel}</p>
                    )}
                  </div>

                  <div className="shrink-0 text-left sm:text-right">
                    <p className="text-[11px] text-[#94A3B8]">Static Risk Score</p>
                    <p
                      className={`font-mono text-3xl font-semibold tabular-nums ${severityTextClass(
                        result.severity
                      )}`}
                    >
                      {result.riskScore}
                      <span className="text-sm text-[#64748B] font-normal">/100</span>
                    </p>
                  </div>
                </div>

                {/* HTTP Status & Bypass Verdict Callout */}
                <div className={`p-3.5 rounded-md border text-xs space-y-2 ${statusToneClasses}`}>
                  <div className="flex items-start gap-2">
                    <StatusIcon className="w-4 h-4 shrink-0 mt-0.5" />
                    <div className="space-y-1 min-w-0">
                      <p className="font-semibold">{statusAssessment.label}</p>
                      <p className="text-[11px] leading-relaxed opacity-90">
                        {statusAssessment.summary}
                      </p>
                    </div>
                  </div>
                  {statusAssessment.followUpChecklist.length > 0 && (
                    <ul className="pl-6 list-disc space-y-1 text-[11px] opacity-90">
                      {statusAssessment.followUpChecklist.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ul>
                  )}
                </div>

                {/* Further Investigation Action Toolbar */}
                <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-[#1F2A3F]">
                  <button
                    type="button"
                    disabled={aiLoading}
                    onClick={() => void handleRunInlineAi()}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/60 hover:bg-[#1E3154] disabled:opacity-50 text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    {aiLoading ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-[#60A5FA]" />
                    ) : (
                      <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
                    )}
                    <span>{aiLoading ? 'Analyzing...' : 'AI Deep Analysis'}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() =>
                      spotterSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
                    }
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Terminal className="w-3.5 h-3.5" />
                    <span>Spotter Queries</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleCreateIncidentFromUrl}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <FilePlus2 className="w-3.5 h-3.5 text-[#60A5FA]" />
                    <span>Create Incident</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      if (!attachTargetId && openIncidents[0]) {
                        setAttachTargetId(openIncidents[0].id);
                      }
                      setShowAttachModal((v) => !v);
                    }}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Paperclip className="w-3.5 h-3.5" />
                    <span>Attach Evidence</span>
                  </button>

                  <button
                    type="button"
                    onClick={() =>
                      void copyWithFeedback('defanged', defangUrl(result.originalInput), 'defanged URL')
                    }
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    {copiedId === 'defanged' ? (
                      <Check className="w-3.5 h-3.5 text-[#34D399]" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>Copy Defanged</span>
                  </button>

                  <button
                    type="button"
                    onClick={() =>
                      void copyWithFeedback(
                        'brief',
                        formatUrlInvestigationBrief(result, method, statusCode, sourceLabel),
                        'Markdown brief'
                      )
                    }
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    {copiedId === 'brief' ? (
                      <Check className="w-3.5 h-3.5 text-[#34D399]" />
                    ) : (
                      <FileText className="w-3.5 h-3.5" />
                    )}
                    <span>Copy Brief (MD)</span>
                  </button>

                  <button
                    type="button"
                    onClick={() =>
                      askAiWithContext(
                        `URL Path Analysis (${result.normalizedPath})`,
                        buildAiContext()
                      )
                    }
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Link2 className="w-3.5 h-3.5 text-[#60A5FA]" />
                    <span>AI Chat</span>
                  </button>

                  {result.findings.length > 0 && (
                    <button
                      type="button"
                      onClick={handleExportCsv}
                      className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Export CSV</span>
                    </button>
                  )}
                </div>

                {/* Inline Attach-to-Incident Selector */}
                {showAttachModal && (
                  <div className="p-3 rounded-md bg-[#0B101B] border border-[#2D3C59] flex flex-col sm:flex-row sm:items-center gap-2 text-xs">
                    {openIncidents.length === 0 ? (
                      <p className="text-[#94A3B8] flex-1">
                        No open incidents found. Use <strong className="text-[#F1F5F9]">Create Incident</strong> to open one with this evidence.
                      </p>
                    ) : (
                      <>
                        <select
                          aria-label="Select incident"
                          value={attachTargetId || openIncidents[0].id}
                          onChange={(e) => setAttachTargetId(e.target.value)}
                          className="flex-1 px-2.5 py-1.5 text-xs bg-[#111827] border border-[#1F2A3F] rounded text-[#F1F5F9]"
                        >
                          {openIncidents.map((inc) => (
                            <option key={inc.id} value={inc.id}>
                              {inc.id} · {inc.title} ({inc.status})
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          onClick={handleAttachToIncident}
                          className="px-3 py-1.5 text-xs font-medium rounded bg-[#3B82F6] hover:bg-[#2563EB] text-white whitespace-nowrap"
                        >
                          Attach URL Evidence
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={() => setShowAttachModal(false)}
                      aria-label="Close attach panel"
                      className="p-1 text-[#94A3B8] hover:text-[#F1F5F9] self-end sm:self-center"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                )}

                {aiError && (
                  <div className="p-3 rounded-md bg-[#2A1418] border border-[#EF4444]/60 text-xs text-[#FCA5A5] flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
                    <p>{aiError}</p>
                  </div>
                )}

                {aiReply && (
                  <div className="p-4 rounded-md bg-[#0B101B] border border-[#3B82F6]/40 space-y-2">
                    <p className="text-[11px] font-semibold text-[#60A5FA]">
                      Live Gemini AI Analysis
                    </p>
                    <div className="soc-prose text-xs">
                      <ReactMarkdown>{aiReply}</ReactMarkdown>
                    </div>
                  </div>
                )}
              </Panel>

              {/* Detected Attack Findings */}
              <Panel className="p-5 space-y-3">
                <SectionHeader
                  title={`Detected Attack Signatures (${result.findings.length})`}
                  subtitle="Matches across decoded path, query parameters, fragment, and Base64 payloads"
                />
                {result.findings.length === 0 ? (
                  <p className="text-xs text-[#94A3B8]">
                    No known attack patterns matched in this URL or URI path. Review evasion indicators, source IP reputation, and backend logs before closing.
                  </p>
                ) : (
                  <div className="divide-y divide-[#1F2A3F]">
                    {result.findings.map((f) => (
                      <div key={f.id} className="py-3 space-y-1.5 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <SeverityLabel severity={f.severity} />
                            <span className="text-[#64748B]">·</span>
                            <span className="font-semibold text-[#F1F5F9]">{f.title}</span>
                          </div>
                          <span className="font-mono text-[11px] text-[#94A3B8]">
                            {f.mitreId} · {f.location}
                          </span>
                        </div>
                        <p className="text-[#CBD5E1] leading-relaxed">{f.explanation}</p>
                        <pre className="font-mono text-[11px] bg-[#0B101B] border border-[#1F2A3F] rounded px-2.5 py-1.5 text-[#F87171] overflow-x-auto break-all whitespace-pre-wrap">
                          {f.matchedText}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>

              {/* Securonix Spotter Further-Investigation Queries */}
              <div ref={spotterSectionRef}>
                <Panel className="p-5 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                    <SectionHeader
                      title="Securonix Spotter Pivot Queries"
                      subtitle="Ready-to-run hunt queries targeting this normalized path, HTTP bypass codes, rare User-Agents, and extracted IOCs"
                    />
                    {correlations.alerts[0] && (
                      <button
                        type="button"
                        onClick={() => openSpotterQueryForAlert(correlations.alerts[0].id)}
                        className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/60 hover:bg-[#1E3154] text-[#F1F5F9] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                      >
                        <Terminal className="w-3.5 h-3.5 text-[#60A5FA]" />
                        <span>Open in Query Builder</span>
                      </button>
                    )}
                  </div>

                  <div className="space-y-2.5">
                    {spotterQueries.map((sq) => (
                      <div
                        key={sq.id}
                        className="p-3.5 rounded-md bg-[#0B101B] border border-[#1F2A3F] space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <p className="text-xs font-semibold text-[#F1F5F9]">{sq.title}</p>
                            <p className="text-[11px] text-[#94A3B8]">{sq.purpose}</p>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => {
                                saveSpotterQuery({
                                  label: `URL Hunt: ${sq.title} (${result.normalizedPath.slice(0, 32)})`,
                                  query: sq.query,
                                  index: sq.index,
                                  alertId: correlations.alerts[0]?.id,
                                });
                                pushToast('Saved Spotter query to history', 'success');
                              }}
                              className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1 whitespace-nowrap"
                            >
                              <Save className="w-3 h-3" />
                              <span>Save</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => void copyWithFeedback(sq.id, sq.query, sq.title)}
                              className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] inline-flex items-center gap-1 whitespace-nowrap"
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

              {/* Multi-Pass Decoding Chain */}
              <Panel className="p-5 space-y-3">
                <SectionHeader
                  title="Multi-Pass Decoding & Path Normalization"
                  subtitle={`Encoding depth: ${result.encodingDepth} URL-decode pass(es) · Normalized path: ${result.normalizedPath}`}
                />
                <div className="space-y-2">
                  {result.decodingSteps.map((step, idx) => (
                    <div
                      key={`${step.label}-${idx}`}
                      className="p-3 rounded-md bg-[#0B101B] border border-[#1F2A3F] text-xs space-y-1"
                    >
                      <p className="text-[11px] font-medium text-[#94A3B8]">{step.label}</p>
                      <p className="font-mono text-[11px] text-[#E2E8F0] break-all">{step.value}</p>
                    </div>
                  ))}
                  {result.base64Snippets.map((b64, idx) => (
                    <div
                      key={`b64-${idx}`}
                      className="p-3 rounded-md bg-[#172033] border border-[#3B82F6]/40 text-xs space-y-1"
                    >
                      <p className="text-[11px] font-medium text-[#60A5FA]">
                        Decoded Base64 Payload ({b64.paramOrContext})
                      </p>
                      <p className="font-mono text-[11px] text-[#F1F5F9] break-all">{b64.decoded}</p>
                    </div>
                  ))}
                </div>
              </Panel>

              {/* Query Parameters Breakdown */}
              {result.queryParams.length > 0 && (
                <Panel className="overflow-hidden">
                  <div className="px-5 pt-4">
                    <SectionHeader
                      title={`Query Parameters Breakdown (${result.queryParams.length})`}
                      subtitle="Side-by-side raw vs fully decoded parameter values"
                    />
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-y border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                          <th className="py-2 pl-5 pr-3 font-medium whitespace-nowrap">Parameter</th>
                          <th className="py-2 pr-3 font-medium">Raw Value</th>
                          <th className="py-2 pr-3 font-medium">Decoded Value</th>
                          <th className="py-2 pr-5 font-medium text-right whitespace-nowrap">Flag</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1F2A3F]">
                        {result.queryParams.map((qp, idx) => (
                          <tr key={`${qp.key}-${idx}`} className="align-top">
                            <td className="py-2.5 pl-5 pr-3 font-mono text-[#60A5FA] whitespace-nowrap">
                              {qp.key}
                            </td>
                            <td className="py-2.5 pr-3 font-mono text-[11px] text-[#94A3B8] break-all">
                              {qp.rawValue || '(empty)'}
                            </td>
                            <td className="py-2.5 pr-3 font-mono text-[11px] text-[#E2E8F0] break-all">
                              {qp.decodedValue || '(empty)'}
                            </td>
                            <td className="py-2.5 pr-5 text-right whitespace-nowrap font-medium text-[11px]">
                              {qp.suspicious ? (
                                <span className="text-[#F87171]">Matched</span>
                              ) : (
                                <span className="text-[#64748B]">Clean</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Panel>
              )}
            </div>

            {/* Right Context Column */}
            <div className="xl:col-span-4 space-y-4">
              {/* Parsed URL Components */}
              <Panel className="p-5 space-y-2.5">
                <SectionHeader title="Parsed Components" />
                <dl className="space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-[#94A3B8]">Scheme</dt>
                    <dd className="font-mono text-[#E2E8F0]">{result.scheme}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-[#94A3B8]">Host</dt>
                    <dd className="font-mono text-[#E2E8F0] break-all text-right">{result.host}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-[#94A3B8]">Port</dt>
                    <dd className="font-mono text-[#E2E8F0] tabular-nums">{result.port}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-[#94A3B8]">Extension</dt>
                    <dd className="font-mono text-[#E2E8F0]">{result.extension}</dd>
                  </div>
                  <div className="pt-2 border-t border-[#1F2A3F]">
                    <dt className="text-[#94A3B8] mb-0.5">Raw Path</dt>
                    <dd className="font-mono text-[11px] text-[#CBD5E1] break-all">
                      {result.rawPath}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8] mb-0.5">Normalized Path</dt>
                    <dd className="font-mono text-[11px] text-[#60A5FA] break-all">
                      {result.normalizedPath}
                    </dd>
                  </div>
                </dl>
              </Panel>

              {/* Evasion Indicators */}
              <Panel className="p-5 space-y-2.5">
                <SectionHeader
                  title={`Evasion & Obfuscation Checks (${result.evasionIndicators.length})`}
                />
                {result.evasionIndicators.length === 0 ? (
                  <p className="text-xs text-[#64748B]">
                    No encoding evasion or path-confusion tricks detected.
                  </p>
                ) : (
                  <ul className="space-y-2 text-xs text-[#FACC15]">
                    {result.evasionIndicators.map((ev, idx) => (
                      <li key={idx} className="flex items-start gap-2 leading-relaxed">
                        <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                        <span className="text-[#E2E8F0]">{ev}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>

              {/* Extracted IOCs */}
              <Panel className="p-5 space-y-2.5">
                <SectionHeader
                  title={`Extracted IOCs (${result.extractedIocs.length})`}
                  subtitle="Click any indicator to enrich in Threat Intelligence"
                />
                {result.extractedIocs.length === 0 ? (
                  <p className="text-xs text-[#64748B]">
                    No external host, URL, or IP indicators found.
                  </p>
                ) : (
                  <div className="space-y-1.5">
                    {result.extractedIocs.map((ioc) => (
                      <button
                        key={`${ioc.type}-${ioc.value}`}
                        type="button"
                        onClick={() => lookupIocAndNavigate(ioc.value)}
                        className="w-full text-left font-mono text-[11px] text-[#60A5FA] hover:text-[#93C5FD] flex items-center gap-1.5 break-all py-1"
                      >
                        <Globe className="w-3 h-3 shrink-0" />
                        <span>{ioc.value}</span>
                        <span className="text-[#64748B] shrink-0">({ioc.type})</span>
                      </button>
                    ))}
                  </div>
                )}
              </Panel>

              {/* Recommended Next Steps */}
              <Panel className="p-5 space-y-2.5">
                <SectionHeader title="Recommended SOC L1 Steps" />
                <ol className="space-y-2 text-xs text-[#CBD5E1] list-decimal list-inside leading-relaxed">
                  {result.recommendedSteps.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ol>
              </Panel>

              {/* Correlated Workspace Records */}
              <Panel className="p-5 space-y-2.5">
                <SectionHeader
                  title="Correlated Workspace Records"
                  subtitle={`${correlations.alerts.length} alert(s) · ${correlations.events.length} event(s)`}
                />
                {correlations.alerts.length === 0 && correlations.events.length === 0 ? (
                  <p className="text-xs text-[#64748B]">
                    No stored alerts or SIEM events matched this host, path, or IOC.
                  </p>
                ) : (
                  <div className="space-y-2 text-xs">
                    {correlations.alerts.map((a) => (
                      <button
                        key={a.id}
                        type="button"
                        onClick={() => openAlertInvestigation(a.id)}
                        className="w-full text-left p-2.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] transition-colors"
                      >
                        <p className="font-mono text-[11px] text-[#60A5FA]">
                          {a.id} · <span className={severityTextClass(a.severity)}>{a.severity}</span>
                        </p>
                        <p className="text-[#E2E8F0] truncate mt-0.5">{a.title}</p>
                      </button>
                    ))}
                    {correlations.events.map((e) => (
                      <button
                        key={e.id}
                        type="button"
                        onClick={() => setInvestigatingEventId(e.id)}
                        className="w-full text-left p-2.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] transition-colors"
                      >
                        <p className="font-mono text-[11px] text-[#60A5FA]">
                          {e.id} · <span className={severityTextClass(e.severity)}>{e.severity}</span>
                        </p>
                        <p className="text-[#E2E8F0] truncate mt-0.5">{e.summary}</p>
                      </button>
                    ))}
                  </div>
                )}
              </Panel>

              {/* Analysis History */}
              <Panel className="p-5 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <SectionHeader title={`Analysis History (${history.length})`} />
                  {history.length > 0 && (
                    <button
                      type="button"
                      onClick={clearUrlAnalysisHistory}
                      className="text-[11px] text-[#94A3B8] hover:text-[#F87171] inline-flex items-center gap-1"
                    >
                      <Trash2 className="w-3 h-3" />
                      <span>Clear</span>
                    </button>
                  )}
                </div>
                {history.length === 0 ? (
                  <p className="text-xs text-[#64748B]">Analyzed URL paths will appear here.</p>
                ) : (
                  <div className="space-y-2 max-h-60 overflow-y-auto">
                    {history.map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          setUrlInput(item.url);
                          setMethod(item.method);
                          setStatusCode(item.statusCode);
                          setSourceLabel(item.sourceLabel);
                          runAnalysis(
                            item.url,
                            item.method,
                            item.statusCode,
                            false,
                            item.sourceLabel
                          );
                        }}
                        className="w-full text-left p-2.5 rounded-md bg-[#0B101B] border border-[#1F2A3F] hover:border-[#3B82F6] text-[11px]"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className={`font-mono font-medium ${severityTextClass(item.severity)}`}>
                            Score {item.riskScore} · {item.severity}
                          </span>
                          <span className="font-mono text-[#64748B] tabular-nums">
                            {formatTimestamp(item.timestamp).slice(11, 19)}
                          </span>
                        </div>
                        <p className="font-mono text-[#CBD5E1] truncate mt-0.5">{item.url}</p>
                      </button>
                    ))}
                  </div>
                )}
              </Panel>
            </div>
          </div>
        </>
      )}

      <EventInvestigationModal
        eventId={investigatingEventId}
        onClose={() => setInvestigatingEventId(null)}
        onSelectEvent={(id) => setInvestigatingEventId(id)}
      />
    </div>
  );
};
