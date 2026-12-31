import React, { useEffect, useMemo, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import {
  AlertTriangle,
  Bot,
  Download,
  Globe,
  Link2,
  Loader2,
  SearchCode,
  ShieldAlert,
  Trash2,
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
import { exportToCsv, formatTimestamp, severityTextClass } from '../../utils/socHelpers';

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD'];
const HTTP_STATUSES = ['Unknown', '200', '201', '302', '400', '401', '403', '404', '406', '500'];

export const UrlPathAnalysis: React.FC = () => {
  const {
    state,
    pendingUrlAnalysis,
    setPendingUrlAnalysis,
    saveUrlAnalysisRecord,
    clearUrlAnalysisHistory,
    openAlertInvestigation,
    lookupIocAndNavigate,
    askAiWithContext,
    pushToast,
  } = useSoc();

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
    if (saveToHistory) {
      saveUrlAnalysisRecord({
        url: analysis.originalInput,
        method: targetMethod,
        statusCode: targetStatus,
        riskScore: analysis.riskScore,
        severity: analysis.severity,
        classification: analysis.classification,
        topCategories: Array.from(new Set(analysis.findings.map((f) => f.category))).slice(0, 3),
        findingsCount: analysis.findings.length,
        sourceLabel: label,
      });
    }
  };

  useEffect(() => {
    if (pendingUrlAnalysis) {
      const nextMethod = pendingUrlAnalysis.method || 'GET';
      const nextStatus = pendingUrlAnalysis.statusCode || 'Unknown';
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

  // Discover URLs already present inside workspace alerts & SIEM events (e.g. Huawei WAF imports)
  const detectedWorkspaceUrls = useMemo(() => {
    const found: Array<{
      key: string;
      url: string;
      label: string;
      type: 'alert' | 'event';
      id: string;
      severity: 'Critical' | 'High' | 'Medium' | 'Low';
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
            'Perform a focused SOC L1 attack analysis of this URL/URI path request. Confirm whether it resembles a known attack pattern or benign traffic, explain any encoding/evasion tricks, separate confirmed facts from assumptions, note the significance of the HTTP status code, and recommend concrete WAF/log verification steps and whether SOC L2 escalation is warranted.',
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
        f.severity,
        f.category,
        f.title,
        f.mitreId,
        f.location,
        f.matchedText,
        f.explanation,
      ])
    );
    pushToast('Exported URL attack findings to CSV', 'success');
  };

  const history = state.urlAnalysisHistory || [];

  return (
    <div className="space-y-5">
      {/* Input Workbench */}
      <Panel className="p-5 space-y-4">
        <SectionHeader
          title="Static URL & URI Path Attack Analyzer"
          subtitle="Safe offline inspection — decodes multi-pass encoding, normalizes traversal paths, flags attack signatures, and never visits the target URL."
        />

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
                runAnalysis(preset.url, preset.method, preset.statusCode, true, `Preset: ${preset.label}`);
              }}
              className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </Panel>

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
                  <p className="font-mono text-[11px] text-[#94A3B8] truncate mt-0.5">{item.url}</p>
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
                <p className="font-mono text-xs text-[#E2E8F0] break-all">{result.originalInput}</p>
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
                <span>{aiLoading ? 'Analyzing with AI...' : 'AI Deep Analysis'}</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  askAiWithContext(`URL Path Analysis (${result.normalizedPath})`, buildAiContext())
                }
                className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Link2 className="w-3.5 h-3.5 text-[#60A5FA]" />
                <span>Continue in AI Chat</span>
              </button>

              {result.findings.length > 0 && (
                <button
                  type="button"
                  onClick={handleExportCsv}
                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export Findings CSV</span>
                </button>
              )}
            </div>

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
                <dd className="font-mono text-[11px] text-[#CBD5E1] break-all">{result.rawPath}</dd>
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
            <SectionHeader title={`Evasion & Obfuscation Checks (${result.evasionIndicators.length})`} />
            {result.evasionIndicators.length === 0 ? (
              <p className="text-xs text-[#64748B]">No encoding evasion or path-confusion tricks detected.</p>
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
              <p className="text-xs text-[#64748B]">No external host, URL, or IP indicators found.</p>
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
                      runAnalysis(item.url, item.method, item.statusCode, false, item.sourceLabel);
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

      <EventInvestigationModal
        eventId={investigatingEventId}
        onClose={() => setInvestigatingEventId(null)}
        onSelectEvent={(id) => setInvestigatingEventId(id)}
      />
    </div>
  );
};
