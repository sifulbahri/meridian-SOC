import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Download,
  Globe,
  Loader2,
  RefreshCw,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { IntegratedService, Severity } from '../../types/soc';
import { ModalDialog, SeverityLabel } from './SocPrimitives';
import { exportToCsv, formatTimestamp } from '../../utils/socHelpers';

type AnalysisScope = 'All Securonix' | 'Imported Only' | IntegratedService;

interface CorrelatedCluster {
  title: string;
  services: string[];
  relatedIds: string[];
  explanation: string;
}

interface AlertAssessment {
  id: string;
  title: string;
  service: string;
  recommendedSeverity: Severity;
  recommendedAction:
    | 'Escalate to SOC L2'
    | 'Investigate Further'
    | 'Monitor Closely'
    | 'Likely Benign / Verify';
  escalationNeeded: boolean;
  mitreTechnique: string;
  rationale: string;
}

interface SecuronixAiAnalysisResult {
  executiveSummary: string;
  overallRisk: Severity;
  confirmedFacts: string[];
  unverifiedHypotheses: string[];
  correlatedClusters: CorrelatedCluster[];
  alertAssessments: AlertAssessment[];
  observedIocs: string[];
  recommendedNextSteps: string[];
}

const SCOPE_OPTIONS: AnalysisScope[] = [
  'All Securonix',
  'Imported Only',
  'Huawei WAF',
  'GCP',
  'SentinelOne',
];

export const SecuronixAiAnalysisModal: React.FC<{
  open: boolean;
  onClose: () => void;
  defaultScope?: AnalysisScope;
}> = ({ open, onClose, defaultScope = 'All Securonix' }) => {
  const {
    state,
    openAlertInvestigation,
    lookupIocAndNavigate,
    askAiWithContext,
    pushToast,
  } = useSoc();

  const [scope, setScope] = useState<AnalysisScope>(defaultScope);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SecuronixAiAnalysisResult | null>(null);
  const [meta, setMeta] = useState<{
    analyzedEventsCount: number;
    analyzedAlertsCount: number;
    scopeLabel: string;
    timestamp: string;
  } | null>(null);

  useEffect(() => {
    if (open) {
      setScope(defaultScope);
      setError(null);
    }
  }, [open, defaultScope]);

  const scopedData = useMemo(() => {
    const securonixEvents = state.siemEvents.filter((e) => e.platform === 'Securonix');
    const securonixAlerts = state.alerts.filter((a) => a.siemSource === 'Securonix');

    const filterFn = (item: {
      imported?: boolean;
      integratedService?: IntegratedService;
      sourceType?: string;
      eventSourceType?: string;
    }) => {
      if (scope === 'All Securonix') return true;
      if (scope === 'Imported Only') return Boolean(item.imported);
      return (
        item.integratedService === scope ||
        item.sourceType === scope ||
        item.eventSourceType === scope
      );
    };

    return {
      events: securonixEvents.filter(filterFn),
      alerts: securonixAlerts.filter(filterFn),
    };
  }, [state.siemEvents, state.alerts, scope]);

  const handleRunAnalysis = async () => {
    if (scopedData.events.length === 0 && scopedData.alerts.length === 0) {
      setError('No Securonix events or alerts match the selected scope.');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const res = await fetch('/api/assistant/analyze-securonix', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scopeLabel: scope,
          events: scopedData.events,
          alerts: scopedData.alerts,
        }),
      });

      const data = (await res.json()) as {
        analysis?: SecuronixAiAnalysisResult;
        analyzedEventsCount?: number;
        analyzedAlertsCount?: number;
        scopeLabel?: string;
        timestamp?: string;
        error?: string;
      };

      if (!res.ok || !data.analysis) {
        const msg = data.error || `Analysis failed with status ${res.status}.`;
        setError(msg);
        pushToast('Securonix AI analysis failed', 'error');
        return;
      }

      setResult(data.analysis);
      setMeta({
        analyzedEventsCount: data.analyzedEventsCount ?? scopedData.events.length,
        analyzedAlertsCount: data.analyzedAlertsCount ?? scopedData.alerts.length,
        scopeLabel: data.scopeLabel ?? scope,
        timestamp: data.timestamp ?? new Date().toISOString(),
      });
      pushToast('AI analysis completed for Securonix alerts', 'success');
    } catch {
      const msg =
        'Unable to reach the backend AI analysis endpoint. Confirm the server is running and try again.';
      setError(msg);
      pushToast('Network error running AI analysis', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleExportCsv = () => {
    if (!result) return;
    exportToCsv(
      `meridian-securonix-ai-analysis-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        'ID',
        'Title',
        'Service',
        'Recommended Severity',
        'Recommended Action',
        'Escalation Needed',
        'MITRE Technique',
        'Rationale',
      ],
      result.alertAssessments.map((a) => [
        a.id,
        a.title,
        a.service,
        a.recommendedSeverity,
        a.recommendedAction,
        a.escalationNeeded ? 'Yes' : 'No',
        a.mitreTechnique,
        a.rationale,
      ])
    );
    pushToast('Exported AI alert assessments to CSV', 'success');
  };

  const handleSendToChat = () => {
    if (!result) return;
    const contextSummary = [
      `Scope: ${meta?.scopeLabel || scope} (${meta?.analyzedAlertsCount ?? scopedData.alerts.length} alerts, ${meta?.analyzedEventsCount ?? scopedData.events.length} events)`,
      `Overall Risk: ${result.overallRisk}`,
      `Executive Summary: ${result.executiveSummary}`,
      `Confirmed Facts:\n${result.confirmedFacts.map((f) => `- ${f}`).join('\n')}`,
      `Unverified Hypotheses:\n${result.unverifiedHypotheses.map((h) => `- ${h}`).join('\n')}`,
      `Observed IOCs: ${result.observedIocs.join(', ')}`,
      `Recommended Next Steps:\n${result.recommendedNextSteps.map((s) => `- ${s}`).join('\n')}`,
    ].join('\n\n');
    onClose();
    askAiWithContext(`Securonix Batch Analysis (${meta?.scopeLabel || scope})`, contextSummary);
  };

  const handleOpenAlert = (id: string) => {
    const exists = state.alerts.some((a) => a.id === id);
    if (exists) {
      onClose();
      openAlertInvestigation(id);
    } else {
      pushToast(`${id} is a SIEM event (no linked alert ticket)`, 'info');
    }
  };

  const isLikelyIoc = (val: string) => {
    return (
      /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(val) ||
      /^[a-fA-F0-9]{32,64}$/.test(val) ||
      /^https?:\/\//i.test(val) ||
      (val.includes('.') && !val.includes(' '))
    );
  };

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="AI Analysis — All Securonix Alerts & Events"
      subtitle="Live Gemini backend triage across Securonix telemetry including Huawei WAF, GCP, and SentinelOne."
      maxWidthClass="max-w-5xl"
    >
      <div className="space-y-4 text-xs">
        {/* Scope Selector & Run Button */}
        <div className="p-3.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-2">
            <div className="flex items-center gap-1.5 flex-wrap">
              {SCOPE_OPTIONS.map((opt) => {
                const active = scope === opt;
                return (
                  <button
                    key={opt}
                    type="button"
                    onClick={() => {
                      setScope(opt);
                      setError(null);
                    }}
                    className={`px-2.5 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-[#3B82F6] text-white'
                        : 'bg-[#111827] border border-[#1F2A3F] text-[#CBD5E1] hover:border-[#3B82F6]'
                    }`}
                  >
                    {opt}
                  </button>
                );
              })}
            </div>
            <p className="text-[11px] text-[#94A3B8] font-mono tabular-nums">
              Selected scope: {scopedData.alerts.length} alert(s) · {scopedData.events.length} event(s)
              {scopedData.alerts.length > 50 || scopedData.events.length > 50
                ? ' (analyzing most recent 50 per type)'
                : ''}
            </p>
          </div>

          <button
            type="button"
            disabled={loading || (scopedData.events.length === 0 && scopedData.alerts.length === 0)}
            onClick={() => void handleRunAnalysis()}
            className="px-4 py-2 rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white font-medium inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
          >
            {loading ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Analyzing...</span>
              </>
            ) : (
              <>
                {result ? <RefreshCw className="w-3.5 h-3.5" /> : <Bot className="w-3.5 h-3.5" />}
                <span>{result ? 'Re-run AI Analysis' : 'Analyze All Alerts'}</span>
              </>
            )}
          </button>
        </div>

        {/* Error Display */}
        {error && (
          <div className="p-3.5 rounded-md bg-[#2A1418] border border-[#EF4444]/60 text-[#FCA5A5] flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
            <p className="leading-relaxed">{error}</p>
          </div>
        )}

        {/* Loading Placeholder */}
        {loading && (
          <div className="py-12 px-6 border border-[#1F2A3F] rounded-md bg-[#0B101B] text-center space-y-2">
            <Loader2 className="w-6 h-6 animate-spin text-[#3B82F6] mx-auto" />
            <p className="text-sm font-medium text-[#E2E8F0]">
              Correlating {scopedData.alerts.length} alert(s) and {scopedData.events.length} Securonix event(s)...
            </p>
            <p className="text-[11px] text-[#94A3B8]">
              Evaluating confirmed facts, hypotheses, cross-service patterns, and L2 escalation priorities.
            </p>
          </div>
        )}

        {/* Results */}
        {!loading && result && (
          <div className="space-y-4">
            {/* Executive Summary */}
            <div className="p-4 rounded-md bg-[#0E1524] border border-[#1F2A3F] space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-[11px] text-[#94A3B8]">
                  <span className="font-semibold text-[#F1F5F9]">Overall Risk:</span>
                  <SeverityLabel severity={result.overallRisk} />
                  {meta && (
                    <>
                      <span>·</span>
                      <span className="font-mono tabular-nums">
                        {meta.analyzedAlertsCount} alerts / {meta.analyzedEventsCount} events
                      </span>
                      <span>·</span>
                      <span className="font-mono tabular-nums">{formatTimestamp(meta.timestamp)}</span>
                    </>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleExportCsv}
                    className="px-2.5 py-1.5 rounded-md bg-[#111827] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export CSV</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleSendToChat}
                    className="px-2.5 py-1.5 rounded-md bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5"
                  >
                    <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
                    <span>Continue in AI Chat</span>
                  </button>
                </div>
              </div>
              <p className="text-xs text-[#E2E8F0] leading-relaxed">{result.executiveSummary}</p>
            </div>

            {/* Per-Alert Triage Table */}
            <div className="border border-[#1F2A3F] rounded-md overflow-hidden">
              <div className="px-4 py-2.5 bg-[#0E1524] border-b border-[#1F2A3F] flex items-center justify-between">
                <h3 className="text-xs font-semibold text-[#F1F5F9]">
                  Per-Alert AI Triage Breakdown ({result.alertAssessments.length})
                </h3>
                <span className="text-[11px] text-[#94A3B8]">
                  Click an Alert ID to open full investigation
                </span>
              </div>
              <div className="overflow-x-auto max-h-72">
                <table className="w-full text-left text-[11px]">
                  <thead>
                    <tr className="border-b border-[#1F2A3F] bg-[#0B101B] text-[#64748B]">
                      <th className="py-2 px-3 font-medium whitespace-nowrap">ID</th>
                      <th className="py-2 px-3 font-medium whitespace-nowrap">Service</th>
                      <th className="py-2 px-3 font-medium">Alert / Rationale</th>
                      <th className="py-2 px-3 font-medium whitespace-nowrap">AI Severity</th>
                      <th className="py-2 px-3 font-medium whitespace-nowrap">Recommended Action</th>
                      <th className="py-2 px-3 font-medium whitespace-nowrap">MITRE</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1F2A3F]">
                    {result.alertAssessments.map((item) => {
                      const hasAlertTicket = state.alerts.some((a) => a.id === item.id);
                      return (
                        <tr key={`${item.id}-${item.title}`} className="bg-[#111827] align-top">
                          <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                            {hasAlertTicket ? (
                              <button
                                type="button"
                                onClick={() => handleOpenAlert(item.id)}
                                className="text-[#60A5FA] hover:text-[#93C5FD]"
                              >
                                {item.id}
                              </button>
                            ) : (
                              <span className="text-[#CBD5E1]">{item.id}</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-[#CBD5E1] whitespace-nowrap">
                            {item.service}
                          </td>
                          <td className="py-2.5 px-3 max-w-[320px]">
                            <p className="font-medium text-[#F1F5F9]">{item.title}</p>
                            <p className="text-[#94A3B8] mt-0.5 leading-snug">{item.rationale}</p>
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <SeverityLabel severity={item.recommendedSeverity} />
                          </td>
                          <td
                            className={`py-2.5 px-3 font-medium whitespace-nowrap ${
                              item.escalationNeeded
                                ? 'text-[#FB923C]'
                                : item.recommendedAction === 'Investigate Further'
                                  ? 'text-[#FACC15]'
                                  : 'text-[#CBD5E1]'
                            }`}
                          >
                            {item.recommendedAction}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-[#94A3B8] whitespace-nowrap">
                            {item.mitreTechnique}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Cross-Event Correlations */}
            {result.correlatedClusters.length > 0 && (
              <div className="p-4 rounded-md bg-[#0E1524] border border-[#1F2A3F] space-y-2.5">
                <h3 className="text-xs font-semibold text-[#F1F5F9]">
                  Cross-Service Correlations
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {result.correlatedClusters.map((cluster, idx) => (
                    <div
                      key={idx}
                      className="p-3 rounded-md bg-[#111827] border border-[#1F2A3F] space-y-1.5"
                    >
                      <p className="font-medium text-[#F1F5F9]">{cluster.title}</p>
                      <p className="text-[11px] text-[#60A5FA]">
                        {cluster.services.join(' · ')}
                        {cluster.relatedIds.length > 0 && (
                          <span className="font-mono text-[#94A3B8]">
                            {' '}
                            · {cluster.relatedIds.join(', ')}
                          </span>
                        )}
                      </p>
                      <p className="text-[11px] text-[#CBD5E1] leading-relaxed">
                        {cluster.explanation}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Facts vs Hypotheses */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="p-4 rounded-md bg-[#0E1524] border border-[#1F2A3F]">
                <h3 className="text-xs font-semibold text-[#4ADE80] mb-2">
                  Confirmed Facts (From Evidence)
                </h3>
                <ul className="space-y-1.5 text-[11px] text-[#CBD5E1] list-disc list-inside leading-relaxed">
                  {result.confirmedFacts.map((fact, idx) => (
                    <li key={idx}>{fact}</li>
                  ))}
                </ul>
              </div>
              <div className="p-4 rounded-md bg-[#0E1524] border border-[#1F2A3F]">
                <h3 className="text-xs font-semibold text-[#FACC15] mb-2">
                  Unverified Hypotheses & Missing Context
                </h3>
                <ul className="space-y-1.5 text-[11px] text-[#CBD5E1] list-disc list-inside leading-relaxed">
                  {result.unverifiedHypotheses.map((hyp, idx) => (
                    <li key={idx}>{hyp}</li>
                  ))}
                </ul>
              </div>
            </div>

            {/* IOCs & Recommended Next Steps */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="p-4 rounded-md bg-[#0E1524] border border-[#1F2A3F]">
                <h3 className="text-xs font-semibold text-[#F1F5F9] mb-2">
                  Observed Indicators of Compromise
                </h3>
                {result.observedIocs.length === 0 ? (
                  <p className="text-[11px] text-[#64748B]">No specific IOCs extracted.</p>
                ) : (
                  <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                    {result.observedIocs.map((ioc) =>
                      isLikelyIoc(ioc) ? (
                        <button
                          key={ioc}
                          type="button"
                          onClick={() => {
                            onClose();
                            lookupIocAndNavigate(ioc);
                          }}
                          className="font-mono text-[11px] text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1 break-all text-left"
                        >
                          <Globe className="w-3 h-3 shrink-0" />
                          <span>{ioc}</span>
                        </button>
                      ) : (
                        <span key={ioc} className="font-mono text-[11px] text-[#CBD5E1] break-all">
                          {ioc}
                        </span>
                      )
                    )}
                  </div>
                )}
              </div>

              <div className="p-4 rounded-md bg-[#0E1524] border border-[#1F2A3F]">
                <h3 className="text-xs font-semibold text-[#F1F5F9] mb-2">
                  Prioritized SOC L1 Next Steps
                </h3>
                <ol className="space-y-1.5 text-[11px] text-[#CBD5E1] list-decimal list-inside leading-relaxed">
                  {result.recommendedNextSteps.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ol>
              </div>
            </div>
          </div>
        )}

        {/* Empty State before first run */}
        {!loading && !result && !error && (
          <div className="py-10 px-6 border border-dashed border-[#1F2A3F] rounded-md bg-[#0B101B] text-center space-y-1.5">
            <p className="text-xs font-medium text-[#E2E8F0]">
              Ready to analyze {scopedData.alerts.length} alert(s) and {scopedData.events.length} Securonix event(s)
            </p>
            <p className="text-[11px] text-[#94A3B8] max-w-lg mx-auto">
              The live Gemini assistant will triage every alert, flag cross-service correlations across Huawei WAF, GCP, and SentinelOne, separate confirmed facts from assumptions, and recommend L2 escalations.
            </p>
          </div>
        )}
      </div>
    </ModalDialog>
  );
};
