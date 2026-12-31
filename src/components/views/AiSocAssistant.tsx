import React, { useEffect, useRef, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import { Bot, Loader2, Send, Trash2, X } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { Panel, SectionHeader } from '../shared/SocPrimitives';
import { formatTimestamp } from '../../utils/socHelpers';

const QUICK_PROMPTS = [
  {
    label: 'Explain this alert',
    prompt:
      'Explain this security alert clearly for a junior SOC L1 analyst. Separate confirmed facts from assumptions.',
  },
  {
    label: 'Identify IOCs',
    prompt:
      'List all indicators of compromise (IPs, domains, URLs, hashes, processes, filenames) explicitly observed in the attached context without inventing any external reputation scores.',
  },
  {
    label: 'Analyze log entries',
    prompt:
      'Analyze the provided telemetry or log entries line by line, highlighting suspicious patterns and explaining what additional logs are needed.',
  },
  {
    label: 'Suggest investigation steps',
    prompt:
      'Provide a prioritized checklist of SOC L1 investigation steps based only on the available evidence. Do not suggest automatic destructive actions.',
  },
  {
    label: 'Explain MITRE ATT&CK',
    prompt:
      'Explain the relevant MITRE ATT&CK tactic and technique in plain language, including common detection signals and legitimate false-positive scenarios.',
  },
  {
    label: 'Draft incident summary',
    prompt:
      'Write a concise, factual incident summary suitable for a ticket record, clearly labeling unknowns.',
  },
  {
    label: 'Recommend severity',
    prompt:
      'Recommend an appropriate severity level (Critical, High, Medium, or Low) and justify it strictly from the observable evidence and asset context.',
  },
  {
    label: 'Prepare L2 escalation brief',
    prompt:
      'Draft a structured SOC L2 escalation handoff report containing Summary, Confirmed Facts, Hypotheses, Observed IOCs, Steps Performed, Recommended Next Checks, and Escalation Rationale.',
  },
];

export const AiSocAssistant: React.FC = () => {
  const {
    state,
    pendingAssistantContext,
    setPendingAssistantContext,
    appendAssistantMessage,
    clearAssistantMessages,
    pushToast,
  } = useSoc();

  const [prompt, setPrompt] = useState('');
  const [contextLabel, setContextLabel] = useState('');
  const [contextText, setContextText] = useState('');
  const [customLogs, setCustomLogs] = useState('');
  const [loading, setLoading] = useState(false);
  const [showLogInput, setShowLogInput] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (pendingAssistantContext) {
      setContextLabel(pendingAssistantContext.label);
      setContextText(pendingAssistantContext.text);
      setPendingAssistantContext(null);
    }
  }, [pendingAssistantContext, setPendingAssistantContext]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [state.assistantMessages, loading]);

  const attachAlert = (alertId: string) => {
    if (!alertId) {
      setContextLabel('');
      setContextText('');
      return;
    }
    const alert = state.alerts.find((a) => a.id === alertId);
    if (!alert) return;
    setContextLabel(`Alert ${alert.id}: ${alert.title}`);
    setContextText(
      [
        `Alert ID: ${alert.id}`,
        `Title: ${alert.title}`,
        `Rule: ${alert.detectionRule}`,
        `Severity: ${alert.severity} | Status: ${alert.status}`,
        `SIEM: ${alert.siemSource} (${alert.eventSourceType})`,
        `Timestamp: ${alert.timestamp}`,
        `Src: ${alert.sourceIp}:${alert.sourcePort} -> Dst: ${alert.destinationIp}:${alert.destinationPort}`,
        `Host: ${alert.hostname} (Criticality: ${alert.assetCriticality}) | User: ${alert.username}`,
        `Process: ${alert.processName} | Parent: ${alert.parentProcess}`,
        `Command Line: ${alert.commandLine}`,
        alert.domain ? `Domain: ${alert.domain}` : '',
        alert.fileHash ? `Hash: ${alert.fileHash}` : '',
        `MITRE: ${alert.mitreTactic} / ${alert.mitreTechniqueId} (${alert.mitreTechniqueName})`,
        `Description: ${alert.description}`,
        alert.notes.length ? `Notes: ${alert.notes.map((n) => n.content).join(' | ')}` : '',
      ]
        .filter(Boolean)
        .join('\n')
    );
  };

  const attachIncident = (incId: string) => {
    if (!incId) return;
    const inc = state.incidents.find((i) => i.id === incId);
    if (!inc) return;
    setContextLabel(`Incident ${inc.id}: ${inc.title}`);
    setContextText(
      [
        `Incident ID: ${inc.id}`,
        `Title: ${inc.title}`,
        `Category: ${inc.category} | Severity: ${inc.severity} | Priority: ${inc.priority}`,
        `Status: ${inc.status} | Linked Alert: ${inc.alertId}`,
        `Host: ${inc.affectedHostname} | User: ${inc.affectedUsername}`,
        `Src: ${inc.sourceIp} -> Dst: ${inc.destinationIp}`,
        `MITRE: ${inc.mitreTechnique}`,
        `Description: ${inc.description}`,
        `Findings: ${inc.investigationFindings}`,
        inc.evidence.length
          ? `Evidence: ${inc.evidence.map((e) => `${e.label}: ${e.value}`).join('; ')}`
          : '',
      ]
        .filter(Boolean)
        .join('\n')
    );
  };

  const attachAllSecuronix = () => {
    const securonixAlerts = state.alerts.filter((a) => a.siemSource === 'Securonix');
    const securonixEvents = state.siemEvents.filter((e) => e.platform === 'Securonix');

    if (securonixAlerts.length === 0 && securonixEvents.length === 0) {
      pushToast('No Securonix alerts or events available to attach', 'info');
      return;
    }

    const alertLines = securonixAlerts.slice(0, 40).map((a) =>
      [
        `[${a.id}] ${a.severity} | ${a.status} | ${a.integratedService || a.eventSourceType} | ${a.timestamp}`,
        `Title: ${a.title} | Rule: ${a.detectionRule}`,
        `Src: ${a.sourceIp} -> Dst: ${a.destinationIp} | Host: ${a.hostname} | User: ${a.username} | Proc: ${a.processName} | MITRE: ${a.mitreTechniqueId}`,
        `Desc: ${a.description}`,
      ].join('\n')
    );

    const eventLines = securonixEvents.slice(0, 40).map((e) =>
      `[${e.id}] ${e.severity} | ${e.integratedService || e.sourceType} | ${e.timestamp} | Host: ${e.hostname} | User: ${e.username} | ${e.sourceIp} -> ${e.destinationIp} | ${e.summary}${e.linkedAlertId ? ` (Linked Alert: ${e.linkedAlertId})` : ''}`
    );

    const combined = [
      `=== SECURONIX ALERTS (${securonixAlerts.length} total, showing ${alertLines.length}) ===`,
      alertLines.length ? alertLines.join('\n---\n') : '(None)',
      '',
      `=== SECURONIX EVENTS (${securonixEvents.length} total, showing ${eventLines.length}) ===`,
      eventLines.length ? eventLines.join('\n') : '(None)',
    ].join('\n');

    const MAX_CHARS = 24000;
    const finalContext =
      combined.length > MAX_CHARS
        ? `${combined.slice(0, MAX_CHARS - 80)}\n\n[Truncated to fit 24,000-character assistant context limit.]`
        : combined;

    setContextLabel(
      `All Securonix Events & Alerts (${securonixAlerts.length} alerts, ${securonixEvents.length} events)`
    );
    setContextText(finalContext);
    pushToast(
      `Attached ${securonixAlerts.length} Securonix alert(s) and ${securonixEvents.length} event(s)`,
      'success'
    );
  };

  const sendRequest = async (textToSend: string) => {
    const clean = textToSend.trim();
    if (!clean || loading) return;

    const combinedContext = [
      contextText,
      customLogs.trim() ? `=== PASTED RAW LOGS ===\n${customLogs.trim()}` : '',
    ]
      .filter(Boolean)
      .join('\n\n');

    const activeLabel =
      contextLabel || (customLogs.trim() ? 'Custom Pasted Logs' : undefined);

    appendAssistantMessage({
      role: 'user',
      content: clean,
      contextLabel: activeLabel,
    });
    setPrompt('');
    setLoading(true);

    try {
      const historyPayload = state.assistantMessages
        .filter((m) => !m.error)
        .slice(-6)
        .map((m) => ({ role: m.role, content: m.content }));

      const res = await fetch('/api/assistant', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prompt: clean,
          context: combinedContext,
          history: historyPayload,
        }),
      });

      const data = (await res.json()) as { reply?: string; error?: string };

      if (!res.ok || !data.reply) {
        const errMsg = data.error || `Request failed with status ${res.status}.`;
        appendAssistantMessage({
          role: 'assistant',
          content: errMsg,
          error: true,
        });
        pushToast('AI assistant request failed', 'error');
        return;
      }

      appendAssistantMessage({
        role: 'assistant',
        content: data.reply,
        contextLabel: activeLabel,
      });
    } catch {
      appendAssistantMessage({
        role: 'assistant',
        content:
          'Unable to reach the backend assistant endpoint. Confirm the server is running and try again.',
        error: true,
      });
      pushToast('Network error calling assistant', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void sendRequest(prompt);
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      {/* Left Context & Quick Actions Rail */}
      <div className="xl:col-span-4 space-y-4">
        <Panel className="p-5 space-y-3">
          <SectionHeader
            title="Attach Investigation Context"
            subtitle="Ground AI analysis in specific alert, incident, or log evidence"
          />

          <div>
            <label className="block text-[11px] text-[#94A3B8] mb-1">Attach Alert</label>
            <select
              defaultValue=""
              onChange={(e) => attachAlert(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            >
              <option value="">Select an alert...</option>
              {state.alerts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} — {a.title.slice(0, 38)}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-[11px] text-[#94A3B8] mb-1">Attach Incident</label>
            <select
              defaultValue=""
              onChange={(e) => attachIncident(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            >
              <option value="">Select an incident...</option>
              {state.incidents.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.id} — {i.title.slice(0, 38)}
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            onClick={attachAllSecuronix}
            className="w-full py-2 text-xs font-medium rounded-md border border-[#3B82F6]/50 bg-[#172540] hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center justify-center gap-1.5"
          >
            <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
            <span>Attach All Securonix Events</span>
          </button>

          <button
            type="button"
            onClick={() => setShowLogInput((v) => !v)}
            className="w-full py-2 text-xs font-medium rounded-md border border-[#1F2A3F] bg-[#0E1524] hover:border-[#3B82F6] text-[#CBD5E1]"
          >
            {showLogInput ? 'Hide Raw Log Input' : 'Paste Raw Log Entries'}
          </button>

          {showLogInput && (
            <textarea
              rows={5}
              value={customLogs}
              onChange={(e) => setCustomLogs(e.target.value)}
              placeholder="Paste syslog, Windows Event XML/JSON, proxy logs, or firewall lines..."
              className="w-full px-3 py-2 text-[11px] font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] placeholder-[#64748B]"
            />
          )}

          {contextLabel && (
            <div className="p-2.5 rounded-md bg-[#172540] border border-[#3B82F6]/40 flex items-center justify-between gap-2 text-xs">
              <span className="text-[#E2E8F0] truncate">Attached: {contextLabel}</span>
              <button
                type="button"
                onClick={() => {
                  setContextLabel('');
                  setContextText('');
                }}
                aria-label="Remove attached context"
                className="text-[#94A3B8] hover:text-white shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </Panel>

        <Panel className="p-5">
          <SectionHeader
            title="Quick Triage Prompts"
            subtitle="Evidence-first actions powered by live Gemini backend"
          />
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-1 gap-2">
            {QUICK_PROMPTS.map((q) => (
              <button
                key={q.label}
                type="button"
                disabled={loading}
                onClick={() => void sendRequest(q.prompt)}
                className="text-left px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] hover:bg-[#141E33] disabled:opacity-50 text-[#CBD5E1] transition-colors"
              >
                {q.label}
              </button>
            ))}
          </div>
        </Panel>

        <Panel className="p-4 text-[11px] text-[#94A3B8] space-y-1.5 leading-relaxed">
          <p className="font-semibold text-[#E2E8F0]">Assistant Guardrails</p>
          <p>
            Separates confirmed facts from unverified hypotheses, never fabricates live threat intelligence, flags serious incidents for SOC L2 escalation, and never executes automated containment.
          </p>
        </Panel>
      </div>

      {/* Right Chat Workspace */}
      <Panel className="xl:col-span-8 flex flex-col h-[calc(100vh-140px)] min-h-[540px] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1F2A3F] flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <Bot className="w-5 h-5 text-[#3B82F6] shrink-0" />
            <div className="min-w-0">
              <p className="text-sm font-semibold text-[#F1F5F9] truncate">
                AI SOC L1 Investigation Assistant
              </p>
              <p className="text-[11px] text-[#94A3B8] truncate">
                Live backend analysis · Stateless requests · Evidence-grounded responses
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={clearAssistantMessages}
            className="px-2.5 py-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9] border border-[#1F2A3F] hover:bg-[#172033] rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear</span>
          </button>
        </div>

        {/* Messages */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {state.assistantMessages.map((msg) => (
            <div
              key={msg.id}
              className={`flex flex-col ${
                msg.role === 'user' ? 'items-end' : 'items-start'
              }`}
            >
              <div
                className={`max-w-[92%] rounded-lg px-4 py-3 text-xs border ${
                  msg.error
                    ? 'bg-[#2A1418] border-[#EF4444]/60 text-[#FCA5A5]'
                    : msg.role === 'user'
                      ? 'bg-[#172540] border-[#3B82F6]/50 text-[#F1F5F9]'
                      : 'bg-[#0E1524] border-[#1F2A3F] text-[#CBD5E1]'
                }`}
              >
                <div className="flex items-center justify-between gap-4 text-[11px] text-[#94A3B8] mb-1.5">
                  <span className="font-medium text-[#E2E8F0]">
                    {msg.role === 'user' ? state.settings.analystName : 'AI SOC Assistant'}
                    {msg.contextLabel ? ` · ${msg.contextLabel}` : ''}
                  </span>
                  <span className="font-mono tabular-nums">
                    {formatTimestamp(msg.timestamp)}
                  </span>
                </div>

                {msg.role === 'assistant' && !msg.error ? (
                  <div className="soc-prose">
                    <ReactMarkdown>{msg.content}</ReactMarkdown>
                  </div>
                ) : (
                  <p className="whitespace-pre-wrap leading-relaxed">{msg.content}</p>
                )}
              </div>
            </div>
          ))}

          {loading && (
            <div className="flex items-start">
              <div className="px-4 py-3 rounded-lg bg-[#0E1524] border border-[#1F2A3F] text-xs text-[#94A3B8] inline-flex items-center gap-2">
                <Loader2 className="w-4 h-4 animate-spin text-[#3B82F6]" />
                <span>Analyzing evidence and preparing structured guidance...</span>
              </div>
            </div>
          )}
          <div ref={messagesEndRef} />
        </div>

        {/* Input */}
        <form
          onSubmit={handleFormSubmit}
          className="p-4 border-t border-[#1F2A3F] bg-[#0E1524] flex items-end gap-2.5 shrink-0"
        >
          <textarea
            rows={2}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                void sendRequest(prompt);
              }
            }}
            placeholder="Ask about an alert, paste a question on log entries, or request an L2 escalation draft..."
            className="flex-1 px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none resize-none"
          />
          <button
            type="submit"
            disabled={loading || !prompt.trim()}
            className="px-4 py-2.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Send</span>
          </button>
        </form>
      </Panel>
    </div>
  );
};
