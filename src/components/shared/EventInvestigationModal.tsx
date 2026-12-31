import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Check,
  Copy,
  FilePlus2,
  Globe,
  Link2,
  MessageSquarePlus,
  Paperclip,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { EventVerdict } from '../../types/soc';
import { ModalDialog, SeverityLabel } from './SocPrimitives';
import {
  eventVerdictTextClass,
  extractEventIocs,
  formatTimestamp,
  parseRawLogFields,
} from '../../utils/socHelpers';
import { extractUrlFromText } from '../../utils/urlPathAnalyzer';

const VERDICT_OPTIONS: Array<{
  value: EventVerdict;
  label: string;
  activeClass: string;
}> = [
  {
    value: 'Unreviewed',
    label: 'Unreviewed',
    activeClass: 'bg-[#1E293B] border-[#475569] text-[#F1F5F9]',
  },
  {
    value: 'Suspicious',
    label: 'Suspicious',
    activeClass: 'bg-[#2A1D12] border-[#F97316] text-[#FB923C]',
  },
  {
    value: 'Evidence',
    label: 'Key Evidence',
    activeClass: 'bg-[#2A1418] border-[#EF4444] text-[#F87171]',
  },
  {
    value: 'Benign',
    label: 'Benign',
    activeClass: 'bg-[#0F2418] border-[#22C55E] text-[#4ADE80]',
  },
];

interface EventInvestigationModalProps {
  eventId: string | null;
  onClose: () => void;
  onSelectEvent?: (eventId: string) => void;
  activeAlertId?: string;
  linkedIncidentId?: string;
}

export const EventInvestigationModal: React.FC<EventInvestigationModalProps> = ({
  eventId,
  onClose,
  onSelectEvent,
  activeAlertId,
  linkedIncidentId,
}) => {
  const {
    state,
    updateEventVerdict,
    addEventNote,
    logEventToAlertTimeline,
    attachEventToIncident,
    promoteEventToAlert,
    openAlertInvestigation,
    lookupIocAndNavigate,
    analyzeUrlAndNavigate,
    askAiWithContext,
    pushToast,
  } = useSoc();

  const [noteInput, setNoteInput] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setNoteInput('');
    setCopied(false);
  }, [eventId]);

  const evt = useMemo(
    () => (eventId ? state.siemEvents.find((e) => e.id === eventId) || null : null),
    [state.siemEvents, eventId]
  );

  const parsedFields = useMemo(() => (evt ? parseRawLogFields(evt.rawLog) : []), [evt]);
  const extractedIocs = useMemo(() => (evt ? extractEventIocs(evt) : []), [evt]);

  const pivotedEvents = useMemo(() => {
    if (!evt) return [];
    return state.siemEvents
      .filter(
        (other) =>
          other.id !== evt.id &&
          (other.hostname === evt.hostname ||
            other.sourceIp === evt.sourceIp ||
            (evt.username && evt.username !== '-' && other.username === evt.username))
      )
      .slice(0, 5);
  }, [state.siemEvents, evt]);

  if (!evt) {
    return (
      <ModalDialog open={false} onClose={onClose} title="Event Investigation">
        <div />
      </ModalDialog>
    );
  }

  const currentVerdict: EventVerdict = evt.verdict || 'Unreviewed';
  const targetAlertId = activeAlertId || evt.linkedAlertId;
  const notes = evt.investigationNotes || [];

  const handleCopyRaw = async () => {
    try {
      await navigator.clipboard.writeText(evt.rawLog);
      setCopied(true);
      pushToast('Raw log copied to clipboard', 'success');
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      pushToast('Unable to copy raw log', 'error');
    }
  };

  const handleAddNote = (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteInput.trim()) return;
    addEventNote(evt.id, noteInput);
    setNoteInput('');
  };

  const handleAnalyzeWithAi = () => {
    const context = [
      `Event ID: ${evt.id}`,
      `Platform: ${evt.platform} | Source Type: ${evt.sourceType}${evt.integratedService ? ` (${evt.integratedService})` : ''}`,
      `Origin: ${evt.imported ? 'MANUALLY IMPORTED' : 'SIMULATED TRAINING DATA'}`,
      `Severity: ${evt.severity} | Analyst Verdict: ${currentVerdict}`,
      `Event Type: ${evt.eventType}`,
      `Timestamp: ${evt.timestamp}`,
      `Hostname: ${evt.hostname} | Username: ${evt.username}`,
      `Source IP: ${evt.sourceIp} -> Destination IP: ${evt.destinationIp}`,
      evt.linkedAlertId ? `Linked Alert: ${evt.linkedAlertId}` : 'Linked Alert: None',
      `Summary: ${evt.summary}`,
      `Raw Log: ${evt.rawLog}`,
      parsedFields.length
        ? `Parsed Fields:\n${parsedFields.map((f) => `- ${f.key}: ${f.value}`).join('\n')}`
        : '',
      extractedIocs.length
        ? `Observed IOCs: ${extractedIocs.map((i) => `${i.value} (${i.type})`).join(', ')}`
        : '',
      notes.length
        ? `Analyst Investigation Notes:\n${notes.map((n) => `- [${n.author}] ${n.content}`).join('\n')}`
        : '',
    ]
      .filter(Boolean)
      .join('\n');

    onClose();
    askAiWithContext(`Event Investigation: ${evt.id}`, context);
  };

  return (
    <ModalDialog
      open={Boolean(eventId)}
      onClose={onClose}
      title={`Event Investigation — ${evt.id}`}
      subtitle={`${evt.platform} · ${evt.sourceType}${evt.integratedService && evt.integratedService !== evt.sourceType ? ` (${evt.integratedService})` : ''} · ${formatTimestamp(evt.timestamp)}`}
      maxWidthClass="max-w-4xl"
    >
      <div className="space-y-4 text-xs">
        {/* Top Metadata & Summary */}
        <div className="p-4 rounded-md bg-[#0E1524] border border-[#1F2A3F] space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-[#94A3B8]">
              <SeverityLabel severity={evt.severity} />
              <span>·</span>
              <span className="font-mono text-[#E2E8F0]">{evt.eventType}</span>
              <span>·</span>
              <span className={`font-medium ${eventVerdictTextClass(currentVerdict)}`}>
                Verdict: {currentVerdict}
              </span>
              {evt.imported && (
                <>
                  <span>·</span>
                  <span className="font-mono text-[#60A5FA]">IMPORTED</span>
                </>
              )}
              {evt.linkedAlertId && (
                <>
                  <span>·</span>
                  <button
                    type="button"
                    onClick={() => {
                      onClose();
                      openAlertInvestigation(evt.linkedAlertId!);
                    }}
                    className="font-mono text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1"
                  >
                    <Link2 className="w-3 h-3" />
                    <span>{evt.linkedAlertId}</span>
                  </button>
                </>
              )}
            </div>
          </div>

          <p className="text-sm font-medium text-[#F8FAFC] leading-snug">{evt.summary}</p>

          {/* Key Entities */}
          <div className="pt-2 border-t border-[#1F2A3F] grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px]">
            <div>
              <p className="text-[#64748B]">Source IP</p>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  lookupIocAndNavigate(evt.sourceIp);
                }}
                className="font-mono text-[#60A5FA] hover:text-[#93C5FD] mt-0.5 break-all text-left"
              >
                {evt.sourceIp}
              </button>
            </div>
            <div>
              <p className="text-[#64748B]">Destination IP</p>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  lookupIocAndNavigate(evt.destinationIp);
                }}
                className="font-mono text-[#60A5FA] hover:text-[#93C5FD] mt-0.5 break-all text-left"
              >
                {evt.destinationIp}
              </button>
            </div>
            <div>
              <p className="text-[#64748B]">Hostname</p>
              <p className="font-mono text-[#F1F5F9] mt-0.5 break-all">{evt.hostname}</p>
            </div>
            <div>
              <p className="text-[#64748B]">Username</p>
              <p className="font-mono text-[#F1F5F9] mt-0.5 break-all">{evt.username}</p>
            </div>
          </div>
        </div>

        {/* Verdict Triage & Action Bar */}
        <div className="p-3.5 rounded-md bg-[#0B101B] border border-[#1F2A3F] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1.5">
            <p className="text-[11px] font-medium text-[#94A3B8]">Event Triage Verdict</p>
            <div className="flex items-center gap-1.5 flex-wrap">
              {VERDICT_OPTIONS.map((opt) => {
                const active = currentVerdict === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => updateEventVerdict(evt.id, opt.value)}
                    className={`px-2.5 py-1.5 text-[11px] font-medium rounded-md border transition-colors whitespace-nowrap ${
                      active
                        ? opt.activeClass
                        : 'bg-[#111827] border-[#1F2A3F] text-[#94A3B8] hover:text-[#F1F5F9] hover:border-[#2D3C59]'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {targetAlertId && (
              <button
                type="button"
                onClick={() => logEventToAlertTimeline(targetAlertId, evt.id)}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#111827] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Sparkles className="w-3.5 h-3.5 text-[#60A5FA]" />
                <span>Log to Timeline</span>
              </button>
            )}
            {linkedIncidentId && (
              <button
                type="button"
                onClick={() => attachEventToIncident(linkedIncidentId, evt.id)}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#111827] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Paperclip className="w-3.5 h-3.5 text-[#60A5FA]" />
                <span>Attach Evidence ({linkedIncidentId})</span>
              </button>
            )}
            {!evt.linkedAlertId ? (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  promoteEventToAlert(evt.id);
                }}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <FilePlus2 className="w-3.5 h-3.5" />
                <span>Promote to Alert</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  openAlertInvestigation(evt.linkedAlertId!);
                }}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Open Alert ({evt.linkedAlertId})</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleAnalyzeWithAi}
              className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>Analyze with AI</span>
            </button>
          </div>
        </div>

        {/* Raw Log + Parsed Fields */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-[#F1F5F9]">Raw Log Payload</h3>
              <button
                type="button"
                onClick={() => void handleCopyRaw()}
                className="text-[11px] text-[#94A3B8] hover:text-[#F1F5F9] inline-flex items-center gap-1"
              >
                {copied ? <Check className="w-3 h-3 text-[#4ADE80]" /> : <Copy className="w-3 h-3" />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <pre className="font-mono text-[11px] bg-[#0B101B] border border-[#1F2A3F] rounded-md p-3 overflow-x-auto text-[#CBD5E1] whitespace-pre-wrap break-all max-h-56">
              {evt.rawLog}
            </pre>

            {/* Extracted IOCs */}
            <div className="pt-2">
              <h3 className="text-xs font-semibold text-[#F1F5F9] mb-1.5">
                Extracted Indicators ({extractedIocs.length})
              </h3>
              {extractedIocs.length === 0 ? (
                <p className="text-[11px] text-[#64748B]">No IP, domain, URL, or hash IOCs detected.</p>
              ) : (
                <div className="flex flex-wrap gap-x-4 gap-y-1.5 p-3 rounded-md bg-[#0E1524] border border-[#1F2A3F]">
                  {extractedIocs.map((ioc) => (
                    <button
                      key={`${ioc.type}-${ioc.value}`}
                      type="button"
                      onClick={() => {
                        onClose();
                        lookupIocAndNavigate(ioc.value);
                      }}
                      className="font-mono text-[11px] text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1 break-all text-left"
                    >
                      <Globe className="w-3 h-3 shrink-0" />
                      <span>{ioc.value}</span>
                      <span className="text-[#64748B]">({ioc.type})</span>
                    </button>
                  ))}
                </div>
              )}
              {(() => {
                const candidateUrl =
                  extractUrlFromText(evt.rawLog) || extractUrlFromText(evt.summary);
                if (!candidateUrl) return null;
                return (
                  <button
                    type="button"
                    onClick={() => {
                      onClose();
                      analyzeUrlAndNavigate({
                        url: candidateUrl,
                        method: 'GET',
                        statusCode: 'Unknown',
                        sourceLabel: `${evt.id} · ${evt.summary}`,
                      });
                    }}
                    className="mt-2 px-2.5 py-1.5 text-[11px] font-medium rounded bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5"
                  >
                    <Globe className="w-3 h-3 text-[#60A5FA]" />
                    <span>Analyze URL Path</span>
                  </button>
                );
              })()}
            </div>
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-semibold text-[#F1F5F9]">
              Parsed Structured Fields ({parsedFields.length})
            </h3>
            {parsedFields.length === 0 ? (
              <div className="p-3 rounded-md bg-[#0B101B] border border-[#1F2A3F] text-[11px] text-[#94A3B8] flex items-start gap-2">
                <AlertTriangle className="w-3.5 h-3.5 text-[#FACC15] shrink-0 mt-0.5" />
                <span>
                  No structured JSON, CEF, or key=value pairs detected in this raw log line. Inspect the raw text payload directly.
                </span>
              </div>
            ) : (
              <div className="border border-[#1F2A3F] rounded-md overflow-hidden max-h-64 overflow-y-auto">
                <table className="w-full text-left text-[11px]">
                  <tbody className="divide-y divide-[#1F2A3F]">
                    {parsedFields.map((field, idx) => (
                      <tr key={`${field.key}-${idx}`} className="bg-[#0B101B]">
                        <td className="py-1.5 px-2.5 font-mono text-[#94A3B8] whitespace-nowrap align-top">
                          {field.key}
                        </td>
                        <td className="py-1.5 px-2.5 font-mono text-[#E2E8F0] break-all">
                          {field.value}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* Pivoting: Related Events */}
        {pivotedEvents.length > 0 && (
          <div className="p-3.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] space-y-2">
            <h3 className="text-xs font-semibold text-[#F1F5F9]">
              Pivot: Related Events on Same Host / IP / User ({pivotedEvents.length})
            </h3>
            <div className="divide-y divide-[#1F2A3F]">
              {pivotedEvents.map((other) => {
                const reasons: string[] = [];
                if (other.hostname === evt.hostname) reasons.push('Host');
                if (other.sourceIp === evt.sourceIp) reasons.push('Source IP');
                if (evt.username && evt.username !== '-' && other.username === evt.username) reasons.push('User');
                return (
                  <div
                    key={other.id}
                    className="py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]"
                  >
                    <div className="min-w-0 flex-1 flex items-center gap-2 flex-wrap">
                      <button
                        type="button"
                        onClick={() => onSelectEvent?.(other.id)}
                        className="font-mono text-[#60A5FA] hover:text-[#93C5FD]"
                      >
                        {other.id}
                      </button>
                      <span className="text-[#64748B]">·</span>
                      <SeverityLabel severity={other.severity} />
                      <span className="text-[#64748B]">·</span>
                      <span className="text-[#E2E8F0] truncate max-w-[340px]">{other.summary}</span>
                    </div>
                    <div className="font-mono text-[#94A3B8] tabular-nums whitespace-nowrap">
                      Match: {reasons.join(', ')} · {formatTimestamp(other.timestamp)}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Event Investigation Notes */}
        <div className="p-3.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] space-y-3">
          <h3 className="text-xs font-semibold text-[#F1F5F9]">
            Event Investigation Notes ({notes.length})
          </h3>

          {notes.length === 0 ? (
            <p className="text-[11px] text-[#64748B]">
              No event-level notes recorded yet. Document log findings, decoded payloads, or false-positive verification below.
            </p>
          ) : (
            <div className="space-y-2 max-h-40 overflow-y-auto">
              {notes.map((n) => (
                <div
                  key={n.id}
                  className="p-2.5 rounded-md bg-[#0B101B] border border-[#1F2A3F] text-[11px]"
                >
                  <div className="flex items-center justify-between text-[#94A3B8] mb-1">
                    <span className="font-medium text-[#E2E8F0]">{n.author}</span>
                    <span className="font-mono tabular-nums">{formatTimestamp(n.timestamp)}</span>
                  </div>
                  <p className="text-[#CBD5E1] whitespace-pre-wrap">{n.content}</p>
                </div>
              ))}
            </div>
          )}

          <form onSubmit={handleAddNote} className="flex flex-col sm:flex-row gap-2">
            <input
              type="text"
              value={noteInput}
              onChange={(e) => setNoteInput(e.target.value)}
              placeholder="Record observation for this specific event..."
              className="flex-1 px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
            <button
              type="submit"
              disabled={!noteInput.trim()}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <MessageSquarePlus className="w-3.5 h-3.5" />
              <span>Save Note</span>
            </button>
          </form>
        </div>
      </div>
    </ModalDialog>
  );
};
