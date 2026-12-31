import React, { useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Bot,
  CheckCircle2,
  Download,
  FileText,
  Globe,
  MessageSquarePlus,
  Search,
  SearchCode,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { EventVerdict } from '../../types/soc';
import {
  AlertStatusLabel,
  ModalDialog,
  Panel,
  SectionHeader,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { EventInvestigationModal } from '../shared/EventInvestigationModal';
import {
  eventVerdictTextClass,
  exportToCsv,
  formatTimestamp,
} from '../../utils/socHelpers';
import { extractUrlFromText } from '../../utils/urlPathAnalyzer';

export const AlertInvestigation: React.FC = () => {
  const {
    state,
    selectedAlertId,
    setSelectedAlertId,
    updateAlertStatus,
    addAlertNote,
    updateEventVerdict,
    logEventToAlertTimeline,
    createIncidentFromAlert,
    openEscalationForIncident,
    lookupIocAndNavigate,
    analyzeUrlAndNavigate,
    askAiWithContext,
    pushToast,
  } = useSoc();

  const alert = useMemo(
    () => state.alerts.find((a) => a.id === selectedAlertId) || state.alerts[0] || null,
    [state.alerts, selectedAlertId]
  );

  const [noteInput, setNoteInput] = useState('');
  const [reasonModal, setReasonModal] = useState<'False Positive' | 'True Positive' | null>(null);
  const [reasonText, setReasonText] = useState('');
  const [reasonError, setReasonError] = useState('');
  const [eventQuery, setEventQuery] = useState('');
  const [eventFilter, setEventFilter] = useState<
    'All' | 'Linked' | 'Host' | 'Source IP' | 'Suspicious' | 'Evidence' | 'Benign'
  >('All');
  const [investigatingEventId, setInvestigatingEventId] = useState<string | null>(null);

  if (!alert) {
    return (
      <Panel className="p-8 text-center text-sm text-[#94A3B8]">
        No security alerts available. Restore defaults in Settings.
      </Panel>
    );
  }

  const correlatedEvents = state.siemEvents
    .map((e) => {
      const reasons: string[] = [];
      const isLinked = alert.relatedEventIds.includes(e.id) || e.linkedAlertId === alert.id;
      if (isLinked) reasons.push('Linked');
      if (e.hostname && alert.hostname && e.hostname === alert.hostname) reasons.push('Host');
      if (e.sourceIp && alert.sourceIp && e.sourceIp === alert.sourceIp) reasons.push('Source IP');
      if (
        e.username &&
        e.username !== '-' &&
        alert.username &&
        e.username === alert.username
      ) {
        reasons.push('User');
      }
      return { event: e, reasons };
    })
    .filter((item) => item.reasons.length > 0);

  const filteredEvents = correlatedEvents.filter(({ event, reasons }) => {
    const verdict: EventVerdict = event.verdict || 'Unreviewed';
    if (eventFilter === 'Linked' && !reasons.includes('Linked')) return false;
    if (eventFilter === 'Host' && !reasons.includes('Host')) return false;
    if (eventFilter === 'Source IP' && !reasons.includes('Source IP')) return false;
    if (
      (eventFilter === 'Suspicious' || eventFilter === 'Evidence' || eventFilter === 'Benign') &&
      verdict !== eventFilter
    ) {
      return false;
    }
    const q = eventQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      event.id.toLowerCase().includes(q) ||
      event.summary.toLowerCase().includes(q) ||
      event.rawLog.toLowerCase().includes(q) ||
      event.platform.toLowerCase().includes(q) ||
      event.eventType.toLowerCase().includes(q)
    );
  });

  const handleExportAlertEvents = () => {
    exportToCsv(
      `meridian-${alert.id}-events-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        'Event ID',
        'Timestamp',
        'Platform',
        'Source Type',
        'Severity',
        'Verdict',
        'Match Reasons',
        'Host',
        'User',
        'Source IP',
        'Destination IP',
        'Summary',
        'Raw Log',
      ],
      filteredEvents.map(({ event, reasons }) => [
        event.id,
        event.timestamp,
        event.platform,
        event.sourceType,
        event.severity,
        event.verdict || 'Unreviewed',
        reasons.join(' | '),
        event.hostname,
        event.username,
        event.sourceIp,
        event.destinationIp,
        event.summary,
        event.rawLog,
      ])
    );
    pushToast(`Exported ${filteredEvents.length} correlated event(s)`, 'success');
  };

  const linkedIncident = alert.linkedIncidentId
    ? state.incidents.find((i) => i.id === alert.linkedIncidentId)
    : undefined;

  const handleReasonSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (reasonText.trim().length < 10) {
      setReasonError('Please provide a clear investigation reason (at least 10 characters).');
      return;
    }
    if (reasonModal) {
      updateAlertStatus(alert.id, reasonModal, reasonText.trim());
    }
    setReasonModal(null);
    setReasonText('');
    setReasonError('');
  };

  const handleAddNote = (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteInput.trim()) return;
    addAlertNote(alert.id, noteInput);
    setNoteInput('');
  };

  const handleEscalateFromAlert = () => {
    const inc = linkedIncident || createIncidentFromAlert(alert.id);
    if (inc) {
      openEscalationForIncident(inc.id);
    }
  };

  const handleAskAi = () => {
    const context = [
      `Alert ID: ${alert.id}`,
      `Title: ${alert.title}`,
      `Severity: ${alert.severity} | Status: ${alert.status}`,
      `Detection Rule: ${alert.detectionRule}`,
      `SIEM Platform: ${alert.siemSource} (${alert.eventSourceType})`,
      `Timestamp: ${alert.timestamp}`,
      `Source: ${alert.sourceIp}:${alert.sourcePort} -> Destination: ${alert.destinationIp}:${alert.destinationPort}`,
      `User: ${alert.username} | Host: ${alert.hostname} (Asset Criticality: ${alert.assetCriticality})`,
      `Process: ${alert.processName} | Parent: ${alert.parentProcess}`,
      `Command Line: ${alert.commandLine}`,
      alert.domain ? `Domain: ${alert.domain}` : '',
      alert.fileHash ? `File Hash: ${alert.fileHash}` : '',
      `MITRE ATT&CK: ${alert.mitreTactic} / ${alert.mitreTechniqueId} - ${alert.mitreTechniqueName}`,
      `Description: ${alert.description}`,
      alert.notes.length
        ? `Analyst Notes:\n${alert.notes.map((n) => `- ${n.content}`).join('\n')}`
        : '',
    ]
      .filter(Boolean)
      .join('\n');

    askAiWithContext(`Alert ${alert.id}: ${alert.title}`, context);
  };

  return (
    <div className="space-y-5">
      {/* Selector & Top Action Bar */}
      <Panel className="p-4 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <label htmlFor="alert-selector" className="text-xs text-[#94A3B8] whitespace-nowrap">
              Active Alert
            </label>
            <select
              id="alert-selector"
              value={alert.id}
              onChange={(e) => setSelectedAlertId(e.target.value)}
              className="px-3 py-2 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] max-w-full lg:max-w-[460px] truncate focus:border-[#3B82F6]"
            >
              {state.alerts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} · [{a.severity}] {a.title}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            {alert.imported ? (
              <span className="font-mono text-[11px] font-medium tracking-wide text-[#60A5FA] whitespace-nowrap">
                IMPORTED · SECURONIX ({alert.integratedService || alert.eventSourceType})
              </span>
            ) : (
              <SimulatedNotice compact />
            )}
            <button
              type="button"
              onClick={handleAskAi}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/60 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>Explain with AI</span>
            </button>
          </div>
        </div>

        {/* 1. Alert Overview */}
        <div className="pt-3 border-t border-[#1F2A3F]">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-[#94A3B8]">
            <span className="font-mono text-[#60A5FA]">{alert.id}</span>
            <span>·</span>
            <SeverityLabel severity={alert.severity} />
            <span>·</span>
            <AlertStatusLabel status={alert.status} />
            <span>·</span>
            <span className="font-mono">{alert.detectionRule}</span>
            <span>·</span>
            <span>{alert.siemSource}</span>
            <span>·</span>
            <span className="font-mono tabular-nums">{formatTimestamp(alert.timestamp)}</span>
          </div>
          <h2 className="text-lg font-semibold text-[#F8FAFC] mt-2">{alert.title}</h2>
          <p className="text-sm text-[#CBD5E1] mt-1 leading-relaxed">{alert.description}</p>

          {alert.classificationReason && (
            <div className="mt-3 p-3 rounded-md bg-[#0E1524] border border-[#2D3C59] text-xs text-[#E2E8F0]">
              <span className="font-medium text-[#94A3B8]">Classification Rationale: </span>
              <span>{alert.classificationReason}</span>
            </div>
          )}
        </div>

        {/* Investigation Actions */}
        <div className="pt-3 border-t border-[#1F2A3F] flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={() => updateAlertStatus(alert.id, 'Investigating')}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#EAB308] text-[#FACC15] inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <SearchCode className="w-3.5 h-3.5" />
            <span>Mark as Investigating</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setReasonText(alert.classificationReason || '');
              setReasonError('');
              setReasonModal('False Positive');
            }}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#64748B] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <XCircle className="w-3.5 h-3.5" />
            <span>Mark as False Positive</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setReasonText(alert.classificationReason || '');
              setReasonError('');
              setReasonModal('True Positive');
            }}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#EF4444] text-[#F87171] inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>Confirm as True Positive</span>
          </button>
          <button
            type="button"
            onClick={() => createIncidentFromAlert(alert.id)}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <FileText className="w-3.5 h-3.5" />
            <span>{linkedIncident ? `Open Ticket (${linkedIncident.id})` : 'Create Incident Ticket'}</span>
          </button>
          <button
            type="button"
            onClick={handleEscalateFromAlert}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172033] border border-[#F97316]/50 hover:bg-[#2A1F1A] text-[#FB923C] inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <ArrowUpRight className="w-3.5 h-3.5" />
            <span>Escalate to SOC L2</span>
          </button>
          <button
            type="button"
            onClick={() => updateAlertStatus(alert.id, 'Resolved', 'Alert reviewed and closed by L1 analyst.')}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#22C55E] text-[#4ADE80] inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Close Alert</span>
          </button>
        </div>
      </Panel>

      {/* Main Details Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 space-y-4">
          {/* 2, 3, 4: Event Details, Source/Destination, Affected User & Endpoint */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Panel className="p-5">
              <SectionHeader title="Source & Destination Information" />
              <dl className="space-y-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[#94A3B8]">Source IP / Port</dt>
                  <dd className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => lookupIocAndNavigate(alert.sourceIp)}
                      className="font-mono text-[#60A5FA] hover:text-[#93C5FD]"
                    >
                      {alert.sourceIp}
                    </button>
                    <span className="font-mono text-[#64748B]">:{alert.sourcePort}</span>
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[#94A3B8]">Destination IP / Port</dt>
                  <dd className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => lookupIocAndNavigate(alert.destinationIp)}
                      className="font-mono text-[#60A5FA] hover:text-[#93C5FD]"
                    >
                      {alert.destinationIp}
                    </button>
                    <span className="font-mono text-[#64748B]">:{alert.destinationPort}</span>
                  </dd>
                </div>
                {alert.domain && (
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-[#94A3B8]">Domain</dt>
                    <dd>
                      <button
                        type="button"
                        onClick={() => lookupIocAndNavigate(alert.domain!)}
                        className="font-mono text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1"
                      >
                        <Globe className="w-3 h-3" />
                        {alert.domain}
                      </button>
                    </dd>
                  </div>
                )}
                {alert.fileHash && (
                  <div className="pt-1 border-t border-[#1F2A3F]">
                    <dt className="text-[#94A3B8] mb-1">File Hash (SHA256)</dt>
                    <dd>
                      <button
                        type="button"
                        onClick={() => lookupIocAndNavigate(alert.fileHash!)}
                        className="font-mono text-[11px] text-[#60A5FA] hover:text-[#93C5FD] break-all text-left"
                      >
                        {alert.fileHash}
                      </button>
                    </dd>
                  </div>
                )}
                {(() => {
                  const candidateUrl =
                    alert.url ||
                    extractUrlFromText(alert.commandLine) ||
                    extractUrlFromText(alert.description);
                  if (!candidateUrl) return null;
                  return (
                    <div className="pt-2 border-t border-[#1F2A3F] space-y-1">
                      <dt className="text-[#94A3B8]">Observed Request URL / Path</dt>
                      <dd className="space-y-1.5">
                        <p className="font-mono text-[11px] text-[#E2E8F0] break-all">
                          {candidateUrl}
                        </p>
                        <button
                          type="button"
                          onClick={() =>
                            analyzeUrlAndNavigate({
                              url: candidateUrl,
                              method: 'GET',
                              statusCode: 'Unknown',
                              sourceLabel: `${alert.id} · ${alert.title}`,
                            })
                          }
                          className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1"
                        >
                          <SearchCode className="w-3 h-3 text-[#60A5FA]" />
                          <span>Analyze URL Path</span>
                        </button>
                      </dd>
                    </div>
                  );
                })()}
              </dl>
            </Panel>

            <Panel className="p-5">
              <SectionHeader title="Affected User & Endpoint" />
              <dl className="space-y-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[#94A3B8]">Username</dt>
                  <dd className="font-mono text-[#F1F5F9]">{alert.username}</dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[#94A3B8]">Hostname</dt>
                  <dd className="font-mono text-[#F1F5F9]">{alert.hostname}</dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[#94A3B8]">Asset Criticality</dt>
                  <dd className="font-medium text-[#E2E8F0]">{alert.assetCriticality}</dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[#94A3B8]">Telemetry Source</dt>
                  <dd className="text-[#E2E8F0]">
                    {alert.eventSourceType} · {alert.siemSource}
                  </dd>
                </div>
              </dl>
            </Panel>
          </div>

          {/* 5. Process Information */}
          <Panel className="p-5">
            <SectionHeader title="Process Information & Command Line" />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs mb-3">
              <div>
                <span className="text-[#94A3B8]">Process Name: </span>
                <span className="font-mono text-[#F1F5F9]">{alert.processName}</span>
              </div>
              <div>
                <span className="text-[#94A3B8]">Parent Process: </span>
                <span className="font-mono text-[#F1F5F9]">{alert.parentProcess}</span>
              </div>
            </div>
            <pre className="font-mono text-[11px] bg-[#0B101B] border border-[#1F2A3F] rounded-md p-3 overflow-x-auto text-[#CBD5E1] whitespace-pre-wrap break-all">
              {alert.commandLine}
            </pre>
          </Panel>

          {/* 6. Timeline of Suspicious Activities */}
          <Panel className="p-5">
            <SectionHeader title="Timeline of Suspicious Activities" />
            <ol className="space-y-3 border-t border-[#1F2A3F] pt-3">
              {alert.activityTimeline.map((item) => (
                <li key={item.id} className="grid grid-cols-1 sm:grid-cols-[155px_1fr] gap-1 sm:gap-4 text-xs pb-3 border-b border-[#1F2A3F] last:border-0 last:pb-0">
                  <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                    {formatTimestamp(item.timestamp)}
                  </span>
                  <div>
                    <p className="font-medium text-[#F1F5F9]">
                      {item.action} <span className="text-[#64748B] font-normal">· {item.actor}</span>
                    </p>
                    <p className="text-[#CBD5E1] mt-0.5">{item.detail}</p>
                  </div>
                </li>
              ))}
            </ol>
          </Panel>

          {/* 7. Related Security Events Investigation Workbench */}
          <Panel className="p-5 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
              <SectionHeader
                title="Related Security Events"
                subtitle={`${correlatedEvents.length} correlated SIEM log entries across linked ID, host, IP, and user`}
              />
              {filteredEvents.length > 0 && (
                <button
                  type="button"
                  onClick={handleExportAlertEvents}
                  className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export Events</span>
                </button>
              )}
            </div>

            {correlatedEvents.length > 0 && (
              <div className="space-y-2.5 pb-2 border-b border-[#1F2A3F]">
                <div className="relative max-w-sm">
                  <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={eventQuery}
                    onChange={(e) => setEventQuery(e.target.value)}
                    placeholder="Filter event ID, platform, summary, or raw log..."
                    className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                  />
                </div>
                <div className="flex items-center gap-1.5 flex-wrap">
                  {(['All', 'Linked', 'Host', 'Source IP', 'Suspicious', 'Evidence', 'Benign'] as const).map(
                    (tab) => {
                      const active = eventFilter === tab;
                      return (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => setEventFilter(tab)}
                          className={`px-2 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                            active
                              ? 'bg-[#3B82F6] text-white'
                              : 'bg-[#0E1524] text-[#94A3B8] hover:text-[#F1F5F9] hover:bg-[#172033]'
                          }`}
                        >
                          {tab}
                        </button>
                      );
                    }
                  )}
                </div>
              </div>
            )}

            {filteredEvents.length === 0 ? (
              <p className="text-xs text-[#94A3B8] py-2">
                {correlatedEvents.length === 0
                  ? 'No correlated events in current local buffer.'
                  : 'No correlated events match the current filter.'}
              </p>
            ) : (
              <div className="divide-y divide-[#1F2A3F]">
                {filteredEvents.map(({ event: evt, reasons }) => {
                  const verdict: EventVerdict = evt.verdict || 'Unreviewed';
                  const noteCount = evt.investigationNotes?.length || 0;
                  return (
                    <div key={evt.id} className="py-3 text-xs space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0">
                          <button
                            type="button"
                            onClick={() => setInvestigatingEventId(evt.id)}
                            className="font-mono text-[#60A5FA] hover:text-[#93C5FD]"
                          >
                            {evt.id}
                          </button>
                          <span className="text-[#64748B]">·</span>
                          <SeverityLabel severity={evt.severity} />
                          <span className="text-[#64748B]">·</span>
                          <span className={`font-medium text-[11px] ${eventVerdictTextClass(verdict)}`}>
                            {verdict}
                          </span>
                          <span className="text-[#64748B]">·</span>
                          <span className="text-[11px] text-[#94A3B8]">
                            Match: {reasons.join(', ')}
                          </span>
                          {noteCount > 0 && (
                            <>
                              <span className="text-[#64748B]">·</span>
                              <span className="text-[11px] font-mono text-[#CBD5E1]">
                                {noteCount} note{noteCount === 1 ? '' : 's'}
                              </span>
                            </>
                          )}
                        </div>
                        <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums whitespace-nowrap">
                          {evt.platform} · {formatTimestamp(evt.timestamp)}
                        </span>
                      </div>

                      <p className="text-[#F1F5F9] font-medium">{evt.summary}</p>

                      <pre className="font-mono text-[11px] bg-[#0B101B] border border-[#1F2A3F] rounded px-2.5 py-1.5 overflow-x-auto text-[#94A3B8]">
                        {evt.rawLog}
                      </pre>

                      <div className="flex flex-wrap items-center gap-2 pt-0.5">
                        <button
                          type="button"
                          onClick={() => setInvestigatingEventId(evt.id)}
                          className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <SearchCode className="w-3 h-3 text-[#60A5FA]" />
                          <span>Investigate Event</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => logEventToAlertTimeline(alert.id, evt.id)}
                          className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <Sparkles className="w-3 h-3 text-[#60A5FA]" />
                          <span>Log to Timeline</span>
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            updateEventVerdict(
                              evt.id,
                              verdict === 'Suspicious' ? 'Unreviewed' : 'Suspicious'
                            )
                          }
                          className={`px-2 py-1 text-[11px] font-medium rounded border whitespace-nowrap ${
                            verdict === 'Suspicious'
                              ? 'bg-[#2A1D12] border-[#F97316] text-[#FB923C]'
                              : 'bg-[#0E1524] border-[#1F2A3F] text-[#94A3B8] hover:text-[#FB923C]'
                          }`}
                        >
                          Suspicious
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            updateEventVerdict(
                              evt.id,
                              verdict === 'Evidence' ? 'Unreviewed' : 'Evidence'
                            )
                          }
                          className={`px-2 py-1 text-[11px] font-medium rounded border whitespace-nowrap ${
                            verdict === 'Evidence'
                              ? 'bg-[#2A1418] border-[#EF4444] text-[#F87171]'
                              : 'bg-[#0E1524] border-[#1F2A3F] text-[#94A3B8] hover:text-[#F87171]'
                          }`}
                        >
                          Evidence
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            updateEventVerdict(evt.id, verdict === 'Benign' ? 'Unreviewed' : 'Benign')
                          }
                          className={`px-2 py-1 text-[11px] font-medium rounded border whitespace-nowrap ${
                            verdict === 'Benign'
                              ? 'bg-[#0F2418] border-[#22C55E] text-[#4ADE80]'
                              : 'bg-[#0E1524] border-[#1F2A3F] text-[#94A3B8] hover:text-[#4ADE80]'
                          }`}
                        >
                          Benign
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>
        </div>

        {/* Right Column: MITRE, Recommended Steps, Notes */}
        <div className="space-y-4">
          {/* 8. MITRE ATT&CK Mapping */}
          <Panel className="p-5">
            <SectionHeader title="MITRE ATT&CK Mapping" />
            <dl className="space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <dt className="text-[#94A3B8]">Tactic</dt>
                <dd className="text-[#E2E8F0] font-medium">{alert.mitreTactic}</dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-[#94A3B8]">Technique ID</dt>
                <dd className="font-mono text-[#60A5FA]">{alert.mitreTechniqueId}</dd>
              </div>
              <div className="pt-2 border-t border-[#1F2A3F]">
                <dt className="text-[#94A3B8]">Technique Name</dt>
                <dd className="text-[#E2E8F0] mt-0.5">{alert.mitreTechniqueName}</dd>
              </div>
            </dl>
            <button
              type="button"
              onClick={() =>
                askAiWithContext(
                  `MITRE ${alert.mitreTechniqueId}`,
                  `Explain MITRE ATT&CK technique ${alert.mitreTechniqueId} (${alert.mitreTechniqueName}) under tactic ${alert.mitreTactic} in plain language for a SOC L1 analyst, referencing alert ${alert.id} (${alert.title}).`
                )
              }
              className="mt-4 w-full px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1]"
            >
              Explain Technique with AI
            </button>
          </Panel>

          {/* 10. Recommended Investigation Steps */}
          <Panel className="p-5">
            <SectionHeader title="Recommended Investigation Steps" />
            <ol className="space-y-2.5 text-xs text-[#CBD5E1] list-decimal list-inside leading-relaxed">
              {alert.recommendedSteps.map((step, idx) => (
                <li key={idx}>{step}</li>
              ))}
            </ol>
          </Panel>

          {/* 9. Investigation Notes */}
          <Panel className="p-5">
            <SectionHeader
              title="Investigation Notes"
              subtitle={`${alert.notes.length} recorded note${alert.notes.length === 1 ? '' : 's'}`}
            />
            <div className="space-y-2.5 mb-4 max-h-60 overflow-y-auto">
              {alert.notes.length === 0 ? (
                <p className="text-xs text-[#64748B]">No analyst notes yet. Record findings below.</p>
              ) : (
                alert.notes.map((n) => (
                  <div
                    key={n.id}
                    className="p-3 rounded-md bg-[#0B101B] border border-[#1F2A3F] text-xs"
                  >
                    <div className="flex items-center justify-between text-[11px] text-[#94A3B8] mb-1">
                      <span className="font-medium text-[#E2E8F0]">{n.author}</span>
                      <span className="font-mono tabular-nums">{formatTimestamp(n.timestamp)}</span>
                    </div>
                    <p className="text-[#CBD5E1] whitespace-pre-wrap">{n.content}</p>
                  </div>
                ))
              )}
            </div>

            <form onSubmit={handleAddNote} className="space-y-2">
              <textarea
                rows={3}
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Add observations, decoded payloads, or user verification results..."
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none resize-none"
              />
              <button
                type="submit"
                disabled={!noteInput.trim()}
                className="w-full px-3 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white inline-flex items-center justify-center gap-1.5"
              >
                <MessageSquarePlus className="w-3.5 h-3.5" />
                <span>Add Investigation Note</span>
              </button>
            </form>
          </Panel>
        </div>
      </div>

      {/* Mandatory Reason Modal for False Positive / True Positive */}
      <ModalDialog
        open={reasonModal !== null}
        title={`Classify Alert as ${reasonModal}`}
        subtitle={`An investigation reason is required before marking ${alert.id} as ${reasonModal}.`}
        onClose={() => {
          setReasonModal(null);
          setReasonError('');
        }}
      >
        <form onSubmit={handleReasonSubmit} className="space-y-4">
          <div>
            <label htmlFor="classification-reason" className="block text-xs font-medium text-[#E2E8F0] mb-1.5">
              Investigation Reason (Required)
            </label>
            <textarea
              id="classification-reason"
              rows={4}
              value={reasonText}
              onChange={(e) => {
                setReasonText(e.target.value);
                setReasonError('');
              }}
              placeholder={
                reasonModal === 'False Positive'
                  ? 'e.g., Confirmed authorized vulnerability scan CHG-88412 during approved window.'
                  : 'e.g., Verified malicious encoded PowerShell cradle attempting download from newly registered domain.'
              }
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
            {reasonError && <p className="text-xs text-[#F87171] mt-1.5">{reasonError}</p>}
          </div>

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setReasonModal(null);
                setReasonError('');
              }}
              className="px-4 py-2 text-xs font-medium rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className={`px-4 py-2 text-xs font-medium rounded-md text-white ${
                reasonModal === 'True Positive'
                  ? 'bg-[#DC2626] hover:bg-[#B91C1C]'
                  : 'bg-[#3B82F6] hover:bg-[#2563EB]'
              }`}
            >
              Confirm {reasonModal}
            </button>
          </div>
        </form>
      </ModalDialog>

      <EventInvestigationModal
        eventId={investigatingEventId}
        onClose={() => setInvestigatingEventId(null)}
        onSelectEvent={(id) => setInvestigatingEventId(id)}
        activeAlertId={alert.id}
        linkedIncidentId={linkedIncident?.id}
      />
    </div>
  );
};
