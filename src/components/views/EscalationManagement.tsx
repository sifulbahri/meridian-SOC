import React, { useEffect, useState } from 'react';
import { ArrowUpRight, Clock, Plus, Send } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import {
  EscalationCategory,
  EscalationStatus,
  IncidentPriority,
  Severity,
} from '../../types/soc';
import {
  EmptyState,
  Panel,
  SectionHeader,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { formatTimestamp } from '../../utils/socHelpers';

const ESCALATION_CATEGORIES: EscalationCategory[] = [
  'Suspected Malware',
  'Ransomware',
  'Suspicious Login',
  'Brute Force Attack',
  'Privilege Escalation',
  'Data Exfiltration',
  'Command and Control',
  'Suspicious Network Activity',
  'Unauthorized Access',
  'Other Security Incidents',
];

const ESCALATION_STATUSES: EscalationStatus[] = [
  'Submitted',
  'Acknowledged',
  'In L2 Review',
  'More Info Requested',
  'Contained',
  'Closed',
];

const L2_ANALYSTS = [
  'M. Lindqvist (L2 Lead)',
  'R. Alvarez (L2)',
  'S. Okafor (L2)',
  'T. Takahashi (L2)',
];

function computeSlaState(timestamp: string, slaMinutes: number, status: EscalationStatus) {
  if (status === 'Contained' || status === 'Closed') {
    return { label: 'SLA Closed', color: 'text-[#4ADE80]' };
  }
  const elapsedMin = Math.floor((Date.now() - new Date(timestamp).getTime()) / 60_000);
  const remaining = slaMinutes - elapsedMin;
  if (remaining <= 0) {
    return {
      label: `Breached (${Math.abs(remaining)}m over)`,
      color: 'text-[#F87171]',
    };
  }
  return {
    label: `On Track (${remaining}m left)`,
    color: remaining <= 10 ? 'text-[#FACC15]' : 'text-[#4ADE80]',
  };
}

export const EscalationManagement: React.FC = () => {
  const {
    state,
    selectedEscalationId,
    setSelectedEscalationId,
    pendingEscalationIncidentId,
    setPendingEscalationIncidentId,
    createEscalation,
    updateEscalationStatus,
    addEscalationMessage,
  } = useSoc();

  const [showForm, setShowForm] = useState(false);

  // 12-field Escalation Form
  const [incidentId, setIncidentId] = useState(state.incidents[0]?.id || '');
  const [incidentSummary, setIncidentSummary] = useState('');
  const [category, setCategory] = useState<EscalationCategory>('Suspected Malware');
  const [reasonForEscalation, setReasonForEscalation] = useState('');
  const [severity, setSeverity] = useState<Severity>('Critical');
  const [priority, setPriority] = useState<IncidentPriority>('P1 - Critical');
  const [affectedAssets, setAffectedAssets] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [destinationIp, setDestinationIp] = useState('');
  const [detectionTimestamp, setDetectionTimestamp] = useState('');
  const [investigationStepsPerformed, setInvestigationStepsPerformed] = useState('');
  const [threatIntelFindings, setThreatIntelFindings] = useState('');
  const [evidenceCollected, setEvidenceCollected] = useState('');
  const [mitreMapping, setMitreMapping] = useState('');
  const [recommendedNextSteps, setRecommendedNextSteps] = useState('');
  const [assignedL2Analyst, setAssignedL2Analyst] = useState(L2_ANALYSTS[0]);

  // Communication log message
  const [msgText, setMsgText] = useState('');
  const [msgTier, setMsgTier] = useState<'SOC L1' | 'SOC L2'>('SOC L1');

  const prefillFromIncident = (incId: string) => {
    const inc = state.incidents.find((i) => i.id === incId);
    if (!inc) return;
    setIncidentId(inc.id);
    setIncidentSummary(`${inc.title} — ${inc.description}`);
    setCategory(inc.category);
    setSeverity(inc.severity);
    setPriority(inc.priority);
    setAffectedAssets(`${inc.affectedHostname}, ${inc.affectedUsername}`);
    setSourceIp(inc.sourceIp);
    setDestinationIp(inc.destinationIp);
    setDetectionTimestamp(inc.detectionTimestamp);
    setInvestigationStepsPerformed(inc.investigationFindings);
    setEvidenceCollected(
      inc.evidence.length
        ? inc.evidence.map((ev) => `${ev.type}: ${ev.label} (${ev.value})`).join('\n')
        : 'Pending evidence upload.'
    );
    setMitreMapping(inc.mitreTechnique);
    const matchingIntel =
      state.threatIntelDossiers[inc.destinationIp] ||
      state.threatIntelDossiers[inc.sourceIp];
    setThreatIntelFindings(
      matchingIntel
        ? `SIMULATED: ${matchingIntel.indicator} — VT ${matchingIntel.virusTotal.malicious}/${matchingIntel.virusTotal.totalEngines} malicious${matchingIntel.abuseIpDb ? `, AbuseIPDB ${matchingIntel.abuseIpDb.abuseConfidenceScore}%` : ''}.`
        : 'SIMULATED: Pending full threat intelligence enrichment.'
    );
    setRecommendedNextSteps(
      'Validate containment scope, review lateral movement indicators, and determine whether endpoint isolation or credential revocation is required.'
    );
  };

  useEffect(() => {
    if (pendingEscalationIncidentId) {
      prefillFromIncident(pendingEscalationIncidentId);
      setShowForm(true);
      setPendingEscalationIncidentId(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingEscalationIncidentId]);

  const activeEscalation =
    state.escalations.find((e) => e.id === selectedEscalationId) ||
    state.escalations[0] ||
    null;

  const handleSubmitEscalation = (e: React.FormEvent) => {
    e.preventDefault();
    if (!incidentId || !incidentSummary.trim() || !reasonForEscalation.trim()) return;
    createEscalation({
      incidentId,
      incidentSummary: incidentSummary.trim(),
      category,
      reasonForEscalation: reasonForEscalation.trim(),
      severity,
      priority,
      affectedAssets: affectedAssets.trim() || 'Unspecified',
      sourceIp: sourceIp.trim() || '0.0.0.0',
      destinationIp: destinationIp.trim() || '0.0.0.0',
      detectionTimestamp: detectionTimestamp || new Date().toISOString(),
      investigationStepsPerformed: investigationStepsPerformed.trim(),
      threatIntelFindings: threatIntelFindings.trim() || 'SIMULATED: None attached.',
      evidenceCollected: evidenceCollected.trim() || 'None attached.',
      mitreMapping: mitreMapping.trim() || 'TBD',
      recommendedNextSteps: recommendedNextSteps.trim(),
      assignedL2Analyst,
      slaMinutes: state.settings.slaTargetsMinutes[severity],
    });
    setShowForm(false);
    setReasonForEscalation('');
  };

  const handleSendMessage = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeEscalation || !msgText.trim()) return;
    addEscalationMessage(activeEscalation.id, msgText, msgTier);
    setMsgText('');
  };

  return (
    <div className="space-y-5">
      <Panel className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <p className="text-sm font-semibold text-[#F1F5F9]">
            SOC L2 Escalation Queue & SLA Tracker
          </p>
          <p className="text-xs text-[#94A3B8] mt-0.5">
            Structured handoff briefs for suspicious or confirmed high-severity incidents.
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <SimulatedNotice compact />
          <button
            type="button"
            onClick={() => {
              if (!showForm && state.incidents[0]) {
                prefillFromIncident(state.incidents[0].id);
              }
              setShowForm((s) => !s);
            }}
            className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{showForm ? 'Close Form' : 'New L2 Escalation'}</span>
          </button>
        </div>
      </Panel>

      {/* Escalation Creation Form (12 Required Fields) */}
      {showForm && (
        <Panel className="p-5 border-[#3B82F6]/50">
          <SectionHeader
            title="Submit Incident Escalation to SOC L2"
            subtitle="Complete all relevant investigation details before handing off to Tier 2."
          />
          <form onSubmit={handleSubmitEscalation} className="space-y-4 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-[#CBD5E1] mb-1">1. Incident ID *</label>
                <select
                  value={incidentId}
                  onChange={(e) => prefillFromIncident(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
                >
                  {state.incidents.map((inc) => (
                    <option key={inc.id} value={inc.id}>
                      {inc.id} — {inc.title.slice(0, 32)}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">Escalation Category</label>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value as EscalationCategory)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                >
                  {ESCALATION_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">Assigned SOC L2 Analyst</label>
                <select
                  value={assignedL2Analyst}
                  onChange={(e) => setAssignedL2Analyst(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                >
                  {L2_ANALYSTS.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-[#CBD5E1] mb-1">2. Incident Summary *</label>
                <textarea
                  required
                  rows={2}
                  value={incidentSummary}
                  onChange={(e) => setIncidentSummary(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">3. Reason for Escalation *</label>
                <textarea
                  required
                  rows={2}
                  value={reasonForEscalation}
                  onChange={(e) => setReasonForEscalation(e.target.value)}
                  placeholder="Why does this require SOC L2 investigation or containment?"
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <div>
                <label className="block text-[#CBD5E1] mb-1">4. Severity</label>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as Severity)}
                  className="w-full px-2.5 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                >
                  {(['Critical', 'High', 'Medium', 'Low'] as Severity[]).map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">Priority</label>
                <select
                  value={priority}
                  onChange={(e) => setPriority(e.target.value as IncidentPriority)}
                  className="w-full px-2.5 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                >
                  {(['P1 - Critical', 'P2 - High', 'P3 - Medium', 'P4 - Low'] as IncidentPriority[]).map(
                    (p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    )
                  )}
                </select>
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">5. Affected Assets</label>
                <input
                  type="text"
                  value={affectedAssets}
                  onChange={(e) => setAffectedAssets(e.target.value)}
                  className="w-full px-2.5 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">7. Detection Timestamp</label>
                <input
                  type="text"
                  value={detectionTimestamp}
                  onChange={(e) => setDetectionTimestamp(e.target.value)}
                  className="w-full px-2.5 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-[#CBD5E1] mb-1">6. Source IP</label>
                <input
                  type="text"
                  value={sourceIp}
                  onChange={(e) => setSourceIp(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
                />
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">Destination IP</label>
                <input
                  type="text"
                  value={destinationIp}
                  onChange={(e) => setDestinationIp(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
                />
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">11. MITRE ATT&CK Mapping</label>
                <input
                  type="text"
                  value={mitreMapping}
                  onChange={(e) => setMitreMapping(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-[#CBD5E1] mb-1">8. Investigation Steps Performed</label>
                <textarea
                  rows={2}
                  value={investigationStepsPerformed}
                  onChange={(e) => setInvestigationStepsPerformed(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">9. Threat Intelligence Findings</label>
                <textarea
                  rows={2}
                  value={threatIntelFindings}
                  onChange={(e) => setThreatIntelFindings(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">10. Evidence Collected</label>
                <textarea
                  rows={2}
                  value={evidenceCollected}
                  onChange={(e) => setEvidenceCollected(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
              <div>
                <label className="block text-[#CBD5E1] mb-1">12. Recommended Next Investigation Steps</label>
                <textarea
                  rows={2}
                  value={recommendedNextSteps}
                  onChange={(e) => setRecommendedNextSteps(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-[#1F2A3F]">
              <button
                type="button"
                onClick={() => setShowForm(false)}
                className="px-4 py-2 rounded-md border border-[#1F2A3F] text-[#CBD5E1]"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded-md bg-[#F97316] hover:bg-[#EA580C] text-white font-medium inline-flex items-center gap-1.5"
              >
                <ArrowUpRight className="w-3.5 h-3.5" />
                <span>Submit Escalation to SOC L2</span>
              </button>
            </div>
          </form>
        </Panel>
      )}

      {/* Tracking Split View */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <Panel className="xl:col-span-4 p-3 h-fit space-y-1.5">
          <div className="px-2 pt-1 pb-2 text-xs font-semibold text-[#CBD5E1]">
            Escalation History ({state.escalations.length})
          </div>
          {state.escalations.length === 0 ? (
            <EmptyState
              title="No escalations yet"
              description="Submit an incident escalation to start SLA tracking."
            />
          ) : (
            state.escalations.map((esc) => {
              const selected = activeEscalation?.id === esc.id;
              const sla = computeSlaState(esc.escalationTimestamp, esc.slaMinutes, esc.status);
              return (
                <button
                  key={esc.id}
                  type="button"
                  onClick={() => setSelectedEscalationId(esc.id)}
                  className={`w-full text-left p-3 rounded-md border transition-colors ${
                    selected
                      ? 'bg-[#172540] border-[#3B82F6]'
                      : 'bg-[#0E1524] border-[#1F2A3F] hover:border-[#2D3C59]'
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-mono text-[#60A5FA]">{esc.id}</span>
                    <SeverityLabel severity={esc.severity} showIcon={false} />
                  </div>
                  <p className="text-xs font-medium text-[#F1F5F9] mt-1 truncate">
                    {esc.category} · {esc.incidentId}
                  </p>
                  <div className="flex items-center justify-between text-[11px] mt-2">
                    <span className="text-[#CBD5E1]">{esc.status}</span>
                    <span className={`font-mono tabular-nums ${sla.color}`}>{sla.label}</span>
                  </div>
                </button>
              );
            })
          )}
        </Panel>

        <div className="xl:col-span-8 space-y-4">
          {activeEscalation && (
            <>
              <Panel className="p-5 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
                      <span className="font-mono text-[#60A5FA]">{activeEscalation.id}</span>
                      <span>·</span>
                      <span className="font-mono">{activeEscalation.incidentId}</span>
                      <span>·</span>
                      <span>{activeEscalation.category}</span>
                      <span>·</span>
                      <SeverityLabel severity={activeEscalation.severity} />
                    </div>
                    <h2 className="text-base font-semibold text-[#F8FAFC] mt-1.5">
                      {activeEscalation.incidentSummary}
                    </h2>
                  </div>

                  <div className="shrink-0">
                    <select
                      aria-label="Update escalation status"
                      value={activeEscalation.status}
                      onChange={(e) =>
                        updateEscalationStatus(
                          activeEscalation.id,
                          e.target.value as EscalationStatus
                        )
                      }
                      className="px-3 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                    >
                      {ESCALATION_STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {/* SLA & Assignment Strip */}
                {(() => {
                  const sla = computeSlaState(
                    activeEscalation.escalationTimestamp,
                    activeEscalation.slaMinutes,
                    activeEscalation.status
                  );
                  return (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3 rounded-md bg-[#0E1524] border border-[#1F2A3F] text-xs">
                      <div>
                        <p className="text-[#94A3B8] text-[11px]">Assigned SOC L2</p>
                        <p className="font-medium text-[#F1F5F9] mt-0.5">
                          {activeEscalation.assignedL2Analyst}
                        </p>
                      </div>
                      <div>
                        <p className="text-[#94A3B8] text-[11px]">Escalated At</p>
                        <p className="font-mono text-[#CBD5E1] mt-0.5 tabular-nums">
                          {formatTimestamp(activeEscalation.escalationTimestamp)}
                        </p>
                      </div>
                      <div>
                        <p className="text-[#94A3B8] text-[11px] inline-flex items-center gap-1">
                          <Clock className="w-3 h-3" /> SLA Tracking ({activeEscalation.slaMinutes}m target)
                        </p>
                        <p className={`font-mono font-medium mt-0.5 tabular-nums ${sla.color}`}>
                          {sla.label}
                        </p>
                      </div>
                    </div>
                  );
                })()}

                <dl className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs pt-2 border-t border-[#1F2A3F]">
                  <div>
                    <dt className="text-[#94A3B8] font-medium">Reason for Escalation</dt>
                    <dd className="text-[#E2E8F0] mt-1">{activeEscalation.reasonForEscalation}</dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8] font-medium">Affected Assets & IPs</dt>
                    <dd className="text-[#E2E8F0] mt-1 font-mono text-[11px]">
                      {activeEscalation.affectedAssets}
                      <br />
                      {activeEscalation.sourceIp} → {activeEscalation.destinationIp}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8] font-medium">Investigation Steps Performed</dt>
                    <dd className="text-[#CBD5E1] mt-1">
                      {activeEscalation.investigationStepsPerformed}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8] font-medium">Threat Intel Findings</dt>
                    <dd className="text-[#CBD5E1] mt-1">{activeEscalation.threatIntelFindings}</dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8] font-medium">Evidence Collected</dt>
                    <dd className="text-[#CBD5E1] mt-1 whitespace-pre-wrap">
                      {activeEscalation.evidenceCollected}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8] font-medium">MITRE ATT&CK & Next Steps</dt>
                    <dd className="text-[#CBD5E1] mt-1">
                      <span className="font-mono text-[#60A5FA] block mb-1">
                        {activeEscalation.mitreMapping}
                      </span>
                      {activeEscalation.recommendedNextSteps}
                    </dd>
                  </div>
                </dl>

                <div className="p-3 rounded-md bg-[#0B101B] border border-[#1F2A3F] text-xs">
                  <span className="font-medium text-[#94A3B8]">L2 Investigation Feedback: </span>
                  <span className="text-[#F1F5F9]">{activeEscalation.l2Feedback}</span>
                </div>
              </Panel>

              {/* Communication Log */}
              <Panel className="p-5">
                <SectionHeader
                  title="L1 / L2 Communication Log"
                  subtitle="Full handoff thread and analyst feedback history"
                />
                <div className="space-y-2.5 mb-4 max-h-64 overflow-y-auto">
                  {activeEscalation.communicationLog.map((m) => (
                    <div
                      key={m.id}
                      className={`p-3 rounded-md border text-xs ${
                        m.tier === 'SOC L2'
                          ? 'bg-[#172540] border-[#3B82F6]/40'
                          : 'bg-[#0B101B] border-[#1F2A3F]'
                      }`}
                    >
                      <div className="flex items-center justify-between text-[11px] text-[#94A3B8] mb-1">
                        <span>
                          <span className="font-medium text-[#F1F5F9]">{m.sender}</span>{' '}
                          <span className="text-[#64748B]">· {m.tier}</span>
                        </span>
                        <span className="font-mono tabular-nums">
                          {formatTimestamp(m.timestamp)}
                        </span>
                      </div>
                      <p className="text-[#E2E8F0]">{m.message}</p>
                    </div>
                  ))}
                </div>

                <form onSubmit={handleSendMessage} className="flex flex-col sm:flex-row gap-2">
                  <select
                    aria-label="Message tier"
                    value={msgTier}
                    onChange={(e) => setMsgTier(e.target.value as 'SOC L1' | 'SOC L2')}
                    className="px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0]"
                  >
                    <option value="SOC L1">Post as SOC L1</option>
                    <option value="SOC L2">Simulate L2 Reply</option>
                  </select>
                  <input
                    type="text"
                    value={msgText}
                    onChange={(e) => setMsgText(e.target.value)}
                    placeholder="Add escalation update, clarification, or L2 feedback..."
                    className="flex-1 px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B]"
                  />
                  <button
                    type="submit"
                    disabled={!msgText.trim()}
                    className="px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Send className="w-3.5 h-3.5" />
                    <span>Log Message</span>
                  </button>
                </form>
              </Panel>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
