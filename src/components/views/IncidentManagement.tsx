import React, { useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Bot,
  Download,
  Edit3,
  Plus,
  Search,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import {
  EscalationCategory,
  IncidentEvidence,
  IncidentPriority,
  IncidentStatus,
  Severity,
} from '../../types/soc';
import {
  EmptyState,
  IncidentStatusLabel,
  ModalDialog,
  Panel,
  SectionHeader,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { exportToCsv, formatTimestamp } from '../../utils/socHelpers';

const INCIDENT_STATUSES: IncidentStatus[] = [
  'New',
  'Open',
  'Investigating',
  'Pending Escalation',
  'Escalated to L2',
  'Resolved',
  'Closed',
];

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low'];

const PRIORITIES: IncidentPriority[] = [
  'P1 - Critical',
  'P2 - High',
  'P3 - Medium',
  'P4 - Low',
];

const CATEGORIES: EscalationCategory[] = [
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

const EVIDENCE_TYPES: IncidentEvidence['type'][] = [
  'Log Excerpt',
  'Hash',
  'Network Capture',
  'Screenshot Ref',
  'Memory Artifact',
  'Threat Intel',
];

export const IncidentManagement: React.FC = () => {
  const {
    state,
    selectedIncidentId,
    setSelectedIncidentId,
    createIncident,
    updateIncident,
    addIncidentEvidence,
    addIncidentComment,
    openAlertInvestigation,
    openEscalationForIncident,
    askAiWithContext,
    pushToast,
  } = useSoc();

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | 'All'>('All');
  const [createOpen, setCreateOpen] = useState(false);
  const [editing, setEditing] = useState(false);
  const [evidenceLabel, setEvidenceLabel] = useState('');
  const [evidenceValue, setEvidenceValue] = useState('');
  const [evidenceType, setEvidenceType] = useState<IncidentEvidence['type']>('Log Excerpt');
  const [commentInput, setCommentInput] = useState('');

  // Create form state
  const [newTitle, setNewTitle] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [newAlertId, setNewAlertId] = useState('');
  const [newCategory, setNewCategory] = useState<EscalationCategory>('Suspected Malware');
  const [newSeverity, setNewSeverity] = useState<Severity>('High');
  const [newPriority, setNewPriority] = useState<IncidentPriority>('P2 - High');
  const [newSourceIp, setNewSourceIp] = useState('');
  const [newDestIp, setNewDestIp] = useState('');
  const [newHost, setNewHost] = useState('');
  const [newUser, setNewUser] = useState('');
  const [newMitre, setNewMitre] = useState('');

  // Edit form state
  const [editFindings, setEditFindings] = useState('');
  const [editDescription, setEditDescription] = useState('');

  const filteredIncidents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return state.incidents.filter((inc) => {
      if (statusFilter !== 'All' && inc.status !== statusFilter) return false;
      if (!q) return true;
      return (
        inc.id.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        inc.alertId.toLowerCase().includes(q) ||
        inc.affectedHostname.toLowerCase().includes(q) ||
        inc.affectedUsername.toLowerCase().includes(q) ||
        inc.sourceIp.toLowerCase().includes(q) ||
        inc.destinationIp.toLowerCase().includes(q)
      );
    });
  }, [state.incidents, search, statusFilter]);

  const activeIncident =
    state.incidents.find((i) => i.id === selectedIncidentId) ||
    filteredIncidents[0] ||
    null;

  const handleCreateSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    createIncident({
      title: newTitle.trim(),
      description: newDescription.trim() || 'No description provided.',
      alertId: newAlertId.trim() || 'Manual',
      category: newCategory,
      severity: newSeverity,
      priority: newPriority,
      detectionTimestamp: new Date().toISOString(),
      sourceIp: newSourceIp.trim() || '0.0.0.0',
      destinationIp: newDestIp.trim() || '0.0.0.0',
      affectedHostname: newHost.trim() || 'Unknown',
      affectedUsername: newUser.trim() || 'Unknown',
      investigationFindings: 'Initial documentation recorded. Further triage pending.',
      evidence: [],
      mitreTechnique: newMitre.trim() || 'TBD',
      status: 'New',
      assignedAnalyst: state.settings.analystName,
    });
    setCreateOpen(false);
    setNewTitle('');
    setNewDescription('');
    setNewAlertId('');
    setNewSourceIp('');
    setNewDestIp('');
    setNewHost('');
    setNewUser('');
    setNewMitre('');
  };

  const handleOpenEdit = () => {
    if (!activeIncident) return;
    setEditDescription(activeIncident.description);
    setEditFindings(activeIncident.investigationFindings);
    setEditing(true);
  };

  const handleSaveEdit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeIncident) return;
    updateIncident(
      activeIncident.id,
      {
        description: editDescription.trim(),
        investigationFindings: editFindings.trim(),
      },
      'Updated Incident Summary & Findings'
    );
    setEditing(false);
  };

  const handleAddEvidence = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeIncident || !evidenceLabel.trim() || !evidenceValue.trim()) return;
    addIncidentEvidence(activeIncident.id, {
      type: evidenceType,
      label: evidenceLabel.trim(),
      value: evidenceValue.trim(),
    });
    setEvidenceLabel('');
    setEvidenceValue('');
  };

  const handleAddComment = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeIncident || !commentInput.trim()) return;
    addIncidentComment(activeIncident.id, commentInput);
    setCommentInput('');
  };

  const handleExportCsv = () => {
    exportToCsv(
      `meridian-soc-incidents-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        'Incident ID',
        'Title',
        'Alert ID',
        'Category',
        'Severity',
        'Priority',
        'Status',
        'Source IP',
        'Destination IP',
        'Host',
        'Username',
        'MITRE Technique',
        'Analyst',
        'Created',
        'Updated',
      ],
      filteredIncidents.map((i) => [
        i.id,
        i.title,
        i.alertId,
        i.category,
        i.severity,
        i.priority,
        i.status,
        i.sourceIp,
        i.destinationIp,
        i.affectedHostname,
        i.affectedUsername,
        i.mitreTechnique,
        i.assignedAnalyst,
        i.createdAt,
        i.updatedAt,
      ])
    );
    pushToast(`Exported ${filteredIncidents.length} incidents to CSV`, 'success');
  };

  const handleExportSingleIncident = () => {
    if (!activeIncident) return;
    exportToCsv(
      `${activeIncident.id}-report.csv`,
      ['Field', 'Value'],
      [
        ['Incident ID', activeIncident.id],
        ['Title', activeIncident.title],
        ['Alert ID', activeIncident.alertId],
        ['Category', activeIncident.category],
        ['Severity', activeIncident.severity],
        ['Priority', activeIncident.priority],
        ['Status', activeIncident.status],
        ['Source IP', activeIncident.sourceIp],
        ['Destination IP', activeIncident.destinationIp],
        ['Affected Host', activeIncident.affectedHostname],
        ['Affected User', activeIncident.affectedUsername],
        ['MITRE ATT&CK', activeIncident.mitreTechnique],
        ['Findings', activeIncident.investigationFindings],
        ['Evidence Count', activeIncident.evidence.length],
        ['Assigned Analyst', activeIncident.assignedAnalyst],
        ['Data Mode', 'SIMULATED DATA'],
      ]
    );
    pushToast(`Exported ${activeIncident.id} report`, 'success');
  };

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <Panel className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-col sm:flex-row gap-2.5 flex-1">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search incident ID, title, alert ID, host, user, IP..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>
          <select
            aria-label="Filter incidents by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as IncidentStatus | 'All')}
            className="px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] focus:border-[#3B82F6]"
          >
            <option value="All">All Statuses</option>
            {INCIDENT_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <SimulatedNotice compact />
          <button
            type="button"
            onClick={handleExportCsv}
            className="px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            onClick={() => setCreateOpen(true)}
            className="px-3 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>New Incident</span>
          </button>
        </div>
      </Panel>

      {/* Split Workspace */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Ticket List */}
        <Panel className="xl:col-span-4 p-3 h-fit max-h-[78vh] overflow-y-auto">
          {filteredIncidents.length === 0 ? (
            <EmptyState
              title="No incidents found"
              description="Adjust your search filter or create a new incident ticket."
              actionLabel="Create Incident"
              onAction={() => setCreateOpen(true)}
            />
          ) : (
            <div className="space-y-1.5">
              {filteredIncidents.map((inc) => {
                const selected = activeIncident?.id === inc.id;
                return (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => setSelectedIncidentId(inc.id)}
                    className={`w-full text-left p-3 rounded-md border transition-colors ${
                      selected
                        ? 'bg-[#172540] border-[#3B82F6]'
                        : 'bg-[#0E1524] border-[#1F2A3F] hover:border-[#2D3C59]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-mono text-[#60A5FA]">{inc.id}</span>
                      <SeverityLabel severity={inc.severity} showIcon={false} />
                    </div>
                    <p className="text-xs font-medium text-[#F1F5F9] mt-1 line-clamp-2">
                      {inc.title}
                    </p>
                    <div className="flex items-center justify-between gap-2 mt-2 text-[11px] text-[#94A3B8]">
                      <IncidentStatusLabel status={inc.status} />
                      <span className="font-mono tabular-nums">{inc.priority.split(' ')[0]}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </Panel>

        {/* Active Incident Detail */}
        <div className="xl:col-span-8 space-y-4">
          {activeIncident ? (
            <>
              <Panel className="p-5 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
                      <span className="font-mono text-[#60A5FA]">{activeIncident.id}</span>
                      <span>·</span>
                      <span>{activeIncident.category}</span>
                      <span>·</span>
                      <span className="font-mono tabular-nums">
                        Updated {formatTimestamp(activeIncident.updatedAt)}
                      </span>
                    </div>
                    <h2 className="text-lg font-semibold text-[#F8FAFC] mt-1">
                      {activeIncident.title}
                    </h2>
                  </div>
                  <div className="flex items-center gap-2 flex-wrap shrink-0">
                    <button
                      type="button"
                      onClick={handleOpenEdit}
                      className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                      <span>Edit</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleExportSingleIncident}
                      className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Export</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => openEscalationForIncident(activeIncident.id)}
                      className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172033] border border-[#F97316]/60 hover:bg-[#2A1F1A] text-[#FB923C] inline-flex items-center gap-1.5"
                    >
                      <ArrowUpRight className="w-3.5 h-3.5" />
                      <span>Escalate to SOC L2</span>
                    </button>
                  </div>
                </div>

                {/* Inline Editable Metadata Selectors */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-3 border-t border-[#1F2A3F]">
                  <div>
                    <label className="block text-[11px] text-[#94A3B8] mb-1">Status</label>
                    <select
                      value={activeIncident.status}
                      onChange={(e) =>
                        updateIncident(activeIncident.id, {
                          status: e.target.value as IncidentStatus,
                        })
                      }
                      className="w-full px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                    >
                      {INCIDENT_STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-[#94A3B8] mb-1">Severity</label>
                    <select
                      value={activeIncident.severity}
                      onChange={(e) =>
                        updateIncident(
                          activeIncident.id,
                          { severity: e.target.value as Severity },
                          `Severity Updated to ${e.target.value}`
                        )
                      }
                      className="w-full px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                    >
                      {SEVERITIES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-[#94A3B8] mb-1">Priority</label>
                    <select
                      value={activeIncident.priority}
                      onChange={(e) =>
                        updateIncident(
                          activeIncident.id,
                          { priority: e.target.value as IncidentPriority },
                          `Priority Updated to ${e.target.value}`
                        )
                      }
                      className="w-full px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                    >
                      {PRIORITIES.map((p) => (
                        <option key={p} value={p}>
                          {p}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {/* Details */}
                <dl className="grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-3 pt-3 border-t border-[#1F2A3F] text-xs">
                  <div>
                    <dt className="text-[#94A3B8]">Linked Alert</dt>
                    <dd className="mt-0.5">
                      {activeIncident.alertId !== 'Manual' ? (
                        <button
                          type="button"
                          onClick={() => openAlertInvestigation(activeIncident.alertId)}
                          className="font-mono text-[#60A5FA] hover:text-[#93C5FD]"
                        >
                          {activeIncident.alertId}
                        </button>
                      ) : (
                        <span className="text-[#CBD5E1]">Manual Entry</span>
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8]">Source / Dest IP</dt>
                    <dd className="font-mono text-[#E2E8F0] mt-0.5">
                      {activeIncident.sourceIp} → {activeIncident.destinationIp}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8]">Affected Host</dt>
                    <dd className="font-mono text-[#E2E8F0] mt-0.5">
                      {activeIncident.affectedHostname}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8]">Affected User</dt>
                    <dd className="font-mono text-[#E2E8F0] mt-0.5">
                      {activeIncident.affectedUsername}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8]">MITRE ATT&CK</dt>
                    <dd className="text-[#E2E8F0] mt-0.5">{activeIncident.mitreTechnique}</dd>
                  </div>
                  <div>
                    <dt className="text-[#94A3B8]">Assigned Analyst</dt>
                    <dd className="text-[#E2E8F0] mt-0.5">{activeIncident.assignedAnalyst}</dd>
                  </div>
                </dl>

                <div className="pt-3 border-t border-[#1F2A3F] space-y-2 text-xs">
                  <div>
                    <h3 className="font-medium text-[#94A3B8]">Description</h3>
                    <p className="text-[#E2E8F0] mt-0.5 leading-relaxed">
                      {activeIncident.description}
                    </p>
                  </div>
                  <div>
                    <h3 className="font-medium text-[#94A3B8]">Investigation Findings</h3>
                    <p className="text-[#E2E8F0] mt-0.5 leading-relaxed">
                      {activeIncident.investigationFindings}
                    </p>
                  </div>
                </div>

                <div className="pt-2">
                  <button
                    type="button"
                    onClick={() =>
                      askAiWithContext(
                        `Incident ${activeIncident.id}`,
                        `Incident ID: ${activeIncident.id}\nTitle: ${activeIncident.title}\nSeverity: ${activeIncident.severity} | Priority: ${activeIncident.priority} | Status: ${activeIncident.status}\nHost: ${activeIncident.affectedHostname} | User: ${activeIncident.affectedUsername}\nSrc IP: ${activeIncident.sourceIp} -> Dst IP: ${activeIncident.destinationIp}\nMITRE: ${activeIncident.mitreTechnique}\nDescription: ${activeIncident.description}\nFindings: ${activeIncident.investigationFindings}\nEvidence: ${activeIncident.evidence.map((e) => `${e.label}: ${e.value}`).join('; ')}`
                      )
                    }
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/60 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5"
                  >
                    <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
                    <span>Summarize & Draft L2 Report with AI</span>
                  </button>
                </div>
              </Panel>

              {/* Evidence & Comments */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <Panel className="p-5">
                  <SectionHeader
                    title="Evidence Collected"
                    subtitle={`${activeIncident.evidence.length} artifact${activeIncident.evidence.length === 1 ? '' : 's'}`}
                  />
                  <div className="space-y-2 mb-4 max-h-48 overflow-y-auto">
                    {activeIncident.evidence.length === 0 ? (
                      <p className="text-xs text-[#64748B]">No evidence attached yet.</p>
                    ) : (
                      activeIncident.evidence.map((ev) => (
                        <div
                          key={ev.id}
                          className="p-2.5 rounded-md bg-[#0B101B] border border-[#1F2A3F] text-xs"
                        >
                          <div className="flex items-center justify-between text-[11px] text-[#94A3B8]">
                            <span className="font-medium text-[#E2E8F0]">{ev.label}</span>
                            <span>{ev.type}</span>
                          </div>
                          <p className="font-mono text-[11px] text-[#CBD5E1] mt-1 break-all">
                            {ev.value}
                          </p>
                        </div>
                      ))
                    )}
                  </div>
                  <form onSubmit={handleAddEvidence} className="space-y-2">
                    <div className="grid grid-cols-2 gap-2">
                      <select
                        value={evidenceType}
                        onChange={(e) => setEvidenceType(e.target.value as IncidentEvidence['type'])}
                        className="px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0]"
                      >
                        {EVIDENCE_TYPES.map((t) => (
                          <option key={t} value={t}>
                            {t}
                          </option>
                        ))}
                      </select>
                      <input
                        type="text"
                        value={evidenceLabel}
                        onChange={(e) => setEvidenceLabel(e.target.value)}
                        placeholder="Artifact label"
                        className="px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B]"
                      />
                    </div>
                    <input
                      type="text"
                      value={evidenceValue}
                      onChange={(e) => setEvidenceValue(e.target.value)}
                      placeholder="Hash, log excerpt, or reference value..."
                      className="w-full px-2.5 py-1.5 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B]"
                    />
                    <button
                      type="submit"
                      disabled={!evidenceLabel.trim() || !evidenceValue.trim()}
                      className="w-full py-2 text-xs font-medium rounded-md bg-[#172033] border border-[#2D3C59] hover:border-[#3B82F6] disabled:opacity-40 text-[#E2E8F0]"
                    >
                      Add Evidence
                    </button>
                  </form>
                </Panel>

                <Panel className="p-5">
                  <SectionHeader
                    title="Analyst Comments"
                    subtitle={`${activeIncident.comments.length} comment${activeIncident.comments.length === 1 ? '' : 's'}`}
                  />
                  <div className="space-y-2 mb-4 max-h-48 overflow-y-auto">
                    {activeIncident.comments.length === 0 ? (
                      <p className="text-xs text-[#64748B]">No analyst comments yet.</p>
                    ) : (
                      activeIncident.comments.map((c) => (
                        <div
                          key={c.id}
                          className="p-2.5 rounded-md bg-[#0B101B] border border-[#1F2A3F] text-xs"
                        >
                          <div className="flex items-center justify-between text-[11px] text-[#94A3B8]">
                            <span className="font-medium text-[#E2E8F0]">{c.author}</span>
                            <span className="font-mono tabular-nums">
                              {formatTimestamp(c.timestamp)}
                            </span>
                          </div>
                          <p className="text-[#CBD5E1] mt-1">{c.content}</p>
                        </div>
                      ))
                    )}
                  </div>
                  <form onSubmit={handleAddComment} className="space-y-2">
                    <textarea
                      rows={3}
                      value={commentInput}
                      onChange={(e) => setCommentInput(e.target.value)}
                      placeholder="Log progress update or stakeholder confirmation..."
                      className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] resize-none"
                    />
                    <button
                      type="submit"
                      disabled={!commentInput.trim()}
                      className="w-full py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white"
                    >
                      Post Comment
                    </button>
                  </form>
                </Panel>
              </div>

              {/* Chronological Activity Timeline */}
              <Panel className="p-5">
                <SectionHeader title="Chronological Incident Activity Timeline" />
                <ol className="space-y-3">
                  {[...activeIncident.history].reverse().map((h) => (
                    <li
                      key={h.id}
                      className="grid grid-cols-1 sm:grid-cols-[160px_1fr] gap-1 sm:gap-4 text-xs pb-3 border-b border-[#1F2A3F] last:border-0 last:pb-0"
                    >
                      <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                        {formatTimestamp(h.timestamp)}
                      </span>
                      <div>
                        <p className="font-medium text-[#F1F5F9]">
                          {h.action} <span className="font-normal text-[#64748B]">· {h.actor}</span>
                        </p>
                        <p className="text-[#CBD5E1] mt-0.5">{h.detail}</p>
                      </div>
                    </li>
                  ))}
                </ol>
              </Panel>
            </>
          ) : (
            <Panel className="p-8">
              <EmptyState
                title="Select an incident ticket"
                description="Choose an incident from the left queue or create a new ticket."
                actionLabel="New Incident"
                onAction={() => setCreateOpen(true)}
              />
            </Panel>
          )}
        </div>
      </div>

      {/* Create Incident Modal */}
      <ModalDialog
        open={createOpen}
        title="Create Security Incident Ticket"
        subtitle="Record a new SOC L1 incident ticket in local storage."
        onClose={() => setCreateOpen(false)}
        maxWidthClass="max-w-xl"
      >
        <form onSubmit={handleCreateSubmit} className="space-y-3 text-xs">
          <div>
            <label className="block text-[#CBD5E1] mb-1">Incident Title *</label>
            <input
              required
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="e.g., Suspicious Lateral Movement on Finance Subnet"
              className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            />
          </div>
          <div>
            <label className="block text-[#CBD5E1] mb-1">Description</label>
            <textarea
              rows={3}
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder="Summarize initial detection details..."
              className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[#CBD5E1] mb-1">Category</label>
              <select
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value as EscalationCategory)}
                className="w-full px-2.5 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[#CBD5E1] mb-1">Severity</label>
              <select
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value as Severity)}
                className="w-full px-2.5 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[#CBD5E1] mb-1">Priority</label>
              <select
                value={newPriority}
                onChange={(e) => setNewPriority(e.target.value as IncidentPriority)}
                className="w-full px-2.5 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                {PRIORITIES.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              type="text"
              value={newAlertId}
              onChange={(e) => setNewAlertId(e.target.value)}
              placeholder="Linked Alert ID (optional)"
              className="px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
            />
            <input
              type="text"
              value={newMitre}
              onChange={(e) => setNewMitre(e.target.value)}
              placeholder="MITRE ATT&CK (e.g., T1059.001)"
              className="px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
            />
            <input
              type="text"
              value={newSourceIp}
              onChange={(e) => setNewSourceIp(e.target.value)}
              placeholder="Source IP"
              className="px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
            />
            <input
              type="text"
              value={newDestIp}
              onChange={(e) => setNewDestIp(e.target.value)}
              placeholder="Destination IP"
              className="px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
            />
            <input
              type="text"
              value={newHost}
              onChange={(e) => setNewHost(e.target.value)}
              placeholder="Affected Hostname"
              className="px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
            />
            <input
              type="text"
              value={newUser}
              onChange={(e) => setNewUser(e.target.value)}
              placeholder="Affected Username"
              className="px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md font-mono text-[#F1F5F9]"
            />
          </div>
          <div className="flex justify-end gap-2 pt-3 border-t border-[#1F2A3F]">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="px-4 py-2 rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white font-medium"
            >
              Create Incident
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Edit Incident Modal */}
      <ModalDialog
        open={editing}
        title={`Edit ${activeIncident?.id || 'Incident'}`}
        onClose={() => setEditing(false)}
      >
        <form onSubmit={handleSaveEdit} className="space-y-3 text-xs">
          <div>
            <label className="block text-[#CBD5E1] mb-1">Description</label>
            <textarea
              rows={3}
              value={editDescription}
              onChange={(e) => setEditDescription(e.target.value)}
              className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            />
          </div>
          <div>
            <label className="block text-[#CBD5E1] mb-1">Investigation Findings</label>
            <textarea
              rows={4}
              value={editFindings}
              onChange={(e) => setEditFindings(e.target.value)}
              className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setEditing(false)}
              className="px-4 py-2 rounded-md border border-[#1F2A3F] text-[#CBD5E1]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white font-medium"
            >
              Save Changes
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};
