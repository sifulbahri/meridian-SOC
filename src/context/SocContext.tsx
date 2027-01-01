import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  AlertStack,
  AlertStatus,
  AlertSuppressionRule,
  AssistantMessage,
  EscalationCategory,
  EscalationRecord,
  EscalationStatus,
  EventVerdict,
  ImportBatchRecord,
  IncidentEvidence,
  IncidentPriority,
  IncidentStatus,
  IncidentTicket,
  NavSection,
  SavedSpotterQuery,
  SecurityAlert,
  Severity,
  SocSettings,
  SocState,
  ThreatIntelDossier,
  UrlAnalysisRecord,
} from '../types/soc';
import { INITIAL_SOC_STATE } from '../data/seedData';
import {
  SEED_ALERT_STACKS,
  SEED_HUAWEI_WAF_ALERTS,
  SEED_HUAWEI_WAF_EVENTS,
} from '../data/securonixWafSeed';
import {
  buildSimulatedDossier,
  detectIocType,
  generateSimulatedSiemEvent,
  nextSequentialId,
} from '../utils/socHelpers';
import {
  ParsedSecuronixRow,
  buildRecordsFromParsedRows,
} from '../utils/securonixParser';

const STORAGE_KEY = 'meridian_soc_state_v1';

export interface ToastItem {
  id: string;
  title: string;
  type: 'info' | 'success' | 'warning' | 'error';
}

interface SocContextValue {
  state: SocState;
  activeNav: NavSection;
  setActiveNav: (nav: NavSection) => void;
  selectedAlertId: string | null;
  setSelectedAlertId: (id: string | null) => void;
  selectedIncidentId: string | null;
  setSelectedIncidentId: (id: string | null) => void;
  selectedEscalationId: string | null;
  setSelectedEscalationId: (id: string | null) => void;
  pendingAlertFilter: string | null;
  setPendingAlertFilter: (f: string | null) => void;
  pendingIntelQuery: string | null;
  setPendingIntelQuery: (q: string | null) => void;
  pendingEscalationIncidentId: string | null;
  setPendingEscalationIncidentId: (id: string | null) => void;
  pendingAssistantContext: { label: string; text: string } | null;
  setPendingAssistantContext: (ctx: { label: string; text: string } | null) => void;
  pendingUrlAnalysis: { url: string; method?: string; statusCode?: string; sourceLabel?: string } | null;
  setPendingUrlAnalysis: (
    ctx: { url: string; method?: string; statusCode?: string; sourceLabel?: string } | null
  ) => void;
  pendingSpotterQueryAlertId: string | null;
  setPendingSpotterQueryAlertId: (id: string | null) => void;
  toasts: ToastItem[];
  pushToast: (title: string, type?: ToastItem['type']) => void;
  dismissToast: (id: string) => void;

  // Navigation helpers
  openAlertInvestigation: (alertId: string) => void;
  openAlertsWithFilter: (filterValue: string) => void;
  lookupIocAndNavigate: (indicator: string) => void;
  analyzeUrlAndNavigate: (params: {
    url: string;
    method?: string;
    statusCode?: string;
    sourceLabel?: string;
  }) => void;
  openSpotterQueryForAlert: (alertId: string) => void;
  openEscalationForIncident: (incidentId: string) => void;
  askAiWithContext: (label: string, text: string) => void;

  // URL analysis & Spotter query history
  saveUrlAnalysisRecord: (record: Omit<UrlAnalysisRecord, 'id' | 'timestamp'>) => void;
  clearUrlAnalysisHistory: () => void;
  saveSpotterQuery: (entry: Omit<SavedSpotterQuery, 'id' | 'timestamp'>) => void;
  deleteSpotterQuery: (id: string) => void;

  // Alert mutations & Alert Center
  updateAlertStatus: (alertId: string, status: AlertStatus, reason?: string) => void;
  addAlertNote: (alertId: string, content: string) => void;
  acknowledgeAlerts: (alertIds: string[]) => void;
  bulkUpdateAlertStatus: (alertIds: string[], status: AlertStatus, reason?: string) => void;
  assignAlerts: (alertIds: string[], analystName: string) => void;
  markAlertsRead: (alertIds: string[]) => void;
  markAllAlertsRead: () => void;
  addAlertSuppression: (rule: Omit<AlertSuppressionRule, 'id' | 'createdAt' | 'createdBy'>) => void;
  removeAlertSuppression: (ruleId: string) => void;
  saveAlertStack: (stack: AlertStack) => void;
  deleteAlertStack: (stackId: string) => void;
  toggleChecklistStep: (policyKey: string, stepId: string) => void;

  // SIEM events
  injectSimulatedEvent: () => void;
  updateEventVerdict: (eventId: string, verdict: EventVerdict, note?: string) => void;
  addEventNote: (eventId: string, content: string) => void;
  logEventToAlertTimeline: (alertId: string, eventId: string) => void;
  attachEventToIncident: (incidentId: string, eventId: string) => void;
  promoteEventToAlert: (eventId: string) => SecurityAlert | null;
  deleteSiemEvents: (eventIds: string[]) => void;
  clearHuaweiWafWorkspaceData: (includeAlerts?: boolean) => void;

  // Threat intel
  performThreatIntelLookup: (indicator: string) => ThreatIntelDossier;
  saveThreatIntelDossier: (dossier: ThreatIntelDossier) => void;
  addThreatIntelNote: (indicator: string, content: string) => void;

  // Incidents
  createIncident: (
    data: Omit<IncidentTicket, 'id' | 'createdAt' | 'updatedAt' | 'comments' | 'history' | 'simulated'>
  ) => IncidentTicket;
  createIncidentFromAlert: (alertId: string) => IncidentTicket | null;
  updateIncident: (incidentId: string, patch: Partial<IncidentTicket>, logAction?: string) => void;
  addIncidentEvidence: (
    incidentId: string,
    evidence: Omit<IncidentEvidence, 'id' | 'timestamp' | 'addedBy'>
  ) => void;
  addIncidentComment: (incidentId: string, content: string) => void;

  // Escalations
  createEscalation: (
    data: Omit<
      EscalationRecord,
      'id' | 'escalationTimestamp' | 'status' | 'communicationLog' | 'l2Feedback' | 'simulated'
    >
  ) => EscalationRecord;
  updateEscalationStatus: (escalationId: string, status: EscalationStatus, feedback?: string) => void;
  addEscalationMessage: (
    escalationId: string,
    message: string,
    tier: 'SOC L1' | 'SOC L2'
  ) => void;

  // AI Assistant
  appendAssistantMessage: (msg: Omit<AssistantMessage, 'id' | 'timestamp'>) => void;
  clearAssistantMessages: () => void;

  // Securonix manual import & API sync
  importSecuronixData: (params: {
    rows: ParsedSecuronixRow[];
    format: 'JSON' | 'CSV' | 'Key-Value / CEF' | 'REST API';
    importSource?: 'Manual' | 'API Sync' | 'Webhook Push';
    fileName?: string;
    createAlerts: boolean;
    alertMinSeverity: Severity | 'All';
  }) => { eventsImported: number; alertsCreated: number; duplicatesSkipped: number };
  deleteImportBatch: (batchId: string) => void;

  // Settings & Data Management
  updateSettings: (patch: Partial<SocSettings>) => void;
  resetAllData: () => void;
  importStateJson: (jsonText: string) => boolean;
}

const SocContext = createContext<SocContextValue | null>(null);

function loadInitialState(): SocState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return INITIAL_SOC_STATE;
    const parsed = JSON.parse(raw) as Partial<SocState>;
    if (!parsed || !Array.isArray(parsed.alerts) || !Array.isArray(parsed.incidents)) {
      return INITIAL_SOC_STATE;
    }
    const needsWafMigration = !Array.isArray(parsed.alertStacks);
    const existingAlertIds = new Set(parsed.alerts.map((a) => a.id));
    const existingEventIds = new Set((parsed.siemEvents || []).map((e) => e.id));
    const mergedAlerts = needsWafMigration
      ? [
          ...SEED_HUAWEI_WAF_ALERTS.filter((a) => !existingAlertIds.has(a.id)),
          ...parsed.alerts,
        ]
      : parsed.alerts;
    const mergedEvents = needsWafMigration
      ? [
          ...SEED_HUAWEI_WAF_EVENTS.filter((e) => !existingEventIds.has(e.id)),
          ...(parsed.siemEvents || []),
        ]
      : parsed.siemEvents || [];

    return {
      ...INITIAL_SOC_STATE,
      ...parsed,
      alerts: mergedAlerts,
      siemEvents: mergedEvents,
      importHistory: Array.isArray(parsed.importHistory) ? parsed.importHistory : [],
      urlAnalysisHistory: Array.isArray(parsed.urlAnalysisHistory) ? parsed.urlAnalysisHistory : [],
      spotterQueryHistory: Array.isArray(parsed.spotterQueryHistory) ? parsed.spotterQueryHistory : [],
      alertCenterReadIds: Array.isArray(parsed.alertCenterReadIds) ? parsed.alertCenterReadIds : [],
      alertSuppressions: Array.isArray(parsed.alertSuppressions) ? parsed.alertSuppressions : [],
      alertStacks: Array.isArray(parsed.alertStacks) ? parsed.alertStacks : SEED_ALERT_STACKS,
      wafChecklistState:
        parsed.wafChecklistState && typeof parsed.wafChecklistState === 'object'
          ? parsed.wafChecklistState
          : {},
      settings: {
        ...INITIAL_SOC_STATE.settings,
        ...(parsed.settings || {}),
        slaTargetsMinutes: {
          ...INITIAL_SOC_STATE.settings.slaTargetsMinutes,
          ...(parsed.settings?.slaTargetsMinutes || {}),
        },
      },
    };
  } catch {
    return INITIAL_SOC_STATE;
  }
}

export const SocProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [state, setState] = useState<SocState>(loadInitialState);
  const [activeNav, setActiveNav] = useState<NavSection>('overview');
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(
    () => loadInitialState().alerts[0]?.id ?? null
  );
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(
    () => loadInitialState().incidents[0]?.id ?? null
  );
  const [selectedEscalationId, setSelectedEscalationId] = useState<string | null>(
    () => loadInitialState().escalations[0]?.id ?? null
  );
  const [pendingAlertFilter, setPendingAlertFilter] = useState<string | null>(null);
  const [pendingIntelQuery, setPendingIntelQuery] = useState<string | null>(null);
  const [pendingEscalationIncidentId, setPendingEscalationIncidentId] = useState<string | null>(null);
  const [pendingAssistantContext, setPendingAssistantContext] = useState<{
    label: string;
    text: string;
  } | null>(null);
  const [pendingUrlAnalysis, setPendingUrlAnalysis] = useState<{
    url: string;
    method?: string;
    statusCode?: string;
    sourceLabel?: string;
  } | null>(null);
  const [pendingSpotterQueryAlertId, setPendingSpotterQueryAlertId] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Storage quota exceeded or unavailable; ignore gracefully.
    }
  }, [state]);

  const pushToast = useCallback((title: string, type: ToastItem['type'] = 'info') => {
    const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [...prev.slice(-3), { id, title, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const injectSimulatedEvent = useCallback(() => {
    const evt = generateSimulatedSiemEvent();
    setState((prev) => ({
      ...prev,
      siemEvents: [evt, ...prev.siemEvents].slice(0, 120),
    }));
  }, []);

  const updateEventVerdict = useCallback(
    (eventId: string, verdict: EventVerdict, note?: string) => {
      const trimmedNote = note?.trim();
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          siemEvents: prev.siemEvents.map((e) => {
            if (e.id !== eventId) return e;
            const nextNotes = trimmedNote
              ? [
                  ...(e.investigationNotes || []),
                  {
                    id: `en-${Date.now()}`,
                    timestamp: nowIso,
                    author: actor,
                    content: `[Verdict: ${verdict}] ${trimmedNote}`,
                  },
                ]
              : e.investigationNotes || [];
            return {
              ...e,
              verdict,
              investigationNotes: nextNotes,
            };
          }),
        };
      });
      pushToast(`Event ${eventId} marked as ${verdict}`, verdict === 'Benign' ? 'success' : 'warning');
    },
    [pushToast]
  );

  const addEventNote = useCallback(
    (eventId: string, content: string) => {
      const trimmed = content.trim();
      if (!trimmed) return;
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          siemEvents: prev.siemEvents.map((e) =>
            e.id === eventId
              ? {
                  ...e,
                  investigationNotes: [
                    ...(e.investigationNotes || []),
                    {
                      id: `en-${Date.now()}`,
                      timestamp: nowIso,
                      author: actor,
                      content: trimmed,
                    },
                  ],
                }
              : e
          ),
        };
      });
      pushToast(`Note added to ${eventId}`, 'success');
    },
    [pushToast]
  );

  const logEventToAlertTimeline = useCallback(
    (alertId: string, eventId: string) => {
      const evt = state.siemEvents.find((e) => e.id === eventId);
      if (!evt) return;
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          alerts: prev.alerts.map((a) => {
            if (a.id !== alertId) return a;
            const relatedEventIds = a.relatedEventIds.includes(eventId)
              ? a.relatedEventIds
              : [...a.relatedEventIds, eventId];
            return {
              ...a,
              relatedEventIds,
              activityTimeline: [
                ...a.activityTimeline,
                {
                  id: `tl-evt-${Date.now()}`,
                  timestamp: nowIso,
                  actor,
                  action: `Event Investigated (${evt.id}${evt.verdict ? ` · ${evt.verdict}` : ''})`,
                  detail: `${evt.summary} (${evt.sourceIp} → ${evt.destinationIp}, host ${evt.hostname}, user ${evt.username})`,
                },
              ],
            };
          }),
          siemEvents: prev.siemEvents.map((e) =>
            e.id === eventId && !e.linkedAlertId ? { ...e, linkedAlertId: alertId } : e
          ),
        };
      });
      pushToast(`Logged ${eventId} to ${alertId} timeline`, 'success');
    },
    [state.siemEvents, pushToast]
  );

  const attachEventToIncident = useCallback(
    (incidentId: string, eventId: string) => {
      const evt = state.siemEvents.find((e) => e.id === eventId);
      if (!evt) return;
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          incidents: prev.incidents.map((inc) =>
            inc.id === incidentId
              ? {
                  ...inc,
                  updatedAt: nowIso,
                  evidence: [
                    ...inc.evidence,
                    {
                      id: `ev-evt-${Date.now()}`,
                      timestamp: nowIso,
                      type: 'Log Excerpt',
                      label: `${evt.id} (${evt.platform} · ${evt.sourceType})`,
                      value: `${evt.summary}\n${evt.rawLog}`,
                      addedBy: actor,
                    },
                  ],
                  history: [
                    ...inc.history,
                    {
                      id: `ih-evt-${Date.now()}`,
                      timestamp: nowIso,
                      actor,
                      action: 'Event Evidence Attached',
                      detail: `Attached SIEM event ${evt.id} (${evt.verdict || 'Unreviewed'}).`,
                    },
                  ],
                }
              : inc
          ),
        };
      });
      pushToast(`Attached ${eventId} to incident ${incidentId}`, 'success');
    },
    [state.siemEvents, pushToast]
  );

  const promoteEventToAlert = useCallback(
    (eventId: string): SecurityAlert | null => {
      const evt = state.siemEvents.find((e) => e.id === eventId);
      if (!evt) return null;
      if (evt.linkedAlertId) {
        const existing = state.alerts.find((a) => a.id === evt.linkedAlertId);
        if (existing) {
          setSelectedAlertId(existing.id);
          setActiveNav('investigation');
          pushToast(`Opened linked alert ${existing.id}`, 'info');
          return existing;
        }
      }

      const nowIso = new Date().toISOString();
      const actor = state.settings.analystName;
      const newAlertId = nextSequentialId(
        'ALT-2026',
        state.alerts.map((a) => a.id),
        1040
      );

      const newAlert: SecurityAlert = {
        id: newAlertId,
        title: evt.summary,
        detectionRule: `${evt.platform} — ${evt.eventType}`,
        description: `Promoted directly from SIEM event ${evt.id} (${evt.platform} · ${evt.sourceType}) for SOC L1 triage and investigation.`,
        category: evt.eventType || 'Suspicious Activity',
        severity: evt.severity,
        status: 'Investigating',
        sourceIp: evt.sourceIp,
        sourcePort: 0,
        destinationIp: evt.destinationIp,
        destinationPort: 0,
        username: evt.username,
        hostname: evt.hostname,
        processName: evt.sourceType,
        commandLine: evt.rawLog,
        parentProcess: evt.platform,
        timestamp: evt.timestamp,
        mitreTactic: 'Initial Triage',
        mitreTechniqueId: 'T1000',
        mitreTechniqueName: 'Pending Analyst Mapping',
        siemSource: evt.platform,
        eventSourceType: evt.sourceType,
        assetCriticality: evt.severity === 'Critical' ? 'Critical' : evt.severity === 'High' ? 'High' : 'Standard',
        activityTimeline: [
          {
            id: `tl-src-${Date.now()}`,
            timestamp: evt.timestamp,
            actor: evt.platform,
            action: `Event Observed (${evt.id})`,
            detail: evt.summary,
          },
          {
            id: `tl-prm-${Date.now() + 1}`,
            timestamp: nowIso,
            actor,
            action: 'Promoted to Alert Investigation',
            detail: `Analyst created alert ${newAlertId} from raw event ${evt.id}.`,
          },
        ],
        relatedEventIds: [evt.id],
        recommendedSteps: [
          `Review full raw log fields and IOCs extracted from ${evt.id}.`,
          `Verify source IP ${evt.sourceIp} and destination IP ${evt.destinationIp} in Threat Intelligence.`,
          `Confirm whether activity by ${evt.username} on ${evt.hostname} matches authorized change tickets.`,
          'Classify alert as True Positive or False Positive with evidence rationale, or escalate to SOC L2.',
        ],
        notes: (evt.investigationNotes || []).map((n) => ({ ...n })),
        integratedService: evt.integratedService,
        imported: evt.imported,
        importBatchId: evt.importBatchId,
        simulated: evt.simulated,
      };

      setState((prev) => ({
        ...prev,
        alerts: [newAlert, ...prev.alerts],
        siemEvents: prev.siemEvents.map((e) =>
          e.id === evt.id ? { ...e, linkedAlertId: newAlertId } : e
        ),
      }));

      setSelectedAlertId(newAlertId);
      setActiveNav('investigation');
      pushToast(`Created alert ${newAlertId} from event ${evt.id}`, 'success');
      return newAlert;
    },
    [state.siemEvents, state.alerts, state.settings.analystName, pushToast]
  );

  useEffect(() => {
    if (!state.settings.streamEnabled) return;
    const ms = Math.max(3, state.settings.streamIntervalSeconds) * 1000;
    const timer = window.setInterval(() => {
      injectSimulatedEvent();
    }, ms);
    return () => window.clearInterval(timer);
  }, [state.settings.streamEnabled, state.settings.streamIntervalSeconds, injectSimulatedEvent]);

  const updateAlertStatus = useCallback(
    (alertId: string, status: AlertStatus, reason?: string) => {
      setState((prev) => {
        const actor = prev.settings.analystName;
        const nowIso = new Date().toISOString();
        return {
          ...prev,
          alerts: prev.alerts.map((a) => {
            if (a.id !== alertId) return a;
            const detail = reason
              ? `Status set to ${status}. Reason: ${reason}`
              : `Status updated from ${a.status} to ${status}.`;
            return {
              ...a,
              status,
              classificationReason: reason ? reason : a.classificationReason,
              activityTimeline: [
                ...a.activityTimeline,
                {
                  id: `tl-${Date.now()}`,
                  timestamp: nowIso,
                  actor,
                  action: `Marked as ${status}`,
                  detail,
                },
              ],
            };
          }),
        };
      });
      pushToast(`Alert ${alertId} updated to ${status}`, status === 'True Positive' ? 'warning' : 'success');
    },
    [pushToast]
  );

  const addAlertNote = useCallback(
    (alertId: string, content: string) => {
      const trimmed = content.trim();
      if (!trimmed) return;
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          alerts: prev.alerts.map((a) =>
            a.id === alertId
              ? {
                  ...a,
                  notes: [
                    ...a.notes,
                    { id: `note-${Date.now()}`, timestamp: nowIso, author: actor, content: trimmed },
                  ],
                  activityTimeline: [
                    ...a.activityTimeline,
                    {
                      id: `tl-note-${Date.now()}`,
                      timestamp: nowIso,
                      actor,
                      action: 'Investigation Note Added',
                      detail: trimmed,
                    },
                  ],
                }
              : a
          ),
        };
      });
      pushToast('Investigation note saved', 'success');
    },
    [pushToast]
  );

  const acknowledgeAlerts = useCallback(
    (alertIds: string[]) => {
      if (alertIds.length === 0) return;
      const idSet = new Set(alertIds);
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        const readSet = new Set(prev.alertCenterReadIds || []);
        for (const id of alertIds) readSet.add(id);
        return {
          ...prev,
          alertCenterReadIds: Array.from(readSet).slice(-300),
          alerts: prev.alerts.map((a) => {
            if (!idSet.has(a.id) || a.acknowledgedAt) return a;
            return {
              ...a,
              acknowledgedAt: nowIso,
              acknowledgedBy: actor,
              assignedTo: a.assignedTo || actor,
              activityTimeline: [
                ...a.activityTimeline,
                {
                  id: `tl-ack-${Date.now()}-${a.id}`,
                  timestamp: nowIso,
                  actor,
                  action: 'Alert Acknowledged',
                  detail: `Acknowledged in Alert Center by ${actor}.`,
                },
              ],
            };
          }),
        };
      });
      pushToast(
        alertIds.length === 1
          ? `Acknowledged ${alertIds[0]}`
          : `Acknowledged ${alertIds.length} alerts`,
        'success'
      );
    },
    [pushToast]
  );

  const bulkUpdateAlertStatus = useCallback(
    (alertIds: string[], status: AlertStatus, reason?: string) => {
      if (alertIds.length === 0) return;
      const idSet = new Set(alertIds);
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        const readSet = new Set(prev.alertCenterReadIds || []);
        for (const id of alertIds) readSet.add(id);
        return {
          ...prev,
          alertCenterReadIds: Array.from(readSet).slice(-300),
          alerts: prev.alerts.map((a) => {
            if (!idSet.has(a.id)) return a;
            const detail = reason
              ? `Bulk status set to ${status}. Reason: ${reason}`
              : `Bulk updated from ${a.status} to ${status} in Alert Center.`;
            return {
              ...a,
              status,
              acknowledgedAt: a.acknowledgedAt || nowIso,
              acknowledgedBy: a.acknowledgedBy || actor,
              classificationReason: reason ? reason : a.classificationReason,
              activityTimeline: [
                ...a.activityTimeline,
                {
                  id: `tl-blk-${Date.now()}-${a.id}`,
                  timestamp: nowIso,
                  actor,
                  action: `Marked as ${status}`,
                  detail,
                },
              ],
            };
          }),
        };
      });
      pushToast(
        `Updated ${alertIds.length} alert${alertIds.length === 1 ? '' : 's'} to ${status}`,
        status === 'True Positive' ? 'warning' : 'success'
      );
    },
    [pushToast]
  );

  const assignAlerts = useCallback(
    (alertIds: string[], analystName: string) => {
      const target = analystName.trim();
      if (alertIds.length === 0 || !target) return;
      const idSet = new Set(alertIds);
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          alerts: prev.alerts.map((a) => {
            if (!idSet.has(a.id)) return a;
            return {
              ...a,
              assignedTo: target,
              activityTimeline: [
                ...a.activityTimeline,
                {
                  id: `tl-asg-${Date.now()}-${a.id}`,
                  timestamp: nowIso,
                  actor,
                  action: `Assigned to ${target}`,
                  detail: `Ownership updated in Alert Center.`,
                },
              ],
            };
          }),
        };
      });
      pushToast(
        `Assigned ${alertIds.length} alert${alertIds.length === 1 ? '' : 's'} to ${target}`,
        'info'
      );
    },
    [pushToast]
  );

  const markAlertsRead = useCallback((alertIds: string[]) => {
    if (alertIds.length === 0) return;
    setState((prev) => {
      const readSet = new Set(prev.alertCenterReadIds || []);
      for (const id of alertIds) readSet.add(id);
      return {
        ...prev,
        alertCenterReadIds: Array.from(readSet).slice(-300),
      };
    });
  }, []);

  const markAllAlertsRead = useCallback(() => {
    setState((prev) => ({
      ...prev,
      alertCenterReadIds: Array.from(
        new Set([...(prev.alertCenterReadIds || []), ...prev.alerts.map((a) => a.id)])
      ).slice(-300),
    }));
    pushToast('All alerts marked as read', 'info');
  }, [pushToast]);

  const addAlertSuppression = useCallback(
    (rule: Omit<AlertSuppressionRule, 'id' | 'createdAt' | 'createdBy'>) => {
      const cleanVal = rule.matchValue.trim();
      if (!cleanVal) return;
      setState((prev) => {
        const newRule: AlertSuppressionRule = {
          ...rule,
          matchValue: cleanVal,
          reason: rule.reason.trim() || 'Muted by SOC L1 analyst',
          id: `sup-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
          createdAt: new Date().toISOString(),
          createdBy: prev.settings.analystName,
        };
        return {
          ...prev,
          alertSuppressions: [newRule, ...(prev.alertSuppressions || [])],
        };
      });
      pushToast(`Suppression rule added for "${cleanVal}"`, 'success');
    },
    [pushToast]
  );

  const removeAlertSuppression = useCallback(
    (ruleId: string) => {
      setState((prev) => ({
        ...prev,
        alertSuppressions: (prev.alertSuppressions || []).filter((r) => r.id !== ruleId),
      }));
      pushToast('Suppression rule removed', 'info');
    },
    [pushToast]
  );

  const saveAlertStack = useCallback(
    (stack: AlertStack) => {
      setState((prev) => {
        const current = prev.alertStacks || SEED_ALERT_STACKS;
        const exists = current.some((s) => s.id === stack.id);
        const next = exists
          ? current.map((s) => (s.id === stack.id ? stack : s))
          : [...current, stack];
        return { ...prev, alertStacks: next };
      });
      pushToast(`Saved stack "${stack.name}"`, 'success');
    },
    [pushToast]
  );

  const deleteAlertStack = useCallback(
    (stackId: string) => {
      setState((prev) => ({
        ...prev,
        alertStacks: (prev.alertStacks || SEED_ALERT_STACKS).filter((s) => s.id !== stackId),
      }));
      pushToast('Stack removed', 'info');
    },
    [pushToast]
  );

  const toggleChecklistStep = useCallback((policyKey: string, stepId: string) => {
    setState((prev) => {
      const currentMap = prev.wafChecklistState || {};
      const currentSteps = currentMap[policyKey] || [];
      const nextSteps = currentSteps.includes(stepId)
        ? currentSteps.filter((id) => id !== stepId)
        : [...currentSteps, stepId];
      return {
        ...prev,
        wafChecklistState: {
          ...currentMap,
          [policyKey]: nextSteps,
        },
      };
    });
  }, []);

  const performThreatIntelLookup = useCallback(
    (rawIndicator: string): ThreatIntelDossier => {
      const indicator = rawIndicator.trim();
      const key = indicator.toLowerCase();
      let resolved: ThreatIntelDossier | undefined;

      const existingKey = Object.keys(state.threatIntelDossiers).find(
        (k) => k.toLowerCase() === key
      );
      if (existingKey) {
        resolved = {
          ...state.threatIntelDossiers[existingKey],
          lastQueried: new Date().toISOString(),
        };
      } else {
        resolved = buildSimulatedDossier(indicator);
      }

      const finalDossier = resolved;
      setState((prev) => {
        const historyItem = {
          id: `th-${Date.now()}`,
          indicator: finalDossier.indicator,
          type: finalDossier.type || detectIocType(finalDossier.indicator),
          riskLevel: finalDossier.riskLevel,
          timestamp: new Date().toISOString(),
        };
        const deduped = prev.threatIntelHistory.filter(
          (h) => h.indicator.toLowerCase() !== finalDossier.indicator.toLowerCase()
        );
        return {
          ...prev,
          threatIntelDossiers: {
            ...prev.threatIntelDossiers,
            [finalDossier.indicator]: finalDossier,
          },
          threatIntelHistory: [historyItem, ...deduped].slice(0, 25),
        };
      });

      return finalDossier;
    },
    [state.threatIntelDossiers]
  );

  const saveThreatIntelDossier = useCallback((dossier: ThreatIntelDossier) => {
    setState((prev) => {
      const existingKey = Object.keys(prev.threatIntelDossiers).find(
        (k) => k.toLowerCase() === dossier.indicator.toLowerCase()
      );
      const preservedNotes = existingKey
        ? prev.threatIntelDossiers[existingKey].analystNotes
        : dossier.analystNotes;
      const merged: ThreatIntelDossier = {
        ...dossier,
        analystNotes: preservedNotes,
        lastQueried: new Date().toISOString(),
      };
      const historyItem = {
        id: `th-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
        indicator: merged.indicator,
        type: merged.type || detectIocType(merged.indicator),
        riskLevel: merged.riskLevel,
        timestamp: merged.lastQueried,
      };
      const deduped = prev.threatIntelHistory.filter(
        (h) => h.indicator.toLowerCase() !== merged.indicator.toLowerCase()
      );
      return {
        ...prev,
        threatIntelDossiers: {
          ...prev.threatIntelDossiers,
          [merged.indicator]: merged,
        },
        threatIntelHistory: [historyItem, ...deduped].slice(0, 25),
      };
    });
  }, []);

  const addThreatIntelNote = useCallback(
    (indicator: string, content: string) => {
      const trimmed = content.trim();
      if (!trimmed) return;
      setState((prev) => {
        const key = Object.keys(prev.threatIntelDossiers).find(
          (k) => k.toLowerCase() === indicator.toLowerCase()
        );
        if (!key) return prev;
        return {
          ...prev,
          threatIntelDossiers: {
            ...prev.threatIntelDossiers,
            [key]: {
              ...prev.threatIntelDossiers[key],
              analystNotes: [
                ...prev.threatIntelDossiers[key].analystNotes,
                {
                  id: `tin-${Date.now()}`,
                  timestamp: new Date().toISOString(),
                  author: prev.settings.analystName,
                  content: trimmed,
                },
              ],
            },
          },
        };
      });
      pushToast('Threat intelligence note saved', 'success');
    },
    [pushToast]
  );

  const createIncident = useCallback(
    (
      data: Omit<IncidentTicket, 'id' | 'createdAt' | 'updatedAt' | 'comments' | 'history' | 'simulated'>
    ): IncidentTicket => {
      const nowIso = new Date().toISOString();
      const newId = nextSequentialId(
        'INC-2026',
        state.incidents.map((i) => i.id),
        405
      );
      const ticket: IncidentTicket = {
        ...data,
        id: newId,
        createdAt: nowIso,
        updatedAt: nowIso,
        comments: [],
        history: [
          {
            id: `ih-${Date.now()}`,
            timestamp: nowIso,
            actor: data.assignedAnalyst || state.settings.analystName,
            action: 'Incident Created',
            detail: data.alertId
              ? `Created from alert ${data.alertId}.`
              : 'Manually created by SOC L1 analyst.',
          },
        ],
        simulated: true,
      };
      setState((prev) => ({
        ...prev,
        incidents: [ticket, ...prev.incidents],
        alerts: data.alertId
          ? prev.alerts.map((a) =>
              a.id === data.alertId ? { ...a, linkedIncidentId: newId } : a
            )
          : prev.alerts,
      }));
      setSelectedIncidentId(newId);
      pushToast(`Incident ${newId} created`, 'success');
      return ticket;
    },
    [state.incidents, state.settings.analystName, pushToast]
  );

  const createIncidentFromAlert = useCallback(
    (alertId: string): IncidentTicket | null => {
      const alert = state.alerts.find((a) => a.id === alertId);
      if (!alert) return null;
      if (alert.linkedIncidentId) {
        const existing = state.incidents.find((i) => i.id === alert.linkedIncidentId);
        if (existing) {
          setSelectedIncidentId(existing.id);
          setActiveNav('incidents');
          pushToast(`Opened linked incident ${existing.id}`, 'info');
          return existing;
        }
      }

      const categoryMap: Record<string, EscalationCategory> = {
        'Suspicious PowerShell': 'Suspected Malware',
        'Malware Detection': 'Suspected Malware',
        'Data Exfiltration': 'Data Exfiltration',
        'Brute Force': 'Brute Force Attack',
        'Authentication Failures': 'Brute Force Attack',
        'Suspicious Login': 'Suspicious Login',
        'Command and Control': 'Command and Control',
        'Privilege Escalation': 'Privilege Escalation',
        'Port Scanning': 'Suspicious Network Activity',
        'Suspicious File Hash': 'Suspected Malware',
      };

      const priorityMap: Record<Severity, IncidentPriority> = {
        Critical: 'P1 - Critical',
        High: 'P2 - High',
        Medium: 'P3 - Medium',
        Low: 'P4 - Low',
      };

      const ticket = createIncident({
        title: alert.title,
        description: alert.description,
        alertId: alert.id,
        category: categoryMap[alert.category] || 'Other Security Incidents',
        severity: alert.severity,
        priority: priorityMap[alert.severity],
        detectionTimestamp: alert.timestamp,
        sourceIp: alert.sourceIp,
        destinationIp: alert.destinationIp,
        affectedHostname: alert.hostname,
        affectedUsername: alert.username,
        investigationFindings:
          alert.classificationReason ||
          alert.notes.map((n) => n.content).join(' ') ||
          'Initial triage in progress. Collect supporting logs and enrich IOCs.',
        evidence: [
          {
            id: `ev-${Date.now()}`,
            timestamp: new Date().toISOString(),
            type: 'Log Excerpt',
            label: `Detection Rule ${alert.detectionRule}`,
            value: alert.commandLine || alert.description,
            addedBy: state.settings.analystName,
          },
        ],
        mitreTechnique: `${alert.mitreTechniqueId} — ${alert.mitreTechniqueName}`,
        status: 'Open',
        assignedAnalyst: state.settings.analystName,
      });

      setActiveNav('incidents');
      return ticket;
    },
    [state.alerts, state.incidents, state.settings.analystName, createIncident, pushToast]
  );

  const updateIncident = useCallback(
    (incidentId: string, patch: Partial<IncidentTicket>, logAction?: string) => {
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          incidents: prev.incidents.map((inc) => {
            if (inc.id !== incidentId) return inc;
            const statusChanged = patch.status && patch.status !== inc.status;
            const nextStatus: IncidentStatus = patch.status ?? inc.status;
            const actionText =
              logAction ||
              (statusChanged ? `Status Changed to ${nextStatus}` : 'Incident Details Updated');
            return {
              ...inc,
              ...patch,
              updatedAt: nowIso,
              resolvedAt:
                nextStatus === 'Resolved' || nextStatus === 'Closed'
                  ? inc.resolvedAt || nowIso
                  : inc.resolvedAt,
              history: [
                ...inc.history,
                {
                  id: `ih-${Date.now()}`,
                  timestamp: nowIso,
                  actor,
                  action: actionText,
                  detail: statusChanged
                    ? `Moved from ${inc.status} to ${nextStatus}.`
                    : `Updated fields: ${Object.keys(patch).join(', ')}.`,
                },
              ],
            };
          }),
        };
      });
      pushToast(`Incident ${incidentId} saved`, 'success');
    },
    [pushToast]
  );

  const addIncidentEvidence = useCallback(
    (
      incidentId: string,
      evidence: Omit<IncidentEvidence, 'id' | 'timestamp' | 'addedBy'>
    ) => {
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          incidents: prev.incidents.map((inc) =>
            inc.id === incidentId
              ? {
                  ...inc,
                  updatedAt: nowIso,
                  evidence: [
                    ...inc.evidence,
                    { ...evidence, id: `ev-${Date.now()}`, timestamp: nowIso, addedBy: actor },
                  ],
                  history: [
                    ...inc.history,
                    {
                      id: `ih-ev-${Date.now()}`,
                      timestamp: nowIso,
                      actor,
                      action: 'Evidence Added',
                      detail: `${evidence.type}: ${evidence.label}`,
                    },
                  ],
                }
              : inc
          ),
        };
      });
      pushToast('Evidence artifact recorded', 'success');
    },
    [pushToast]
  );

  const addIncidentComment = useCallback(
    (incidentId: string, content: string) => {
      const trimmed = content.trim();
      if (!trimmed) return;
      setState((prev) => {
        const nowIso = new Date().toISOString();
        const actor = prev.settings.analystName;
        return {
          ...prev,
          incidents: prev.incidents.map((inc) =>
            inc.id === incidentId
              ? {
                  ...inc,
                  updatedAt: nowIso,
                  comments: [
                    ...inc.comments,
                    { id: `ic-${Date.now()}`, timestamp: nowIso, author: actor, content: trimmed },
                  ],
                  history: [
                    ...inc.history,
                    {
                      id: `ih-c-${Date.now()}`,
                      timestamp: nowIso,
                      actor,
                      action: 'Analyst Comment Added',
                      detail: trimmed,
                    },
                  ],
                }
              : inc
          ),
        };
      });
      pushToast('Comment added to timeline', 'success');
    },
    [pushToast]
  );

  const createEscalation = useCallback(
    (
      data: Omit<
        EscalationRecord,
        'id' | 'escalationTimestamp' | 'status' | 'communicationLog' | 'l2Feedback' | 'simulated'
      >
    ): EscalationRecord => {
      const nowIso = new Date().toISOString();
      const newId = nextSequentialId(
        'ESC-2026',
        state.escalations.map((e) => e.id),
        202
      );
      const record: EscalationRecord = {
        ...data,
        id: newId,
        escalationTimestamp: nowIso,
        status: 'Submitted',
        l2Feedback: 'Awaiting initial SOC L2 analyst acknowledgment.',
        communicationLog: [
          {
            id: `cm-${Date.now()}`,
            timestamp: nowIso,
            sender: state.settings.analystName,
            tier: 'SOC L1',
            message: `Escalation submitted for ${data.incidentId}. Reason: ${data.reasonForEscalation}`,
          },
        ],
        simulated: true,
      };

      setState((prev) => {
        const linkedIncident = prev.incidents.find((i) => i.id === data.incidentId);
        return {
          ...prev,
          escalations: [record, ...prev.escalations],
          incidents: prev.incidents.map((inc) =>
            inc.id === data.incidentId
              ? {
                  ...inc,
                  status: 'Escalated to L2',
                  linkedEscalationId: newId,
                  updatedAt: nowIso,
                  history: [
                    ...inc.history,
                    {
                      id: `ih-esc-${Date.now()}`,
                      timestamp: nowIso,
                      actor: prev.settings.analystName,
                      action: 'Escalated to SOC L2',
                      detail: `Created escalation ${newId} assigned to ${data.assignedL2Analyst}.`,
                    },
                  ],
                }
              : inc
          ),
          alerts:
            linkedIncident && linkedIncident.alertId
              ? prev.alerts.map((a) =>
                  a.id === linkedIncident.alertId
                    ? {
                        ...a,
                        status: 'Escalated',
                        activityTimeline: [
                          ...a.activityTimeline,
                          {
                            id: `tl-esc-${Date.now()}`,
                            timestamp: nowIso,
                            actor: prev.settings.analystName,
                            action: 'Escalated to SOC L2',
                            detail: `Incident ${data.incidentId} escalated as ${newId}.`,
                          },
                        ],
                      }
                    : a
                )
              : prev.alerts,
        };
      });

      setSelectedEscalationId(newId);
      pushToast(`Escalation ${newId} submitted to SOC L2`, 'warning');
      return record;
    },
    [state.escalations, state.settings.analystName, pushToast]
  );

  const updateEscalationStatus = useCallback(
    (escalationId: string, status: EscalationStatus, feedback?: string) => {
      setState((prev) => ({
        ...prev,
        escalations: prev.escalations.map((e) =>
          e.id === escalationId
            ? {
                ...e,
                status,
                l2Feedback: feedback !== undefined ? feedback : e.l2Feedback,
              }
            : e
        ),
      }));
      pushToast(`Escalation ${escalationId} marked ${status}`, 'success');
    },
    [pushToast]
  );

  const addEscalationMessage = useCallback(
    (escalationId: string, message: string, tier: 'SOC L1' | 'SOC L2') => {
      const trimmed = message.trim();
      if (!trimmed) return;
      setState((prev) => ({
        ...prev,
        escalations: prev.escalations.map((e) =>
          e.id === escalationId
            ? {
                ...e,
                communicationLog: [
                  ...e.communicationLog,
                  {
                    id: `cm-${Date.now()}`,
                    timestamp: new Date().toISOString(),
                    sender: tier === 'SOC L1' ? prev.settings.analystName : e.assignedL2Analyst,
                    tier,
                    message: trimmed,
                  },
                ],
              }
            : e
        ),
      }));
      pushToast('Message logged on escalation', 'success');
    },
    [pushToast]
  );

  const appendAssistantMessage = useCallback(
    (msg: Omit<AssistantMessage, 'id' | 'timestamp'>) => {
      setState((prev) => ({
        ...prev,
        assistantMessages: [
          ...prev.assistantMessages,
          {
            ...msg,
            id: `msg-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            timestamp: new Date().toISOString(),
          },
        ],
      }));
    },
    []
  );

  const clearAssistantMessages = useCallback(() => {
    setState((prev) => ({
      ...prev,
      assistantMessages: INITIAL_SOC_STATE.assistantMessages,
    }));
    pushToast('Conversation cleared', 'info');
  }, [pushToast]);

  const importSecuronixData = useCallback(
    (params: {
      rows: ParsedSecuronixRow[];
      format: 'JSON' | 'CSV' | 'Key-Value / CEF' | 'REST API';
      importSource?: 'Manual' | 'API Sync' | 'Webhook Push';
      fileName?: string;
      createAlerts: boolean;
      alertMinSeverity: Severity | 'All';
    }) => {
      if (params.rows.length === 0) {
        return { eventsImported: 0, alertsCreated: 0, duplicatesSkipped: 0 };
      }
      const importSource = params.importSource || 'Manual';
      const batchPrefix =
        importSource === 'API Sync'
          ? 'API-SNX'
          : importSource === 'Webhook Push'
            ? 'WH-SNX'
            : 'IMP-SNX';
      const batchId = `${batchPrefix}-${Date.now().toString().slice(-6)}`;
      const uniqueServices = Array.from(new Set(params.rows.map((r) => r.service)));
      const integratedService: ImportBatchRecord['integratedService'] =
        uniqueServices.length === 1 ? uniqueServices[0] : 'Mixed';

      const existingExternalIds = state.siemEvents
        .map((e) => e.externalId)
        .filter((id): id is string => Boolean(id));

      const { events, alerts, duplicatesSkipped } = buildRecordsFromParsedRows({
        rows: params.rows,
        batchId,
        createAlerts: params.createAlerts,
        alertMinSeverity: params.alertMinSeverity,
        existingEventIds: state.siemEvents.map((e) => e.id),
        existingAlertIds: state.alerts.map((a) => a.id),
        existingExternalIds,
        importSource,
      });

      if (events.length > 0) {
        const batch: ImportBatchRecord = {
          id: batchId,
          timestamp: new Date().toISOString(),
          sourcePlatform: 'Securonix',
          importSource,
          integratedService,
          format: params.format,
          fileName: params.fileName,
          eventsImported: events.length,
          alertsCreated: alerts.length,
          importedBy: state.settings.analystName,
        };

        setState((prev) => ({
          ...prev,
          siemEvents: [...events, ...prev.siemEvents],
          alerts: [...alerts, ...prev.alerts],
          importHistory: [batch, ...prev.importHistory],
        }));

        pushToast(
          `${importSource === 'API Sync' ? 'Synced' : 'Imported'} ${events.length} Securonix event(s)${
            alerts.length > 0 ? ` and ${alerts.length} alert(s)` : ''
          }${duplicatesSkipped > 0 ? ` (${duplicatesSkipped} duplicate skipped)` : ''}`,
          'success'
        );
      } else {
        pushToast(
          `All ${duplicatesSkipped} record(s) were already stored in Meridian SOC`,
          'info'
        );
      }

      return {
        eventsImported: events.length,
        alertsCreated: alerts.length,
        duplicatesSkipped,
      };
    },
    [state.siemEvents, state.alerts, state.settings.analystName, pushToast]
  );

  const deleteImportBatch = useCallback(
    (batchId: string) => {
      setState((prev) => ({
        ...prev,
        siemEvents: prev.siemEvents.filter((e) => e.importBatchId !== batchId),
        alerts: prev.alerts.filter((a) => a.importBatchId !== batchId),
        importHistory: prev.importHistory.filter((b) => b.id !== batchId),
      }));
      pushToast(`Removed import batch ${batchId}`, 'info');
    },
    [pushToast]
  );

  const updateSettings = useCallback(
    (patch: Partial<SocSettings>) => {
      setState((prev) => ({
        ...prev,
        settings: {
          ...prev.settings,
          ...patch,
          slaTargetsMinutes: {
            ...prev.settings.slaTargetsMinutes,
            ...(patch.slaTargetsMinutes || {}),
          },
        },
      }));
      pushToast('Settings saved', 'success');
    },
    [pushToast]
  );

  const resetAllData = useCallback(() => {
    localStorage.removeItem(STORAGE_KEY);
    setState(INITIAL_SOC_STATE);
    setSelectedAlertId(INITIAL_SOC_STATE.alerts[0]?.id ?? null);
    setSelectedIncidentId(INITIAL_SOC_STATE.incidents[0]?.id ?? null);
    setSelectedEscalationId(INITIAL_SOC_STATE.escalations[0]?.id ?? null);
    pushToast('Training dataset restored to defaults', 'info');
  }, [pushToast]);

  const importStateJson = useCallback(
    (jsonText: string): boolean => {
      try {
        const parsed = JSON.parse(jsonText) as Partial<SocState>;
        if (!Array.isArray(parsed.alerts) || !Array.isArray(parsed.incidents)) {
          pushToast('Invalid backup file format', 'error');
          return false;
        }
        setState({
          ...INITIAL_SOC_STATE,
          ...parsed,
          settings: {
            ...INITIAL_SOC_STATE.settings,
            ...(parsed.settings || {}),
          },
        });
        pushToast('Workspace backup restored', 'success');
        return true;
      } catch {
        pushToast('Could not parse backup JSON', 'error');
        return false;
      }
    },
    [pushToast]
  );

  // Navigation helpers
  const openAlertInvestigation = useCallback((alertId: string) => {
    setSelectedAlertId(alertId);
    setActiveNav('investigation');
  }, []);

  const openAlertsWithFilter = useCallback((filterValue: string) => {
    setPendingAlertFilter(filterValue);
    setActiveNav('alerts');
  }, []);

  const lookupIocAndNavigate = useCallback(
    (indicator: string) => {
      setPendingIntelQuery(indicator);
      setActiveNav('threat-intel');
    },
    []
  );

  const openEscalationForIncident = useCallback((incidentId: string) => {
    setPendingEscalationIncidentId(incidentId);
    setActiveNav('escalations');
  }, []);

  const askAiWithContext = useCallback((label: string, text: string) => {
    setPendingAssistantContext({ label, text });
    setActiveNav('assistant');
  }, []);

  const analyzeUrlAndNavigate = useCallback(
    (params: { url: string; method?: string; statusCode?: string; sourceLabel?: string }) => {
      setPendingUrlAnalysis(params);
      setActiveNav('url-analysis');
    },
    []
  );

  const saveUrlAnalysisRecord = useCallback(
    (record: Omit<UrlAnalysisRecord, 'id' | 'timestamp'>) => {
      setState((prev) => {
        const current = prev.urlAnalysisHistory || [];
        const entry: UrlAnalysisRecord = {
          ...record,
          id: `url-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
          timestamp: new Date().toISOString(),
        };
        const deduped = current.filter(
          (item) => !(item.url === record.url && item.method === record.method && item.statusCode === record.statusCode)
        );
        return {
          ...prev,
          urlAnalysisHistory: [entry, ...deduped].slice(0, 30),
        };
      });
    },
    []
  );

  const clearUrlAnalysisHistory = useCallback(() => {
    setState((prev) => ({
      ...prev,
      urlAnalysisHistory: [],
    }));
    pushToast('URL analysis history cleared', 'info');
  }, [pushToast]);

  const openSpotterQueryForAlert = useCallback((alertId: string) => {
    setPendingSpotterQueryAlertId(alertId);
    setActiveNav('securonix-query');
  }, []);

  const saveSpotterQuery = useCallback(
    (entry: Omit<SavedSpotterQuery, 'id' | 'timestamp'>) => {
      const cleanQuery = entry.query.trim();
      if (!cleanQuery) return;
      setState((prev) => {
        const current = prev.spotterQueryHistory || [];
        const record: SavedSpotterQuery = {
          ...entry,
          query: cleanQuery,
          id: `sq-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
          timestamp: new Date().toISOString(),
        };
        const deduped = current.filter((item) => item.query !== cleanQuery);
        return {
          ...prev,
          spotterQueryHistory: [record, ...deduped].slice(0, 25),
        };
      });
      pushToast('Securonix query saved to history', 'success');
    },
    [pushToast]
  );

  const deleteSpotterQuery = useCallback(
    (id: string) => {
      setState((prev) => ({
        ...prev,
        spotterQueryHistory: (prev.spotterQueryHistory || []).filter((q) => q.id !== id),
      }));
      pushToast('Saved query removed', 'info');
    },
    [pushToast]
  );

  const deleteSiemEvents = useCallback(
    (eventIds: string[]) => {
      if (eventIds.length === 0) return;
      const removeSet = new Set(eventIds);
      setState((prev) => ({
        ...prev,
        siemEvents: prev.siemEvents.filter((e) => !removeSet.has(e.id)),
        alerts: prev.alerts.map((a) => ({
          ...a,
          relatedEventIds: a.relatedEventIds.filter((id) => !removeSet.has(id)),
        })),
      }));
      pushToast(`Deleted ${eventIds.length} event${eventIds.length === 1 ? '' : 's'}`, 'info');
    },
    [pushToast]
  );

  const clearHuaweiWafWorkspaceData = useCallback(
    (includeAlerts = false) => {
      setState((prev) => {
        const isWafEvent = (e: SocState['siemEvents'][number]) =>
          e.integratedService === 'Huawei WAF' ||
          e.sourceType === 'Huawei WAF' ||
          e.eventType.toLowerCase().includes('waf') ||
          e.summary.toLowerCase().includes('huawei waf');

        const removedEventIds = new Set(prev.siemEvents.filter(isWafEvent).map((e) => e.id));
        const nextEvents = prev.siemEvents.filter((e) => !removedEventIds.has(e.id));

        const nextAlerts = includeAlerts
          ? prev.alerts.filter(
              (a) =>
                a.integratedService !== 'Huawei WAF' &&
                a.eventSourceType !== 'Huawei WAF' &&
                !a.title.toLowerCase().includes('huawei waf')
            )
          : prev.alerts.map((a) => ({
              ...a,
              relatedEventIds: a.relatedEventIds.filter((id) => !removedEventIds.has(id)),
            }));

        return {
          ...prev,
          siemEvents: nextEvents,
          alerts: nextAlerts,
        };
      });
      pushToast(
        includeAlerts
          ? 'Deleted workspace Huawei WAF events and linked alerts'
          : 'Deleted workspace Huawei WAF events',
        'info'
      );
    },
    [pushToast]
  );

  return (
    <SocContext.Provider
      value={{
        state,
        activeNav,
        setActiveNav,
        selectedAlertId,
        setSelectedAlertId,
        selectedIncidentId,
        setSelectedIncidentId,
        selectedEscalationId,
        setSelectedEscalationId,
        pendingAlertFilter,
        setPendingAlertFilter,
        pendingIntelQuery,
        setPendingIntelQuery,
        pendingEscalationIncidentId,
        setPendingEscalationIncidentId,
        pendingAssistantContext,
        setPendingAssistantContext,
        pendingUrlAnalysis,
        setPendingUrlAnalysis,
        pendingSpotterQueryAlertId,
        setPendingSpotterQueryAlertId,
        toasts,
        pushToast,
        dismissToast,
        openAlertInvestigation,
        openAlertsWithFilter,
        lookupIocAndNavigate,
        analyzeUrlAndNavigate,
        openSpotterQueryForAlert,
        openEscalationForIncident,
        askAiWithContext,
        saveUrlAnalysisRecord,
        clearUrlAnalysisHistory,
        saveSpotterQuery,
        deleteSpotterQuery,
        updateAlertStatus,
        addAlertNote,
        acknowledgeAlerts,
        bulkUpdateAlertStatus,
        assignAlerts,
        markAlertsRead,
        markAllAlertsRead,
        addAlertSuppression,
        removeAlertSuppression,
        saveAlertStack,
        deleteAlertStack,
        toggleChecklistStep,
        injectSimulatedEvent,
        updateEventVerdict,
        addEventNote,
        logEventToAlertTimeline,
        attachEventToIncident,
        promoteEventToAlert,
        deleteSiemEvents,
        clearHuaweiWafWorkspaceData,
        performThreatIntelLookup,
        saveThreatIntelDossier,
        addThreatIntelNote,
        createIncident,
        createIncidentFromAlert,
        updateIncident,
        addIncidentEvidence,
        addIncidentComment,
        createEscalation,
        updateEscalationStatus,
        addEscalationMessage,
        appendAssistantMessage,
        clearAssistantMessages,
        importSecuronixData,
        deleteImportBatch,
        updateSettings,
        resetAllData,
        importStateJson,
      }}
    >
      {children}
    </SocContext.Provider>
  );
};

export function useSoc(): SocContextValue {
  const ctx = useContext(SocContext);
  if (!ctx) throw new Error('useSoc must be used within SocProvider');
  return ctx;
}
