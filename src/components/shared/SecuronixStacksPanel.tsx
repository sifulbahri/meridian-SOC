import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowUpRight,
  Bot,
  CheckSquare,
  Edit3,
  FileUp,
  Globe,
  Layers,
  Link2,
  Plus,
  Search,
  SearchCode,
  ShieldAlert,
  Square,
  TerminalSquare,
  Trash2,
  UserX,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import {
  AlertStack,
  AlertStatus,
  IntegratedService,
  SecurityAlert,
  Severity,
  SiemEvent,
} from '../../types/soc';
import {
  ModalDialog,
  Panel,
  SeverityLabel,
  SimulatedNotice,
} from './SocPrimitives';
import { EventInvestigationModal } from './EventInvestigationModal';
import { SecuronixImportModal } from './SecuronixImportModal';
import {
  SEED_ALERT_STACKS,
  findPlaybookForTitle,
} from '../../data/securonixWafSeed';
import {
  SEVERITY_ORDER,
  formatRelativeTime,
  formatTimestamp,
} from '../../utils/socHelpers';

interface ParsedWafEvent {
  event: SiemEvent;
  method: string;
  url: string;
  statusCode: string;
  action: string;
  userAgent: string;
  attackType: string;
  ruleId: string;
  hitCount: number;
  isPotentialBypass: boolean;
}

function parseWafFieldsFromEvent(event: SiemEvent): ParsedWafEvent {
  let obj: Record<string, unknown> = {};
  const raw = (event.rawLog || '').trim();
  if (raw.startsWith('{') && raw.endsWith('}')) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        obj = parsed as Record<string, unknown>;
      }
    } catch {
      // Fallback to empty obj
    }
  }

  const pick = (keys: string[], fallback = ''): string => {
    for (const k of keys) {
      const val = obj[k];
      if (val !== undefined && val !== null && String(val).trim() !== '') {
        return String(val).trim();
      }
    }
    return fallback;
  };

  let method = pick(['method', 'http_method', 'requestMethod'], 'GET');
  let url = pick(['url', 'request_url', 'uri', 'path', 'request', 'requestUrl'], '');
  let statusCode = pick(['status', 'status_code', 'http_status', 'responseCode'], '');
  let action = pick(['action', 'waf_action', 'outcome', 'disposition'], '');
  let userAgent = pick(['user_agent', 'userAgent', 'ua'], '');
  let attackType = pick(['attack_type', 'attackType', 'category', 'threat'], event.eventType);
  let ruleId = pick(['rule_id', 'ruleId', 'policy_id', 'signatureId'], '');
  const hitCountRaw = Number(pick(['hit_count', 'hits', 'count'], '1'));
  const hitCount = Number.isFinite(hitCountRaw) && hitCountRaw > 0 ? hitCountRaw : 1;

  // Fallback regex for non-JSON raw logs
  if (!url) {
    const m = raw.match(/(?:GET|POST|PUT|DELETE|PATCH|HEAD)\s+(\S+)/i);
    if (m) {
      method = raw.match(/\b(GET|POST|PUT|DELETE|PATCH|HEAD)\b/i)?.[1]?.toUpperCase() || method;
      url = m[1];
    }
  }
  if (!statusCode) {
    const m = raw.match(/\bstatus[=:]\s*(\d{3})\b/i);
    if (m) statusCode = m[1];
  }
  if (!action) {
    const m = raw.match(/\baction[=:]\s*([A-Za-z_]+)\b/i);
    if (m) action = m[1].toUpperCase();
  }

  const actionUpper = action.toUpperCase();
  const statusNum = Number(statusCode);
  const isBlocked =
    actionUpper === 'BLOCK' ||
    actionUpper === 'DENY' ||
    actionUpper === 'DROP' ||
    actionUpper === 'CAPTCHA' ||
    statusNum === 403 ||
    statusNum === 429;
  const isPotentialBypass =
    !isBlocked &&
    (actionUpper === 'LOG_ONLY' ||
      actionUpper === 'ALLOW' ||
      statusNum === 200 ||
      statusNum === 302 ||
      statusNum >= 500);

  return {
    event,
    method: method.toUpperCase(),
    url,
    statusCode: statusCode || '—',
    action: actionUpper || 'OBSERVED',
    userAgent: userAgent || '—',
    attackType,
    ruleId,
    hitCount,
    isPotentialBypass,
  };
}

function matchesStack(alert: SecurityAlert, stack: AlertStack, nowMs: number): boolean {
  if (stack.filterService && stack.filterService !== 'All') {
    const svc = alert.integratedService || alert.eventSourceType;
    if (svc !== stack.filterService) return false;
  }
  if (stack.filterSeverity && stack.filterSeverity !== 'All') {
    if (alert.severity !== stack.filterSeverity) return false;
  }
  if (stack.filterKeyword && stack.filterKeyword.trim()) {
    const kw = stack.filterKeyword.trim().toLowerCase();
    const hay = `${alert.title} ${alert.detectionRule} ${alert.category} ${alert.description}`.toLowerCase();
    if (!hay.includes(kw)) return false;
  }
  if (stack.timeWindow && stack.timeWindow !== 'all') {
    const ts = new Date(alert.timestamp).getTime();
    const cutoff = stack.timeWindow === '24h' ? 24 * 3_600_000 : 7 * 24 * 3_600_000;
    if (!Number.isNaN(ts) && nowMs - ts > cutoff) return false;
  }
  return true;
}

interface PolicyGroup {
  policyName: string;
  alerts: SecurityAlert[];
  highestSeverity: Severity;
  latestTimestamp: string;
  service: string;
  count: number;
}

interface ViolatorEntity {
  id: string;
  entity: string;
  entityType: 'Source IP' | 'Username' | 'Hostname';
  alerts: SecurityAlert[];
  riskScore: number;
  highestSeverity: Severity;
  latestTimestamp: string;
}

export const SecuronixStacksPanel: React.FC = () => {
  const {
    state,
    openAlertInvestigation,
    lookupIocAndNavigate,
    analyzeUrlAndNavigate,
    openSpotterQueryForAlert,
    createIncidentFromAlert,
    askAiWithContext,
    bulkUpdateAlertStatus,
    saveAlertStack,
    deleteAlertStack,
    toggleChecklistStep,
    pushToast,
  } = useSoc();

  const stacks = state.alertStacks && state.alertStacks.length > 0 ? state.alertStacks : SEED_ALERT_STACKS;
  const checklistState = state.wafChecklistState || {};

  const [railSearch, setRailSearch] = useState('');
  const [railSort, setRailSort] = useState<'criticality' | 'time' | 'count'>('time');
  const [viewAsViolators, setViewAsViolators] = useState(false);
  const [timeRange, setTimeRange] = useState<'7d' | '24h' | 'all'>('all');

  const [stackTab, setStackTab] = useState<'securonix' | 'custom'>('securonix');
  const [stackSearch, setStackSearch] = useState('');
  const [selectedStackId, setSelectedStackId] = useState<string | null>(null);
  const [selectedPolicyName, setSelectedPolicyName] = useState<string | null>(null);

  // Modals
  const [stackModalOpen, setStackModalOpen] = useState(false);
  const [editingStack, setEditingStack] = useState<AlertStack | null>(null);
  const [formName, setFormName] = useState('');
  const [formKind, setFormKind] = useState<'Violations' | 'Violators'>('Violations');
  const [formService, setFormService] = useState<IntegratedService | 'All'>('All');
  const [formSeverity, setFormSeverity] = useState<Severity | 'All'>('All');
  const [formKeyword, setFormKeyword] = useState('');
  const [formWindow, setFormWindow] = useState<'24h' | '7d' | 'all'>('7d');
  const [formDesc, setFormDesc] = useState('');

  const [inspectEvent, setInspectEvent] = useState<SiemEvent | null>(null);
  const [importOpen, setImportOpen] = useState(false);

  // Policy Disposition Form
  const [dispositionStatus, setDispositionStatus] = useState<AlertStatus>('Investigating');
  const [dispositionReason, setDispositionReason] = useState('');

  const nowMs = Date.now();

  const selectedStack = useMemo(
    () => stacks.find((s) => s.id === selectedStackId) || null,
    [stacks, selectedStackId]
  );

  // Base alerts filtered by stack + rail timeframe + rail search
  const scopedAlerts = useMemo(() => {
    const q = railSearch.trim().toLowerCase();
    return state.alerts.filter((a) => {
      if (selectedStack && !matchesStack(a, selectedStack, nowMs)) return false;
      if (timeRange !== 'all') {
        const ts = new Date(a.timestamp).getTime();
        const cutoff = timeRange === '24h' ? 24 * 3_600_000 : 7 * 24 * 3_600_000;
        if (!Number.isNaN(ts) && nowMs - ts > cutoff) return false;
      }
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.detectionRule.toLowerCase().includes(q) ||
        a.sourceIp.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        (a.integratedService || '').toLowerCase().includes(q)
      );
    });
  }, [state.alerts, selectedStack, timeRange, railSearch, nowMs]);

  const policyGroups = useMemo<PolicyGroup[]>(() => {
    const map = new Map<string, PolicyGroup>();
    for (const a of scopedAlerts) {
      const key = a.detectionRule || a.title;
      const existing = map.get(key);
      if (!existing) {
        map.set(key, {
          policyName: key,
          alerts: [a],
          highestSeverity: a.severity,
          latestTimestamp: a.timestamp,
          service: a.integratedService || a.siemSource,
          count: 1,
        });
      } else {
        existing.alerts.push(a);
        existing.count += 1;
        if (SEVERITY_ORDER[a.severity] > SEVERITY_ORDER[existing.highestSeverity]) {
          existing.highestSeverity = a.severity;
        }
        if (new Date(a.timestamp).getTime() > new Date(existing.latestTimestamp).getTime()) {
          existing.latestTimestamp = a.timestamp;
        }
      }
    }

    return Array.from(map.values()).sort((a, b) => {
      if (railSort === 'criticality') {
        const diff = SEVERITY_ORDER[b.highestSeverity] - SEVERITY_ORDER[a.highestSeverity];
        if (diff !== 0) return diff;
      } else if (railSort === 'count') {
        const diff = b.count - a.count;
        if (diff !== 0) return diff;
      }
      return new Date(b.latestTimestamp).getTime() - new Date(a.latestTimestamp).getTime();
    });
  }, [scopedAlerts, railSort]);

  const violators = useMemo<ViolatorEntity[]>(() => {
    const map = new Map<string, ViolatorEntity>();
    const addToEntity = (entity: string, entityType: ViolatorEntity['entityType'], alert: SecurityAlert) => {
      if (!entity || entity === 'anonymous' || entity === 'N/A') return;
      const key = `${entityType}:${entity}`;
      const existing = map.get(key);
      const pts = SEVERITY_ORDER[alert.severity] * 3;
      if (!existing) {
        map.set(key, {
          id: key,
          entity,
          entityType,
          alerts: [alert],
          riskScore: pts,
          highestSeverity: alert.severity,
          latestTimestamp: alert.timestamp,
        });
      } else {
        existing.alerts.push(alert);
        existing.riskScore += pts;
        if (SEVERITY_ORDER[alert.severity] > SEVERITY_ORDER[existing.highestSeverity]) {
          existing.highestSeverity = alert.severity;
        }
        if (new Date(alert.timestamp).getTime() > new Date(existing.latestTimestamp).getTime()) {
          existing.latestTimestamp = alert.timestamp;
        }
      }
    };

    for (const a of scopedAlerts) {
      addToEntity(a.sourceIp, 'Source IP', a);
      if (a.username && a.username !== 'anonymous') {
        addToEntity(a.username, 'Username', a);
      }
    }

    return Array.from(map.values()).sort((a, b) => b.riskScore - a.riskScore);
  }, [scopedAlerts]);

  const activePolicy = useMemo(
    () => policyGroups.find((p) => p.policyName === selectedPolicyName) || null,
    [policyGroups, selectedPolicyName]
  );

  const activePolicyEvents = useMemo<ParsedWafEvent[]>(() => {
    if (!activePolicy) return [];
    const alertIdSet = new Set(activePolicy.alerts.map((a) => a.id));
    const relatedIds = new Set(activePolicy.alerts.flatMap((a) => a.relatedEventIds));
    const events = state.siemEvents.filter(
      (e) => (e.linkedAlertId && alertIdSet.has(e.linkedAlertId)) || relatedIds.has(e.id)
    );
    return events
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .map(parseWafFieldsFromEvent);
  }, [activePolicy, state.siemEvents]);

  const activePolicyStats = useMemo(() => {
    const blockedCount = activePolicyEvents.filter((e) => !e.isPotentialBypass).length;
    const bypassCount = activePolicyEvents.filter((e) => e.isPotentialBypass).length;
    const totalHits = activePolicyEvents.reduce((acc, e) => acc + e.hitCount, 0);
    const sourceIps = Array.from(
      new Set([
        ...(activePolicy?.alerts.map((a) => a.sourceIp) || []),
        ...activePolicyEvents.map((e) => e.event.sourceIp),
      ])
    ).filter(Boolean);
    const urls = Array.from(
      new Set([
        ...activePolicyEvents.map((e) => e.url),
        ...(activePolicy?.alerts.map((a) => a.url || '') || []),
      ])
    ).filter(Boolean);
    return { blockedCount, bypassCount, totalHits, sourceIps, urls };
  }, [activePolicy, activePolicyEvents]);

  const activePlaybook = useMemo(() => {
    if (!activePolicy) return null;
    const primary = activePolicy.alerts[0];
    return findPlaybookForTitle(`${activePolicy.policyName} ${primary?.title || ''}`);
  }, [activePolicy]);

  const visibleStacks = useMemo(() => {
    const q = stackSearch.trim().toLowerCase();
    return stacks.filter((s) => {
      if (s.group !== stackTab) return false;
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        (s.description || '').toLowerCase().includes(q) ||
        (s.filterKeyword || '').toLowerCase().includes(q)
      );
    });
  }, [stacks, stackTab, stackSearch]);

  const openStackModal = (stack?: AlertStack) => {
    if (stack) {
      setEditingStack(stack);
      setFormName(stack.name);
      setFormKind(stack.kind);
      setFormService(stack.filterService || 'All');
      setFormSeverity(stack.filterSeverity || 'All');
      setFormKeyword(stack.filterKeyword || '');
      setFormWindow(stack.timeWindow || '7d');
      setFormDesc(stack.description || '');
    } else {
      setEditingStack(null);
      setFormName('');
      setFormKind('Violations');
      setFormService('All');
      setFormSeverity('All');
      setFormKeyword('');
      setFormWindow('7d');
      setFormDesc('');
    }
    setStackModalOpen(true);
  };

  const handleSaveStack = (e: React.FormEvent) => {
    e.preventDefault();
    if (!formName.trim()) return;
    const next: AlertStack = {
      id: editingStack?.id || `stk-custom-${Date.now()}`,
      name: formName.trim(),
      kind: formKind,
      group: editingStack?.group || 'custom',
      active: editingStack?.active ?? true,
      filterService: formService,
      filterSeverity: formSeverity,
      filterKeyword: formKeyword.trim() || undefined,
      timeWindow: formWindow,
      description: formDesc.trim() || undefined,
    };
    saveAlertStack(next);
    if (!editingStack) setStackTab('custom');
    setStackModalOpen(false);
  };

  const handleSavePolicyDisposition = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activePolicy) return;
    if (
      (dispositionStatus === 'True Positive' || dispositionStatus === 'False Positive') &&
      !dispositionReason.trim()
    ) {
      pushToast('Provide an investigation rationale before classifying alerts', 'warning');
      return;
    }
    bulkUpdateAlertStatus(
      activePolicy.alerts.map((a) => a.id),
      dispositionStatus,
      dispositionReason.trim() || undefined
    );
    setDispositionReason('');
  };

  const handleAskAiAboutPolicy = () => {
    if (!activePolicy) return;
    const sampleLogs = activePolicyEvents
      .slice(0, 6)
      .map(
        (e) =>
          `- [${e.event.id}] ${e.event.sourceIp} ${e.method} ${e.url || e.event.summary} | Status: ${e.statusCode} | Action: ${e.action} | UA: ${e.userAgent}`
      )
      .join('\n');
    askAiWithContext(
      activePolicy.policyName,
      `Investigate Securonix Alert Center Policy: "${activePolicy.policyName}"\nService: ${activePolicy.service}\nAlert Count: ${activePolicy.count} (Highest Severity: ${activePolicy.highestSeverity})\nBlocked Events: ${activePolicyStats.blockedCount} | Potential Bypass / HTTP 200 / LOG_ONLY: ${activePolicyStats.bypassCount}\nUnique Source IPs: ${activePolicyStats.sourceIps.join(', ')}\n\nSample Events:\n${sampleLogs || activePolicy.alerts[0]?.commandLine || activePolicy.alerts[0]?.description}\n\nProvide:\n1. Confirmed facts vs assumptions\n2. Risk assessment (especially any HTTP 200 / LOG_ONLY bypasses)\n3. Concrete SOC L1 next steps & WAF tuning recommendations\n4. Whether to escalate to SOC L2`
    );
  };

  const checklistSteps = activePlaybook
    ? activePlaybook.steps
    : (activePolicy?.alerts[0]?.recommendedSteps || []).map((text, idx) => ({
        id: `gen-${idx + 1}`,
        label: text,
        detail: '',
      }));

  const checkedIds = activePolicy ? checklistState[activePolicy.policyName] || [] : [];

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
      {/* Left Rail: Alert Policies / Violators */}
      <Panel className="xl:col-span-4 p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-[#F1F5F9]">
            {viewAsViolators ? 'Violators' : 'Alert Policies'}
          </h3>
          {selectedPolicyName && (
            <button
              type="button"
              onClick={() => setSelectedPolicyName(null)}
              className="text-[11px] font-medium text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1 whitespace-nowrap"
            >
              <Layers className="w-3 h-3" />
              <span>Stacks Dashboard</span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-2 text-[11px]">
          <select
            value={timeRange}
            onChange={(e) => setTimeRange(e.target.value as '7d' | '24h' | 'all')}
            aria-label="Alert timeframe"
            className="px-2 py-1.5 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#CBD5E1] focus:border-[#3B82F6] focus:outline-none"
          >
            <option value="all">All Time</option>
            <option value="7d">This Week (7d)</option>
            <option value="24h">Last 24h</option>
          </select>

          <select
            value={railSort}
            onChange={(e) => setRailSort(e.target.value as 'criticality' | 'time' | 'count')}
            aria-label="Sort alerts"
            className="px-2 py-1.5 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#CBD5E1] focus:border-[#3B82F6] focus:outline-none flex-1"
          >
            <option value="time">Sort: Latest Time</option>
            <option value="criticality">Sort: Criticality</option>
            <option value="count">Sort: Volume</option>
          </select>
        </div>

        <div className="relative">
          <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={railSearch}
            onChange={(e) => setRailSearch(e.target.value)}
            placeholder="Search policy, IP, host, Huawei WAF..."
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
          />
        </div>

        <div className="flex items-center justify-between gap-2 pt-1 text-xs">
          <label className="inline-flex items-center gap-2 text-[#CBD5E1] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={viewAsViolators}
              onChange={(e) => setViewAsViolators(e.target.checked)}
              className="rounded border-[#2D3C59] bg-[#0B101B] accent-[#3B82F6]"
            />
            <span>View as Violators</span>
          </label>
          {selectedStack && (
            <button
              type="button"
              onClick={() => setSelectedStackId(null)}
              className="text-[11px] text-[#93C5FD] hover:underline truncate max-w-[140px]"
            >
              Clear: {selectedStack.name}
            </button>
          )}
        </div>

        <div className="divide-y divide-[#1F2A3F] border-t border-[#1F2A3F] max-h-[600px] overflow-y-auto -mx-4 px-4">
          {viewAsViolators ? (
            violators.length === 0 ? (
              <p className="py-8 text-center text-xs text-[#94A3B8]">
                No violators match the current filters.
              </p>
            ) : (
              violators.map((v) => (
                <div key={v.id} className="py-3 space-y-1.5 hover:bg-[#141D2E] -mx-4 px-4 transition-colors">
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="inline-flex items-center gap-1.5 text-[#94A3B8]">
                      <UserX className="w-3.5 h-3.5 text-[#FB923C]" />
                      {v.entityType}
                    </span>
                    <span
                      className={`font-mono font-medium tabular-nums ${
                        v.riskScore > 10
                          ? 'text-[#F87171]'
                          : v.riskScore >= 5
                            ? 'text-[#FACC15]'
                            : 'text-[#4ADE80]'
                      }`}
                    >
                      Risk {v.riskScore}
                    </span>
                  </div>
                  <p className="font-mono text-xs font-medium text-[#F1F5F9] truncate">{v.entity}</p>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
                    <span className="tabular-nums">
                      {v.alerts.length} alert{v.alerts.length === 1 ? '' : 's'} ·{' '}
                      {formatRelativeTime(v.latestTimestamp)}
                    </span>
                    <div className="flex items-center gap-2 shrink-0">
                      {v.entityType === 'Source IP' && (
                        <button
                          type="button"
                          onClick={() => lookupIocAndNavigate(v.entity)}
                          className="text-[#60A5FA] hover:text-[#93C5FD]"
                        >
                          Enrich IP
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedPolicyName(v.alerts[0].detectionRule || v.alerts[0].title);
                          setViewAsViolators(false);
                        }}
                        className="text-[#CBD5E1] hover:text-white"
                      >
                        Investigate
                      </button>
                    </div>
                  </div>
                </div>
              ))
            )
          ) : policyGroups.length === 0 ? (
            <p className="py-8 text-center text-xs text-[#94A3B8]">
              No alert policies match the current filters.
            </p>
          ) : (
            policyGroups.map((pg) => {
              const active = selectedPolicyName === pg.policyName;
              const isWaf = pg.policyName.toLowerCase().includes('huawei waf') || pg.service === 'Huawei WAF';
              return (
                <button
                  key={pg.policyName}
                  type="button"
                  onClick={() => setSelectedPolicyName(pg.policyName)}
                  className={`w-full text-left py-3 -mx-4 px-4 transition-colors ${
                    active ? 'bg-[#172540]' : 'hover:bg-[#141D2E]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <SeverityLabel severity={pg.highestSeverity} />
                    <span className="font-mono font-semibold text-[#93C5FD] tabular-nums">
                      {pg.count} alert{pg.count === 1 ? '' : 's'}
                    </span>
                  </div>
                  <p className="text-[13px] font-medium text-[#F1F5F9] mt-1 leading-snug">
                    {pg.policyName}
                  </p>
                  <p className="text-[11px] text-[#94A3B8] mt-1 font-mono tabular-nums flex items-center gap-1.5 flex-wrap">
                    <span className={isWaf ? 'text-[#60A5FA]' : ''}>{pg.service}</span>
                    <span aria-hidden="true">·</span>
                    <span>Last {formatRelativeTime(pg.latestTimestamp)}</span>
                  </p>
                </button>
              );
            })
          )}
        </div>
      </Panel>

      {/* Right Main Pane: Either Policy Investigation Workbench OR Stacks Dashboard */}
      <div className="xl:col-span-8 space-y-4">
        {activePolicy ? (
          <>
            {/* Workbench Header */}
            <Panel className="p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                <div className="min-w-0">
                  <button
                    type="button"
                    onClick={() => setSelectedPolicyName(null)}
                    className="text-xs text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1 mb-2"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>Back to Stacks Dashboard</span>
                  </button>
                  <div className="flex items-center gap-2 flex-wrap text-xs text-[#94A3B8]">
                    <SeverityLabel severity={activePolicy.highestSeverity} />
                    <span aria-hidden="true">·</span>
                    <span>{activePolicy.service}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      {activePolicy.count} alert{activePolicy.count === 1 ? '' : 's'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <SimulatedNotice compact />
                  </div>
                  <h2 className="text-base font-semibold text-[#F8FAFC] mt-1.5">
                    {activePolicy.policyName}
                  </h2>
                  <p className="text-xs text-[#CBD5E1] mt-1 leading-relaxed">
                    {activePlaybook?.summary || activePolicy.alerts[0]?.description}
                  </p>
                </div>

                <div className="flex items-center gap-2 flex-wrap shrink-0">
                  <button
                    type="button"
                    onClick={() => openSpotterQueryForAlert(activePolicy.alerts[0].id)}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#93C5FD] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <TerminalSquare className="w-3.5 h-3.5" />
                    <span>Spotter Query</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleAskAiAboutPolicy}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/60 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
                    <span>Analyze with AI</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setImportOpen(true)}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <FileUp className="w-3.5 h-3.5 text-[#60A5FA]" />
                    <span>Import Logs</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => openAlertInvestigation(activePolicy.alerts[0].id)}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <SearchCode className="w-3.5 h-3.5" />
                    <span>Full Alert</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => createIncidentFromAlert(activePolicy.alerts[0].id)}
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <ArrowUpRight className="w-3.5 h-3.5" />
                    <span>Create Incident</span>
                  </button>
                </div>
              </div>

              {/* Policy Telemetry Strip */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-3 border-t border-[#1F2A3F]">
                <div>
                  <p className="text-[11px] text-[#94A3B8]">Related Events</p>
                  <p className="font-mono text-lg font-semibold text-[#F8FAFC] tabular-nums mt-0.5">
                    {activePolicyEvents.length}
                  </p>
                  <p className="text-[11px] text-[#64748B] font-mono tabular-nums">
                    {activePolicyStats.totalHits} total hit{activePolicyStats.totalHits === 1 ? '' : 's'}
                  </p>
                </div>
                <div>
                  <p className="text-[11px] text-[#94A3B8]">Blocked / Challenged</p>
                  <p className="font-mono text-lg font-semibold text-[#4ADE80] tabular-nums mt-0.5">
                    {activePolicyStats.blockedCount}
                  </p>
                  <p className="text-[11px] text-[#64748B]">HTTP 403 / 429 / CAPTCHA</p>
                </div>
                <div>
                  <p className="text-[11px] text-[#94A3B8]">Allowed / Log-Only</p>
                  <p
                    className={`font-mono text-lg font-semibold tabular-nums mt-0.5 ${
                      activePolicyStats.bypassCount > 0 ? 'text-[#F87171]' : 'text-[#F8FAFC]'
                    }`}
                  >
                    {activePolicyStats.bypassCount}
                  </p>
                  <p className="text-[11px] text-[#64748B]">
                    {activePolicyStats.bypassCount > 0
                      ? 'Review for bypass!'
                      : 'No allowed payloads'}
                  </p>
                </div>
                <div>
                  <p className="text-[11px] text-[#94A3B8]">Source IPs</p>
                  <p className="font-mono text-lg font-semibold text-[#F8FAFC] tabular-nums mt-0.5">
                    {activePolicyStats.sourceIps.length}
                  </p>
                  {activePolicyStats.sourceIps[0] && (
                    <button
                      type="button"
                      onClick={() => lookupIocAndNavigate(activePolicyStats.sourceIps[0])}
                      className="text-[11px] font-mono text-[#60A5FA] hover:text-[#93C5FD] truncate block max-w-full"
                    >
                      Enrich {activePolicyStats.sourceIps[0]}
                    </button>
                  )}
                </div>
              </div>

              {activePolicyStats.bypassCount > 0 && (
                <div className="p-3 rounded-md bg-[#2A1418] border border-[#EF4444]/50 text-xs text-[#FCA5A5] flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
                  <p>
                    {activePolicyStats.bypassCount} event{activePolicyStats.bypassCount === 1 ? '' : 's'} returned HTTP 200 or ran in <span className="font-mono">LOG_ONLY</span> / <span className="font-mono">ALLOW</span> mode. Verify whether sensitive data or application responses were exposed before closing.
                  </p>
                </div>
              )}
            </Panel>

            {/* Related WAF Events & Payload Investigation Table */}
            <Panel className="overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[#1F2A3F] flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-[#F1F5F9]">
                    Extracted Events &amp; Request Payloads
                  </h3>
                  <p className="text-xs text-[#94A3B8] mt-0.5">
                    Inspect raw logs, enrich source IPs in AbuseIPDB &amp; VirusTotal, or send URLs to URL Path Analysis.
                  </p>
                </div>
                {activePolicyStats.urls[0] && (
                  <button
                    type="button"
                    onClick={() =>
                      analyzeUrlAndNavigate({
                        url: activePolicyStats.urls[0],
                        sourceLabel: activePolicy.policyName,
                      })
                    }
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#60A5FA] inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Link2 className="w-3.5 h-3.5" />
                    <span>Analyze Sample URL</span>
                  </button>
                )}
              </div>

              {activePolicyEvents.length === 0 ? (
                <div className="px-5 py-8 text-center text-xs text-[#94A3B8]">
                  No raw events linked yet. Click <span className="text-[#E2E8F0]">Import Logs</span> to upload Huawei WAF JSON, CSV, or CEF exports from Securonix.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                        <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">Source IP</th>
                        <th className="py-2.5 pr-3 font-medium">Request Path / Summary</th>
                        <th className="py-2.5 pr-3 font-medium whitespace-nowrap">HTTP / Action</th>
                        <th className="py-2.5 pr-3 font-medium whitespace-nowrap">User-Agent / Rule</th>
                        <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">
                          Investigate
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1F2A3F]">
                      {activePolicyEvents.map((pe) => (
                        <tr key={pe.event.id} className="hover:bg-[#172033] transition-colors align-top">
                          <td className="py-3 pl-5 pr-3 whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => lookupIocAndNavigate(pe.event.sourceIp)}
                              className="font-mono text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1"
                            >
                              <Globe className="w-3 h-3 shrink-0" />
                              <span>{pe.event.sourceIp}</span>
                            </button>
                            <p className="font-mono text-[11px] text-[#64748B] mt-0.5 tabular-nums">
                              {formatRelativeTime(pe.event.timestamp)}
                            </p>
                          </td>
                          <td className="py-3 pr-3 max-w-[290px]">
                            <p className="font-mono text-[11px] text-[#E2E8F0] break-all">
                              {pe.url ? `${pe.method} ${pe.url}` : pe.event.summary}
                            </p>
                            <p className="text-[11px] text-[#94A3B8] mt-0.5">
                              {pe.attackType}
                              {pe.hitCount > 1 ? ` · ${pe.hitCount} hits` : ''}
                            </p>
                          </td>
                          <td className="py-3 pr-3 whitespace-nowrap">
                            <span
                              className={`font-mono text-[11px] font-medium tabular-nums ${
                                pe.isPotentialBypass ? 'text-[#F87171]' : 'text-[#4ADE80]'
                              }`}
                            >
                              {pe.statusCode} · {pe.action}
                            </span>
                            {pe.isPotentialBypass && (
                              <p className="text-[11px] text-[#FCA5A5] mt-0.5">Check bypass</p>
                            )}
                          </td>
                          <td className="py-3 pr-3 max-w-[180px]">
                            <p className="font-mono text-[11px] text-[#CBD5E1] truncate">
                              {pe.userAgent}
                            </p>
                            {pe.ruleId && (
                              <p className="font-mono text-[11px] text-[#64748B] mt-0.5">
                                Rule {pe.ruleId}
                              </p>
                            )}
                          </td>
                          <td className="py-3 pr-5 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              {pe.url && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    analyzeUrlAndNavigate({
                                      url: pe.url,
                                      method: pe.method,
                                      statusCode: pe.statusCode === '—' ? undefined : pe.statusCode,
                                      sourceLabel: pe.event.id,
                                    })
                                  }
                                  className="px-2 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#60A5FA]"
                                >
                                  URL
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => setInspectEvent(pe.event)}
                                className="px-2 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0]"
                              >
                                Event
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            {/* Playbook Checklist + Quick Triage Disposition */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <Panel className="p-5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-[#F1F5F9]">
                    Investigation Checklist
                  </h3>
                  <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                    {checkedIds.length}/{checklistSteps.length} verified
                  </span>
                </div>
                <div className="space-y-2">
                  {checklistSteps.map((step) => {
                    const done = checkedIds.includes(step.id);
                    return (
                      <button
                        key={step.id}
                        type="button"
                        onClick={() => toggleChecklistStep(activePolicy.policyName, step.id)}
                        className="w-full text-left flex items-start gap-2.5 p-2 rounded-md hover:bg-[#172033] transition-colors"
                      >
                        {done ? (
                          <CheckSquare className="w-4 h-4 text-[#4ADE80] shrink-0 mt-0.5" />
                        ) : (
                          <Square className="w-4 h-4 text-[#64748B] shrink-0 mt-0.5" />
                        )}
                        <div className="min-w-0">
                          <p
                            className={`text-xs font-medium ${
                              done ? 'text-[#94A3B8] line-through' : 'text-[#F1F5F9]'
                            }`}
                          >
                            {step.label}
                          </p>
                          {step.detail && (
                            <p className="text-[11px] text-[#94A3B8] mt-0.5 leading-relaxed">
                              {step.detail}
                            </p>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
                {activePlaybook?.escalationCriteria && (
                  <div className="pt-3 border-t border-[#1F2A3F] text-[11px] text-[#CBD5E1] flex items-start gap-2">
                    <ShieldAlert className="w-4 h-4 text-[#FB923C] shrink-0 mt-0.5" />
                    <p>
                      <span className="font-semibold text-[#F1F5F9]">Escalation Criteria:</span>{' '}
                      {activePlaybook.escalationCriteria}
                    </p>
                  </div>
                )}
              </Panel>

              <Panel className="p-5 space-y-3">
                <div>
                  <h3 className="text-sm font-semibold text-[#F1F5F9]">Policy Triage Decision</h3>
                  <p className="text-xs text-[#94A3B8] mt-0.5">
                    Update status and record rationale across all {activePolicy.count} alert
                    {activePolicy.count === 1 ? '' : 's'} under this policy.
                  </p>
                </div>

                <form onSubmit={handleSavePolicyDisposition} className="space-y-3">
                  <div>
                    <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
                      Disposition Status
                    </label>
                    <select
                      value={dispositionStatus}
                      onChange={(e) => setDispositionStatus(e.target.value as AlertStatus)}
                      className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
                    >
                      <option value="Investigating">Investigating — Active Triage</option>
                      <option value="True Positive">True Positive — Confirmed Attack / Abuse</option>
                      <option value="False Positive">False Positive — Authorized / Benign Traffic</option>
                      <option value="Escalated">Escalated — Hand Off to SOC L2</option>
                      <option value="Resolved">Resolved — Mitigated / Tuned</option>
                    </select>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
                      Analyst Findings &amp; Rationale
                    </label>
                    <textarea
                      rows={4}
                      value={dispositionReason}
                      onChange={(e) => setDispositionReason(e.target.value)}
                      placeholder="Summarize IP reputation, HTTP status codes (403 vs 200), URL payload findings, and WAF rule action..."
                      className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none resize-none"
                    />
                  </div>

                  <button
                    type="submit"
                    className="w-full px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white"
                  >
                    Save Triage Decision
                  </button>
                </form>

                {activePolicy.alerts[0]?.classificationReason && (
                  <div className="pt-3 border-t border-[#1F2A3F] text-[11px] text-[#94A3B8]">
                    <p className="font-medium text-[#CBD5E1]">Latest recorded rationale:</p>
                    <p className="mt-0.5">{activePolicy.alerts[0].classificationReason}</p>
                    <p className="font-mono text-[#64748B] mt-1">
                      {formatTimestamp(activePolicy.alerts[0].timestamp)}
                    </p>
                  </div>
                )}
              </Panel>
            </div>
          </>
        ) : (
          /* Stacks Dashboard Grid (Securonix Stacks / My Stacks) */
          <Panel className="p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-[#F8FAFC]">Stacks Dashboard</h2>
                <p className="text-xs text-[#94A3B8] mt-0.5">
                  Select a stack to filter the left alert rail, or click any policy (such as Huawei WAF) to investigate.
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0 flex-wrap">
                <button
                  type="button"
                  onClick={() => openStackModal(selectedStack || undefined)}
                  disabled={!selectedStack}
                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] disabled:opacity-40 text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Edit3 className="w-3.5 h-3.5" />
                  <span>Modify Stack</span>
                </button>
                <button
                  type="button"
                  onClick={() => openStackModal()}
                  className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add Stack</span>
                </button>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#1F2A3F] pb-3">
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setStackTab('securonix')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    stackTab === 'securonix'
                      ? 'bg-[#172540] text-[#F8FAFC]'
                      : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  Securonix Stacks
                </button>
                <button
                  type="button"
                  onClick={() => setStackTab('custom')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    stackTab === 'custom'
                      ? 'bg-[#172540] text-[#F8FAFC]'
                      : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  My Stacks{' '}
                  <span className="font-mono tabular-nums ml-1 text-[#64748B]">
                    {stacks.filter((s) => s.group === 'custom').length}
                  </span>
                </button>
              </div>

              <div className="relative w-full sm:w-64">
                <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={stackSearch}
                  onChange={(e) => setStackSearch(e.target.value)}
                  placeholder="Search stacks..."
                  className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                />
              </div>
            </div>

            {visibleStacks.length === 0 ? (
              <div className="py-12 text-center border border-dashed border-[#1F2A3F] rounded-lg bg-[#0E1524]">
                <p className="text-sm font-medium text-[#E2E8F0]">
                  {stackTab === 'custom' ? 'No custom stacks yet' : 'No stacks match your search'}
                </p>
                <p className="text-xs text-[#94A3B8] mt-1">
                  Create a stack to group Huawei WAF, GCP, SentinelOne, or custom keyword alerts.
                </p>
                <button
                  type="button"
                  onClick={() => openStackModal()}
                  className="mt-4 px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white"
                >
                  Add Stack
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                {visibleStacks.map((stack) => {
                  const matched = state.alerts.filter((a) => matchesStack(a, stack, nowMs));
                  const highCount = matched.filter(
                    (a) => a.severity === 'Critical' || a.severity === 'High'
                  ).length;
                  const medCount = matched.filter((a) => a.severity === 'Medium').length;
                  const lowCount = matched.filter((a) => a.severity === 'Low').length;

                  const entityMap = new Map<string, number>();
                  if (stack.kind === 'Violators') {
                    for (const a of matched) {
                      const k = a.sourceIp || a.hostname;
                      entityMap.set(k, (entityMap.get(k) || 0) + SEVERITY_ORDER[a.severity] * 3);
                    }
                  }
                  const scores = Array.from(entityMap.values());
                  const gt10 = scores.filter((s) => s > 10).length;
                  const mid = scores.filter((s) => s >= 5 && s <= 10).length;
                  const lt5 = scores.filter((s) => s < 5).length;

                  const active = selectedStackId === stack.id;

                  return (
                    <div
                      key={stack.id}
                      onClick={() => {
                        setSelectedStackId(active ? null : stack.id);
                        if (stack.kind === 'Violators') setViewAsViolators(true);
                      }}
                      className={`p-4 rounded-lg border cursor-pointer transition-colors flex flex-col justify-between ${
                        active
                          ? 'bg-[#172540] border-[#3B82F6]'
                          : 'bg-[#0E1524] border-[#1F2A3F] hover:border-[#2D3C59]'
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
                          <span>{stack.kind}</span>
                          <div className="flex items-center gap-1.5">
                            {stack.active && (
                              <span className="text-[#4ADE80] font-medium">Active</span>
                            )}
                            {stack.group === 'custom' && (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  deleteAlertStack(stack.id);
                                  if (selectedStackId === stack.id) setSelectedStackId(null);
                                }}
                                aria-label={`Delete stack ${stack.name}`}
                                className="p-0.5 text-[#64748B] hover:text-[#F87171]"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        </div>

                        <h3 className="text-sm font-semibold text-[#F1F5F9] mt-1 truncate">
                          {stack.name}
                        </h3>

                        <p className="font-mono text-2xl font-semibold text-[#F8FAFC] tabular-nums mt-3">
                          {stack.kind === 'Violators' ? entityMap.size : matched.length}{' '}
                          <span className="text-xs font-sans font-normal text-[#94A3B8]">
                            {stack.kind === 'Violators' ? 'Entities' : 'Alerts'}
                          </span>
                        </p>
                      </div>

                      <div className="grid grid-cols-3 gap-2 pt-3 mt-3 border-t border-[#1F2A3F] text-[11px] font-mono tabular-nums">
                        {stack.kind === 'Violators' ? (
                          <>
                            <div>
                              <p className="text-[#F87171]">{gt10 || '—'}</p>
                              <p className="text-[#64748B] font-sans">&gt;10</p>
                            </div>
                            <div>
                              <p className="text-[#FACC15]">{mid || '—'}</p>
                              <p className="text-[#64748B] font-sans">5–10</p>
                            </div>
                            <div>
                              <p className="text-[#4ADE80]">{lt5 || '—'}</p>
                              <p className="text-[#64748B] font-sans">&lt;5</p>
                            </div>
                          </>
                        ) : (
                          <>
                            <div>
                              <p className="text-[#F87171]">{highCount || '—'}</p>
                              <p className="text-[#64748B] font-sans">High+</p>
                            </div>
                            <div>
                              <p className="text-[#FACC15]">{medCount || '—'}</p>
                              <p className="text-[#64748B] font-sans">Medium</p>
                            </div>
                            <div>
                              <p className="text-[#4ADE80]">{lowCount || '—'}</p>
                              <p className="text-[#64748B] font-sans">Low</p>
                            </div>
                          </>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>
        )}
      </div>

      {/* Add / Modify Stack Modal */}
      <ModalDialog
        open={stackModalOpen}
        title={editingStack ? `Modify Stack — ${editingStack.name}` : 'Add Custom Stack'}
        subtitle="Group alerts or entities by service, severity, keyword, and timeframe."
        onClose={() => setStackModalOpen(false)}
      >
        <form onSubmit={handleSaveStack} className="space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1">Stack Name</label>
            <input
              type="text"
              required
              value={formName}
              onChange={(e) => setFormName(e.target.value)}
              placeholder="e.g. Huawei WAF Production Attacks"
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">Kind</label>
              <select
                value={formKind}
                onChange={(e) => setFormKind(e.target.value as 'Violations' | 'Violators')}
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="Violations">Violations (Alerts)</option>
                <option value="Violators">Violators (Entities)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">Time Window</label>
              <select
                value={formWindow}
                onChange={(e) => setFormWindow(e.target.value as '24h' | '7d' | 'all')}
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="24h">Last 24 hours</option>
                <option value="7d">Last 7 days</option>
                <option value="all">All time</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">Service</label>
              <select
                value={formService}
                onChange={(e) => setFormService(e.target.value as IntegratedService | 'All')}
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="All">All Services</option>
                <option value="Huawei WAF">Huawei WAF</option>
                <option value="GCP">GCP</option>
                <option value="SentinelOne">SentinelOne</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">Severity</label>
              <select
                value={formSeverity}
                onChange={(e) => setFormSeverity(e.target.value as Severity | 'All')}
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="All">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
              Keyword Filter (optional)
            </label>
            <input
              type="text"
              value={formKeyword}
              onChange={(e) => setFormKeyword(e.target.value)}
              placeholder="e.g. scraping, web attack, sql, privilege..."
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
              Description (optional)
            </label>
            <textarea
              rows={2}
              value={formDesc}
              onChange={(e) => setFormDesc(e.target.value)}
              placeholder="Describe what alerts belong in this stack..."
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none resize-none"
            />
          </div>

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setStackModalOpen(false)}
              className="px-3 py-2 text-xs font-medium rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white"
            >
              {editingStack ? 'Save Changes' : 'Create Stack'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Event Investigation Modal */}
      <EventInvestigationModal
        eventId={inspectEvent?.id || null}
        onClose={() => setInspectEvent(null)}
        onSelectEvent={(nextId) => {
          const found = state.siemEvents.find((e) => e.id === nextId);
          setInspectEvent(found || null);
        }}
        activeAlertId={activePolicy?.alerts[0]?.id}
        linkedIncidentId={activePolicy?.alerts[0]?.linkedIncidentId}
      />

      {/* Manual Securonix Import Modal */}
      <SecuronixImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
      />
    </div>
  );
};
