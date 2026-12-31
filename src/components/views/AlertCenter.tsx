import React, { useMemo, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCheck,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  Globe,
  Layers,
  Link2,
  Plus,
  Search,
  SearchCode,
  ShieldCheck,
  Trash2,
  UserCheck,
  VolumeX,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import {
  AlertStatus,
  AlertSuppressionRule,
  SecurityAlert,
  Severity,
} from '../../types/soc';
import {
  AlertStatusLabel,
  EmptyState,
  ModalDialog,
  Panel,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { SecuronixStacksPanel } from '../shared/SecuronixStacksPanel';
import {
  computeAlertSla,
  computeUrgencyScore,
  findMatchingSuppression,
  formatDurationCompact,
  isAlertOpen,
  isAlertUnacknowledged,
  isSuppressionActive,
  slaHealthTextClass,
  suppressionFieldLabel,
} from '../../utils/alertCenterHelpers';
import {
  exportToCsv,
  formatRelativeTime,
  formatTimestamp,
} from '../../utils/socHelpers';

type CenterTab = 'stacks' | 'queue' | 'groups' | 'sla' | 'suppressions';
type GroupByField = 'detectionRule' | 'sourceIp' | 'hostname' | 'mitreTechniqueId';
type ExpiryOption = '1h' | '4h' | '24h' | '7d' | 'never';

function computeExpiresAt(option: ExpiryOption): string | null {
  const now = Date.now();
  switch (option) {
    case '1h':
      return new Date(now + 60 * 60_000).toISOString();
    case '4h':
      return new Date(now + 4 * 60 * 60_000).toISOString();
    case '24h':
      return new Date(now + 24 * 60 * 60_000).toISOString();
    case '7d':
      return new Date(now + 7 * 24 * 60 * 60_000).toISOString();
    case 'never':
      return null;
  }
}

export const AlertCenter: React.FC = () => {
  const {
    state,
    setActiveNav,
    openAlertInvestigation,
    lookupIocAndNavigate,
    analyzeUrlAndNavigate,
    createIncidentFromAlert,
    acknowledgeAlerts,
    bulkUpdateAlertStatus,
    assignAlerts,
    markAllAlertsRead,
    addAlertSuppression,
    removeAlertSuppression,
    pushToast,
  } = useSoc();

  const [tab, setTab] = useState<CenterTab>('stacks');
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'All'>('All');
  const [unackOnly, setUnackOnly] = useState(false);
  const [hideSuppressed, setHideSuppressed] = useState(true);
  const [showClosed, setShowClosed] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [groupBy, setGroupBy] = useState<GroupByField>('detectionRule');
  const [expandedGroupKey, setExpandedGroupKey] = useState<string | null>(null);

  // Suppression modal state
  const [muteModalOpen, setMuteModalOpen] = useState(false);
  const [muteField, setMuteField] = useState<AlertSuppressionRule['matchField']>('detectionRule');
  const [muteValue, setMuteValue] = useState('');
  const [muteExpiry, setMuteExpiry] = useState<ExpiryOption>('24h');
  const [muteReason, setMuteReason] = useState('');

  // Inline bulk status reason modal
  const [bulkStatusTarget, setBulkStatusTarget] = useState<AlertStatus | null>(null);
  const [bulkReason, setBulkReason] = useState('');

  const suppressions = state.alertSuppressions || [];
  const readSet = useMemo(
    () => new Set(state.alertCenterReadIds || []),
    [state.alertCenterReadIds]
  );

  const nowMs = Date.now();

  const enrichedAlerts = useMemo(() => {
    return state.alerts
      .map((alert) => {
        const sla = computeAlertSla(alert, state.settings.slaTargetsMinutes, nowMs);
        const suppression = findMatchingSuppression(alert, suppressions, nowMs);
        const open = isAlertOpen(alert);
        const unack = isAlertUnacknowledged(alert);
        const unread = open && !readSet.has(alert.id) && !alert.acknowledgedAt;
        const urgency = computeUrgencyScore(alert, state.settings.slaTargetsMinutes, nowMs);
        return { alert, sla, suppression, open, unack, unread, urgency };
      })
      .sort((a, b) => b.urgency - a.urgency);
  }, [state.alerts, state.settings.slaTargetsMinutes, suppressions, readSet, nowMs]);

  const kpis = useMemo(() => {
    const active = enrichedAlerts.filter((x) => x.open && !x.suppression);
    return {
      unack: active.filter((x) => x.unack).length,
      unackCritical: active.filter((x) => x.unack && x.alert.severity === 'Critical').length,
      slaBreached: active.filter((x) => x.sla.health === 'Breached').length,
      slaAtRisk: active.filter((x) => x.sla.health === 'At Risk').length,
      openTotal: active.length,
      suppressedAlerts: enrichedAlerts.filter((x) => x.open && Boolean(x.suppression)).length,
      activeRules: suppressions.filter((r) => isSuppressionActive(r, nowMs)).length,
    };
  }, [enrichedAlerts, suppressions, nowMs]);

  const filteredQueue = useMemo(() => {
    const q = query.trim().toLowerCase();
    return enrichedAlerts.filter(({ alert, open, unack, suppression }) => {
      if (!showClosed && !open) return false;
      if (hideSuppressed && suppression) return false;
      if (unackOnly && !unack) return false;
      if (severityFilter !== 'All' && alert.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        alert.id.toLowerCase().includes(q) ||
        alert.title.toLowerCase().includes(q) ||
        alert.detectionRule.toLowerCase().includes(q) ||
        alert.sourceIp.toLowerCase().includes(q) ||
        alert.hostname.toLowerCase().includes(q) ||
        alert.username.toLowerCase().includes(q) ||
        alert.mitreTechniqueId.toLowerCase().includes(q) ||
        (alert.assignedTo || '').toLowerCase().includes(q)
      );
    });
  }, [enrichedAlerts, query, severityFilter, unackOnly, hideSuppressed, showClosed]);

  const groupedClusters = useMemo(() => {
    const map = new Map<
      string,
      {
        key: string;
        label: string;
        items: typeof enrichedAlerts;
        highestSeverity: Severity;
        unackCount: number;
        breachedCount: number;
        latestTimestamp: string;
      }
    >();

    const rank: Record<Severity, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };

    for (const item of filteredQueue) {
      const a = item.alert;
      const key =
        groupBy === 'mitreTechniqueId'
          ? `${a.mitreTechniqueId} — ${a.mitreTechniqueName}`
          : String(a[groupBy] || 'Unknown');

      const existing = map.get(key);
      if (!existing) {
        map.set(key, {
          key,
          label: key,
          items: [item],
          highestSeverity: a.severity,
          unackCount: item.unack ? 1 : 0,
          breachedCount: item.sla.health === 'Breached' ? 1 : 0,
          latestTimestamp: a.timestamp,
        });
      } else {
        existing.items.push(item);
        if (rank[a.severity] > rank[existing.highestSeverity]) {
          existing.highestSeverity = a.severity;
        }
        if (item.unack) existing.unackCount += 1;
        if (item.sla.health === 'Breached') existing.breachedCount += 1;
        if (new Date(a.timestamp).getTime() > new Date(existing.latestTimestamp).getTime()) {
          existing.latestTimestamp = a.timestamp;
        }
      }
    }

    return Array.from(map.values()).sort((a, b) => {
      const sevDiff = rank[b.highestSeverity] - rank[a.highestSeverity];
      if (sevDiff !== 0) return sevDiff;
      return b.items.length - a.items.length;
    });
  }, [filteredQueue, groupBy]);

  const slaWatchlist = useMemo(() => {
    return enrichedAlerts
      .filter((x) => x.open && (!hideSuppressed || !x.suppression))
      .sort((a, b) => a.sla.remainingMinutes - b.sla.remainingMinutes);
  }, [enrichedAlerts, hideSuppressed]);

  const allVisibleSelected =
    filteredQueue.length > 0 &&
    filteredQueue.every((item) => selectedIds.includes(item.alert.id));

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const toggleSelectAll = () => {
    if (allVisibleSelected) {
      setSelectedIds([]);
    } else {
      setSelectedIds(filteredQueue.map((item) => item.alert.id));
    }
  };

  const openMuteForAlert = (alert: SecurityAlert) => {
    setMuteField('detectionRule');
    setMuteValue(alert.detectionRule);
    setMuteExpiry('24h');
    setMuteReason(`Temporarily muted from ${alert.id}`);
    setMuteModalOpen(true);
  };

  const handleSubmitSuppression = (e: React.FormEvent) => {
    e.preventDefault();
    if (!muteValue.trim()) return;
    addAlertSuppression({
      matchField: muteField,
      matchValue: muteValue.trim(),
      reason: muteReason.trim() || 'Muted by SOC L1 analyst',
      expiresAt: computeExpiresAt(muteExpiry),
    });
    setMuteModalOpen(false);
    setMuteValue('');
    setMuteReason('');
  };

  const handleConfirmBulkStatus = (e: React.FormEvent) => {
    e.preventDefault();
    if (!bulkStatusTarget || selectedIds.length === 0) return;
    bulkUpdateAlertStatus(selectedIds, bulkStatusTarget, bulkReason.trim() || undefined);
    setSelectedIds([]);
    setBulkStatusTarget(null);
    setBulkReason('');
  };

  const handleExportQueue = () => {
    exportToCsv(
      `meridian-alert-center-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        'Alert ID',
        'Title',
        'Severity',
        'Status',
        'SLA Health',
        'SLA Remaining (min)',
        'Acknowledged By',
        'Assigned To',
        'Source IP',
        'Hostname',
        'Detection Rule',
        'Timestamp',
      ],
      filteredQueue.map(({ alert, sla }) => [
        alert.id,
        alert.title,
        alert.severity,
        alert.status,
        sla.health,
        sla.remainingMinutes,
        alert.acknowledgedBy || '',
        alert.assignedTo || '',
        alert.sourceIp,
        alert.hostname,
        alert.detectionRule,
        alert.timestamp,
      ])
    );
    pushToast(`Exported ${filteredQueue.length} alerts from Alert Center`, 'success');
  };

  return (
    <div className="space-y-4">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Panel className="p-4">
          <p className="text-xs text-[#94A3B8]">Unacknowledged</p>
          <p className="text-2xl font-semibold text-[#F8FAFC] font-mono tabular-nums mt-1">
            {kpis.unack}
          </p>
          <p className="text-[11px] text-[#94A3B8] mt-1 tabular-nums">
            {kpis.unackCritical > 0 ? (
              <span className="text-[#F87171]">{kpis.unackCritical} critical pending</span>
            ) : (
              <span>No critical alerts waiting</span>
            )}
          </p>
        </Panel>

        <Panel className="p-4">
          <p className="text-xs text-[#94A3B8]">SLA Breached</p>
          <p
            className={`text-2xl font-semibold font-mono tabular-nums mt-1 ${
              kpis.slaBreached > 0 ? 'text-[#F87171]' : 'text-[#F8FAFC]'
            }`}
          >
            {kpis.slaBreached}
          </p>
          <p className="text-[11px] text-[#94A3B8] mt-1 tabular-nums">
            {kpis.slaAtRisk > 0 ? (
              <span className="text-[#FB923C]">{kpis.slaAtRisk} approaching target</span>
            ) : (
              <span>All other active alerts on track</span>
            )}
          </p>
        </Panel>

        <Panel className="p-4">
          <p className="text-xs text-[#94A3B8]">Active Queue</p>
          <p className="text-2xl font-semibold text-[#F8FAFC] font-mono tabular-nums mt-1">
            {kpis.openTotal}
          </p>
          <p className="text-[11px] text-[#94A3B8] mt-1 tabular-nums">
            Sorted by SLA urgency and severity
          </p>
        </Panel>

        <Panel className="p-4">
          <p className="text-xs text-[#94A3B8]">Active Suppressions</p>
          <p className="text-2xl font-semibold text-[#F8FAFC] font-mono tabular-nums mt-1">
            {kpis.activeRules}
          </p>
          <p className="text-[11px] text-[#94A3B8] mt-1 tabular-nums">
            {kpis.suppressedAlerts} open alert{kpis.suppressedAlerts === 1 ? '' : 's'} muted
          </p>
        </Panel>
      </div>

      {/* Controls & Tabs */}
      <Panel className="p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          {/* Segmented View Tabs */}
          <div className="flex items-center gap-1 p-1 bg-[#0E1524] border border-[#1F2A3F] rounded-lg overflow-x-auto">
            {(
              [
                { id: 'stacks', label: 'Stacks & Violators', count: (state.alertStacks || []).length },
                { id: 'queue', label: 'Priority Queue', count: filteredQueue.length },
                { id: 'groups', label: 'Correlated Groups', count: groupedClusters.length },
                { id: 'sla', label: 'SLA Watchlist', count: slaWatchlist.length },
                { id: 'suppressions', label: 'Suppressions', count: kpis.activeRules },
              ] as const
            ).map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setTab(item.id);
                    setSelectedIds([]);
                  }}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-[#3B82F6] text-white'
                      : 'text-[#94A3B8] hover:text-[#F1F5F9] hover:bg-[#172033]'
                  }`}
                >
                  {item.label}{' '}
                  <span
                    className={`font-mono tabular-nums ml-1 ${
                      active ? 'text-blue-100' : 'text-[#64748B]'
                    }`}
                  >
                    {item.count}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Right Utility Actions */}
          <div className="flex items-center gap-2 flex-wrap shrink-0">
            <SimulatedNotice compact />
            <button
              type="button"
              onClick={markAllAlertsRead}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <CheckCheck className="w-3.5 h-3.5" />
              <span>Mark All Read</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setMuteField('detectionRule');
                setMuteValue('');
                setMuteExpiry('24h');
                setMuteReason('');
                setMuteModalOpen(true);
              }}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Plus className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>New Suppression</span>
            </button>
            <button
              type="button"
              onClick={handleExportQueue}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {/* Filter Bar (shown on Queue & Groups) */}
        {(tab === 'queue' || tab === 'groups') && (
          <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pt-3 border-t border-[#1F2A3F]">
            <div className="flex flex-col sm:flex-row sm:items-center gap-2 flex-1">
              <div className="relative flex-1 max-w-md">
                <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter by ID, rule, IP, host, user, owner..."
                  className="w-full pl-9 pr-3 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
                />
              </div>

              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | 'All')}
                aria-label="Filter by severity"
                className="px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="All">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>

              {tab === 'groups' && (
                <select
                  value={groupBy}
                  onChange={(e) => {
                    setGroupBy(e.target.value as GroupByField);
                    setExpandedGroupKey(null);
                  }}
                  aria-label="Group alerts by"
                  className="px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] focus:border-[#3B82F6] focus:outline-none"
                >
                  <option value="detectionRule">Group by Detection Rule</option>
                  <option value="sourceIp">Group by Source IP</option>
                  <option value="hostname">Group by Hostname</option>
                  <option value="mitreTechniqueId">Group by MITRE Technique</option>
                </select>
              )}
            </div>

            <div className="flex items-center gap-4 text-xs text-[#CBD5E1] flex-wrap">
              <label className="inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap">
                <input
                  type="checkbox"
                  checked={unackOnly}
                  onChange={(e) => setUnackOnly(e.target.checked)}
                  className="rounded border-[#2D3C59] bg-[#0B101B] accent-[#3B82F6]"
                />
                <span>Unacknowledged only</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap">
                <input
                  type="checkbox"
                  checked={hideSuppressed}
                  onChange={(e) => setHideSuppressed(e.target.checked)}
                  className="rounded border-[#2D3C59] bg-[#0B101B] accent-[#3B82F6]"
                />
                <span>Hide suppressed</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap">
                <input
                  type="checkbox"
                  checked={showClosed}
                  onChange={(e) => setShowClosed(e.target.checked)}
                  className="rounded border-[#2D3C59] bg-[#0B101B] accent-[#3B82F6]"
                />
                <span>Include resolved</span>
              </label>
            </div>
          </div>
        )}

        {/* Bulk Action Bar */}
        {tab === 'queue' && selectedIds.length > 0 && (
          <div className="pt-3 border-t border-[#1F2A3F] flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs font-medium text-[#93C5FD] tabular-nums">
              {selectedIds.length} alert{selectedIds.length === 1 ? '' : 's'} selected
            </span>
            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                onClick={() => {
                  acknowledgeAlerts(selectedIds);
                  setSelectedIds([]);
                }}
                className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <Check className="w-3.5 h-3.5 text-[#4ADE80]" />
                <span>Acknowledge</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  assignAlerts(selectedIds, state.settings.analystName);
                  setSelectedIds([]);
                }}
                className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <UserCheck className="w-3.5 h-3.5 text-[#60A5FA]" />
                <span>Assign to Me</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  bulkUpdateAlertStatus(selectedIds, 'Investigating');
                  setSelectedIds([]);
                }}
                className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] whitespace-nowrap shrink-0"
              >
                Mark Investigating
              </button>
              <button
                type="button"
                onClick={() => {
                  setBulkStatusTarget('False Positive');
                  setBulkReason('');
                }}
                className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap shrink-0"
              >
                False Positive
              </button>
              <button
                type="button"
                onClick={() => {
                  bulkUpdateAlertStatus(selectedIds, 'Resolved');
                  setSelectedIds([]);
                }}
                className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#4ADE80] whitespace-nowrap shrink-0"
              >
                Resolve
              </button>
              <button
                type="button"
                onClick={() => setSelectedIds([])}
                className="px-2 py-1.5 text-xs text-[#94A3B8] hover:text-white whitespace-nowrap shrink-0"
              >
                Clear
              </button>
            </div>
          </div>
        )}
      </Panel>

      {/* TAB 0: SECURONIX STACKS & HUAWEI WAF INVESTIGATION */}
      {tab === 'stacks' && <SecuronixStacksPanel />}

      {/* TAB 1: PRIORITY QUEUE */}
      {tab === 'queue' && (
        <Panel className="overflow-hidden">
          {filteredQueue.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No alerts in this queue view"
                description="All matching active alerts are handled or hidden by filters."
                actionLabel="Reset Filters"
                onAction={() => {
                  setQuery('');
                  setSeverityFilter('All');
                  setUnackOnly(false);
                  setHideSuppressed(false);
                  setShowClosed(true);
                }}
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th className="py-2.5 pl-4 pr-2 w-10">
                      <input
                        type="checkbox"
                        checked={allVisibleSelected}
                        onChange={toggleSelectAll}
                        aria-label="Select all visible alerts"
                        className="rounded border-[#2D3C59] bg-[#0B101B] accent-[#3B82F6]"
                      />
                    </th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Alert</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Severity</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Status / Owner</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Entity</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">SLA Status</th>
                    <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {filteredQueue.map(({ alert, sla, suppression, unread }) => {
                    const selected = selectedIds.includes(alert.id);
                    const expanded = expandedId === alert.id;
                    return (
                      <React.Fragment key={alert.id}>
                        <tr
                          className={`transition-colors align-top ${
                            selected
                              ? 'bg-[#172540]/70'
                              : unread
                                ? 'bg-[#141D2E]/50 hover:bg-[#172033]'
                                : 'hover:bg-[#172033]'
                          }`}
                        >
                          <td className="py-3 pl-4 pr-2">
                            <input
                              type="checkbox"
                              checked={selected}
                              onChange={() => toggleSelect(alert.id)}
                              aria-label={`Select ${alert.id}`}
                              className="rounded border-[#2D3C59] bg-[#0B101B] accent-[#3B82F6] mt-0.5"
                            />
                          </td>

                          <td className="py-3 pr-3 max-w-[360px]">
                            <div className="flex items-center gap-2">
                              <button
                                type="button"
                                onClick={() => setExpandedId(expanded ? null : alert.id)}
                                aria-label={expanded ? 'Collapse preview' : 'Expand preview'}
                                className="text-[#64748B] hover:text-[#E2E8F0] shrink-0"
                              >
                                {expanded ? (
                                  <ChevronDown className="w-3.5 h-3.5" />
                                ) : (
                                  <ChevronRight className="w-3.5 h-3.5" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() => openAlertInvestigation(alert.id)}
                                className="text-left min-w-0 group"
                              >
                                <p className="font-medium text-[#F1F5F9] group-hover:text-[#93C5FD] transition-colors truncate">
                                  {alert.title}
                                </p>
                              </button>
                            </div>
                            <div className="flex items-center gap-2 pl-5 mt-1 text-[11px] text-[#94A3B8] flex-wrap">
                              <span className="font-mono text-[#60A5FA]">{alert.id}</span>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono truncate max-w-[200px]">
                                {alert.detectionRule}
                              </span>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono tabular-nums">
                                {formatRelativeTime(alert.timestamp)}
                              </span>
                              {unread && (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span className="text-[#93C5FD] font-medium">Unread</span>
                                </>
                              )}
                              {suppression && (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span className="text-[#FACC15] inline-flex items-center gap-1">
                                    <VolumeX className="w-3 h-3" />
                                    Muted
                                  </span>
                                </>
                              )}
                            </div>
                          </td>

                          <td className="py-3 pr-3 whitespace-nowrap">
                            <SeverityLabel severity={alert.severity} />
                          </td>

                          <td className="py-3 pr-3 whitespace-nowrap">
                            <AlertStatusLabel status={alert.status} />
                            <p className="text-[11px] text-[#94A3B8] mt-0.5">
                              {alert.assignedTo || (alert.acknowledgedBy ? `Ack: ${alert.acknowledgedBy}` : 'Unassigned')}
                            </p>
                          </td>

                          <td className="py-3 pr-3 font-mono text-[11px] whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => lookupIocAndNavigate(alert.sourceIp)}
                              className="text-[#60A5FA] hover:text-[#93C5FD] block"
                            >
                              {alert.sourceIp}
                            </button>
                            <span className="text-[#94A3B8]">{alert.hostname}</span>
                          </td>

                          <td className="py-3 pr-3 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center gap-1 font-mono text-[11px] tabular-nums ${slaHealthTextClass(
                                sla.health
                              )}`}
                            >
                              {sla.health === 'Breached' ? (
                                <AlertOctagon className="w-3.5 h-3.5 shrink-0" />
                              ) : sla.health === 'At Risk' ? (
                                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                              ) : sla.health === 'On Track' ? (
                                <Clock className="w-3.5 h-3.5 shrink-0" />
                              ) : (
                                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                              )}
                              <span>
                                {sla.health === 'Closed'
                                  ? 'Closed'
                                  : sla.health === 'Breached'
                                    ? `Breached +${formatDurationCompact(sla.remainingMinutes)}`
                                    : `${formatDurationCompact(sla.remainingMinutes)} left`}
                              </span>
                            </span>
                            {sla.health !== 'Closed' && (
                              <p className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
                                Target {formatDurationCompact(sla.targetMinutes)}
                              </p>
                            )}
                          </td>

                          <td className="py-3 pr-5 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              {!alert.acknowledgedAt && isAlertOpen(alert) && (
                                <button
                                  type="button"
                                  onClick={() => acknowledgeAlerts([alert.id])}
                                  className="px-2 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0] whitespace-nowrap"
                                >
                                  Ack
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => openAlertInvestigation(alert.id)}
                                className="px-2 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                              >
                                Investigate
                              </button>
                              <button
                                type="button"
                                onClick={() => openMuteForAlert(alert)}
                                aria-label={`Mute rule for ${alert.id}`}
                                title="Create suppression rule"
                                className="p-1.5 rounded text-[#94A3B8] hover:text-[#FACC15] hover:bg-[#172033]"
                              >
                                <VolumeX className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>

                        {/* Inline Expanded Context Row */}
                        {expanded && (
                          <tr className="bg-[#0E1524]">
                            <td colSpan={7} className="px-6 py-4">
                              <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
                                <div className="lg:col-span-2 space-y-2">
                                  <p className="text-[#CBD5E1] leading-relaxed">
                                    {alert.description}
                                  </p>
                                  <div className="font-mono text-[11px] bg-[#0B101B] border border-[#1F2A3F] rounded-md px-3 py-2 text-[#93C5FD] break-all">
                                    {alert.commandLine || `${alert.processName} (${alert.sourceIp} → ${alert.destinationIp})`}
                                  </div>
                                  <div className="flex items-center gap-3 text-[11px] text-[#94A3B8] flex-wrap">
                                    <span>User: {alert.username}</span>
                                    <span aria-hidden="true">·</span>
                                    <span>
                                      MITRE: {alert.mitreTechniqueId} ({alert.mitreTechniqueName})
                                    </span>
                                    <span aria-hidden="true">·</span>
                                    <span>Source: {alert.siemSource}</span>
                                    <span aria-hidden="true">·</span>
                                    <span className="font-mono tabular-nums">
                                      {formatTimestamp(alert.timestamp)}
                                    </span>
                                  </div>
                                </div>
                                <div className="flex flex-col justify-between gap-3">
                                  <div className="space-y-1 text-[11px] text-[#94A3B8]">
                                    <p>
                                      Parent Process:{' '}
                                      <span className="font-mono text-[#E2E8F0]">
                                        {alert.parentProcess || 'N/A'}
                                      </span>
                                    </p>
                                    <p>
                                      Destination:{' '}
                                      <span className="font-mono text-[#E2E8F0]">
                                        {alert.destinationIp}:{alert.destinationPort}
                                      </span>
                                    </p>
                                    <p>
                                      Notes logged:{' '}
                                      <span className="font-mono text-[#E2E8F0] tabular-nums">
                                        {alert.notes.length}
                                      </span>
                                    </p>
                                  </div>
                                  <div className="flex items-center gap-2 flex-wrap">
                                    <button
                                      type="button"
                                      onClick={() => lookupIocAndNavigate(alert.sourceIp)}
                                      className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#111827] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1 whitespace-nowrap"
                                    >
                                      <Globe className="w-3 h-3 text-[#60A5FA]" />
                                      <span>Enrich IP</span>
                                    </button>
                                    {alert.url && (
                                      <button
                                        type="button"
                                        onClick={() =>
                                          analyzeUrlAndNavigate({
                                            url: alert.url!,
                                            sourceLabel: alert.id,
                                          })
                                        }
                                        className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#111827] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1 whitespace-nowrap"
                                      >
                                        <Link2 className="w-3 h-3 text-[#60A5FA]" />
                                        <span>Analyze URL</span>
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      onClick={() => createIncidentFromAlert(alert.id)}
                                      className="px-2.5 py-1.5 text-[11px] font-medium rounded-md bg-[#111827] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1 whitespace-nowrap"
                                    >
                                      <ArrowUpRight className="w-3 h-3 text-[#FB923C]" />
                                      <span>{alert.linkedIncidentId ? 'Open Incident' : 'Create Incident'}</span>
                                    </button>
                                  </div>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 2: CORRELATED GROUPS */}
      {tab === 'groups' && (
        <Panel className="overflow-hidden">
          {groupedClusters.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No alert groups match the current filters"
                description="Adjust your search term or severity filter to inspect correlated alert clusters."
              />
            </div>
          ) : (
            <div className="divide-y divide-[#1F2A3F]">
              {groupedClusters.map((cluster) => {
                const isOpen = expandedGroupKey === cluster.key;
                const clusterIds = cluster.items.map((x) => x.alert.id);
                return (
                  <div key={cluster.key}>
                    <div className="px-5 py-3.5 flex flex-col md:flex-row md:items-center justify-between gap-3 hover:bg-[#141D2E] transition-colors">
                      <button
                        type="button"
                        onClick={() => setExpandedGroupKey(isOpen ? null : cluster.key)}
                        className="flex items-start gap-3 text-left min-w-0 flex-1"
                      >
                        <Layers className="w-4 h-4 text-[#60A5FA] shrink-0 mt-0.5" />
                        <div className="min-w-0">
                          <p className="text-[13px] font-medium text-[#F1F5F9] truncate">
                            {cluster.label}
                          </p>
                          <div className="flex items-center gap-2 mt-1 text-[11px] text-[#94A3B8] flex-wrap tabular-nums">
                            <SeverityLabel severity={cluster.highestSeverity} />
                            <span aria-hidden="true">·</span>
                            <span>
                              {cluster.items.length} alert{cluster.items.length === 1 ? '' : 's'}
                            </span>
                            {cluster.unackCount > 0 && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="text-[#93C5FD]">
                                  {cluster.unackCount} unacknowledged
                                </span>
                              </>
                            )}
                            {cluster.breachedCount > 0 && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="text-[#F87171]">
                                  {cluster.breachedCount} SLA breached
                                </span>
                              </>
                            )}
                            <span aria-hidden="true">·</span>
                            <span>Latest {formatRelativeTime(cluster.latestTimestamp)}</span>
                          </div>
                        </div>
                      </button>

                      <div className="flex items-center gap-2 shrink-0">
                        {cluster.unackCount > 0 && (
                          <button
                            type="button"
                            onClick={() => acknowledgeAlerts(clusterIds)}
                            className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0] whitespace-nowrap"
                          >
                            Ack Group
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => {
                            if (groupBy !== 'mitreTechniqueId') {
                              setMuteField(groupBy);
                              setMuteValue(cluster.key);
                              setMuteExpiry('24h');
                              setMuteReason(`Muted alert cluster (${cluster.items.length} alerts)`);
                              setMuteModalOpen(true);
                            } else {
                              setExpandedGroupKey(isOpen ? null : cluster.key);
                            }
                          }}
                          className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                        >
                          {groupBy === 'mitreTechniqueId'
                            ? isOpen
                              ? 'Collapse'
                              : 'Inspect'
                            : 'Mute Group'}
                        </button>
                      </div>
                    </div>

                    {isOpen && (
                      <div className="bg-[#0E1524] border-t border-[#1F2A3F] divide-y divide-[#1F2A3F]/70">
                        {cluster.items.map(({ alert, sla }) => (
                          <div
                            key={alert.id}
                            className="px-6 py-2.5 flex items-center justify-between gap-3 text-xs"
                          >
                            <div className="min-w-0 flex items-center gap-3">
                              <span className="font-mono text-[#60A5FA] shrink-0">
                                {alert.id}
                              </span>
                              <span className="text-[#E2E8F0] truncate">{alert.title}</span>
                              <span className="hidden md:inline font-mono text-[11px] text-[#94A3B8] shrink-0">
                                {alert.sourceIp} · {alert.hostname}
                              </span>
                            </div>
                            <div className="flex items-center gap-3 shrink-0">
                              <span
                                className={`font-mono text-[11px] tabular-nums ${slaHealthTextClass(
                                  sla.health
                                )}`}
                              >
                                {sla.health === 'Closed'
                                  ? 'Closed'
                                  : sla.health === 'Breached'
                                    ? `+${formatDurationCompact(sla.remainingMinutes)}`
                                    : `${formatDurationCompact(sla.remainingMinutes)} left`}
                              </span>
                              <button
                                type="button"
                                onClick={() => openAlertInvestigation(alert.id)}
                                className="text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1 whitespace-nowrap"
                              >
                                <SearchCode className="w-3.5 h-3.5" />
                                <span>Open</span>
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      )}

      {/* TAB 3: SLA WATCHLIST */}
      {tab === 'sla' && (
        <Panel className="overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#1F2A3F] flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-[#F1F5F9]">Open Alert SLA Watchlist</h3>
              <p className="text-xs text-[#94A3B8] mt-0.5 tabular-nums">
                Targets: Critical {state.settings.slaTargetsMinutes.Critical}m · High{' '}
                {state.settings.slaTargetsMinutes.High}m · Medium{' '}
                {state.settings.slaTargetsMinutes.Medium}m · Low{' '}
                {state.settings.slaTargetsMinutes.Low}m
              </p>
            </div>
            <button
              type="button"
              onClick={() => setActiveNav('settings')}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap shrink-0"
            >
              Adjust SLA Targets
            </button>
          </div>

          {slaWatchlist.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No open alerts on the SLA watchlist"
                description="All active alerts are closed or muted."
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">Alert</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Severity</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Elapsed / Target</th>
                    <th className="py-2.5 pr-3 font-medium w-44">SLA Consumption</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">State</th>
                    <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">
                      Action
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {slaWatchlist.map(({ alert, sla }) => {
                    const barPct = Math.min(100, Math.max(2, sla.percentUsed));
                    const barColor =
                      sla.health === 'Breached'
                        ? 'bg-[#EF4444]'
                        : sla.health === 'At Risk'
                          ? 'bg-[#F97316]'
                          : 'bg-[#22C55E]';
                    return (
                      <tr key={alert.id} className="hover:bg-[#172033] transition-colors">
                        <td className="py-3 pl-5 pr-3 max-w-[320px]">
                          <p className="font-medium text-[#F1F5F9] truncate">{alert.title}</p>
                          <p className="font-mono text-[11px] text-[#60A5FA] mt-0.5">
                            {alert.id} · {alert.hostname}
                          </p>
                        </td>
                        <td className="py-3 pr-3 whitespace-nowrap">
                          <SeverityLabel severity={alert.severity} />
                        </td>
                        <td className="py-3 pr-3 font-mono text-[11px] text-[#CBD5E1] tabular-nums whitespace-nowrap">
                          {formatDurationCompact(sla.elapsedMinutes)} /{' '}
                          {formatDurationCompact(sla.targetMinutes)}
                        </td>
                        <td className="py-3 pr-3">
                          <div className="w-full h-1.5 bg-[#0B101B] rounded-full overflow-hidden">
                            <div
                              className={`h-full rounded-full ${barColor}`}
                              style={{ width: `${barPct}%` }}
                            />
                          </div>
                        </td>
                        <td className="py-3 pr-3 whitespace-nowrap">
                          <span
                            className={`font-mono text-[11px] tabular-nums font-medium ${slaHealthTextClass(
                              sla.health
                            )}`}
                          >
                            {sla.health} (
                            {sla.health === 'Breached'
                              ? `+${formatDurationCompact(sla.remainingMinutes)}`
                              : `${formatDurationCompact(sla.remainingMinutes)} left`}
                            )
                          </span>
                        </td>
                        <td className="py-3 pr-5 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => openAlertInvestigation(alert.id)}
                            className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                          >
                            Investigate
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 4: SUPPRESSIONS */}
      {tab === 'suppressions' && (
        <Panel className="overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#1F2A3F] flex items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-[#F1F5F9]">Alert Suppression Rules</h3>
              <p className="text-xs text-[#94A3B8] mt-0.5">
                Silence noisy rules, IPs, hostnames, or categories inside Alert Center without deleting SIEM evidence.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setMuteField('detectionRule');
                setMuteValue('');
                setMuteExpiry('24h');
                setMuteReason('');
                setMuteModalOpen(true);
              }}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Rule</span>
            </button>
          </div>

          {suppressions.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title="No suppression rules configured"
                description="Mute recurring false positives or maintenance windows directly from any alert row or add a rule here."
                actionLabel="Create Suppression Rule"
                onAction={() => {
                  setMuteField('detectionRule');
                  setMuteValue('');
                  setMuteExpiry('24h');
                  setMuteReason('');
                  setMuteModalOpen(true);
                }}
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th className="py-2.5 pl-5 pr-3 font-medium whitespace-nowrap">Match Field</th>
                    <th className="py-2.5 pr-3 font-medium">Match Value</th>
                    <th className="py-2.5 pr-3 font-medium">Reason</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Matched Alerts</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Status / Expiry</th>
                    <th className="py-2.5 pr-5 font-medium text-right whitespace-nowrap">
                      Remove
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {suppressions.map((rule) => {
                    const active = isSuppressionActive(rule, nowMs);
                    const matchedCount = state.alerts.filter((a) => {
                      const fieldVal = String(a[rule.matchField] || '').toLowerCase();
                      const needle = rule.matchValue.trim().toLowerCase();
                      return (
                        fieldVal === needle ||
                        (rule.matchField !== 'sourceIp' && fieldVal.includes(needle))
                      );
                    }).length;

                    return (
                      <tr key={rule.id} className="hover:bg-[#172033] transition-colors">
                        <td className="py-3 pl-5 pr-3 text-[#CBD5E1] whitespace-nowrap">
                          {suppressionFieldLabel(rule.matchField)}
                        </td>
                        <td className="py-3 pr-3 font-mono text-[#93C5FD] max-w-[260px] truncate">
                          {rule.matchValue}
                        </td>
                        <td className="py-3 pr-3 text-[#94A3B8] max-w-[260px] truncate">
                          {rule.reason}
                        </td>
                        <td className="py-3 pr-3 font-mono text-[#E2E8F0] tabular-nums whitespace-nowrap">
                          {matchedCount}
                        </td>
                        <td className="py-3 pr-3 whitespace-nowrap">
                          <span
                            className={`text-[11px] font-medium ${
                              active ? 'text-[#4ADE80]' : 'text-[#64748B]'
                            }`}
                          >
                            {active ? 'Active' : 'Expired'}
                          </span>
                          <p className="text-[11px] text-[#64748B] font-mono mt-0.5 tabular-nums">
                            {rule.expiresAt ? formatTimestamp(rule.expiresAt) : 'Until removed'}
                          </p>
                        </td>
                        <td className="py-3 pr-5 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => removeAlertSuppression(rule.id)}
                            aria-label={`Remove suppression rule ${rule.matchValue}`}
                            className="p-1.5 rounded text-[#94A3B8] hover:text-[#F87171] hover:bg-[#172033]"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* Suppression Rule Modal */}
      <ModalDialog
        open={muteModalOpen}
        title="Create Alert Suppression Rule"
        subtitle="Temporarily mute matching alerts in Alert Center. Underlying SIEM events remain preserved."
        onClose={() => setMuteModalOpen(false)}
      >
        <form onSubmit={handleSubmitSuppression} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
                Match Field
              </label>
              <select
                value={muteField}
                onChange={(e) =>
                  setMuteField(e.target.value as AlertSuppressionRule['matchField'])
                }
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="detectionRule">Detection Rule</option>
                <option value="sourceIp">Source IP</option>
                <option value="hostname">Hostname</option>
                <option value="category">Category</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
                Duration
              </label>
              <select
                value={muteExpiry}
                onChange={(e) => setMuteExpiry(e.target.value as ExpiryOption)}
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="1h">1 hour</option>
                <option value="4h">4 hours</option>
                <option value="24h">24 hours</option>
                <option value="7d">7 days</option>
                <option value="never">Until manually removed</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
              Match Value
            </label>
            <input
              type="text"
              required
              value={muteValue}
              onChange={(e) => setMuteValue(e.target.value)}
              placeholder={
                muteField === 'sourceIp'
                  ? 'e.g. 10.24.18.42'
                  : muteField === 'hostname'
                    ? 'e.g. WKSTN-OPS-019'
                    : 'e.g. Scheduled Vulnerability Scan'
              }
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] font-mono placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
              Justification / Reason
            </label>
            <textarea
              rows={2}
              value={muteReason}
              onChange={(e) => setMuteReason(e.target.value)}
              placeholder="Approved maintenance window, scanner allowlist, etc."
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none resize-none"
            />
          </div>

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setMuteModalOpen(false)}
              className="px-3 py-2 text-xs font-medium rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white"
            >
              Save Suppression
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Bulk Classification Reason Modal */}
      <ModalDialog
        open={Boolean(bulkStatusTarget)}
        title={`Mark ${selectedIds.length} Alert${selectedIds.length === 1 ? '' : 's'} as ${bulkStatusTarget}`}
        subtitle="Record an investigation rationale before bulk classifying alerts."
        onClose={() => setBulkStatusTarget(null)}
      >
        <form onSubmit={handleConfirmBulkStatus} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
              Investigation Reason (required)
            </label>
            <textarea
              rows={3}
              required
              value={bulkReason}
              onChange={(e) => setBulkReason(e.target.value)}
              placeholder="Explain the supporting evidence or verification performed..."
              className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none resize-none"
            />
          </div>
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setBulkStatusTarget(null)}
              className="px-3 py-2 text-xs font-medium rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white"
            >
              Confirm Update
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};
