import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Bell,
  Check,
  CheckCheck,
  Clock,
  SearchCode,
  VolumeX,
  X,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { SeverityLabel } from './SocPrimitives';
import {
  computeAlertSla,
  computeUrgencyScore,
  findMatchingSuppression,
  formatDurationCompact,
  isAlertOpen,
  slaHealthTextClass,
} from '../../utils/alertCenterHelpers';
import { formatRelativeTime } from '../../utils/socHelpers';

type DrawerTab = 'unread' | 'priority' | 'sla' | 'open';

interface AlertCenterDrawerProps {
  open: boolean;
  onClose: () => void;
}

export const AlertCenterDrawer: React.FC<AlertCenterDrawerProps> = ({ open, onClose }) => {
  const {
    state,
    setActiveNav,
    openAlertInvestigation,
    acknowledgeAlerts,
    markAlertsRead,
    markAllAlertsRead,
  } = useSoc();

  const [tab, setTab] = useState<DrawerTab>('priority');

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const readSet = useMemo(
    () => new Set(state.alertCenterReadIds || []),
    [state.alertCenterReadIds]
  );
  const suppressions = state.alertSuppressions || [];

  const nowMs = Date.now();

  const rankedItems = useMemo(() => {
    return state.alerts
      .filter((a) => isAlertOpen(a))
      .map((alert) => {
        const sla = computeAlertSla(alert, state.settings.slaTargetsMinutes, nowMs);
        const suppression = findMatchingSuppression(alert, suppressions, nowMs);
        const isUnread = !readSet.has(alert.id) && !alert.acknowledgedAt;
        const urgency = computeUrgencyScore(alert, state.settings.slaTargetsMinutes, nowMs);
        return { alert, sla, suppression, isUnread, urgency };
      })
      .sort((a, b) => b.urgency - a.urgency);
  }, [state.alerts, state.settings.slaTargetsMinutes, suppressions, readSet, nowMs]);

  const counts = useMemo(
    () => ({
      unread: rankedItems.filter((x) => x.isUnread && !x.suppression).length,
      priority: rankedItems.filter(
        (x) =>
          !x.suppression &&
          (x.alert.severity === 'Critical' || x.alert.severity === 'High')
      ).length,
      sla: rankedItems.filter(
        (x) => !x.suppression && (x.sla.health === 'Breached' || x.sla.health === 'At Risk')
      ).length,
      open: rankedItems.filter((x) => !x.suppression).length,
    }),
    [rankedItems]
  );

  const visibleItems = useMemo(() => {
    const active = rankedItems.filter((x) => !x.suppression);
    if (tab === 'unread') return active.filter((x) => x.isUnread);
    if (tab === 'priority') {
      return active.filter(
        (x) => x.alert.severity === 'Critical' || x.alert.severity === 'High'
      );
    }
    if (tab === 'sla') {
      return active
        .filter((x) => x.sla.health === 'Breached' || x.sla.health === 'At Risk')
        .sort((a, b) => a.sla.remainingMinutes - b.sla.remainingMinutes);
    }
    return active;
  }, [rankedItems, tab]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end no-print"
      role="dialog"
      aria-modal="true"
      aria-label="Alert Center notifications"
    >
      <div
        className="fixed inset-0 bg-black/65"
        onClick={onClose}
        aria-hidden="true"
      />

      <aside className="relative z-10 w-full max-w-[440px] h-full bg-[#0E1524] border-l border-[#1F2A3F] flex flex-col animate-panel-in">
        {/* Header */}
        <div className="px-5 py-4 border-b border-[#1F2A3F] flex items-start justify-between gap-3 shrink-0">
          <div>
            <div className="flex items-center gap-2">
              <Bell className="w-4 h-4 text-[#3B82F6]" />
              <h2 className="text-sm font-semibold text-[#F1F5F9]">Alert Center</h2>
            </div>
            <p className="text-xs text-[#94A3B8] mt-1 tabular-nums">
              {counts.unread} unread · {counts.sla} SLA alerts · {counts.open} active
            </p>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={markAllAlertsRead}
              disabled={counts.unread === 0}
              className="px-2.5 py-1.5 text-xs font-medium rounded-md text-[#CBD5E1] hover:text-white hover:bg-[#172033] disabled:opacity-40 disabled:cursor-not-allowed inline-flex items-center gap-1 whitespace-nowrap shrink-0"
            >
              <CheckCheck className="w-3.5 h-3.5" />
              <span>Mark Read</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Alert Center drawer"
              className="p-1.5 rounded-md text-[#94A3B8] hover:text-white hover:bg-[#172033]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Filter Tabs */}
        <div className="px-4 py-2.5 border-b border-[#1F2A3F] flex items-center gap-1 shrink-0 overflow-x-auto">
          {(
            [
              { id: 'priority', label: 'Critical & High', count: counts.priority },
              { id: 'unread', label: 'Unread', count: counts.unread },
              { id: 'sla', label: 'SLA Risk', count: counts.sla },
              { id: 'open', label: 'All Open', count: counts.open },
            ] as const
          ).map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-[#172540] text-[#F8FAFC]'
                    : 'text-[#94A3B8] hover:text-[#E2E8F0] hover:bg-[#141D2E]'
                }`}
              >
                {item.label}{' '}
                <span className={`font-mono tabular-nums ml-1 ${active ? 'text-[#93C5FD]' : 'text-[#64748B]'}`}>
                  {item.count}
                </span>
              </button>
            );
          })}
        </div>

        {/* Alert Feed */}
        <div className="flex-1 overflow-y-auto divide-y divide-[#1F2A3F]">
          {visibleItems.length === 0 ? (
            <div className="px-6 py-14 text-center">
              <p className="text-sm font-medium text-[#E2E8F0]">Queue clear for this view</p>
              <p className="text-xs text-[#94A3B8] mt-1">
                {tab === 'unread'
                  ? 'All active non-suppressed alerts have been read or acknowledged.'
                  : tab === 'sla'
                    ? 'No open alerts are approaching or past their SLA target.'
                    : 'No matching active alerts remain.'}
              </p>
            </div>
          ) : (
            visibleItems.map(({ alert, sla, isUnread }) => (
              <div
                key={alert.id}
                className={`px-5 py-3.5 transition-colors hover:bg-[#141D2E] ${
                  isUnread ? 'bg-[#111827]' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <div className="flex items-center gap-2 min-w-0">
                    <SeverityLabel severity={alert.severity} />
                    <span className="text-[#475569]" aria-hidden="true">
                      ·
                    </span>
                    <span className="font-mono text-[#60A5FA] whitespace-nowrap">
                      {alert.id}
                    </span>
                    {isUnread && (
                      <>
                        <span className="text-[#475569]" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-medium text-[#93C5FD]">New</span>
                      </>
                    )}
                  </div>
                  <span className="font-mono text-[#94A3B8] tabular-nums whitespace-nowrap shrink-0">
                    {formatRelativeTime(alert.timestamp)}
                  </span>
                </div>

                <button
                  type="button"
                  onClick={() => {
                    markAlertsRead([alert.id]);
                    openAlertInvestigation(alert.id);
                    onClose();
                  }}
                  className="mt-1.5 text-left w-full group"
                >
                  <p className="text-[13px] font-medium text-[#F1F5F9] group-hover:text-[#93C5FD] transition-colors line-clamp-2">
                    {alert.title}
                  </p>
                </button>

                <div className="mt-1.5 flex items-center gap-2 text-[11px] text-[#94A3B8] flex-wrap">
                  <span className="font-mono truncate max-w-[160px]">{alert.hostname}</span>
                  <span className="text-[#475569]" aria-hidden="true">
                    ·
                  </span>
                  <span className="font-mono">{alert.sourceIp}</span>
                  <span className="text-[#475569]" aria-hidden="true">
                    ·
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 font-mono tabular-nums ${slaHealthTextClass(
                      sla.health
                    )}`}
                  >
                    <Clock className="w-3 h-3 shrink-0" />
                    {sla.health === 'Breached'
                      ? `Breached +${formatDurationCompact(sla.remainingMinutes)}`
                      : `${formatDurationCompact(sla.remainingMinutes)} left`}
                  </span>
                </div>

                <div className="mt-2.5 flex items-center gap-2">
                  {!alert.acknowledgedAt ? (
                    <button
                      type="button"
                      onClick={() => acknowledgeAlerts([alert.id])}
                      className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1 whitespace-nowrap shrink-0"
                    >
                      <Check className="w-3 h-3 text-[#4ADE80]" />
                      <span>Acknowledge</span>
                    </button>
                  ) : (
                    <span className="text-[11px] text-[#64748B] whitespace-nowrap">
                      Acked by {alert.acknowledgedBy || 'analyst'}
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      markAlertsRead([alert.id]);
                      openAlertInvestigation(alert.id);
                      onClose();
                    }}
                    className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#0B101B] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1 whitespace-nowrap shrink-0"
                  >
                    <SearchCode className="w-3 h-3 text-[#60A5FA]" />
                    <span>Investigate</span>
                  </button>
                </div>
              </div>
            ))
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3.5 border-t border-[#1F2A3F] flex items-center justify-between gap-3 shrink-0">
          {rankedItems.filter((x) => Boolean(x.suppression)).length > 0 ? (
            <span className="text-[11px] text-[#94A3B8] inline-flex items-center gap-1.5 tabular-nums">
              <VolumeX className="w-3.5 h-3.5 text-[#64748B]" />
              {rankedItems.filter((x) => Boolean(x.suppression)).length} suppressed
            </span>
          ) : (
            <span className="text-[11px] text-[#64748B]">Sorted by SLA and severity</span>
          )}
          <button
            type="button"
            onClick={() => {
              setActiveNav('alert-center');
              onClose();
            }}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <span>Open Alert Center</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </aside>
    </div>
  );
};
