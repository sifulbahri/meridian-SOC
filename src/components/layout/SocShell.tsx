import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  BarChart3,
  Bell,
  Bot,
  FileText,
  Globe,
  LayoutDashboard,
  Link2,
  Menu,
  SearchCode,
  Settings,
  Shield,
  ShieldAlert,
  TerminalSquare,
  X,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { NavSection } from '../../types/soc';
import { AlertCenterDrawer } from '../shared/AlertCenterDrawer';
import {
  findMatchingSuppression,
  isAlertOpen,
  isAlertUnacknowledged,
} from '../../utils/alertCenterHelpers';

interface NavItem {
  id: NavSection;
  label: string;
  icon: React.FC<{ className?: string }>;
  group: string;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview Dashboard', icon: LayoutDashboard, group: 'Operations' },
  { id: 'monitoring', label: 'Security Monitoring', icon: Activity, group: 'Operations' },
  { id: 'alert-center', label: 'Alert Center', icon: Bell, group: 'Triage' },
  { id: 'alerts', label: 'Alert Management', icon: AlertTriangle, group: 'Triage' },
  { id: 'investigation', label: 'Alert Investigation', icon: SearchCode, group: 'Triage' },
  { id: 'threat-intel', label: 'Threat Intelligence', icon: Globe, group: 'Triage' },
  { id: 'url-analysis', label: 'URL Path Analysis', icon: Link2, group: 'Triage' },
  { id: 'huawei-waf', label: 'Huawei WAF', icon: ShieldAlert, group: 'Triage' },
  { id: 'securonix-query', label: 'Securonix Query', icon: TerminalSquare, group: 'Triage' },
  { id: 'incidents', label: 'Incident Management', icon: FileText, group: 'Response' },
  { id: 'escalations', label: 'Escalation to SOC L2', icon: ArrowUpRight, group: 'Response' },
  { id: 'reports', label: 'Reports & Analytics', icon: BarChart3, group: 'Governance' },
  { id: 'assistant', label: 'AI SOC Assistant', icon: Bot, group: 'Assistance' },
  { id: 'settings', label: 'Settings', icon: Settings, group: 'System' },
];

const NAV_TITLES: Record<NavSection, string> = {
  overview: 'Overview Dashboard',
  monitoring: 'Security Monitoring',
  'alert-center': 'Alert Center',
  alerts: 'Alert Management',
  investigation: 'Alert Investigation',
  'threat-intel': 'Threat Intelligence',
  'url-analysis': 'URL Path Attack Analysis',
  'huawei-waf': 'Huawei WAF Attack Analytics',
  'securonix-query': 'Securonix Spotter Query Generator',
  incidents: 'Incident Management',
  escalations: 'Escalation to SOC L2',
  reports: 'Reports & Analytics',
  assistant: 'AI SOC Assistant',
  settings: 'Settings',
};

export const SocShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { state, activeNav, setActiveNav, toasts, dismissToast, updateSettings } = useSoc();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const suppressions = state.alertSuppressions || [];
  const readSet = new Set(state.alertCenterReadIds || []);
  const unackAlertCenterCount = state.alerts.filter(
    (a) => isAlertUnacknowledged(a) && !findMatchingSuppression(a, suppressions)
  ).length;
  const unreadAlertCenterCount = state.alerts.filter(
    (a) =>
      isAlertOpen(a) &&
      !a.acknowledgedAt &&
      !readSet.has(a.id) &&
      !findMatchingSuppression(a, suppressions)
  ).length;

  const openAlertsCount = state.alerts.filter(
    (a) => a.status === 'New' || a.status === 'Investigating'
  ).length;
  const openIncidentsCount = state.incidents.filter(
    (i) => i.status !== 'Resolved' && i.status !== 'Closed'
  ).length;
  const activeEscalationsCount = state.escalations.filter(
    (e) => e.status !== 'Closed' && e.status !== 'Contained'
  ).length;

  const handleSelectNav = (id: NavSection) => {
    setActiveNav(id);
    setMobileOpen(false);
  };

  const renderSidebarContent = () => {
    const groups = Array.from(new Set(NAV_ITEMS.map((item) => item.group)));
    return (
      <div className="flex flex-col h-full bg-[#0E1524] border-r border-[#1F2A3F]">
        <div className="h-14 px-5 flex items-center justify-between border-b border-[#1F2A3F] shrink-0">
          <button
            type="button"
            onClick={() => handleSelectNav('overview')}
            className="flex items-center gap-2.5 text-left whitespace-nowrap shrink-0"
          >
            <Shield className="w-5 h-5 text-[#3B82F6] shrink-0" />
            <span className="text-[15px] font-semibold text-[#F8FAFC] tracking-tight">
              Meridian SOC
            </span>
          </button>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 text-[#94A3B8] hover:text-white rounded-md"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Main navigation">
          {groups.map((group) => (
            <div key={group}>
              <p className="px-2.5 mb-1.5 text-[11px] font-medium text-[#64748B] tracking-wide">
                {group}
              </p>
              <ul className="space-y-0.5">
                {NAV_ITEMS.filter((i) => i.group === group).map((item) => {
                  const Icon = item.icon;
                  const active = activeNav === item.id;
                  const count =
                    item.id === 'alert-center'
                      ? unackAlertCenterCount
                      : item.id === 'alerts'
                        ? openAlertsCount
                        : item.id === 'incidents'
                          ? openIncidentsCount
                          : item.id === 'escalations'
                            ? activeEscalationsCount
                            : null;

                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => handleSelectNav(item.id)}
                        className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-md text-[13px] font-medium transition-colors whitespace-nowrap ${
                          active
                            ? 'bg-[#172540] text-[#F8FAFC]'
                            : 'text-[#94A3B8] hover:text-[#E2E8F0] hover:bg-[#141D2E]'
                        }`}
                      >
                        <span className="flex items-center gap-2.5 min-w-0">
                          <Icon
                            className={`w-4 h-4 shrink-0 ${
                              active ? 'text-[#3B82F6]' : 'text-[#64748B]'
                            }`}
                          />
                          <span className="truncate">{item.label}</span>
                        </span>
                        {count !== null && count > 0 && (
                          <span
                            className={`font-mono text-[11px] tabular-nums ${
                              active ? 'text-[#93C5FD]' : 'text-[#64748B]'
                            }`}
                          >
                            {count}
                          </span>
                        )}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="px-4 py-3.5 border-t border-[#1F2A3F] shrink-0">
          <p className="text-xs font-medium text-[#E2E8F0] truncate">
            {state.settings.analystName}
          </p>
          <p className="text-[11px] text-[#94A3B8] truncate mt-0.5">
            {state.settings.analystRole} · Local Mode
          </p>
        </div>
      </div>
    );
  };

  return (
    <div className="min-h-screen flex bg-[#0B101B] text-[#F1F5F9]">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-[248px] shrink-0 h-screen sticky top-0 no-print">
        {renderSidebarContent()}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-[264px] max-w-[85vw] h-full">
            {renderSidebarContent()}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 sticky top-0 z-30 bg-[#0B101B]/95 backdrop-blur-sm border-b border-[#1F2A3F] px-4 sm:px-6 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-[#94A3B8] hover:text-white rounded-md"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 min-w-0 text-sm">
              <span className="hidden sm:inline text-[#64748B] whitespace-nowrap shrink-0">
                Meridian SOC
              </span>
              <span className="hidden sm:inline text-[#334155]">/</span>
              <h1 className="font-semibold text-[#F1F5F9] truncate">
                {NAV_TITLES[activeNav]}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <span className="hidden md:inline font-mono text-[11px] font-medium text-[#FACC15] whitespace-nowrap">
              SIMULATED DATA · {state.settings.shift}
            </span>
            <button
              type="button"
              onClick={() => setDrawerOpen(true)}
              aria-label={`Open Alert Center (${unreadAlertCenterCount} unread)`}
              className={`px-2.5 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                unreadAlertCenterCount > 0
                  ? 'bg-[#172540] border-[#2D3C59] text-[#F1F5F9] hover:border-[#3B82F6]'
                  : 'bg-[#111827] border-[#1F2A3F] text-[#CBD5E1] hover:border-[#2D3C59]'
              }`}
            >
              <Bell className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span className="hidden sm:inline">Alerts</span>
              {unreadAlertCenterCount > 0 && (
                <span className="font-mono text-[11px] tabular-nums text-[#F87171]">
                  {unreadAlertCenterCount}
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => updateSettings({ streamEnabled: !state.settings.streamEnabled })}
              className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 flex items-center gap-2 ${
                state.settings.streamEnabled
                  ? 'bg-[#172540] border-[#3B82F6] text-[#93C5FD]'
                  : 'bg-[#111827] border-[#1F2A3F] text-[#CBD5E1] hover:border-[#2D3C59]'
              }`}
            >
              {state.settings.streamEnabled && (
                <span className="w-1.5 h-1.5 rounded-full bg-[#3B82F6] animate-pulse" />
              )}
              <span>{state.settings.streamEnabled ? 'Pause Feed' : 'Simulate Feed'}</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto animate-panel-in">
          {children}
        </main>
      </div>

      {/* Toast Notifications */}
      {toasts.length > 0 && (
        <div
          className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none no-print"
          aria-live="polite"
        >
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className="pointer-events-auto flex items-center justify-between gap-3 px-4 py-3 rounded-lg bg-[#172033] border border-[#2D3C59] text-xs font-medium text-[#F1F5F9] animate-panel-in"
            >
              <span className="flex items-center gap-2">
                <span
                  className={
                    toast.type === 'success'
                      ? 'text-[#4ADE80]'
                      : toast.type === 'warning'
                        ? 'text-[#FB923C]'
                        : toast.type === 'error'
                          ? 'text-[#F87171]'
                          : 'text-[#60A5FA]'
                  }
                >
                  {toast.type === 'success'
                    ? 'Saved'
                    : toast.type === 'warning'
                      ? 'Notice'
                      : toast.type === 'error'
                        ? 'Error'
                        : 'Info'}
                </span>
                <span className="text-[#475569]">·</span>
                <span>{toast.title}</span>
              </span>
              <button
                type="button"
                onClick={() => dismissToast(toast.id)}
                aria-label="Dismiss notification"
                className="text-[#94A3B8] hover:text-white"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
      <AlertCenterDrawer open={drawerOpen} onClose={() => setDrawerOpen(false)} />
    </div>
  );
};
