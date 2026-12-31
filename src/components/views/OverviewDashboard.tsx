import React, { useMemo } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, Bot, FileText, Globe, SearchCode } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { Panel, SectionHeader, SeverityLabel, AlertStatusLabel } from '../shared/SocPrimitives';
import { formatRelativeTime, severityColor } from '../../utils/socHelpers';

const WORKFLOW_STEPS = [
  { step: 1, title: 'Monitor SIEM', desc: 'Watch Sentinel/Wazuh/Splunk events', nav: 'monitoring' as const },
  { step: 2, title: 'Identify Alerts', desc: 'Flag new or suspicious detections', nav: 'alerts' as const },
  { step: 3, title: 'Review Context', desc: 'Check severity, rule & description', nav: 'investigation' as const },
  { step: 4, title: 'Inspect Telemetry', desc: 'IPs, user, host, process, time', nav: 'investigation' as const },
  { step: 5, title: 'Correlate Events', desc: 'Confirm related SIEM activity', nav: 'monitoring' as const },
  { step: 6, title: 'Enrich IOCs', desc: 'Simulated VT & AbuseIPDB check', nav: 'threat-intel' as const },
  { step: 7, title: 'Classify Verdict', desc: 'Set FP or TP with justification', nav: 'investigation' as const },
  { step: 8, title: 'Document Findings', desc: 'Save notes & evidence artifacts', nav: 'incidents' as const },
  { step: 9, title: 'Open Incident', desc: 'Track ticket & priority SLA', nav: 'incidents' as const },
  { step: 10, title: 'Escalate to L2', desc: 'Submit structured handoff brief', nav: 'escalations' as const },
  { step: 11, title: 'Update & Report', desc: 'Maintain status & metrics', nav: 'reports' as const },
];

const tooltipStyle = {
  backgroundColor: '#0E1524',
  border: '1px solid #2D3C59',
  borderRadius: '6px',
  fontSize: '12px',
  color: '#F1F5F9',
};

export const OverviewDashboard: React.FC = () => {
  const {
    state,
    setActiveNav,
    openAlertInvestigation,
    openAlertsWithFilter,
    lookupIocAndNavigate,
  } = useSoc();

  const metrics = useMemo(() => {
    const critical = state.alerts.filter((a) => a.severity === 'Critical').length;
    const high = state.alerts.filter((a) => a.severity === 'High').length;
    const medium = state.alerts.filter((a) => a.severity === 'Medium').length;
    const low = state.alerts.filter((a) => a.severity === 'Low').length;
    const openIncidents = state.incidents.filter(
      (i) => i.status !== 'Resolved' && i.status !== 'Closed'
    ).length;
    const resolvedIncidents = state.incidents.filter(
      (i) => i.status === 'Resolved' || i.status === 'Closed'
    ).length;
    const escalatedIncidents = state.incidents.filter(
      (i) => i.status === 'Escalated to L2'
    ).length;

    return {
      totalEvents: state.siemEvents.length,
      totalAlerts: state.alerts.length,
      critical,
      high,
      medium,
      low,
      openIncidents,
      resolvedIncidents,
      escalatedIncidents,
    };
  }, [state.alerts, state.siemEvents, state.incidents]);

  const eventsOverTimeData = useMemo(() => {
    const buckets = [
      { label: '-12h', events: 0, alerts: 0 },
      { label: '-10h', events: 0, alerts: 0 },
      { label: '-8h', events: 0, alerts: 0 },
      { label: '-6h', events: 0, alerts: 0 },
      { label: '-4h', events: 0, alerts: 0 },
      { label: '-2h', events: 0, alerts: 0 },
      { label: 'Now', events: 0, alerts: 0 },
    ];
    const nowMs = Date.now();
    const toBucket = (iso: string) => {
      const hrs = (nowMs - new Date(iso).getTime()) / 3_600_000;
      if (hrs <= 1) return 6;
      if (hrs <= 3) return 5;
      if (hrs <= 5) return 4;
      if (hrs <= 7) return 3;
      if (hrs <= 9) return 2;
      if (hrs <= 11) return 1;
      return 0;
    };
    state.siemEvents.forEach((e) => {
      buckets[toBucket(e.timestamp)].events += 1;
    });
    state.alerts.forEach((a) => {
      buckets[toBucket(a.timestamp)].alerts += 1;
    });
    return buckets;
  }, [state.siemEvents, state.alerts]);

  const severityData = useMemo(
    () => [
      { name: 'Critical', value: metrics.critical, color: severityColor('Critical') },
      { name: 'High', value: metrics.high, color: severityColor('High') },
      { name: 'Medium', value: metrics.medium, color: severityColor('Medium') },
      { name: 'Low', value: metrics.low, color: severityColor('Low') },
    ],
    [metrics]
  );

  const statusData = useMemo(() => {
    const counts: Record<string, number> = {};
    state.alerts.forEach((a) => {
      counts[a.status] = (counts[a.status] || 0) + 1;
    });
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [state.alerts]);

  const topEndpoints = useMemo(() => {
    const counts: Record<string, number> = {};
    state.siemEvents.forEach((e) => {
      counts[e.hostname] = (counts[e.hostname] || 0) + 1;
    });
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([name, count]) => ({ name, count }));
  }, [state.siemEvents]);

  const topSourceIps = useMemo(() => {
    const counts: Record<string, number> = {};
    state.siemEvents.forEach((e) => {
      counts[e.sourceIp] = (counts[e.sourceIp] || 0) + 1;
    });
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([ip, count]) => ({ ip, count }));
  }, [state.siemEvents]);

  const topCategories = useMemo(() => {
    const counts: Record<string, number> = {};
    state.alerts.forEach((a) => {
      counts[a.category] = (counts[a.category] || 0) + 1;
    });
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([name, count]) => ({ name, count }));
  }, [state.alerts]);

  const recentPriorityAlerts = useMemo(() => {
    return [...state.alerts]
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(0, 5);
  }, [state.alerts]);

  const kpiCards = [
    {
      label: 'Total Security Events',
      value: metrics.totalEvents,
      sub: 'Across 6 telemetry sources',
      color: 'text-[#F1F5F9]',
      onClick: () => setActiveNav('monitoring'),
    },
    {
      label: 'Total Alerts',
      value: metrics.totalAlerts,
      sub: `${metrics.critical} Critical · ${metrics.high} High`,
      color: 'text-[#60A5FA]',
      onClick: () => openAlertsWithFilter('All'),
    },
    {
      label: 'Critical Alerts',
      value: metrics.critical,
      sub: 'Immediate L1 triage',
      color: 'text-[#F87171]',
      onClick: () => openAlertsWithFilter('Critical'),
    },
    {
      label: 'High Severity',
      value: metrics.high,
      sub: '60m SLA response target',
      color: 'text-[#FB923C]',
      onClick: () => openAlertsWithFilter('High'),
    },
    {
      label: 'Medium Severity',
      value: metrics.medium,
      sub: 'Standard investigation queue',
      color: 'text-[#FACC15]',
      onClick: () => openAlertsWithFilter('Medium'),
    },
    {
      label: 'Low Severity',
      value: metrics.low,
      sub: 'Monitor & baseline check',
      color: 'text-[#4ADE80]',
      onClick: () => openAlertsWithFilter('Low'),
    },
    {
      label: 'Open Incidents',
      value: metrics.openIncidents,
      sub: 'Active case tickets',
      color: 'text-[#93C5FD]',
      onClick: () => setActiveNav('incidents'),
    },
    {
      label: 'Resolved Incidents',
      value: metrics.resolvedIncidents,
      sub: 'Closed in current dataset',
      color: 'text-[#4ADE80]',
      onClick: () => setActiveNav('incidents'),
    },
    {
      label: 'Escalated to L2',
      value: metrics.escalatedIncidents,
      sub: `${state.escalations.length} escalation records`,
      color: 'text-[#FB923C]',
      onClick: () => setActiveNav('escalations'),
    },
  ];

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <section aria-label="Key security metrics">
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 xl:grid-cols-9 gap-3">
          {kpiCards.map((card) => (
            <button
              key={card.label}
              type="button"
              onClick={card.onClick}
              className="text-left p-3.5 rounded-lg bg-[#111827] border border-[#1F2A3F] hover:border-[#3B82F6]/60 hover:bg-[#151E30] transition-colors flex flex-col justify-between min-h-[92px]"
            >
              <span className="text-[11px] font-medium text-[#94A3B8] leading-snug">
                {card.label}
              </span>
              <span className={`font-mono text-2xl font-semibold tabular-nums mt-2 ${card.color}`}>
                {card.value}
              </span>
              <span className="text-[11px] text-[#64748B] truncate mt-1">{card.sub}</span>
            </button>
          ))}
        </div>
      </section>

      {/* Primary Charts Row */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Panel className="p-5 xl:col-span-2">
          <SectionHeader
            title="Security Events & Alert Trends (12 Hours)"
            subtitle="Simulated ingestion volume across endpoints, servers, firewalls, network devices, and authentication logs"
          />
          <div className="h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={eventsOverTimeData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="eventsGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3B82F6" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="alertsGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EF4444" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2A3F" vertical={false} />
                <XAxis dataKey="label" stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area
                  type="monotone"
                  dataKey="events"
                  name="SIEM Events"
                  stroke="#3B82F6"
                  strokeWidth={2}
                  fill="url(#eventsGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="alerts"
                  name="Security Alerts"
                  stroke="#EF4444"
                  strokeWidth={2}
                  fill="url(#alertsGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel className="p-5">
          <SectionHeader
            title="Alert Severity Distribution"
            subtitle="Click a severity below to filter triage queue"
          />
          <div className="h-[190px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityData}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={78}
                  paddingAngle={3}
                  stroke="#111827"
                  strokeWidth={2}
                >
                  {severityData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-x-4 gap-y-2 mt-2 pt-3 border-t border-[#1F2A3F]">
            {severityData.map((item) => (
              <button
                key={item.name}
                type="button"
                onClick={() => openAlertsWithFilter(item.name)}
                className="flex items-center justify-between text-xs hover:text-white text-[#CBD5E1] py-0.5 transition-colors"
              >
                <span className="flex items-center gap-2">
                  <span
                    className="w-2 h-2 rounded-xs shrink-0"
                    style={{ backgroundColor: item.color }}
                  />
                  <span>{item.name}</span>
                </span>
                <span className="font-mono tabular-nums text-[#F1F5F9]">{item.value}</span>
              </button>
            ))}
          </div>
        </Panel>
      </div>

      {/* Secondary Analytics Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <Panel className="p-5">
          <SectionHeader title="Alert Status Distribution" />
          <div className="h-[200px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={statusData} layout="vertical" margin={{ top: 0, right: 12, left: 10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2A3F" horizontal={false} />
                <XAxis type="number" stroke="#64748B" fontSize={11} allowDecimals={false} />
                <YAxis type="category" dataKey="name" stroke="#94A3B8" fontSize={11} width={92} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="value" name="Alerts" fill="#3B82F6" radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel className="p-5">
          <SectionHeader title="Top Attack Categories" />
          <div className="space-y-2.5 mt-1">
            {topCategories.map((cat) => {
              const pct = Math.max(8, Math.round((cat.count / Math.max(1, metrics.totalAlerts)) * 100));
              return (
                <div key={cat.name}>
                  <div className="flex items-center justify-between text-xs mb-1">
                    <span className="text-[#CBD5E1] truncate pr-2">{cat.name}</span>
                    <span className="font-mono tabular-nums text-[#94A3B8]">{cat.count}</span>
                  </div>
                  <div className="h-1.5 bg-[#0B101B] rounded-sm overflow-hidden">
                    <div
                      className="h-full bg-[#3B82F6] rounded-sm"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>

        <Panel className="p-5">
          <SectionHeader title="Top Affected Endpoints" />
          <div className="divide-y divide-[#1F2A3F] mt-1">
            {topEndpoints.map((ep) => (
              <div key={ep.name} className="flex items-center justify-between py-2 text-xs">
                <span className="font-mono text-[#E2E8F0] truncate pr-2">{ep.name}</span>
                <span className="font-mono tabular-nums text-[#94A3B8]">{ep.count} events</span>
              </div>
            ))}
          </div>
        </Panel>

        <Panel className="p-5">
          <SectionHeader title="Top Source IP Addresses" subtitle="Click any IP to enrich in Threat Intel" />
          <div className="divide-y divide-[#1F2A3F] mt-1">
            {topSourceIps.map((item) => (
              <div key={item.ip} className="flex items-center justify-between py-2 text-xs">
                <button
                  type="button"
                  onClick={() => lookupIocAndNavigate(item.ip)}
                  className="font-mono text-[#60A5FA] hover:text-[#93C5FD] transition-colors truncate pr-2"
                >
                  {item.ip}
                </button>
                <span className="font-mono tabular-nums text-[#94A3B8]">{item.count} events</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* Priority Queue & Quick Actions */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Panel className="p-5 xl:col-span-2">
          <SectionHeader
            title="Recent Priority Alerts"
            subtitle="Open any row to begin structured SOC L1 investigation"
            actions={
              <button
                type="button"
                onClick={() => setActiveNav('alerts')}
                className="text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1 whitespace-nowrap"
              >
                <span>View all alerts</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            }
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1F2A3F] text-[#64748B]">
                  <th className="py-2 pr-3 font-medium whitespace-nowrap">Alert ID</th>
                  <th className="py-2 pr-3 font-medium">Title</th>
                  <th className="py-2 pr-3 font-medium whitespace-nowrap">Severity</th>
                  <th className="py-2 pr-3 font-medium whitespace-nowrap">Source IP</th>
                  <th className="py-2 pr-3 font-medium whitespace-nowrap">Status</th>
                  <th className="py-2 font-medium text-right whitespace-nowrap">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2A3F]">
                {recentPriorityAlerts.map((alert) => (
                  <tr
                    key={alert.id}
                    onClick={() => openAlertInvestigation(alert.id)}
                    className="hover:bg-[#172033] cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 pr-3 font-mono text-[#60A5FA] whitespace-nowrap">
                      {alert.id}
                    </td>
                    <td className="py-2.5 pr-3 text-[#E2E8F0] max-w-[300px] truncate">
                      {alert.title}
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      <SeverityLabel severity={alert.severity} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[#CBD5E1] whitespace-nowrap">
                      {alert.sourceIp}
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      <AlertStatusLabel status={alert.status} />
                    </td>
                    <td className="py-2.5 font-mono text-[#94A3B8] text-right tabular-nums whitespace-nowrap">
                      {formatRelativeTime(alert.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel className="p-5 flex flex-col justify-between">
          <div>
            <SectionHeader
              title="Analyst Quick Actions"
              subtitle="Direct jump to core SOC L1 workflows"
            />
            <div className="space-y-2">
              <button
                type="button"
                onClick={() => setActiveNav('investigation')}
                className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6]/60 text-left transition-colors"
              >
                <span className="flex items-center gap-2.5 text-xs font-medium text-[#E2E8F0]">
                  <SearchCode className="w-4 h-4 text-[#3B82F6]" />
                  <span>Open Alert Investigation</span>
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-[#64748B]" />
              </button>
              <button
                type="button"
                onClick={() => setActiveNav('threat-intel')}
                className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6]/60 text-left transition-colors"
              >
                <span className="flex items-center gap-2.5 text-xs font-medium text-[#E2E8F0]">
                  <Globe className="w-4 h-4 text-[#3B82F6]" />
                  <span>Enrich IP / Domain / Hash</span>
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-[#64748B]" />
              </button>
              <button
                type="button"
                onClick={() => setActiveNav('incidents')}
                className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6]/60 text-left transition-colors"
              >
                <span className="flex items-center gap-2.5 text-xs font-medium text-[#E2E8F0]">
                  <FileText className="w-4 h-4 text-[#3B82F6]" />
                  <span>Manage Incident Tickets</span>
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-[#64748B]" />
              </button>
              <button
                type="button"
                onClick={() => setActiveNav('assistant')}
                className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-md bg-[#172540] border border-[#3B82F6]/50 hover:bg-[#1E3154] text-left transition-colors"
              >
                <span className="flex items-center gap-2.5 text-xs font-medium text-[#F8FAFC]">
                  <Bot className="w-4 h-4 text-[#60A5FA]" />
                  <span>Launch AI SOC Assistant</span>
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-[#93C5FD]" />
              </button>
            </div>
          </div>
          <p className="text-[11px] text-[#64748B] mt-4 pt-3 border-t border-[#1F2A3F]">
            All telemetry, alerts, and threat intelligence profiles shown in Meridian SOC are simulated training records stored locally in your browser.
          </p>
        </Panel>
      </div>

      {/* 11-Step SOC L1 Operational Workflow */}
      <Panel className="p-5">
        <SectionHeader
          title="SOC Level 1 Operational Investigation Workflow"
          subtitle="Click any step to navigate directly to its working module"
        />
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6 gap-2.5">
          {WORKFLOW_STEPS.map((item) => (
            <button
              key={item.step}
              type="button"
              onClick={() => setActiveNav(item.nav)}
              className="text-left p-3 rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6]/60 hover:bg-[#141E33] transition-colors"
            >
              <span className="font-mono text-[11px] text-[#60A5FA] tabular-nums">
                Step {String(item.step).padStart(2, '0')}
              </span>
              <p className="text-xs font-semibold text-[#E2E8F0] mt-1">{item.title}</p>
              <p className="text-[11px] text-[#94A3B8] mt-0.5 leading-snug">{item.desc}</p>
            </button>
          ))}
        </div>
      </Panel>
    </div>
  );
};
