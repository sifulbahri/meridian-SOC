import React, { useMemo, useState } from 'react';
import {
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
import { Download, Printer } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { Panel, SectionHeader, SimulatedNotice } from '../shared/SocPrimitives';
import { exportToCsv, severityColor } from '../../utils/socHelpers';

type ReportPeriod = 'Daily' | 'Weekly' | 'Monthly';

const tooltipStyle = {
  backgroundColor: '#0E1524',
  border: '1px solid #2D3C59',
  borderRadius: '6px',
  fontSize: '12px',
  color: '#F1F5F9',
};

export const ReportsAnalytics: React.FC = () => {
  const { state, pushToast } = useSoc();
  const [period, setPeriod] = useState<ReportPeriod>('Daily');

  const stats = useMemo(() => {
    const totalAlerts = state.alerts.length;
    const fpCount = state.alerts.filter((a) => a.status === 'False Positive').length;
    const tpCount = state.alerts.filter(
      (a) => a.status === 'True Positive' || a.status === 'Escalated'
    ).length;
    const resolvedAlerts = state.alerts.filter((a) => a.status === 'Resolved').length;
    const classified = fpCount + tpCount;

    const fpRate = classified > 0 ? Math.round((fpCount / classified) * 100) : 0;
    const tpRate = classified > 0 ? Math.round((tpCount / classified) * 100) : 0;

    // Average resolution time from incidents with resolvedAt
    const resolvedInc = state.incidents.filter((i) => i.resolvedAt);
    const avgResolutionMinutes =
      resolvedInc.length > 0
        ? Math.round(
            resolvedInc.reduce(
              (acc, inc) =>
                acc +
                Math.max(
                  1,
                  (new Date(inc.resolvedAt!).getTime() - new Date(inc.createdAt).getTime()) / 60_000
                ),
              0
            ) / resolvedInc.length
          )
        : 0;

    // SLA compliance across escalations
    const escalationsTotal = state.escalations.length;
    const slaCompliant = state.escalations.filter((esc) => {
      if (esc.status === 'Contained' || esc.status === 'Closed') return true;
      const elapsed = (Date.now() - new Date(esc.escalationTimestamp).getTime()) / 60_000;
      return elapsed <= esc.slaMinutes;
    }).length;
    const slaCompliancePct =
      escalationsTotal > 0 ? Math.round((slaCompliant / escalationsTotal) * 100) : 100;

    const multiplier = period === 'Daily' ? 1 : period === 'Weekly' ? 7 : 30;

    return {
      totalAlerts,
      fpCount,
      tpCount,
      resolvedAlerts,
      fpRate,
      tpRate,
      avgResolutionMinutes,
      escalationsTotal,
      slaCompliant,
      slaCompliancePct,
      projectedVolume: state.siemEvents.length * multiplier,
      projectedAlerts: totalAlerts * multiplier,
    };
  }, [state.alerts, state.incidents, state.escalations, state.siemEvents, period]);

  const severityBreakdown = useMemo(
    () => [
      {
        name: 'Critical',
        alerts: state.alerts.filter((a) => a.severity === 'Critical').length,
        incidents: state.incidents.filter((i) => i.severity === 'Critical').length,
        color: severityColor('Critical'),
      },
      {
        name: 'High',
        alerts: state.alerts.filter((a) => a.severity === 'High').length,
        incidents: state.incidents.filter((i) => i.severity === 'High').length,
        color: severityColor('High'),
      },
      {
        name: 'Medium',
        alerts: state.alerts.filter((a) => a.severity === 'Medium').length,
        incidents: state.incidents.filter((i) => i.severity === 'Medium').length,
        color: severityColor('Medium'),
      },
      {
        name: 'Low',
        alerts: state.alerts.filter((a) => a.severity === 'Low').length,
        incidents: state.incidents.filter((i) => i.severity === 'Low').length,
        color: severityColor('Low'),
      },
    ],
    [state.alerts, state.incidents]
  );

  const classificationPie = useMemo(
    () => [
      { name: 'True Positive / Escalated', value: stats.tpCount, color: '#EF4444' },
      { name: 'False Positive', value: stats.fpCount, color: '#64748B' },
      {
        name: 'Pending / Active',
        value: Math.max(0, stats.totalAlerts - stats.tpCount - stats.fpCount),
        color: '#3B82F6',
      },
    ],
    [stats]
  );

  const escalationByCategory = useMemo(() => {
    const counts: Record<string, number> = {};
    state.escalations.forEach((e) => {
      counts[e.category] = (counts[e.category] || 0) + 1;
    });
    return Object.entries(counts).map(([name, count]) => ({ name, count }));
  }, [state.escalations]);

  const handleExportReportCsv = () => {
    exportToCsv(
      `meridian-soc-${period.toLowerCase()}-report-${new Date().toISOString().slice(0, 10)}.csv`,
      ['Metric', 'Value', 'Period', 'Notes'],
      [
        ['Total Alerts (Live Dataset)', stats.totalAlerts, period, 'SIMULATED DATA'],
        ['Projected Event Volume', stats.projectedVolume, period, 'Scaled baseline estimate'],
        ['True Positive / Escalated Count', stats.tpCount, period, `${stats.tpRate}% of classified`],
        ['False Positive Count', stats.fpCount, period, `${stats.fpRate}% of classified`],
        ['Resolved Alerts', stats.resolvedAlerts, period, 'Closed in workspace'],
        ['Open Incidents', state.incidents.filter((i) => i.status !== 'Resolved' && i.status !== 'Closed').length, period, 'Active'],
        ['Avg Incident Resolution Time (min)', stats.avgResolutionMinutes, period, 'Resolved tickets'],
        ['Total L2 Escalations', stats.escalationsTotal, period, 'Submitted to SOC L2'],
        ['SLA Compliance (%)', `${stats.slaCompliancePct}%`, period, `${stats.slaCompliant}/${stats.escalationsTotal} on track`],
      ]
    );
    pushToast(`${period} SOC report exported as CSV`, 'success');
  };

  const handlePrintPdf = () => {
    window.print();
  };

  return (
    <div className="space-y-5">
      {/* Print Header */}
      <div className="print-only border-b border-slate-300 pb-3 mb-4">
        <h1 className="text-xl font-bold text-slate-900">
          Meridian SOC — {period} Security Operations Report
        </h1>
        <p className="text-xs text-slate-600 mt-1">
          Generated {new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC · Analyst:{' '}
          {state.settings.analystName} · SIMULATED DATA (Training Environment)
        </p>
      </div>

      {/* Controls */}
      <Panel className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 no-print">
        <div className="flex items-center gap-1.5 bg-[#0B101B] p-1 rounded-md border border-[#1F2A3F]">
          {(['Daily', 'Weekly', 'Monthly'] as ReportPeriod[]).map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => setPeriod(p)}
              className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                period === p
                  ? 'bg-[#3B82F6] text-white'
                  : 'text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              {p} Report
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <SimulatedNotice compact />
          <button
            type="button"
            onClick={handleExportReportCsv}
            className="px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            onClick={handlePrintPdf}
            className="px-3 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Export PDF</span>
          </button>
        </div>
      </Panel>

      {/* Executive Summary Metrics */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8] print-muted">True Positive Rate</p>
          <p className="font-mono text-2xl font-semibold tabular-nums text-[#F87171] mt-1">
            {stats.tpRate}%
          </p>
          <p className="text-[11px] text-[#64748B] mt-1">{stats.tpCount} confirmed/escalated</p>
        </Panel>
        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8] print-muted">False Positive Rate</p>
          <p className="font-mono text-2xl font-semibold tabular-nums text-[#CBD5E1] print-heading mt-1">
            {stats.fpRate}%
          </p>
          <p className="text-[11px] text-[#64748B] mt-1">{stats.fpCount} benign/authorized</p>
        </Panel>
        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8] print-muted">Mean Resolution Time</p>
          <p className="font-mono text-2xl font-semibold tabular-nums text-[#60A5FA] mt-1">
            {stats.avgResolutionMinutes}m
          </p>
          <p className="text-[11px] text-[#64748B] mt-1">Across resolved incidents</p>
        </Panel>
        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8] print-muted">SLA Compliance</p>
          <p
            className={`font-mono text-2xl font-semibold tabular-nums mt-1 ${
              stats.slaCompliancePct >= 80 ? 'text-[#4ADE80]' : 'text-[#FB923C]'
            }`}
          >
            {stats.slaCompliancePct}%
          </p>
          <p className="text-[11px] text-[#64748B] mt-1">
            {stats.slaCompliant} / {stats.escalationsTotal} on track
          </p>
        </Panel>
        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8] print-muted">L2 Escalations</p>
          <p className="font-mono text-2xl font-semibold tabular-nums text-[#FB923C] mt-1">
            {stats.escalationsTotal}
          </p>
          <p className="text-[11px] text-[#64748B] mt-1">Active & closed handoffs</p>
        </Panel>
        <Panel className="p-4">
          <p className="text-[11px] text-[#94A3B8] print-muted">{period} Event Baseline</p>
          <p className="font-mono text-2xl font-semibold tabular-nums text-[#F1F5F9] print-heading mt-1">
            {stats.projectedVolume}
          </p>
          <p className="text-[11px] text-[#64748B] mt-1">
            ~{stats.projectedAlerts} projected alerts
          </p>
        </Panel>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <Panel className="p-5">
          <SectionHeader
            title="Severity Distribution — Alerts vs Incidents"
            subtitle="Computed directly from active workspace records"
          />
          <div className="h-[250px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityBreakdown} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2A3F" vertical={false} />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis stroke="#64748B" fontSize={11} tickLine={false} axisLine={false} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="alerts" name="Alerts" fill="#3B82F6" radius={[3, 3, 0, 0]} />
                <Bar dataKey="incidents" name="Incidents" fill="#F97316" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel className="p-5">
          <SectionHeader
            title="Alert Investigation Classification"
            subtitle="True Positive vs False Positive vs pending triage"
          />
          <div className="h-[210px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={classificationPie}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={80}
                  paddingAngle={2}
                  stroke="#111827"
                  strokeWidth={2}
                >
                  {classificationPie.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-x-5 gap-y-2 text-xs text-[#CBD5E1] pt-2 border-t border-[#1F2A3F]">
            {classificationPie.map((c) => (
              <span key={c.name} className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-xs" style={{ backgroundColor: c.color }} />
                <span>{c.name}</span>
                <span className="font-mono tabular-nums text-[#F1F5F9]">{c.value}</span>
              </span>
            ))}
          </div>
        </Panel>
      </div>

      {/* Escalation Breakdown Table */}
      <Panel className="p-5">
        <SectionHeader
          title={`${period} Operational Summary Table`}
          subtitle="Structured breakdown by incident severity and escalation category"
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1F2A3F] text-[#64748B]">
                <th className="py-2 pr-4 font-medium">Severity Tier</th>
                <th className="py-2 pr-4 font-medium text-right">Alerts</th>
                <th className="py-2 pr-4 font-medium text-right">Incidents</th>
                <th className="py-2 pr-4 font-medium text-right">Escalated to L2</th>
                <th className="py-2 font-medium text-right">SLA Target</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1F2A3F]">
              {severityBreakdown.map((row) => {
                const sev = row.name as 'Critical' | 'High' | 'Medium' | 'Low';
                const escCount = state.escalations.filter((e) => e.severity === sev).length;
                return (
                  <tr key={row.name}>
                    <td className="py-2.5 pr-4 font-medium text-[#F1F5F9] print-heading">
                      {row.name}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-[#CBD5E1] print-heading">
                      {row.alerts}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-[#CBD5E1] print-heading">
                      {row.incidents}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-[#CBD5E1] print-heading">
                      {escCount}
                    </td>
                    <td className="py-2.5 text-right font-mono tabular-nums text-[#94A3B8] print-muted">
                      {state.settings.slaTargetsMinutes[sev]} min
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {escalationByCategory.length > 0 && (
          <div className="mt-5 pt-4 border-t border-[#1F2A3F]">
            <h3 className="text-xs font-semibold text-[#E2E8F0] print-heading mb-2">
              Escalations by Category
            </h3>
            <div className="flex flex-wrap gap-x-6 gap-y-2 text-xs text-[#CBD5E1] print-muted">
              {escalationByCategory.map((e) => (
                <span key={e.name}>
                  {e.name}: <span className="font-mono text-[#F1F5F9] print-heading tabular-nums">{e.count}</span>
                </span>
              ))}
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
};
