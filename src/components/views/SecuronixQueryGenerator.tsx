import React, { useEffect, useMemo, useState } from 'react';
import {
  Bookmark,
  Bot,
  Check,
  Copy,
  Download,
  Plus,
  RotateCcw,
  TerminalSquare,
  Trash2,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { SecurityAlert } from '../../types/soc';
import { Panel, SectionHeader } from '../shared/SocPrimitives';
import {
  RESOURCE_GROUP_PRESETS,
  SPOTTER_FIELDS,
  SPOTTER_TEMPLATES,
  SpotterCondition,
  SpotterIndex,
  SpotterOperator,
  SpotterPipeType,
  SpotterQueryConfig,
  SpotterTimeframe,
  buildConfigFromAlert,
  buildSpotterQuery,
  explainSpotterQuery,
} from '../../utils/securonixQueryBuilder';
import { formatTimestamp } from '../../utils/socHelpers';

const OPERATORS: SpotterOperator[] = [
  '=',
  '!=',
  'CONTAINS',
  'NOT CONTAINS',
  'STARTS WITH',
  'ENDS WITH',
  'IN',
  'EXISTS',
  'NOT EXISTS',
];

function buildFollowUpPack(alert: SecurityAlert): Array<{
  id: string;
  title: string;
  purpose: string;
  query: string;
}> {
  const ip = alert.sourceIp && alert.sourceIp !== 'N/A' ? alert.sourceIp : '';
  const isWaf =
    alert.integratedService === 'Huawei WAF' ||
    alert.title.toLowerCase().includes('waf') ||
    alert.detectionRule.toLowerCase().includes('waf');

  let pathSnippet = '';
  if (alert.url) {
    try {
      pathSnippet = new URL(alert.url.startsWith('http') ? alert.url : `https://h${alert.url}`).pathname;
    } catch {
      pathSnippet = alert.url;
    }
  } else if (alert.title.toLowerCase().includes('fare')) {
    pathSnippet = '/fares/estimate';
  }

  const pack: Array<{ id: string; title: string; purpose: string; query: string }> = [];

  pack.push({
    id: 'fp-scope',
    title: '1. Alert Scope & Volume Breakdown',
    purpose: 'Measure total hits, targeted URLs/hosts, and responses tied directly to this alert.',
    query: buildSpotterQuery(buildConfigFromAlert(alert)),
  });

  if (ip) {
    pack.push({
      id: 'fp-ip-pivot',
      title: '2. Source IP Cross-Source Pivot (7d)',
      purpose: 'Check whether this source IP touched any other resource groups (WAF, GCP, VPN, endpoints).',
      query: `index = activity AND @eventtime > NOW-7d AND sourceaddress = "${ip}" | STATS COUNT BY resourcegroupname, destinationhostname, eventoutcome | ORDERBY DESC count | TOP 50`,
    });
  }

  if (isWaf) {
    pack.push({
      id: 'fp-bypass',
      title: '3. Bypass / HTTP 200 Verification',
      purpose: 'Isolate requests that were NOT blocked (200/302/500 or LOG_ONLY/ALLOW) to confirm exposure.',
      query: `index = activity AND resourcegroupname CONTAINS "Huawei WAF" AND @eventtime > NOW-7d${ip ? ` AND sourceaddress = "${ip}"` : ''}${pathSnippet ? ` AND requesturl CONTAINS "${pathSnippet}"` : ''} AND responsecode IN ("200", "302", "500") | STATS COUNT BY sourceaddress, requesturl, responsecode, deviceaction | ORDERBY DESC count | TOP 50`,
    });
    pack.push({
      id: 'fp-ua-rare',
      title: '4. User-Agent & Automation Fingerprint Hunt',
      purpose: 'Spot rotating headless browsers, python-requests, curl, or scanner user-agents on the same path.',
      query: `index = activity AND resourcegroupname CONTAINS "Huawei WAF" AND @eventtime > NOW-7d${pathSnippet ? ` AND requesturl CONTAINS "${pathSnippet}"` : ''} | STATS COUNT BY requestclientapplication, sourceaddress | ORDERBY DESC count | TOP 50`,
    });
  } else {
    pack.push({
      id: 'fp-outcome',
      title: '3. Successful Outcome / Impact Check',
      purpose: 'Verify whether related activity succeeded or escalated on the affected host/account.',
      query: `index = activity AND @eventtime > NOW-7d AND (devicehostname = "${alert.hostname}" OR accountname = "${alert.username}") AND eventoutcome CONTAINS "success" | STATS COUNT BY accountname, devicehostname, deviceprocessname, deviceaction | ORDERBY DESC count | TOP 50`,
    });
    pack.push({
      id: 'fp-rare',
      title: '4. Rare Process / Command-Line Hunt',
      purpose: 'Surface uncommon processes or commands observed on the same host over 7 days.',
      query: `index = activity AND @eventtime > NOW-7d AND devicehostname = "${alert.hostname}" AND deviceprocessname NOT NULL | RARE deviceprocessname`,
    });
  }

  return pack;
}

export const SecuronixQueryGenerator: React.FC = () => {
  const {
    state,
    pendingSpotterQueryAlertId,
    setPendingSpotterQueryAlertId,
    saveSpotterQuery,
    deleteSpotterQuery,
    askAiWithContext,
    pushToast,
  } = useSoc();

  const [config, setConfig] = useState<SpotterQueryConfig>(SPOTTER_TEMPLATES[0].config);
  const [queryLabel, setQueryLabel] = useState(SPOTTER_TEMPLATES[0].name);
  const [selectedAlertId, setSelectedAlertId] = useState('');
  const [tplCategory, setTplCategory] = useState<'All' | 'Huawei WAF' | 'GCP' | 'SentinelOne' | 'General'>('All');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const selectedAlert = useMemo(
    () => state.alerts.find((a) => a.id === selectedAlertId) || null,
    [state.alerts, selectedAlertId]
  );

  // Handle one-click pivot from Alert Center or Alert Investigation
  useEffect(() => {
    if (!pendingSpotterQueryAlertId) return;
    const alert = state.alerts.find((a) => a.id === pendingSpotterQueryAlertId);
    if (alert) {
      setSelectedAlertId(alert.id);
      setConfig(buildConfigFromAlert(alert));
      setQueryLabel(`${alert.id} — ${alert.title}`);
    }
    setPendingSpotterQueryAlertId(null);
  }, [pendingSpotterQueryAlertId, state.alerts, setPendingSpotterQueryAlertId]);

  const generatedQuery = useMemo(() => buildSpotterQuery(config), [config]);
  const explanation = useMemo(() => explainSpotterQuery(config), [config]);
  const followUpPack = useMemo(
    () => (selectedAlert ? buildFollowUpPack(selectedAlert) : []),
    [selectedAlert]
  );

  const filteredTemplates = useMemo(
    () =>
      tplCategory === 'All'
        ? SPOTTER_TEMPLATES
        : SPOTTER_TEMPLATES.filter((t) => t.category === tplCategory),
    [tplCategory]
  );

  const handleCopy = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      pushToast('Spotter query copied to clipboard', 'success');
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      pushToast('Clipboard unavailable — select text manually', 'warning');
    }
  };

  const handleDownloadTxt = () => {
    const content = `# Meridian SOC — Securonix Spotter Query\n# Label: ${queryLabel || 'Custom Query'}\n# Generated: ${new Date().toISOString()}\n\n${generatedQuery}\n`;
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `securonix-spotter-query-${new Date().toISOString().slice(0, 10)}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleLoadAlert = (alertId: string) => {
    setSelectedAlertId(alertId);
    const alert = state.alerts.find((a) => a.id === alertId);
    if (!alert) return;
    setConfig(buildConfigFromAlert(alert));
    setQueryLabel(`${alert.id} — ${alert.title}`);
    pushToast(`Loaded filters from ${alert.id}`, 'info');
  };

  const updateCondition = (id: string, patch: Partial<SpotterCondition>) => {
    setConfig((prev) => ({
      ...prev,
      conditions: prev.conditions.map((c) => (c.id === id ? { ...c, ...patch } : c)),
    }));
  };

  const addCondition = () => {
    setConfig((prev) => ({
      ...prev,
      conditions: [
        ...prev.conditions,
        {
          id: `c-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
          combinator: 'AND',
          field: 'sourceaddress',
          operator: '=',
          value: '',
        },
      ],
    }));
  };

  const removeCondition = (id: string) => {
    setConfig((prev) => ({
      ...prev,
      conditions: prev.conditions.filter((c) => c.id !== id),
    }));
  };

  const history = state.spotterQueryHistory || [];

  return (
    <div className="space-y-4">
      {/* Generated Query Output Panel */}
      <Panel className="p-5 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
              <TerminalSquare className="w-4 h-4 text-[#3B82F6]" />
              <span>Securonix Spotter Query Output</span>
              {selectedAlert && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono text-[#60A5FA]">{selectedAlert.id}</span>
                </>
              )}
            </div>
            <input
              type="text"
              value={queryLabel}
              onChange={(e) => setQueryLabel(e.target.value)}
              placeholder="Query label (used when saving to history)..."
              className="mt-1.5 w-full sm:w-96 px-2.5 py-1 text-xs font-medium bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-2 flex-wrap shrink-0">
            <button
              type="button"
              onClick={() => void handleCopy(generatedQuery, 'main')}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              {copiedKey === 'main' ? (
                <Check className="w-3.5 h-3.5" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              <span>{copiedKey === 'main' ? 'Copied' : 'Copy Query'}</span>
            </button>
            <button
              type="button"
              onClick={() =>
                saveSpotterQuery({
                  label: queryLabel.trim() || 'Spotter Query',
                  query: generatedQuery,
                  index: config.index,
                  alertId: selectedAlert?.id,
                })
              }
              className="px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Bookmark className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>Save</span>
            </button>
            <button
              type="button"
              onClick={handleDownloadTxt}
              className="px-3 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export .txt</span>
            </button>
            <button
              type="button"
              onClick={() =>
                askAiWithContext(
                  `Spotter Query: ${queryLabel || 'Investigation'}`,
                  `Review, validate syntax, and suggest follow-up Securonix Spotter investigation queries for:\n\n\`\`\`\n${generatedQuery}\n\`\`\`\n\n${selectedAlert ? `Alert Context: ${selectedAlert.id} — ${selectedAlert.title} (${selectedAlert.severity})\nSource IP: ${selectedAlert.sourceIp} | Host: ${selectedAlert.hostname} | User: ${selectedAlert.username}\n` : ''}\nList 2–3 high-signal pivot queries analysts should run next in Spotter.`
                )
              }
              className="px-3 py-2 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/60 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
              <span>Refine with AI</span>
            </button>
          </div>
        </div>

        <pre className="p-4 rounded-md bg-[#0B101B] border border-[#1F2A3F] font-mono text-xs text-[#93C5FD] overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
          {generatedQuery}
        </pre>

        <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-[#94A3B8]">
          {explanation.map((line, i) => (
            <span key={i}>• {line}</span>
          ))}
        </div>
      </Panel>

      {/* Follow-Up Investigation Query Pack (when an alert is selected) */}
      {selectedAlert && followUpPack.length > 0 && (
        <Panel className="p-5 space-y-3">
          <SectionHeader
            title={`Follow-Up Investigation Queries for ${selectedAlert.id}`}
            subtitle={`${selectedAlert.title} — copy ready-made pivot queries directly into Securonix Spotter`}
          />
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {followUpPack.map((item) => (
              <div
                key={item.id}
                className="p-3.5 rounded-lg bg-[#0E1524] border border-[#1F2A3F] flex flex-col justify-between gap-2.5"
              >
                <div>
                  <p className="text-xs font-semibold text-[#F1F5F9]">{item.title}</p>
                  <p className="text-[11px] text-[#94A3B8] mt-0.5">{item.purpose}</p>
                  <pre className="mt-2 p-2.5 rounded bg-[#0B101B] border border-[#1F2A3F] font-mono text-[11px] text-[#CBD5E1] overflow-x-auto whitespace-pre-wrap break-all">
                    {item.query}
                  </pre>
                </div>
                <div className="flex items-center justify-end gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      saveSpotterQuery({
                        label: `${selectedAlert.id} · ${item.title.replace(/^\d+\.\s*/, '')}`,
                        query: item.query,
                        index: 'activity',
                        alertId: selectedAlert.id,
                      })
                    }
                    className="px-2.5 py-1 text-[11px] font-medium rounded border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1]"
                  >
                    Save
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleCopy(item.query, item.id)}
                    className="px-2.5 py-1 text-[11px] font-medium rounded bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#93C5FD] inline-flex items-center gap-1"
                  >
                    {copiedKey === item.id ? (
                      <Check className="w-3 h-3 text-[#4ADE80]" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>{copiedKey === item.id ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {/* Main Builder + Templates & History */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Left: Visual Query Builder */}
        <Panel className="xl:col-span-8 p-5 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <SectionHeader
              title="Visual Spotter Query Builder"
              subtitle="Build custom Securonix queries from scratch or auto-populate from any workspace alert"
            />
            <button
              type="button"
              onClick={() => {
                setConfig(SPOTTER_TEMPLATES[0].config);
                setQueryLabel(SPOTTER_TEMPLATES[0].name);
                setSelectedAlertId('');
              }}
              className="px-2.5 py-1.5 text-[11px] font-medium rounded-md border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] inline-flex items-center gap-1 whitespace-nowrap shrink-0 self-start"
            >
              <RotateCcw className="w-3 h-3" />
              <span>Reset</span>
            </button>
          </div>

          {/* Load from Alert */}
          <div className="p-3.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] flex flex-col sm:flex-row sm:items-center gap-2.5">
            <label className="text-xs font-medium text-[#CBD5E1] whitespace-nowrap shrink-0">
              Load from Alert:
            </label>
            <select
              value={selectedAlertId}
              onChange={(e) => handleLoadAlert(e.target.value)}
              className="flex-1 px-3 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">Select an alert to generate follow-up Spotter queries...</option>
              {state.alerts.map((a) => (
                <option key={a.id} value={a.id}>
                  [{a.severity}] {a.id} — {a.title}
                </option>
              ))}
            </select>
          </div>

          {/* Base Parameters */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">Index</label>
              <select
                value={config.index}
                onChange={(e) =>
                  setConfig((prev) => ({ ...prev, index: e.target.value as SpotterIndex }))
                }
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] font-mono focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="activity">activity</option>
                <option value="violation">violation</option>
                <option value="incident">incident</option>
                <option value="tpi">tpi</option>
                <option value="watchlist">watchlist</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">
                Resource Group / Service
              </label>
              <select
                value={config.resourceGroup}
                onChange={(e) => setConfig((prev) => ({ ...prev, resourceGroup: e.target.value }))}
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              >
                {RESOURCE_GROUP_PRESETS.map((rg) => (
                  <option key={rg.label} value={rg.value}>
                    {rg.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1">Timeframe</label>
              <select
                value={config.timeframe}
                onChange={(e) =>
                  setConfig((prev) => ({ ...prev, timeframe: e.target.value as SpotterTimeframe }))
                }
                className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="15m">Last 15 minutes</option>
                <option value="1h">Last 1 hour</option>
                <option value="24h">Last 24 hours</option>
                <option value="7d">Last 7 days</option>
                <option value="30d">Last 30 days</option>
                <option value="none">No @eventtime filter</option>
              </select>
            </div>
          </div>

          {/* Conditions */}
          <div className="space-y-2.5 pt-3 border-t border-[#1F2A3F]">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-[#E2E8F0]">Filter Conditions</h3>
              <button
                type="button"
                onClick={addCondition}
                className="px-2.5 py-1 text-[11px] font-medium rounded-md bg-[#172540] border border-[#2D3C59] hover:border-[#3B82F6] text-[#93C5FD] inline-flex items-center gap-1"
              >
                <Plus className="w-3 h-3" />
                <span>Add Condition</span>
              </button>
            </div>

            {config.conditions.length === 0 ? (
              <p className="text-xs text-[#64748B] py-3">
                No field filters added yet. Click &ldquo;Add Condition&rdquo; to narrow your search.
              </p>
            ) : (
              <div className="space-y-2">
                {config.conditions.map((cond) => (
                  <div
                    key={cond.id}
                    className="grid grid-cols-1 md:grid-cols-12 gap-2 items-center"
                  >
                    <select
                      value={cond.combinator}
                      onChange={(e) =>
                        updateCondition(cond.id, { combinator: e.target.value as 'AND' | 'OR' })
                      }
                      aria-label="Boolean combinator"
                      className="md:col-span-2 px-2 py-1.5 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#93C5FD] focus:border-[#3B82F6] focus:outline-none"
                    >
                      <option value="AND">AND</option>
                      <option value="OR">OR</option>
                    </select>

                    <select
                      value={
                        SPOTTER_FIELDS.some((f) => f.field === cond.field) ? cond.field : '__custom__'
                      }
                      onChange={(e) => {
                        if (e.target.value !== '__custom__') {
                          updateCondition(cond.id, { field: e.target.value });
                        }
                      }}
                      aria-label="Spotter field"
                      className="md:col-span-4 px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
                    >
                      {['Common', 'Huawei WAF', 'GCP', 'SentinelOne', 'Policy'].map((group) => (
                        <optgroup key={group} label={group}>
                          {SPOTTER_FIELDS.filter((f) => f.group === group).map((f) => (
                            <option key={f.field} value={f.field}>
                              {f.label}
                            </option>
                          ))}
                        </optgroup>
                      ))}
                    </select>

                    <select
                      value={cond.operator}
                      onChange={(e) =>
                        updateCondition(cond.id, { operator: e.target.value as SpotterOperator })
                      }
                      aria-label="Operator"
                      className="md:col-span-2 px-2 py-1.5 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] focus:border-[#3B82F6] focus:outline-none"
                    >
                      {OPERATORS.map((op) => (
                        <option key={op} value={op}>
                          {op}
                        </option>
                      ))}
                    </select>

                    <input
                      type="text"
                      disabled={cond.operator === 'EXISTS' || cond.operator === 'NOT EXISTS'}
                      value={cond.value}
                      onChange={(e) => updateCondition(cond.id, { value: e.target.value })}
                      placeholder={
                        cond.operator === 'IN'
                          ? '200, 429, 403'
                          : cond.operator === 'EXISTS' || cond.operator === 'NOT EXISTS'
                            ? 'No value needed'
                            : 'Value...'
                      }
                      className="md:col-span-3 px-2.5 py-1.5 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] disabled:opacity-40 focus:border-[#3B82F6] focus:outline-none"
                    />

                    <button
                      type="button"
                      onClick={() => removeCondition(cond.id)}
                      aria-label="Remove condition"
                      className="md:col-span-1 p-1.5 rounded text-[#94A3B8] hover:text-[#F87171] hover:bg-[#172033] justify-self-end"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Aggregation / Pipe */}
          <div className="space-y-2.5 pt-3 border-t border-[#1F2A3F]">
            <h3 className="text-xs font-semibold text-[#E2E8F0]">Aggregation &amp; Output (Pipe)</h3>
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
              <div className="sm:col-span-4">
                <label className="block text-[11px] text-[#94A3B8] mb-1">Pipe Operator</label>
                <select
                  value={config.pipeType}
                  onChange={(e) =>
                    setConfig((prev) => ({ ...prev, pipeType: e.target.value as SpotterPipeType }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
                >
                  <option value="none">None (Raw Events)</option>
                  <option value="stats_count">STATS COUNT BY</option>
                  <option value="top">TOP values</option>
                  <option value="rare">RARE values</option>
                  <option value="chart_count">CHART COUNT BY</option>
                </select>
              </div>
              <div className="sm:col-span-6">
                <label className="block text-[11px] text-[#94A3B8] mb-1">
                  Group / Target Fields (comma-separated)
                </label>
                <input
                  type="text"
                  disabled={config.pipeType === 'none'}
                  value={config.pipeFields}
                  onChange={(e) => setConfig((prev) => ({ ...prev, pipeFields: e.target.value }))}
                  placeholder="sourceaddress, requesturl, responsecode"
                  className="w-full px-2.5 py-1.5 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] disabled:opacity-40 focus:border-[#3B82F6] focus:outline-none"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block text-[11px] text-[#94A3B8] mb-1">Limit</label>
                <input
                  type="number"
                  min={1}
                  max={500}
                  disabled={config.pipeType === 'none' || config.pipeType === 'rare' || config.pipeType === 'chart_count'}
                  value={config.pipeLimit}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      pipeLimit: Math.max(1, Math.min(500, Number(e.target.value) || 50)),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono tabular-nums bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] disabled:opacity-40 focus:border-[#3B82F6] focus:outline-none"
                />
              </div>
            </div>
          </div>

          {/* Ready-to-Use Templates */}
          <div className="space-y-3 pt-3 border-t border-[#1F2A3F]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-[#E2E8F0]">Investigation Templates</h3>
              <div className="flex items-center gap-1 flex-wrap">
                {(['All', 'Huawei WAF', 'GCP', 'SentinelOne', 'General'] as const).map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setTplCategory(cat)}
                    className={`px-2 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                      tplCategory === cat
                        ? 'bg-[#172540] text-[#93C5FD]'
                        : 'text-[#94A3B8] hover:text-[#E2E8F0]'
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {filteredTemplates.map((tpl) => (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => {
                    setConfig(tpl.config);
                    setQueryLabel(tpl.name);
                    setSelectedAlertId('');
                    pushToast(`Loaded template: ${tpl.name}`, 'info');
                  }}
                  className="text-left p-3 rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] transition-colors"
                >
                  <p className="text-[11px] text-[#60A5FA]">{tpl.category}</p>
                  <p className="text-xs font-semibold text-[#F1F5F9] mt-0.5">{tpl.name}</p>
                  <p className="text-[11px] text-[#94A3B8] mt-1 leading-snug">{tpl.description}</p>
                </button>
              ))}
            </div>
          </div>
        </Panel>

        {/* Right: Saved Query History */}
        <Panel className="xl:col-span-4 p-5 space-y-3 h-fit">
          <SectionHeader
            title="Saved Queries"
            subtitle={`${history.length} saved in browser storage`}
          />

          {history.length === 0 ? (
            <p className="text-xs text-[#64748B] py-6 text-center">
              Save any generated query to reuse it during future investigations.
            </p>
          ) : (
            <div className="divide-y divide-[#1F2A3F]">
              {history.map((item) => (
                <div key={item.id} className="py-3 space-y-1.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-[#F1F5F9] truncate">{item.label}</p>
                      <p className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
                        index={item.index} · {formatTimestamp(item.timestamp)}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => deleteSpotterQuery(item.id)}
                      aria-label={`Delete saved query ${item.label}`}
                      className="p-1 text-[#64748B] hover:text-[#F87171] shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <pre className="p-2 rounded bg-[#0B101B] border border-[#1F2A3F] font-mono text-[11px] text-[#93C5FD] overflow-x-auto whitespace-pre-wrap break-all">
                    {item.query}
                  </pre>
                  <button
                    type="button"
                    onClick={() => void handleCopy(item.query, item.id)}
                    className="text-[11px] font-medium text-[#60A5FA] hover:text-[#93C5FD] inline-flex items-center gap-1"
                  >
                    {copiedKey === item.id ? (
                      <Check className="w-3 h-3 text-[#4ADE80]" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>{copiedKey === item.id ? 'Copied' : 'Copy Query'}</span>
                  </button>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
};
