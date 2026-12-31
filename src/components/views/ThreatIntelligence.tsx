import React, { useEffect, useState } from 'react';
import { Bot, Clock, Globe, Search } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { ThreatIntelDossier } from '../../types/soc';
import {
  Panel,
  SectionHeader,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { formatTimestamp } from '../../utils/socHelpers';

const QUICK_IOCS = [
  '185.220.101.47',
  'cdn-updates-sys.xyz',
  '45.155.205.93',
  '198.51.100.77',
  '6f2a9c4d1e8b3a7f5029c4d8e1a6b7f3c9d0e2a4b6c8d1e3f5a7b9c0d2e4f6a8',
];

export const ThreatIntelligence: React.FC = () => {
  const {
    state,
    pendingIntelQuery,
    setPendingIntelQuery,
    performThreatIntelLookup,
    addThreatIntelNote,
    askAiWithContext,
  } = useSoc();

  const [queryInput, setQueryInput] = useState('185.220.101.47');
  const [activeDossier, setActiveDossier] = useState<ThreatIntelDossier>(
    () =>
      state.threatIntelDossiers['185.220.101.47'] ||
      Object.values(state.threatIntelDossiers)[0]
  );
  const [noteInput, setNoteInput] = useState('');

  useEffect(() => {
    if (pendingIntelQuery) {
      setQueryInput(pendingIntelQuery);
      const res = performThreatIntelLookup(pendingIntelQuery);
      setActiveDossier(res);
      setPendingIntelQuery(null);
    }
  }, [pendingIntelQuery, performThreatIntelLookup, setPendingIntelQuery]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (!queryInput.trim()) return;
    const res = performThreatIntelLookup(queryInput.trim());
    setActiveDossier(res);
  };

  const handleSelectQuick = (ioc: string) => {
    setQueryInput(ioc);
    const res = performThreatIntelLookup(ioc);
    setActiveDossier(res);
  };

  const handleAddNote = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeDossier || !noteInput.trim()) return;
    addThreatIntelNote(activeDossier.indicator, noteInput);
    setNoteInput('');
  };

  // Sync active dossier from state so newly added notes show immediately
  const syncedDossier =
    (activeDossier &&
      Object.values(state.threatIntelDossiers).find(
        (d) => d.indicator.toLowerCase() === activeDossier.indicator.toLowerCase()
      )) ||
    activeDossier;

  return (
    <div className="space-y-5">
      {/* Banner clearly indicating Simulated Training Data mode */}
      <div className="p-4 rounded-lg bg-[#172033] border border-[#EAB308]/40 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <p className="text-xs font-semibold text-[#FACC15]">
            SIMULATED TRAINING MODE — Offline Threat Intelligence
          </p>
          <p className="text-xs text-[#CBD5E1] mt-0.5">
            VirusTotal and AbuseIPDB results below are deterministically simulated for SOC L1 training purposes. No external third-party API calls are made, and real-world verdicts are never fabricated.
          </p>
        </div>
        <SimulatedNotice compact />
      </div>

      {/* Search Form */}
      <Panel className="p-4 space-y-3">
        <form onSubmit={handleSearch} className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Enter IPv4, domain, URL, MD5, SHA1, or SHA256 hash..."
              className="w-full pl-9 pr-3 py-2.5 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="px-5 py-2.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white whitespace-nowrap shrink-0"
          >
            Enrich Indicator
          </button>
        </form>

        <div className="flex items-center gap-2 flex-wrap text-[11px] text-[#94A3B8]">
          <span>Sample IOCs:</span>
          {QUICK_IOCS.map((ioc) => (
            <button
              key={ioc}
              type="button"
              onClick={() => handleSelectQuick(ioc)}
              className="font-mono text-[#60A5FA] hover:text-[#93C5FD] truncate max-w-[180px]"
            >
              {ioc}
            </button>
          ))}
        </div>
      </Panel>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-4">
        {/* Main Dossier */}
        <div className="xl:col-span-3 space-y-4">
          {syncedDossier && (
            <>
              {/* IOC Risk Assessment Summary */}
              <Panel className="p-5">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
                      <Globe className="w-3.5 h-3.5 text-[#3B82F6]" />
                      <span>{syncedDossier.type}</span>
                      <span>·</span>
                      <SeverityLabel severity={syncedDossier.riskLevel} />
                      <span>·</span>
                      <SimulatedNotice compact />
                    </div>
                    <h2 className="font-mono text-base font-semibold text-[#F8FAFC] mt-2 break-all">
                      {syncedDossier.indicator}
                    </h2>
                    <p className="text-xs text-[#CBD5E1] mt-1.5 leading-relaxed">
                      {syncedDossier.riskSummary}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() =>
                      askAiWithContext(
                        `IOC ${syncedDossier.indicator}`,
                        `SIMULATED Threat Intelligence Dossier (Training Data Only — NOT live VT/AbuseIPDB):\nIndicator: ${syncedDossier.indicator} (${syncedDossier.type})\nRisk Level: ${syncedDossier.riskLevel}\nVirusTotal (Simulated): ${syncedDossier.virusTotal.malicious}/${syncedDossier.virusTotal.totalEngines} malicious, ${syncedDossier.virusTotal.suspicious} suspicious, reputation ${syncedDossier.virusTotal.reputationScore}\nCategories: ${syncedDossier.virusTotal.categories.join(', ')}\n${syncedDossier.abuseIpDb ? `AbuseIPDB (Simulated): ${syncedDossier.abuseIpDb.abuseConfidenceScore}% confidence, ${syncedDossier.abuseIpDb.totalReports} reports, ${syncedDossier.abuseIpDb.countryName}, ISP: ${syncedDossier.abuseIpDb.isp}` : ''}`
                      )
                    }
                    className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#172540] border border-[#3B82F6]/60 hover:bg-[#1E3154] text-[#F8FAFC] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                  >
                    <Bot className="w-3.5 h-3.5 text-[#60A5FA]" />
                    <span>Assess with AI</span>
                  </button>
                </div>
              </Panel>

              {/* VirusTotal & AbuseIPDB Sections */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* VirusTotal Simulated Section */}
                <Panel className="p-5">
                  <SectionHeader
                    title="VirusTotal (Simulated)"
                    subtitle={`Last analysis ${syncedDossier.virusTotal.lastAnalysis} · First seen ${syncedDossier.virusTotal.firstSeen}`}
                  />

                  <div className="grid grid-cols-3 gap-3 pb-4 border-b border-[#1F2A3F]">
                    <div>
                      <p className="text-[11px] text-[#94A3B8]">Detection Ratio</p>
                      <p className="font-mono text-xl font-semibold tabular-nums text-[#F87171] mt-0.5">
                        {syncedDossier.virusTotal.malicious}/{syncedDossier.virusTotal.totalEngines}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] text-[#94A3B8]">Reputation</p>
                      <p className="font-mono text-xl font-semibold tabular-nums text-[#E2E8F0] mt-0.5">
                        {syncedDossier.virusTotal.reputationScore}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] text-[#94A3B8]">Suspicious</p>
                      <p className="font-mono text-xl font-semibold tabular-nums text-[#FACC15] mt-0.5">
                        {syncedDossier.virusTotal.suspicious}
                      </p>
                    </div>
                  </div>

                  {/* Distribution bar */}
                  <div className="mt-4">
                    <div className="h-2 rounded-sm overflow-hidden flex bg-[#0B101B]">
                      <div
                        className="bg-[#EF4444]"
                        style={{
                          width: `${(syncedDossier.virusTotal.malicious / syncedDossier.virusTotal.totalEngines) * 100}%`,
                        }}
                      />
                      <div
                        className="bg-[#EAB308]"
                        style={{
                          width: `${(syncedDossier.virusTotal.suspicious / syncedDossier.virusTotal.totalEngines) * 100}%`,
                        }}
                      />
                      <div
                        className="bg-[#22C55E]"
                        style={{
                          width: `${(syncedDossier.virusTotal.harmless / syncedDossier.virusTotal.totalEngines) * 100}%`,
                        }}
                      />
                    </div>
                    <div className="flex items-center justify-between text-[11px] text-[#94A3B8] mt-1.5 font-mono tabular-nums">
                      <span>{syncedDossier.virusTotal.malicious} malicious</span>
                      <span>{syncedDossier.virusTotal.suspicious} suspicious</span>
                      <span>{syncedDossier.virusTotal.harmless} harmless</span>
                      <span>{syncedDossier.virusTotal.undetected} undetected</span>
                    </div>
                  </div>

                  <p className="text-xs text-[#94A3B8] mt-4">
                    Categories:{' '}
                    <span className="text-[#E2E8F0]">
                      {syncedDossier.virusTotal.categories.join(' · ')}
                    </span>
                  </p>

                  <div className="mt-4 divide-y divide-[#1F2A3F] border-t border-[#1F2A3F]">
                    {syncedDossier.virusTotal.vendors.map((v) => (
                      <div key={v.engine} className="py-2 flex items-center justify-between text-xs">
                        <span className="text-[#CBD5E1]">{v.engine}</span>
                        <span
                          className={`font-mono text-[11px] ${
                            v.verdict === 'malicious'
                              ? 'text-[#F87171]'
                              : v.verdict === 'suspicious'
                                ? 'text-[#FACC15]'
                                : 'text-[#4ADE80]'
                          }`}
                        >
                          {v.verdict} · {v.category}
                        </span>
                      </div>
                    ))}
                  </div>
                </Panel>

                {/* AbuseIPDB Simulated Section */}
                <Panel className="p-5">
                  <SectionHeader
                    title="AbuseIPDB (Simulated)"
                    subtitle="IP reputation, geolocation, ISP, and abuse report metrics"
                  />
                  {syncedDossier.abuseIpDb ? (
                    <>
                      <div className="grid grid-cols-2 gap-3 pb-4 border-b border-[#1F2A3F]">
                        <div>
                          <p className="text-[11px] text-[#94A3B8]">Abuse Confidence Score</p>
                          <p
                            className={`font-mono text-2xl font-semibold tabular-nums mt-0.5 ${
                              syncedDossier.abuseIpDb.abuseConfidenceScore >= 75
                                ? 'text-[#F87171]'
                                : syncedDossier.abuseIpDb.abuseConfidenceScore >= 40
                                  ? 'text-[#FB923C]'
                                  : 'text-[#4ADE80]'
                            }`}
                          >
                            {syncedDossier.abuseIpDb.abuseConfidenceScore}%
                          </p>
                        </div>
                        <div>
                          <p className="text-[11px] text-[#94A3B8]">Total Reports</p>
                          <p className="font-mono text-2xl font-semibold tabular-nums text-[#F1F5F9] mt-0.5">
                            {syncedDossier.abuseIpDb.totalReports}
                          </p>
                        </div>
                      </div>

                      <dl className="divide-y divide-[#1F2A3F] text-xs mt-2">
                        <div className="py-2 flex items-center justify-between gap-2">
                          <dt className="text-[#94A3B8]">Country</dt>
                          <dd className="text-[#F1F5F9]">
                            {syncedDossier.abuseIpDb.countryName} ({syncedDossier.abuseIpDb.countryCode})
                          </dd>
                        </div>
                        <div className="py-2 flex items-center justify-between gap-2">
                          <dt className="text-[#94A3B8]">ISP</dt>
                          <dd className="text-[#F1F5F9] text-right">{syncedDossier.abuseIpDb.isp}</dd>
                        </div>
                        <div className="py-2 flex items-center justify-between gap-2">
                          <dt className="text-[#94A3B8]">Usage Type</dt>
                          <dd className="text-[#F1F5F9] text-right">{syncedDossier.abuseIpDb.usageType}</dd>
                        </div>
                        <div className="py-2 flex items-center justify-between gap-2">
                          <dt className="text-[#94A3B8]">Distinct Reporters</dt>
                          <dd className="font-mono tabular-nums text-[#F1F5F9]">
                            {syncedDossier.abuseIpDb.distinctUsers}
                          </dd>
                        </div>
                        <div className="py-2 flex items-center justify-between gap-2">
                          <dt className="text-[#94A3B8]">Last Reported</dt>
                          <dd className="font-mono tabular-nums text-[#CBD5E1]">
                            {syncedDossier.abuseIpDb.lastReportedAt === 'N/A'
                              ? 'N/A'
                              : formatTimestamp(syncedDossier.abuseIpDb.lastReportedAt)}
                          </dd>
                        </div>
                      </dl>
                    </>
                  ) : (
                    <div className="py-10 text-center text-xs text-[#94A3B8]">
                      AbuseIPDB enrichment applies specifically to IPv4/IPv6 indicators. Submit an IP address above to inspect simulated abuse confidence data.
                    </div>
                  )}
                </Panel>
              </div>

              {/* Findings, Related Indicators, Analyst Notes */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <Panel className="p-5 space-y-4">
                  <div>
                    <SectionHeader title="Threat Intelligence Findings" />
                    <ul className="space-y-2 text-xs text-[#CBD5E1] list-disc list-inside">
                      {syncedDossier.findings.map((f, i) => (
                        <li key={i}>{f}</li>
                      ))}
                    </ul>
                  </div>

                  <div className="pt-3 border-t border-[#1F2A3F]">
                    <h3 className="text-xs font-semibold text-[#E2E8F0] mb-2">
                      Related Indicators
                    </h3>
                    {syncedDossier.relatedIndicators.length === 0 ? (
                      <p className="text-xs text-[#64748B]">No related indicators linked.</p>
                    ) : (
                      <div className="flex flex-col gap-1.5">
                        {syncedDossier.relatedIndicators.map((rel) => (
                          <button
                            key={rel}
                            type="button"
                            onClick={() => handleSelectQuick(rel)}
                            className="text-left font-mono text-[11px] text-[#60A5FA] hover:text-[#93C5FD] truncate"
                          >
                            {rel}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </Panel>

                <Panel className="p-5">
                  <SectionHeader title="Analyst Notes" />
                  <div className="space-y-2 mb-3 max-h-40 overflow-y-auto">
                    {syncedDossier.analystNotes.length === 0 ? (
                      <p className="text-xs text-[#64748B]">No notes recorded for this indicator.</p>
                    ) : (
                      syncedDossier.analystNotes.map((n) => (
                        <div key={n.id} className="p-2.5 rounded-md bg-[#0B101B] border border-[#1F2A3F] text-xs">
                          <div className="flex items-center justify-between text-[11px] text-[#94A3B8]">
                            <span>{n.author}</span>
                            <span className="font-mono tabular-nums">{formatTimestamp(n.timestamp)}</span>
                          </div>
                          <p className="text-[#CBD5E1] mt-1">{n.content}</p>
                        </div>
                      ))
                    )}
                  </div>
                  <form onSubmit={handleAddNote} className="space-y-2">
                    <textarea
                      rows={2}
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      placeholder="Document IOC relevance or validation results..."
                      className="w-full px-3 py-2 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none resize-none"
                    />
                    <button
                      type="submit"
                      disabled={!noteInput.trim()}
                      className="w-full px-3 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white"
                    >
                      Save Note
                    </button>
                  </form>
                </Panel>
              </div>
            </>
          )}
        </div>

        {/* Search History Sidebar */}
        <Panel className="p-5 h-fit">
          <SectionHeader
            title="IOC Search History"
            subtitle={`${state.threatIntelHistory.length} recent lookups`}
          />
          <div className="divide-y divide-[#1F2A3F]">
            {state.threatIntelHistory.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectQuick(item.indicator)}
                className="w-full py-2.5 text-left hover:bg-[#172033] px-1.5 -mx-1.5 rounded transition-colors"
              >
                <div className="flex items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
                  <span>{item.type}</span>
                  <SeverityLabel severity={item.riskLevel} showIcon={false} />
                </div>
                <p className="font-mono text-xs text-[#60A5FA] truncate mt-0.5">
                  {item.indicator}
                </p>
                <p className="text-[11px] text-[#64748B] mt-0.5 inline-flex items-center gap-1 tabular-nums">
                  <Clock className="w-3 h-3" />
                  {formatTimestamp(item.timestamp)}
                </p>
              </button>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  );
};
