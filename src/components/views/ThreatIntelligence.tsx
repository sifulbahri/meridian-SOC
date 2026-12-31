import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Clock,
  Globe,
  Layers,
  Loader2,
  RefreshCw,
  Search,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { Severity, ThreatIntelDossier } from '../../types/soc';
import {
  Panel,
  SectionHeader,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { detectIocType, formatTimestamp } from '../../utils/socHelpers';

const QUICK_IOCS = [
  '185.220.101.47',
  'cdn-updates-sys.xyz',
  '45.155.205.93',
  '198.51.100.77',
  '6f2a9c4d1e8b3a7f5029c4d8e1a6b7f3c9d0e2a4b6c8d1e3f5a7b9c0d2e4f6a8',
];

interface ThreatIntelStatus {
  virusTotalConfigured: boolean;
  abuseIpDbConfigured: boolean;
  liveEnabled: boolean;
}

interface LiveEnrichResponse {
  mode: 'live' | 'partial' | 'unconfigured' | 'private-ip' | 'error';
  indicator: string;
  type: ThreatIntelDossier['type'];
  isPrivateIp?: boolean;
  virusTotalConfigured: boolean;
  abuseIpDbConfigured: boolean;
  message?: string;
  error?: string;
  virusTotal?: {
    status: 'live' | 'error' | 'not_configured' | 'skipped';
    error?: string;
    data?: ThreatIntelDossier['virusTotal'];
  };
  abuseIpDb?: {
    status: 'live' | 'error' | 'not_configured' | 'skipped';
    error?: string;
    data?: NonNullable<ThreatIntelDossier['abuseIpDb']>;
  };
  queriedAt?: string;
}

function isPublicIpv4(ip: string): boolean {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const parts = m.slice(1).map(Number);
  if (parts.some((n) => n > 255)) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  return true;
}

function buildDossierFromLiveResponse(resp: LiveEnrichResponse): ThreatIntelDossier {
  const vtLive = resp.virusTotal?.status === 'live' && resp.virusTotal.data ? resp.virusTotal.data : null;
  const abuseLive = resp.abuseIpDb?.status === 'live' && resp.abuseIpDb.data ? resp.abuseIpDb.data : null;

  const malicious = vtLive?.malicious ?? 0;
  const suspicious = vtLive?.suspicious ?? 0;
  const abuseScore = abuseLive?.abuseConfidenceScore ?? 0;

  let riskLevel: Severity | 'Informational' = 'Low';
  if (resp.isPrivateIp) {
    riskLevel = 'Informational';
  } else if (malicious >= 10 || abuseScore >= 75) {
    riskLevel = 'Critical';
  } else if (malicious >= 4 || abuseScore >= 40) {
    riskLevel = 'High';
  } else if (malicious >= 1 || suspicious >= 2 || abuseScore >= 15) {
    riskLevel = 'Medium';
  } else if (!vtLive && !abuseLive) {
    riskLevel = 'Informational';
  }

  const findings: string[] = [];
  if (vtLive) {
    findings.push(
      `LIVE VirusTotal v3: ${vtLive.malicious}/${vtLive.totalEngines} malicious, ${vtLive.suspicious} suspicious (reputation: ${vtLive.reputationScore}).`
    );
    if (vtLive.asOwner) {
      findings.push(`ASN / Owner: ${vtLive.asOwner}${vtLive.country ? ` (${vtLive.country})` : ''}.`);
    }
  } else if (resp.virusTotal?.error) {
    findings.push(`VirusTotal: ${resp.virusTotal.error}`);
  } else if (resp.virusTotal?.status === 'not_configured') {
    findings.push('VirusTotal API key not configured (VIRUSTOTAL_API_KEY).');
  }

  if (abuseLive) {
    findings.push(
      `LIVE AbuseIPDB v2: ${abuseLive.abuseConfidenceScore}% confidence across ${abuseLive.totalReports} report(s) from ${abuseLive.distinctUsers} distinct user(s) (${abuseLive.countryName}).`
    );
    if (abuseLive.isTor) {
      findings.push('AbuseIPDB flags this address as a known Tor exit node.');
    }
    if (abuseLive.isWhitelisted) {
      findings.push('AbuseIPDB reports this IP as whitelisted.');
    }
  } else if (resp.type === 'IP' && resp.abuseIpDb?.error) {
    findings.push(`AbuseIPDB: ${resp.abuseIpDb.error}`);
  } else if (resp.type === 'IP' && resp.abuseIpDb?.status === 'not_configured') {
    findings.push('AbuseIPDB API key not configured (ABUSEIPDB_API_KEY).');
  }

  const dataSource: ThreatIntelDossier['dataSource'] =
    resp.mode === 'live' ? 'Live API' : 'Partial Live API';

  const riskSummary = resp.isPrivateIp
    ? 'Private RFC1918/reserved IP address. Skipped external VirusTotal and AbuseIPDB queries.'
    : vtLive || abuseLive
      ? `${dataSource} enrichment completed for ${resp.type} indicator "${resp.indicator}". Review provider metrics and correlate against SIEM activity.`
      : 'Live API lookup returned no provider data. Review provider status errors below.';

  return {
    id: `ti-live-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    indicator: resp.indicator,
    type: resp.type || detectIocType(resp.indicator),
    riskLevel,
    riskSummary,
    lastQueried: resp.queriedAt || new Date().toISOString(),
    simulated: false,
    dataSource,
    providerStatus: {
      virusTotal: resp.virusTotal?.status || 'not_configured',
      abuseIpDb: resp.abuseIpDb?.status || (resp.type === 'IP' ? 'not_configured' : 'skipped'),
      virusTotalError: resp.virusTotal?.error,
      abuseIpDbError: resp.abuseIpDb?.error,
    },
    virusTotal: vtLive || {
      reputationScore: 0,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      totalEngines: 0,
      categories: [],
      firstSeen: 'N/A',
      lastAnalysis: 'N/A',
      vendors: [],
    },
    abuseIpDb: abuseLive || undefined,
    relatedIndicators: [],
    analystNotes: [],
    findings,
  };
}

export const ThreatIntelligence: React.FC = () => {
  const {
    state,
    pendingIntelQuery,
    setPendingIntelQuery,
    performThreatIntelLookup,
    saveThreatIntelDossier,
    addThreatIntelNote,
    askAiWithContext,
    pushToast,
  } = useSoc();

  const [status, setStatus] = useState<ThreatIntelStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(false);
  const [queryInput, setQueryInput] = useState('185.220.101.47');
  const [activeDossier, setActiveDossier] = useState<ThreatIntelDossier>(
    () =>
      state.threatIntelDossiers['185.220.101.47'] ||
      Object.values(state.threatIntelDossiers)[0]
  );
  const [enriching, setEnriching] = useState(false);
  const [enrichError, setEnrichError] = useState<string | null>(null);
  const [noteInput, setNoteInput] = useState('');

  // Bulk IP Enrichment state
  const [showBulk, setShowBulk] = useState(false);
  const [bulkInput, setBulkInput] = useState('');
  const [bulkRunning, setBulkRunning] = useState(false);
  const [bulkResults, setBulkResults] = useState<ThreatIntelDossier[]>([]);

  const fetchStatus = useCallback(async () => {
    setLoadingStatus(true);
    try {
      const res = await fetch('/api/threat-intel/status');
      if (res.ok) {
        const data = (await res.json()) as ThreatIntelStatus;
        setStatus(data);
        return data;
      }
    } catch {
      // Ignore offline status check
    } finally {
      setLoadingStatus(false);
    }
    return null;
  }, []);

  useEffect(() => {
    void fetchStatus();
  }, [fetchStatus]);

  const workspaceExternalIps = useMemo(() => {
    const ips = new Set<string>();
    for (const a of state.alerts) {
      if (isPublicIpv4(a.sourceIp)) ips.add(a.sourceIp);
      if (isPublicIpv4(a.destinationIp)) ips.add(a.destinationIp);
    }
    for (const e of state.siemEvents) {
      if (isPublicIpv4(e.sourceIp)) ips.add(e.sourceIp);
      if (isPublicIpv4(e.destinationIp)) ips.add(e.destinationIp);
    }
    return Array.from(ips).slice(0, 10);
  }, [state.alerts, state.siemEvents]);

  const runEnrichment = useCallback(
    async (rawIoc: string, preferLive: boolean): Promise<ThreatIntelDossier | null> => {
      const indicator = rawIoc.trim();
      if (!indicator) return null;

      setEnrichError(null);
      const shouldCallLive = preferLive && Boolean(status?.liveEnabled);

      if (!shouldCallLive) {
        const sim = performThreatIntelLookup(indicator);
        setActiveDossier(sim);
        return sim;
      }

      setEnriching(true);
      try {
        const res = await fetch('/api/threat-intel/enrich', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ indicator }),
        });
        const data = (await res.json()) as LiveEnrichResponse;

        if (!res.ok) {
          setEnrichError(data.error || `Enrichment request failed (HTTP ${res.status}).`);
          pushToast('Live IOC enrichment failed', 'error');
          return null;
        }

        if (data.mode === 'unconfigured') {
          const sim = performThreatIntelLookup(indicator);
          setActiveDossier(sim);
          pushToast('No live API keys configured — showing simulated training dossier', 'info');
          return sim;
        }

        const liveDossier = buildDossierFromLiveResponse(data);
        saveThreatIntelDossier(liveDossier);
        setActiveDossier(liveDossier);
        if (data.mode === 'live') {
          pushToast(`Live enrichment completed for ${indicator}`, 'success');
        } else if (data.mode === 'partial') {
          pushToast(`Partial live enrichment completed for ${indicator}`, 'warning');
        } else if (data.mode === 'private-ip') {
          pushToast(`${indicator} is a private IP (skipped external APIs)`, 'info');
        } else {
          pushToast(`Live APIs returned errors for ${indicator}`, 'error');
        }
        return liveDossier;
      } catch {
        setEnrichError('Unable to reach backend /api/threat-intel/enrich endpoint.');
        pushToast('Network error during live IOC enrichment', 'error');
        return null;
      } finally {
        setEnriching(false);
      }
    },
    [status?.liveEnabled, performThreatIntelLookup, saveThreatIntelDossier, pushToast]
  );

  useEffect(() => {
    if (pendingIntelQuery) {
      setQueryInput(pendingIntelQuery);
      void runEnrichment(pendingIntelQuery, true);
      setPendingIntelQuery(null);
    }
  }, [pendingIntelQuery, runEnrichment, setPendingIntelQuery]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (!queryInput.trim()) return;
    void runEnrichment(queryInput.trim(), true);
  };

  const handleSelectQuick = (ioc: string) => {
    setQueryInput(ioc);
    void runEnrichment(ioc, true);
  };

  const handleBulkEnrich = async () => {
    const rawList = bulkInput
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    const uniqueIps = Array.from(new Set(rawList)).slice(0, 10);
    if (uniqueIps.length === 0) {
      pushToast('Paste at least one IP address to enrich', 'warning');
      return;
    }

    setBulkRunning(true);
    const collected: ThreatIntelDossier[] = [];
    try {
      for (const ip of uniqueIps) {
        const dossier = await runEnrichment(ip, Boolean(status?.liveEnabled));
        if (dossier) collected.push(dossier);
      }
      setBulkResults(collected);
      pushToast(
        `Enriched ${collected.length} indicator(s)${status?.liveEnabled ? ' via live API' : ' (simulated)'}`,
        'success'
      );
    } finally {
      setBulkRunning(false);
    }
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

  const isLiveDossier = syncedDossier && !syncedDossier.simulated;
  const bothConfigured = Boolean(status?.virusTotalConfigured && status?.abuseIpDbConfigured);
  const partialConfigured = Boolean(status?.liveEnabled && !bothConfigured);

  return (
    <div className="space-y-5">
      {/* Live vs Simulated Provider Status Banner */}
      <div
        className={`p-4 rounded-lg border flex flex-col lg:flex-row lg:items-center justify-between gap-3 ${
          bothConfigured
            ? 'bg-[#0F2418] border-[#22C55E]/40'
            : partialConfigured
              ? 'bg-[#172540] border-[#3B82F6]/50'
              : 'bg-[#172033] border-[#EAB308]/40'
        }`}
      >
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-semibold">
            {bothConfigured ? (
              <>
                <CheckCircle2 className="w-4 h-4 text-[#4ADE80]" />
                <span className="text-[#4ADE80]">
                  LIVE ENRICHMENT ACTIVE — VirusTotal API v3 &amp; AbuseIPDB API v2
                </span>
              </>
            ) : partialConfigured ? (
              <>
                <CheckCircle2 className="w-4 h-4 text-[#60A5FA]" />
                <span className="text-[#93C5FD]">
                  PARTIAL LIVE MODE —{' '}
                  {status?.virusTotalConfigured ? 'VirusTotal Live' : 'VirusTotal Not Set'} ·{' '}
                  {status?.abuseIpDbConfigured ? 'AbuseIPDB Live' : 'AbuseIPDB Not Set'}
                </span>
              </>
            ) : (
              <span className="text-[#FACC15]">
                SIMULATED TRAINING MODE — Offline Threat Intelligence
              </span>
            )}
          </div>
          <p className="text-xs text-[#CBD5E1] leading-relaxed">
            {bothConfigured
              ? 'Server-side API keys are active. Every lookup queries live VirusTotal and AbuseIPDB endpoints directly from the backend.'
              : 'Add VIRUSTOTAL_API_KEY and/or ABUSEIPDB_API_KEY in Settings > Secrets to enable live server-side enrichment. Keys never leave the server; unconfigured providers remain clearly labeled and real-world verdicts are never fabricated.'}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <button
            type="button"
            onClick={() => void fetchStatus()}
            disabled={loadingStatus}
            className="px-2.5 py-1.5 text-[11px] font-medium rounded border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1 whitespace-nowrap"
          >
            <RefreshCw className={`w-3 h-3 ${loadingStatus ? 'animate-spin' : ''}`} />
            <span>Check Keys</span>
          </button>
          <button
            type="button"
            onClick={() => setShowBulk((v) => !v)}
            className="px-2.5 py-1.5 text-[11px] font-medium rounded bg-[#0E1524] border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1 whitespace-nowrap"
          >
            <Layers className="w-3 h-3 text-[#60A5FA]" />
            <span>{showBulk ? 'Hide Bulk IP' : 'Bulk IP Enrich'}</span>
          </button>
        </div>
      </div>

      {/* Bulk IP Enrichment Panel */}
      {showBulk && (
        <Panel className="p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <SectionHeader
              title="Bulk IP Enrichment"
              subtitle={`Enrich up to 10 IPs in one batch (${status?.liveEnabled ? 'Live API mode' : 'Simulated training mode'})`}
            />
            {workspaceExternalIps.length > 0 && (
              <button
                type="button"
                onClick={() => setBulkInput(workspaceExternalIps.join('\n'))}
                className="px-2.5 py-1.5 text-[11px] font-medium rounded border border-[#2D3C59] hover:border-[#3B82F6] text-[#60A5FA] whitespace-nowrap"
              >
                Load {workspaceExternalIps.length} Workspace External IPs
              </button>
            )}
          </div>

          <textarea
            rows={3}
            value={bulkInput}
            onChange={(e) => setBulkInput(e.target.value)}
            placeholder="Paste IPv4/IPv6 addresses separated by newlines, spaces, or commas (max 10)..."
            className="w-full px-3 py-2 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
          />

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={bulkRunning || !bulkInput.trim()}
              onClick={() => void handleBulkEnrich()}
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white inline-flex items-center gap-1.5"
            >
              {bulkRunning ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Enriching Batch...</span>
                </>
              ) : (
                <span>Enrich Batch</span>
              )}
            </button>
          </div>

          {bulkResults.length > 0 && (
            <div className="overflow-x-auto border border-[#1F2A3F] rounded-md">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                    <th className="py-2 px-3 font-medium">Indicator</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">Source</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">VT Ratio</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">Abuse Score</th>
                    <th className="py-2 px-3 font-medium">Country / ISP</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {bulkResults.map((d) => (
                    <tr
                      key={d.indicator}
                      onClick={() => {
                        setQueryInput(d.indicator);
                        setActiveDossier(d);
                      }}
                      className="hover:bg-[#172033] cursor-pointer"
                    >
                      <td className="py-2 px-3 font-mono text-[#60A5FA]">{d.indicator}</td>
                      <td className="py-2 px-3 text-[11px] text-[#94A3B8] whitespace-nowrap">
                        {d.dataSource || (d.simulated ? 'Simulated' : 'Live API')}
                      </td>
                      <td className="py-2 px-3 font-mono tabular-nums text-[#E2E8F0]">
                        {d.virusTotal.totalEngines > 0
                          ? `${d.virusTotal.malicious}/${d.virusTotal.totalEngines}`
                          : '—'}
                      </td>
                      <td className="py-2 px-3 font-mono tabular-nums text-[#E2E8F0]">
                        {d.abuseIpDb ? `${d.abuseIpDb.abuseConfidenceScore}%` : '—'}
                      </td>
                      <td className="py-2 px-3 text-[11px] text-[#CBD5E1] truncate max-w-[200px]">
                        {d.abuseIpDb
                          ? `${d.abuseIpDb.countryCode} · ${d.abuseIpDb.isp}`
                          : d.virusTotal.asOwner || '—'}
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <SeverityLabel severity={d.riskLevel} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* Search Form */}
      <Panel className="p-4 space-y-3">
        <form onSubmit={handleSearch} className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Enter IPv4, IPv6, domain, URL, MD5, SHA1, or SHA256 hash..."
              className="w-full pl-9 pr-3 py-2.5 text-xs font-mono bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={enriching}
            className="px-5 py-2.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-50 text-white whitespace-nowrap shrink-0 inline-flex items-center justify-center gap-1.5"
          >
            {enriching && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>
              {enriching
                ? 'Enriching...'
                : status?.liveEnabled
                  ? 'Enrich Live'
                  : 'Enrich Indicator'}
            </span>
          </button>
        </form>

        {enrichError && (
          <div className="p-3 rounded-md bg-[#2A1418] border border-[#EF4444]/60 text-xs text-[#FCA5A5] flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
            <p>{enrichError}</p>
          </div>
        )}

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
                      {isLiveDossier ? (
                        <span className="font-mono text-[11px] font-medium text-[#4ADE80]">
                          {syncedDossier.dataSource?.toUpperCase() || 'LIVE API'}
                        </span>
                      ) : (
                        <SimulatedNotice compact />
                      )}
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
                        `${isLiveDossier ? 'LIVE API' : 'SIMULATED'} Threat Intelligence Dossier:\nIndicator: ${syncedDossier.indicator} (${syncedDossier.type})\nRisk Level: ${syncedDossier.riskLevel}\nVirusTotal (${syncedDossier.providerStatus?.virusTotal || (isLiveDossier ? 'live' : 'simulated')}): ${syncedDossier.virusTotal.malicious}/${syncedDossier.virusTotal.totalEngines} malicious, ${syncedDossier.virusTotal.suspicious} suspicious, reputation ${syncedDossier.virusTotal.reputationScore}\nCategories: ${syncedDossier.virusTotal.categories.join(', ')}\n${syncedDossier.abuseIpDb ? `AbuseIPDB (${syncedDossier.providerStatus?.abuseIpDb || (isLiveDossier ? 'live' : 'simulated')}): ${syncedDossier.abuseIpDb.abuseConfidenceScore}% confidence, ${syncedDossier.abuseIpDb.totalReports} reports, ${syncedDossier.abuseIpDb.countryName}, ISP: ${syncedDossier.abuseIpDb.isp}` : ''}`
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
                {/* VirusTotal Section */}
                <Panel className="p-5">
                  <SectionHeader
                    title={
                      syncedDossier.providerStatus?.virusTotal === 'live'
                        ? 'VirusTotal (Live API v3)'
                        : isLiveDossier
                          ? 'VirusTotal (Unavailable)'
                          : 'VirusTotal (Simulated)'
                    }
                    subtitle={`Last analysis ${syncedDossier.virusTotal.lastAnalysis} · First seen ${syncedDossier.virusTotal.firstSeen}`}
                  />

                  {syncedDossier.providerStatus?.virusTotalError && (
                    <div className="mb-3 p-3 rounded bg-[#2A1418] border border-[#EF4444]/50 text-[11px] text-[#FCA5A5]">
                      {syncedDossier.providerStatus.virusTotalError}
                    </div>
                  )}

                  {syncedDossier.virusTotal.totalEngines > 0 ? (
                    <>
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
                          {syncedDossier.virusTotal.categories.join(' · ') || 'None'}
                        </span>
                      </p>

                      {syncedDossier.virusTotal.asOwner && (
                        <p className="text-xs text-[#94A3B8] mt-1">
                          AS Owner:{' '}
                          <span className="text-[#E2E8F0]">
                            {syncedDossier.virusTotal.asOwner}
                            {syncedDossier.virusTotal.country ? ` (${syncedDossier.virusTotal.country})` : ''}
                          </span>
                        </p>
                      )}

                      <div className="mt-4 divide-y divide-[#1F2A3F] border-t border-[#1F2A3F] max-h-60 overflow-y-auto">
                        {syncedDossier.virusTotal.vendors.map((v) => (
                          <div key={v.engine} className="py-2 flex items-center justify-between text-xs gap-2">
                            <span className="text-[#CBD5E1] truncate">{v.engine}</span>
                            <span
                              className={`font-mono text-[11px] shrink-0 ${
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
                    </>
                  ) : (
                    <div className="py-10 text-center text-xs text-[#94A3B8]">
                      {syncedDossier.providerStatus?.virusTotal === 'not_configured'
                        ? 'Add VIRUSTOTAL_API_KEY in Settings > Secrets to pull live VirusTotal v3 verdicts.'
                        : 'No VirusTotal analysis data returned for this indicator.'}
                    </div>
                  )}
                </Panel>

                {/* AbuseIPDB Section */}
                <Panel className="p-5">
                  <SectionHeader
                    title={
                      syncedDossier.providerStatus?.abuseIpDb === 'live'
                        ? 'AbuseIPDB (Live API v2)'
                        : isLiveDossier
                          ? 'AbuseIPDB (Unavailable)'
                          : 'AbuseIPDB (Simulated)'
                    }
                    subtitle="IP reputation, geolocation, ISP, and abuse report metrics"
                  />

                  {syncedDossier.providerStatus?.abuseIpDbError && (
                    <div className="mb-3 p-3 rounded bg-[#2A1418] border border-[#EF4444]/50 text-[11px] text-[#FCA5A5]">
                      {syncedDossier.providerStatus.abuseIpDbError}
                    </div>
                  )}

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
                        {typeof syncedDossier.abuseIpDb.isTor === 'boolean' && (
                          <div className="py-2 flex items-center justify-between gap-2">
                            <dt className="text-[#94A3B8]">Tor Exit Node</dt>
                            <dd
                              className={`font-medium ${
                                syncedDossier.abuseIpDb.isTor ? 'text-[#F87171]' : 'text-[#4ADE80]'
                              }`}
                            >
                              {syncedDossier.abuseIpDb.isTor ? 'Yes' : 'No'}
                            </dd>
                          </div>
                        )}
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
                      {syncedDossier.type !== 'IP'
                        ? 'AbuseIPDB enrichment applies specifically to IPv4/IPv6 indicators.'
                        : syncedDossier.providerStatus?.abuseIpDb === 'not_configured'
                          ? 'Add ABUSEIPDB_API_KEY in Settings > Secrets to pull live AbuseIPDB v2 reports.'
                          : 'No AbuseIPDB data returned for this IP address.'}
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
