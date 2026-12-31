import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Clock,
  Download,
  FileSpreadsheet,
  FileText,
  Globe,
  Layers,
  Loader2,
  RefreshCw,
  Search,
  Square,
  Upload,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { Severity, ThreatIntelDossier } from '../../types/soc';
import {
  Panel,
  SectionHeader,
  SeverityLabel,
  SimulatedNotice,
} from '../shared/SocPrimitives';
import { detectIocType, exportToCsv, formatTimestamp } from '../../utils/socHelpers';
import {
  MAX_IP_BATCH_SIZE,
  MAX_IP_IMPORT_FILE_BYTES,
  ParsedIpImportResult,
  SAMPLE_CSV_CONTENT,
  SAMPLE_TXT_CONTENT,
  extractIpsFromCsvRows,
  isPrivateOrReservedIp,
  isValidIp,
  neutralizeCsvCell,
  parseIpFileContent,
} from '../../utils/ipFileParser';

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

  // Bulk IP Enrichment & File Import state
  const [showBulk, setShowBulk] = useState(true);
  const [bulkTab, setBulkTab] = useState<'file' | 'paste'>('file');
  const [bulkInput, setBulkInput] = useState('');
  const [bulkRunning, setBulkRunning] = useState(false);
  const [bulkProgress, setBulkProgress] = useState<{
    done: number;
    total: number;
    currentIp: string;
  }>({ done: 0, total: 0, currentIp: '' });
  const [bulkResults, setBulkResults] = useState<ThreatIntelDossier[]>([]);
  const [bulkResultFilter, setBulkResultFilter] = useState<
    'all' | 'high' | 'low' | 'private' | 'errors'
  >('all');
  const [autoAnalyzeOnImport, setAutoAnalyzeOnImport] = useState(true);
  const [isDragging, setIsDragging] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const [parsedImport, setParsedImport] = useState<ParsedIpImportResult | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const cancelBatchRef = useRef(false);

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
    async (
      rawIoc: string,
      preferLive: boolean,
      options?: { silent?: boolean }
    ): Promise<ThreatIntelDossier | null> => {
      const indicator = rawIoc.trim();
      if (!indicator) return null;
      const silent = Boolean(options?.silent);

      if (!silent) setEnrichError(null);
      const shouldCallLive = preferLive && Boolean(status?.liveEnabled);

      if (!shouldCallLive) {
        const sim = performThreatIntelLookup(indicator);
        setActiveDossier(sim);
        return sim;
      }

      if (!silent) setEnriching(true);
      try {
        const res = await fetch('/api/threat-intel/enrich', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ indicator }),
        });
        const data = (await res.json()) as LiveEnrichResponse;

        if (!res.ok) {
          if (!silent) {
            setEnrichError(data.error || `Enrichment request failed (HTTP ${res.status}).`);
            pushToast('Live IOC enrichment failed', 'error');
          }
          return null;
        }

        if (data.mode === 'unconfigured') {
          const sim = performThreatIntelLookup(indicator);
          setActiveDossier(sim);
          if (!silent) {
            pushToast('No live API keys configured — showing simulated training dossier', 'info');
          }
          return sim;
        }

        const liveDossier = buildDossierFromLiveResponse(data);
        saveThreatIntelDossier(liveDossier);
        setActiveDossier(liveDossier);
        if (!silent) {
          if (data.mode === 'live') {
            pushToast(`Live enrichment completed for ${indicator}`, 'success');
          } else if (data.mode === 'partial') {
            pushToast(`Partial live enrichment completed for ${indicator}`, 'warning');
          } else if (data.mode === 'private-ip') {
            pushToast(`${indicator} is a private IP (skipped external APIs)`, 'info');
          } else {
            pushToast(`Live APIs returned errors for ${indicator}`, 'error');
          }
        }
        return liveDossier;
      } catch {
        if (!silent) {
          setEnrichError('Unable to reach backend /api/threat-intel/enrich endpoint.');
          pushToast('Network error during live IOC enrichment', 'error');
        }
        return null;
      } finally {
        if (!silent) setEnriching(false);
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

  const runIpBatch = useCallback(
    async (ips: string[], sourceLabel: string) => {
      if (ips.length === 0) {
        pushToast('No valid IP addresses found to analyze', 'warning');
        return;
      }

      cancelBatchRef.current = false;
      setBulkRunning(true);
      setBulkResultFilter('all');
      setBulkResults([]);
      setBulkProgress({ done: 0, total: ips.length, currentIp: ips[0] });

      const collected: ThreatIntelDossier[] = [];
      let stoppedEarly = false;
      try {
        for (let i = 0; i < ips.length; i++) {
          if (cancelBatchRef.current) {
            stoppedEarly = true;
            break;
          }
          const ip = ips[i];
          setBulkProgress({ done: i, total: ips.length, currentIp: ip });
          const dossier = await runEnrichment(ip, Boolean(status?.liveEnabled), {
            silent: true,
          });
          if (dossier) {
            collected.push(dossier);
            setBulkResults([...collected]);
          }
          setBulkProgress({ done: i + 1, total: ips.length, currentIp: ip });
        }

        const modeText = status?.liveEnabled
          ? 'via AbuseIPDB & VirusTotal'
          : '(simulated training mode)';
        pushToast(
          stoppedEarly
            ? `Stopped after analyzing ${collected.length}/${ips.length} IP(s)`
            : `Analyzed ${collected.length} IP(s) from ${sourceLabel} ${modeText}`,
          stoppedEarly ? 'warning' : 'success'
        );
      } finally {
        setBulkRunning(false);
        setBulkProgress((p) => ({ ...p, currentIp: '' }));
      }
    },
    [runEnrichment, status?.liveEnabled, pushToast]
  );

  const handleBulkEnrich = async () => {
    const rawList = bulkInput
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    const uniqueValid = Array.from(
      new Set(rawList.filter((item) => isValidIp(item)))
    ).slice(0, MAX_IP_BATCH_SIZE);

    if (uniqueValid.length === 0) {
      pushToast('Paste at least one valid IPv4 or IPv6 address to enrich', 'warning');
      return;
    }
    await runIpBatch(uniqueValid, 'pasted list');
  };

  const handleImportFile = async (file: File) => {
    setFileError(null);
    const lowerName = file.name.toLowerCase();
    if (!lowerName.endsWith('.txt') && !lowerName.endsWith('.csv')) {
      setFileError('Unsupported file format. Please upload a .txt or .csv file.');
      pushToast('Only .txt and .csv files are supported', 'error');
      return;
    }
    if (file.size > MAX_IP_IMPORT_FILE_BYTES) {
      setFileError('File exceeds the 2 MB limit. Split large lists into smaller batches.');
      pushToast('File too large (max 2 MB)', 'error');
      return;
    }

    try {
      const text = await file.text();
      const parsed = parseIpFileContent(text, file.name, MAX_IP_BATCH_SIZE);
      setParsedImport(parsed);

      if (parsed.validIps.length === 0) {
        setFileError(
          `No valid IPv4 or IPv6 addresses found in "${file.name}". Check formatting or choose a different CSV column.`
        );
        return;
      }

      if (autoAnalyzeOnImport) {
        await runIpBatch(parsed.validIps, file.name);
      } else {
        pushToast(`Parsed ${parsed.validIps.length} unique IP(s) from ${file.name}`, 'info');
      }
    } catch {
      setFileError(`Could not read "${file.name}". Ensure it is a UTF-8 text or CSV file.`);
    }
  };

  const handleCsvColumnChange = (nextColumn: string) => {
    if (!parsedImport || parsedImport.format !== 'csv') return;
    const extracted = extractIpsFromCsvRows(
      parsedImport.rawRows,
      parsedImport.headers,
      nextColumn,
      MAX_IP_BATCH_SIZE
    );
    setParsedImport({
      ...parsedImport,
      selectedColumn: nextColumn,
      ...extracted,
    });
    setFileError(
      extracted.validIps.length === 0
        ? `No valid IP addresses found in column "${nextColumn === '__auto__' ? 'Auto-detect all' : nextColumn}".`
        : null
    );
  };

  const handleDownloadSample = (format: 'txt' | 'csv') => {
    const content = format === 'csv' ? SAMPLE_CSV_CONTENT : SAMPLE_TXT_CONTENT;
    const blob = new Blob([content], {
      type: format === 'csv' ? 'text/csv;charset=utf-8;' : 'text/plain;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sample-ip-list.${format}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleExportBulkResults = () => {
    exportToCsv(
      `meridian-ip-enrichment-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        'IP Address',
        'Risk Level',
        'Data Source',
        'VT Status',
        'VT Malicious',
        'VT Suspicious',
        'VT Total Engines',
        'VT Reputation',
        'VT AS Owner',
        'AbuseIPDB Status',
        'AbuseIPDB Score (%)',
        'AbuseIPDB Reports',
        'Country',
        'ISP',
        'Tor Exit Node',
        'Analyzed At',
      ],
      filteredBulkResults.map((d) => [
        neutralizeCsvCell(d.indicator),
        neutralizeCsvCell(d.riskLevel),
        neutralizeCsvCell(d.dataSource || (d.simulated ? 'Simulated Training' : 'Live API')),
        neutralizeCsvCell(d.providerStatus?.virusTotal || (d.simulated ? 'simulated' : 'live')),
        d.virusTotal.malicious,
        d.virusTotal.suspicious,
        d.virusTotal.totalEngines,
        d.virusTotal.reputationScore,
        neutralizeCsvCell(d.virusTotal.asOwner || ''),
        neutralizeCsvCell(d.providerStatus?.abuseIpDb || (d.simulated ? 'simulated' : 'live')),
        d.abuseIpDb ? d.abuseIpDb.abuseConfidenceScore : '',
        d.abuseIpDb ? d.abuseIpDb.totalReports : '',
        neutralizeCsvCell(d.abuseIpDb ? `${d.abuseIpDb.countryName} (${d.abuseIpDb.countryCode})` : d.virusTotal.country || ''),
        neutralizeCsvCell(d.abuseIpDb?.isp || ''),
        d.abuseIpDb && typeof d.abuseIpDb.isTor === 'boolean' ? (d.abuseIpDb.isTor ? 'Yes' : 'No') : '',
        neutralizeCsvCell(d.lastQueried),
      ])
    );
    pushToast(`Exported ${filteredBulkResults.length} IP enrichment result(s)`, 'success');
  };

  const bulkResultCounts = useMemo(() => {
    const isErr = (d: ThreatIntelDossier) =>
      d.providerStatus?.virusTotal === 'error' || d.providerStatus?.abuseIpDb === 'error';
    const isPriv = (d: ThreatIntelDossier) => isPrivateOrReservedIp(d.indicator);
    return {
      all: bulkResults.length,
      high: bulkResults.filter((d) => d.riskLevel === 'Critical' || d.riskLevel === 'High').length,
      low: bulkResults.filter(
        (d) => (d.riskLevel === 'Medium' || d.riskLevel === 'Low') && !isPriv(d)
      ).length,
      private: bulkResults.filter((d) => isPriv(d)).length,
      errors: bulkResults.filter((d) => isErr(d)).length,
    };
  }, [bulkResults]);

  const filteredBulkResults = useMemo(() => {
    return bulkResults.filter((d) => {
      const isPriv = isPrivateOrReservedIp(d.indicator);
      const isErr =
        d.providerStatus?.virusTotal === 'error' || d.providerStatus?.abuseIpDb === 'error';
      if (bulkResultFilter === 'high') {
        return d.riskLevel === 'Critical' || d.riskLevel === 'High';
      }
      if (bulkResultFilter === 'low') {
        return (d.riskLevel === 'Medium' || d.riskLevel === 'Low') && !isPriv;
      }
      if (bulkResultFilter === 'private') return isPriv;
      if (bulkResultFilter === 'errors') return isErr;
      return true;
    });
  }, [bulkResults, bulkResultFilter]);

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

      {/* Bulk IP Enrichment & File Import (.txt / .csv) */}
      {showBulk && (
        <Panel className="p-4 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Bulk IP Enrichment &amp; File Import
              </h2>
              <p className="text-xs text-[#94A3B8] mt-0.5">
                Import <span className="font-mono text-[#E2E8F0]">.txt</span> or{' '}
                <span className="font-mono text-[#E2E8F0]">.csv</span> IP lists (up to{' '}
                {MAX_IP_BATCH_SIZE} unique IPs per batch) to analyze with AbuseIPDB and VirusTotal.
              </p>
            </div>

            <div className="flex items-center gap-1 p-1 bg-[#0E1524] border border-[#1F2A3F] rounded-lg shrink-0">
              <button
                type="button"
                onClick={() => setBulkTab('file')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 ${
                  bulkTab === 'file'
                    ? 'bg-[#3B82F6] text-white'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Import .txt / .csv</span>
              </button>
              <button
                type="button"
                onClick={() => setBulkTab('paste')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 ${
                  bulkTab === 'paste'
                    ? 'bg-[#3B82F6] text-white'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                <Layers className="w-3.5 h-3.5" />
                <span>Paste IPs</span>
              </button>
            </div>
          </div>

          {bulkTab === 'file' ? (
            <div className="space-y-3">
              {/* Dropzone */}
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragging(false);
                  const dropped = e.dataTransfer.files?.[0];
                  if (dropped) void handleImportFile(dropped);
                }}
                className={`rounded-lg border border-dashed p-5 text-center transition-colors ${
                  isDragging
                    ? 'border-[#3B82F6] bg-[#172540]/60'
                    : 'border-[#2D3C59] bg-[#0B101B] hover:border-[#3B82F6]/70'
                }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".txt,.csv,text/plain,text/csv"
                  className="sr-only"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) void handleImportFile(file);
                    e.target.value = '';
                  }}
                />
                <div className="flex flex-col items-center gap-2">
                  <div className="flex items-center gap-2 text-[#60A5FA]">
                    <FileText className="w-5 h-5" />
                    <FileSpreadsheet className="w-5 h-5" />
                  </div>
                  <p className="text-xs font-medium text-[#E2E8F0]">
                    Drop a <span className="font-mono">.txt</span> or{' '}
                    <span className="font-mono">.csv</span> file here, or choose a file to import
                  </p>
                  <p className="text-[11px] text-[#94A3B8]">
                    Supports one IP per line, comma/space-delimited lists, comments (#), and CSV headers (max 2 MB)
                  </p>
                  <div className="flex items-center gap-2 mt-1 flex-wrap justify-center">
                    <button
                      type="button"
                      disabled={bulkRunning}
                      onClick={() => fileInputRef.current?.click()}
                      className="px-4 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white whitespace-nowrap inline-flex items-center gap-1.5"
                    >
                      <Upload className="w-3.5 h-3.5" />
                      <span>Select File</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDownloadSample('txt')}
                      className="px-2.5 py-1.5 text-[11px] font-medium rounded-md border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                    >
                      Sample .txt
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDownloadSample('csv')}
                      className="px-2.5 py-1.5 text-[11px] font-medium rounded-md border border-[#1F2A3F] hover:border-[#3B82F6] text-[#CBD5E1] whitespace-nowrap"
                    >
                      Sample .csv
                    </button>
                  </div>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <label className="inline-flex items-center gap-2 text-[#CBD5E1] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoAnalyzeOnImport}
                    onChange={(e) => setAutoAnalyzeOnImport(e.target.checked)}
                    className="rounded border-[#2D3C59] bg-[#0B101B] accent-[#3B82F6]"
                  />
                  <span>Auto-analyze imported IPs with AbuseIPDB &amp; VirusTotal</span>
                </label>

                {parsedImport && parsedImport.format === 'csv' && parsedImport.headers.length > 0 && (
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] text-[#94A3B8]">CSV IP Column:</span>
                    <select
                      value={parsedImport.selectedColumn}
                      onChange={(e) => handleCsvColumnChange(e.target.value)}
                      className="px-2.5 py-1 text-xs bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] focus:border-[#3B82F6] focus:outline-none"
                    >
                      <option value="__auto__">Auto-detect all IP columns</option>
                      {parsedImport.headers.map((col) => (
                        <option key={col} value={col}>
                          {col}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>

              {fileError && (
                <div className="p-3 rounded-md bg-[#2A1418] border border-[#EF4444]/60 text-xs text-[#FCA5A5] flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
                  <p>{fileError}</p>
                </div>
              )}

              {/* Parsed file summary */}
              {parsedImport && (
                <div className="p-3.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="space-y-1 text-xs min-w-0">
                    <p className="font-medium text-[#F1F5F9] truncate">
                      {parsedImport.fileName}{' '}
                      <span className="font-mono text-[11px] text-[#94A3B8]">
                        ({parsedImport.format.toUpperCase()})
                      </span>
                    </p>
                    <p className="text-[11px] text-[#94A3B8] tabular-nums flex items-center gap-2 flex-wrap">
                      <span className="text-[#4ADE80]">
                        {parsedImport.validIps.length} unique valid IP{parsedImport.validIps.length === 1 ? '' : 's'}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{parsedImport.publicIps.length} external</span>
                      {parsedImport.privateIps.length > 0 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-[#FACC15]">
                            {parsedImport.privateIps.length} private (skipped externally)
                          </span>
                        </>
                      )}
                      {parsedImport.duplicateCount > 0 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>{parsedImport.duplicateCount} duplicate removed</span>
                        </>
                      )}
                      {parsedImport.invalidEntries.length > 0 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-[#FB923C]">
                            {parsedImport.invalidEntries.length} invalid ignored
                          </span>
                        </>
                      )}
                      {parsedImport.truncatedCount > 0 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-[#FB923C]">
                            {parsedImport.truncatedCount} beyond {MAX_IP_BATCH_SIZE}-IP cap
                          </span>
                        </>
                      )}
                    </p>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => {
                        setParsedImport(null);
                        setFileError(null);
                      }}
                      disabled={bulkRunning}
                      className="px-2.5 py-1.5 text-xs text-[#94A3B8] hover:text-white disabled:opacity-40 whitespace-nowrap"
                    >
                      Clear
                    </button>
                    <button
                      type="button"
                      disabled={bulkRunning || parsedImport.validIps.length === 0}
                      onClick={() => void runIpBatch(parsedImport.validIps, parsedImport.fileName)}
                      className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white inline-flex items-center gap-1.5 whitespace-nowrap"
                    >
                      {bulkRunning ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          <span>Analyzing...</span>
                        </>
                      ) : (
                        <span>
                          Analyze {parsedImport.validIps.length} IP{parsedImport.validIps.length === 1 ? '' : 's'}
                        </span>
                      )}
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs text-[#94A3B8]">
                  Paste IPv4/IPv6 addresses separated by newlines, spaces, or commas (max {MAX_IP_BATCH_SIZE}).
                </p>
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
                placeholder="185.220.101.47&#10;45.155.205.93&#10;198.51.100.77"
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
                      <span>Analyzing Batch...</span>
                    </>
                  ) : (
                    <span>Analyze Batch</span>
                  )}
                </button>
              </div>
            </div>
          )}

          {/* Live Batch Progress Bar */}
          {bulkRunning && (
            <div className="p-3 rounded-md bg-[#0E1524] border border-[#1F2A3F] space-y-2">
              <div className="flex items-center justify-between gap-3 text-xs">
                <span className="text-[#E2E8F0] tabular-nums inline-flex items-center gap-2">
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[#60A5FA]" />
                  <span>
                    Analyzing {bulkProgress.done} / {bulkProgress.total}
                    {bulkProgress.currentIp ? (
                      <>
                        {' '}
                        · <span className="font-mono text-[#93C5FD]">{bulkProgress.currentIp}</span>
                      </>
                    ) : null}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => {
                    cancelBatchRef.current = true;
                  }}
                  className="px-2.5 py-1 text-[11px] font-medium rounded border border-[#2D3C59] hover:border-[#EF4444] text-[#FCA5A5] inline-flex items-center gap-1 whitespace-nowrap"
                >
                  <Square className="w-3 h-3" />
                  <span>Stop</span>
                </button>
              </div>
              <div className="w-full h-1.5 bg-[#0B101B] rounded-full overflow-hidden">
                <div
                  className="h-full bg-[#3B82F6] rounded-full transition-all"
                  style={{
                    width: `${
                      bulkProgress.total > 0
                        ? Math.round((bulkProgress.done / bulkProgress.total) * 100)
                        : 0
                    }%`,
                  }}
                />
              </div>
            </div>
          )}

          {/* Batch Results Table */}
          {bulkResults.length > 0 && (
            <div className="space-y-2.5 pt-2 border-t border-[#1F2A3F]">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-1 flex-wrap">
                  {(
                    [
                      { id: 'all', label: 'All', count: bulkResultCounts.all },
                      { id: 'high', label: 'Critical & High', count: bulkResultCounts.high },
                      { id: 'low', label: 'Medium & Low', count: bulkResultCounts.low },
                      { id: 'private', label: 'Private', count: bulkResultCounts.private },
                      { id: 'errors', label: 'Errors', count: bulkResultCounts.errors },
                    ] as const
                  ).map((f) => {
                    const active = bulkResultFilter === f.id;
                    return (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setBulkResultFilter(f.id)}
                        className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors whitespace-nowrap ${
                          active
                            ? 'bg-[#172540] text-[#F8FAFC]'
                            : 'text-[#94A3B8] hover:text-[#E2E8F0] hover:bg-[#141D2E]'
                        }`}
                      >
                        {f.label}{' '}
                        <span className="font-mono tabular-nums ml-1 text-[#64748B]">
                          {f.count}
                        </span>
                      </button>
                    );
                  })}
                </div>

                <button
                  type="button"
                  onClick={handleExportBulkResults}
                  className="px-3 py-1.5 text-[11px] font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Download className="w-3 h-3" />
                  <span>Export Results CSV</span>
                </button>
              </div>

              <div className="overflow-x-auto border border-[#1F2A3F] rounded-md">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#1F2A3F] bg-[#0E1524] text-[#64748B]">
                      <th className="py-2 px-3 font-medium">IP Indicator</th>
                      <th className="py-2 px-3 font-medium whitespace-nowrap">Data Source</th>
                      <th className="py-2 px-3 font-medium whitespace-nowrap">VirusTotal</th>
                      <th className="py-2 px-3 font-medium whitespace-nowrap">AbuseIPDB</th>
                      <th className="py-2 px-3 font-medium">Country / ISP</th>
                      <th className="py-2 px-3 font-medium whitespace-nowrap">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1F2A3F]">
                    {filteredBulkResults.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-[#94A3B8]">
                          No results match this filter.
                        </td>
                      </tr>
                    ) : (
                      filteredBulkResults.map((d) => {
                        const vtErr = d.providerStatus?.virusTotal === 'error';
                        const abuseErr = d.providerStatus?.abuseIpDb === 'error';
                        const isSelected = activeDossier?.indicator === d.indicator;
                        return (
                          <tr
                            key={d.indicator}
                            onClick={() => {
                              setQueryInput(d.indicator);
                              setActiveDossier(d);
                            }}
                            className={`cursor-pointer transition-colors ${
                              isSelected ? 'bg-[#172540]/70' : 'hover:bg-[#172033]'
                            }`}
                          >
                            <td className="py-2 px-3 font-mono text-[#60A5FA] whitespace-nowrap">
                              {d.indicator}
                            </td>
                            <td className="py-2 px-3 text-[11px] whitespace-nowrap">
                              <span className={d.simulated ? 'text-[#FACC15]' : 'text-[#4ADE80]'}>
                                {d.dataSource || (d.simulated ? 'Simulated' : 'Live API')}
                              </span>
                            </td>
                            <td className="py-2 px-3 font-mono tabular-nums whitespace-nowrap">
                              {vtErr ? (
                                <span className="text-[#F87171]">Error</span>
                              ) : d.virusTotal.totalEngines > 0 ? (
                                <span
                                  className={
                                    d.virusTotal.malicious > 0
                                      ? 'text-[#F87171]'
                                      : 'text-[#E2E8F0]'
                                  }
                                >
                                  {d.virusTotal.malicious}/{d.virusTotal.totalEngines}
                                  {d.virusTotal.suspicious > 0
                                    ? ` (+${d.virusTotal.suspicious})`
                                    : ''}
                                </span>
                              ) : (
                                <span className="text-[#64748B]">—</span>
                              )}
                            </td>
                            <td className="py-2 px-3 font-mono tabular-nums whitespace-nowrap">
                              {abuseErr ? (
                                <span className="text-[#F87171]">Error</span>
                              ) : d.abuseIpDb ? (
                                <span
                                  className={
                                    d.abuseIpDb.abuseConfidenceScore >= 75
                                      ? 'text-[#F87171]'
                                      : d.abuseIpDb.abuseConfidenceScore >= 40
                                        ? 'text-[#FB923C]'
                                        : 'text-[#E2E8F0]'
                                  }
                                >
                                  {d.abuseIpDb.abuseConfidenceScore}% ({d.abuseIpDb.totalReports})
                                </span>
                              ) : (
                                <span className="text-[#64748B]">—</span>
                              )}
                            </td>
                            <td className="py-2 px-3 text-[11px] text-[#CBD5E1] truncate max-w-[220px]">
                              {d.abuseIpDb
                                ? `${d.abuseIpDb.countryCode} · ${d.abuseIpDb.isp}${
                                    d.abuseIpDb.isTor ? ' · Tor' : ''
                                  }`
                                : d.virusTotal.asOwner || '—'}
                            </td>
                            <td className="py-2 px-3 whitespace-nowrap">
                              <SeverityLabel severity={d.riskLevel} />
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
              <p className="text-[11px] text-[#64748B]">
                Click any row to inspect its full VirusTotal and AbuseIPDB dossier below.
              </p>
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
