import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  CloudDownload,
  Inbox,
  Loader2,
  RefreshCw,
  Server,
} from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { IntegratedService, Severity } from '../../types/soc';
import { ModalDialog } from './SocPrimitives';
import { parseSecuronixPayload } from '../../utils/securonixParser';
import { formatTimestamp } from '../../utils/socHelpers';

interface SecuronixStatus {
  configured: boolean;
  baseUrlConfigured: boolean;
  baseUrlError: string | null;
  tenantHost: string | null;
  tokenConfigured: boolean;
  customPathConfigured: boolean;
  ingestConfigured: boolean;
  queuedCount: number;
  defaultPaths: {
    spotter: string;
    violations: string;
  };
}

interface SyncSummary {
  source: 'API Sync' | 'Webhook Push';
  fetched: number;
  eventsImported: number;
  alertsCreated: number;
  duplicatesSkipped: number;
  endpointLabel: string;
  timestamp: string;
}

export const SecuronixApiSyncModal: React.FC<{
  open: boolean;
  onClose: () => void;
}> = ({ open, onClose }) => {
  const { importSecuronixData, pushToast } = useSoc();

  const [status, setStatus] = useState<SecuronixStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(false);
  const [endpointMode, setEndpointMode] = useState<'spotter' | 'violations' | 'custom'>('spotter');
  const [lookbackHours, setLookbackHours] = useState(24);
  const [maxResults, setMaxResults] = useState(50);
  const [query, setQuery] = useState('');
  const [serviceOverride, setServiceOverride] = useState<IntegratedService | 'Auto'>('Auto');
  const [createAlerts, setCreateAlerts] = useState(true);
  const [alertMinSeverity, setAlertMinSeverity] = useState<Severity | 'All'>('All');
  const [syncing, setSyncing] = useState(false);
  const [draining, setDraining] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastSummary, setLastSummary] = useState<SyncSummary | null>(null);

  const fetchStatus = useCallback(async () => {
    setLoadingStatus(true);
    try {
      const res = await fetch('/api/securonix/status');
      if (!res.ok) throw new Error('Status check failed');
      const data = (await res.json()) as SecuronixStatus;
      setStatus(data);
    } catch {
      setError('Unable to reach the Meridian SOC backend status endpoint.');
    } finally {
      setLoadingStatus(false);
    }
  }, []);

  useEffect(() => {
    if (open) {
      setError(null);
      void fetchStatus();
    }
  }, [open, fetchStatus]);

  const handleSync = async () => {
    setSyncing(true);
    setError(null);
    setLastSummary(null);

    try {
      const res = await fetch('/api/securonix/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          endpointMode,
          lookbackHours,
          maxResults,
          query: query.trim(),
        }),
      });

      const data = (await res.json()) as {
        records?: unknown[];
        count?: number;
        tenantHost?: string;
        endpointPath?: string;
        fetchedAt?: string;
        error?: string;
      };

      if (!res.ok || !Array.isArray(data.records)) {
        const msg = data.error || `Securonix sync failed (HTTP ${res.status}).`;
        setError(msg);
        pushToast('Securonix API sync failed', 'error');
        return;
      }

      if (data.records.length === 0) {
        setLastSummary({
          source: 'API Sync',
          fetched: 0,
          eventsImported: 0,
          alertsCreated: 0,
          duplicatesSkipped: 0,
          endpointLabel: `${data.tenantHost || ''}${data.endpointPath || ''}`,
          timestamp: data.fetchedAt || new Date().toISOString(),
        });
        pushToast('No new Securonix records returned for the selected window', 'info');
        return;
      }

      const parsed = parseSecuronixPayload(JSON.stringify(data.records), serviceOverride);
      const outcome = importSecuronixData({
        rows: parsed.rows,
        format: 'REST API',
        importSource: 'API Sync',
        fileName: `${data.tenantHost || 'securonix'}${data.endpointPath || ''}`,
        createAlerts,
        alertMinSeverity,
      });

      setLastSummary({
        source: 'API Sync',
        fetched: data.records.length,
        eventsImported: outcome.eventsImported,
        alertsCreated: outcome.alertsCreated,
        duplicatesSkipped: outcome.duplicatesSkipped,
        endpointLabel: `${data.tenantHost || ''}${data.endpointPath || ''}`,
        timestamp: data.fetchedAt || new Date().toISOString(),
      });
    } catch {
      setError('Network error while contacting /api/securonix/sync.');
      pushToast('Network error during Securonix sync', 'error');
    } finally {
      setSyncing(false);
    }
  };

  const handleDrainQueue = async () => {
    setDraining(true);
    setError(null);
    setLastSummary(null);

    try {
      const res = await fetch('/api/securonix/queue/drain', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'MeridianSOC',
        },
      });
      const data = (await res.json()) as {
        records?: unknown[];
        drainedAt?: string;
        error?: string;
      };
      if (!res.ok || !Array.isArray(data.records)) {
        setError(data.error || `Failed to pull queued events (HTTP ${res.status}).`);
        return;
      }
      if (data.records.length === 0) {
        pushToast('Relay queue is currently empty', 'info');
        void fetchStatus();
        return;
      }

      const parsed = parseSecuronixPayload(JSON.stringify(data.records), serviceOverride);
      const outcome = importSecuronixData({
        rows: parsed.rows,
        format: 'REST API',
        importSource: 'Webhook Push',
        fileName: 'collector-relay-queue',
        createAlerts,
        alertMinSeverity,
      });

      setLastSummary({
        source: 'Webhook Push',
        fetched: data.records.length,
        eventsImported: outcome.eventsImported,
        alertsCreated: outcome.alertsCreated,
        duplicatesSkipped: outcome.duplicatesSkipped,
        endpointLabel: '/api/securonix/ingest',
        timestamp: data.drainedAt || new Date().toISOString(),
      });
      void fetchStatus();
    } catch {
      setError('Network error pulling queued collector events.');
    } finally {
      setDraining(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Sync Alerts & Events from Securonix API"
      subtitle="Collect telemetry securely via server-side secrets and store locally for investigation and AI analysis."
      maxWidthClass="max-w-3xl"
    >
      <div className="space-y-4 text-xs">
        {/* Server Connection Status */}
        <div className="p-4 rounded-md bg-[#0E1524] border border-[#1F2A3F] space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-[#60A5FA]" />
              <span className="font-semibold text-[#F1F5F9]">Server-Side Connection Status</span>
            </div>
            <button
              type="button"
              onClick={() => void fetchStatus()}
              disabled={loadingStatus}
              className="text-[11px] text-[#94A3B8] hover:text-[#F1F5F9] inline-flex items-center gap-1"
            >
              <RefreshCw className={`w-3 h-3 ${loadingStatus ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>

          {!status && loadingStatus ? (
            <p className="text-[11px] text-[#94A3B8]">Checking server configuration...</p>
          ) : status ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11px]">
              <div className="flex items-center justify-between p-2.5 rounded bg-[#0B101B] border border-[#1F2A3F]">
                <span className="text-[#94A3B8]">SECURONIX_BASE_URL</span>
                <span
                  className={`font-mono ${
                    status.baseUrlConfigured ? 'text-[#4ADE80]' : 'text-[#FACC15]'
                  }`}
                >
                  {status.baseUrlConfigured ? status.tenantHost : 'Not set'}
                </span>
              </div>
              <div className="flex items-center justify-between p-2.5 rounded bg-[#0B101B] border border-[#1F2A3F]">
                <span className="text-[#94A3B8]">SECURONIX_API_TOKEN</span>
                <span
                  className={`font-mono ${
                    status.tokenConfigured ? 'text-[#4ADE80]' : 'text-[#FACC15]'
                  }`}
                >
                  {status.tokenConfigured ? 'Configured' : 'Not set'}
                </span>
              </div>
              <div className="flex items-center justify-between p-2.5 rounded bg-[#0B101B] border border-[#1F2A3F]">
                <span className="text-[#94A3B8]">Custom Path (Optional)</span>
                <span className="font-mono text-[#CBD5E1]">
                  {status.customPathConfigured ? 'SECURONIX_API_PATH set' : 'Using default'}
                </span>
              </div>
              <div className="flex items-center justify-between p-2.5 rounded bg-[#0B101B] border border-[#1F2A3F]">
                <span className="text-[#94A3B8]">Collector Push Relay</span>
                <span
                  className={`font-mono ${
                    status.ingestConfigured ? 'text-[#4ADE80]' : 'text-[#94A3B8]'
                  }`}
                >
                  {status.ingestConfigured
                    ? `Enabled (${status.queuedCount} queued)`
                    : 'Not configured'}
                </span>
              </div>
            </div>
          ) : null}

          {status && !status.configured && (
            <div className="p-3 rounded bg-[#172033] border border-[#2D3C59] text-[11px] text-[#CBD5E1] space-y-1">
              <p className="font-medium text-[#F8FAFC]">
                Configure secrets in AI Studio: Settings &gt; Secrets
              </p>
              <p className="text-[#94A3B8] leading-relaxed">
                Add <span className="font-mono text-[#E2E8F0]">SECURONIX_BASE_URL</span> (e.g.{' '}
                <span className="font-mono text-[#E2E8F0]">https://tenant.securonix.net</span>) and{' '}
                <span className="font-mono text-[#E2E8F0]">SECURONIX_API_TOKEN</span>. Tokens stay strictly on the server and are never entered in the browser. For private/VPN tenants, set{' '}
                <span className="font-mono text-[#E2E8F0]">SECURONIX_INGEST_KEY</span> and push JSON batches to{' '}
                <span className="font-mono text-[#E2E8F0]">POST /api/securonix/ingest</span>.
              </p>
            </div>
          )}
        </div>

        {/* Sync Parameters */}
        <div className="p-4 rounded-md bg-[#0B101B] border border-[#1F2A3F] space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[11px] text-[#94A3B8] mb-1">API Endpoint Mode</label>
              <select
                value={endpointMode}
                onChange={(e) =>
                  setEndpointMode(e.target.value as 'spotter' | 'violations' | 'custom')
                }
                className="w-full px-2.5 py-2 text-xs bg-[#111827] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                <option value="spotter">Spotter Events Search</option>
                <option value="violations">Violations / Incidents</option>
                <option value="custom">Custom (SECURONIX_API_PATH)</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-[#94A3B8] mb-1">Lookback Window</label>
              <select
                value={lookbackHours}
                onChange={(e) => setLookbackHours(Number(e.target.value))}
                className="w-full px-2.5 py-2 text-xs bg-[#111827] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                <option value={1}>Last 1 hour</option>
                <option value={6}>Last 6 hours</option>
                <option value={24}>Last 24 hours</option>
                <option value={168}>Last 7 days</option>
                <option value={720}>Last 30 days</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-[#94A3B8] mb-1">Max Records</label>
              <select
                value={maxResults}
                onChange={(e) => setMaxResults(Number(e.target.value))}
                className="w-full px-2.5 py-2 text-xs bg-[#111827] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                <option value={25}>25 records</option>
                <option value={50}>50 records</option>
                <option value={100}>100 records</option>
                <option value={200}>200 records</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-[11px] text-[#94A3B8] mb-1">
              Optional Spotter Query Filter
            </label>
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder='e.g. resourcegroupname = "Huawei WAF" or severity = "High"'
              className="w-full px-3 py-2 text-xs font-mono bg-[#111827] border border-[#1F2A3F] rounded-md text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1 items-end">
            <div>
              <label className="block text-[11px] text-[#94A3B8] mb-1">Integrated Service Tag</label>
              <select
                value={serviceOverride}
                onChange={(e) => setServiceOverride(e.target.value as IntegratedService | 'Auto')}
                className="w-full px-2.5 py-2 text-xs bg-[#111827] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                <option value="Auto">Auto-detect service</option>
                <option value="Huawei WAF">Huawei WAF</option>
                <option value="GCP">GCP</option>
                <option value="SentinelOne">SentinelOne</option>
              </select>
            </div>

            <div>
              <label className="block text-[11px] text-[#94A3B8] mb-1">Min Alert Severity</label>
              <select
                value={alertMinSeverity}
                disabled={!createAlerts}
                onChange={(e) => setAlertMinSeverity(e.target.value as Severity | 'All')}
                className="w-full px-2.5 py-2 text-xs bg-[#111827] border border-[#1F2A3F] rounded-md text-[#F1F5F9] disabled:opacity-40"
              >
                <option value="All">All severities</option>
                <option value="Low">Low and above</option>
                <option value="Medium">Medium and above</option>
                <option value="High">High and above</option>
                <option value="Critical">Critical only</option>
              </select>
            </div>

            <label className="flex items-center gap-2 py-2 text-[#CBD5E1] cursor-pointer select-none">
              <input
                type="checkbox"
                checked={createAlerts}
                onChange={(e) => setCreateAlerts(e.target.checked)}
                className="rounded border-[#2D3C59] bg-[#111827]"
              />
              <span>Create alert tickets automatically</span>
            </label>
          </div>
        </div>

        {/* Error */}
        {error && (
          <div className="p-3 rounded-md bg-[#2A1418] border border-[#EF4444]/60 text-[#FCA5A5] flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F87171]" />
            <p className="leading-relaxed">{error}</p>
          </div>
        )}

        {/* Result Summary */}
        {lastSummary && (
          <div className="p-3.5 rounded-md bg-[#0F2418] border border-[#22C55E]/40 text-[#DCFCE7] flex items-start gap-2.5">
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-[#4ADE80]" />
            <div className="space-y-1 text-[11px]">
              <p className="font-semibold text-[#F0FDF4]">
                {lastSummary.source} complete · {formatTimestamp(lastSummary.timestamp)}
              </p>
              <p className="font-mono tabular-nums text-[#BBF7D0]">
                Fetched: {lastSummary.fetched} · Stored events: {lastSummary.eventsImported} · Created alerts:{' '}
                {lastSummary.alertsCreated} · Duplicates skipped: {lastSummary.duplicatesSkipped}
              </p>
              <p className="text-[#86EFAC] font-mono">{lastSummary.endpointLabel}</p>
            </div>
          </div>
        )}

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#1F2A3F]">
          <button
            type="button"
            disabled={draining || !status || status.queuedCount === 0}
            onClick={() => void handleDrainQueue()}
            className="px-3.5 py-2 rounded-md bg-[#111827] border border-[#1F2A3F] hover:border-[#3B82F6] disabled:opacity-40 text-[#CBD5E1] font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            {draining ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Inbox className="w-3.5 h-3.5 text-[#60A5FA]" />
            )}
            <span>Pull Queued Relay Events ({status?.queuedCount ?? 0})</span>
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033]"
            >
              Close
            </button>
            <button
              type="button"
              disabled={syncing || !status?.configured}
              onClick={() => void handleSync()}
              className="px-4 py-2 rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              {syncing ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Syncing...</span>
                </>
              ) : (
                <>
                  <CloudDownload className="w-3.5 h-3.5" />
                  <span>Sync Now</span>
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </ModalDialog>
  );
};
