import React, { useEffect, useRef, useState } from 'react';
import { CloudDownload, Download, RotateCcw, Trash2, Upload } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { Severity, SiemPlatform, SocSettings } from '../../types/soc';
import { Panel, SectionHeader, SimulatedNotice } from '../shared/SocPrimitives';
import { SecuronixApiSyncModal } from '../shared/SecuronixApiSyncModal';
import { formatTimestamp } from '../../utils/socHelpers';

export const SettingsView: React.FC = () => {
  const {
    state,
    updateSettings,
    resetAllData,
    importStateJson,
    deleteImportBatch,
    pushToast,
  } = useSoc();
  const [analystName, setAnalystName] = useState(state.settings.analystName);
  const [shift, setShift] = useState(state.settings.shift);
  const [streamInterval, setStreamInterval] = useState(state.settings.streamIntervalSeconds);
  const [defaultSiemFilter, setDefaultSiemFilter] = useState<SiemPlatform | 'All'>(
    state.settings.defaultSiemFilter
  );
  const [slaTargets, setSlaTargets] = useState<Record<Severity, number>>(
    state.settings.slaTargetsMinutes
  );
  const [confirmReset, setConfirmReset] = useState(false);
  const [syncOpen, setSyncOpen] = useState(false);
  const [securonixApiStatus, setSecuronixApiStatus] = useState<{
    configured: boolean;
    tenantHost: string | null;
    queuedCount: number;
  } | null>(null);
  const [threatIntelStatus, setThreatIntelStatus] = useState<{
    virusTotalConfigured: boolean;
    abuseIpDbConfigured: boolean;
    liveEnabled: boolean;
  } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/api/securonix/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (active && data) {
          setSecuronixApiStatus({
            configured: Boolean(data.configured),
            tenantHost: typeof data.tenantHost === 'string' ? data.tenantHost : null,
            queuedCount: Number(data.queuedCount) || 0,
          });
        }
      })
      .catch(() => {
        // Ignore offline status check inside Settings
      });
    fetch('/api/threat-intel/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (active && data) {
          setThreatIntelStatus({
            virusTotalConfigured: Boolean(data.virusTotalConfigured),
            abuseIpDbConfigured: Boolean(data.abuseIpDbConfigured),
            liveEnabled: Boolean(data.liveEnabled),
          });
        }
      })
      .catch(() => {
        // Ignore offline status check inside Settings
      });
    return () => {
      active = false;
    };
  }, [syncOpen]);

  const handleSaveProfile = (e: React.FormEvent) => {
    e.preventDefault();
    updateSettings({
      analystName: analystName.trim() || 'SOC Analyst',
      shift,
      streamIntervalSeconds: Math.max(3, Math.min(60, Number(streamInterval) || 8)),
      defaultSiemFilter,
      slaTargetsMinutes: slaTargets,
    });
  };

  const handleDownloadBackup = () => {
    const blob = new Blob([JSON.stringify(state, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `meridian-soc-backup-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    pushToast('Local workspace backup downloaded', 'success');
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        importStateJson(reader.result);
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  return (
    <div className="space-y-5 max-w-4xl">
      <form onSubmit={handleSaveProfile} className="space-y-5">
        <Panel className="p-5 space-y-4">
          <SectionHeader
            title="Analyst Profile & Shift Preferences"
            subtitle="Saved locally in your browser — no sign-in required"
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-[#CBD5E1] mb-1">Analyst Display Name</label>
              <input
                type="text"
                value={analystName}
                onChange={(e) => setAnalystName(e.target.value)}
                className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              />
            </div>
            <div>
              <label className="block text-[#CBD5E1] mb-1">Role (RBAC Mode)</label>
              <input
                type="text"
                disabled
                value={state.settings.analystRole}
                className="w-full px-3 py-2 bg-[#0E1524] border border-[#1F2A3F] rounded-md text-[#94A3B8]"
              />
            </div>
            <div>
              <label className="block text-[#CBD5E1] mb-1">Active Shift</label>
              <select
                value={shift}
                onChange={(e) => setShift(e.target.value as SocSettings['shift'])}
                className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                <option value="Day Shift (06:00–14:00)">Day Shift (06:00–14:00)</option>
                <option value="Swing Shift (14:00–22:00)">Swing Shift (14:00–22:00)</option>
                <option value="Night Shift (22:00–06:00)">Night Shift (22:00–06:00)</option>
              </select>
            </div>
            <div>
              <label className="block text-[#CBD5E1] mb-1">Default SIEM Filter</label>
              <select
                value={defaultSiemFilter}
                onChange={(e) => setDefaultSiemFilter(e.target.value as SiemPlatform | 'All')}
                className="w-full px-3 py-2 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              >
                <option value="All">All SIEM Platforms</option>
                <option value="Microsoft Sentinel">Microsoft Sentinel</option>
                <option value="Wazuh">Wazuh</option>
                <option value="Splunk">Splunk</option>
                <option value="IBM QRadar">IBM QRadar</option>
                <option value="Securonix">Securonix</option>
              </select>
            </div>
          </div>
        </Panel>

        <Panel className="p-5 space-y-4">
          <SectionHeader
            title="Simulation & SLA Thresholds"
            subtitle="Configure simulated SIEM event cadence and L2 escalation SLA windows (minutes)"
          />
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
            <div>
              <label className="block text-[#CBD5E1] mb-1">Stream Interval (sec)</label>
              <input
                type="number"
                min={3}
                max={60}
                value={streamInterval}
                onChange={(e) => setStreamInterval(Number(e.target.value))}
                className="w-full px-3 py-2 font-mono tabular-nums bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
              />
            </div>
            {(['Critical', 'High', 'Medium', 'Low'] as Severity[]).map((sev) => (
              <div key={sev}>
                <label className="block text-[#CBD5E1] mb-1">{sev} SLA (min)</label>
                <input
                  type="number"
                  min={5}
                  max={2880}
                  value={slaTargets[sev]}
                  onChange={(e) =>
                    setSlaTargets((prev) => ({
                      ...prev,
                      [sev]: Math.max(5, Number(e.target.value) || prev[sev]),
                    }))
                  }
                  className="w-full px-3 py-2 font-mono tabular-nums bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9]"
                />
              </div>
            ))}
          </div>

          <div className="pt-2 flex justify-end">
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white"
            >
              Save Preferences
            </button>
          </div>
        </Panel>
      </form>

      {/* Integration Mode Status */}
      <Panel className="p-5 space-y-3">
        <SectionHeader
          title="Environment & Integration Mode"
          subtitle="Clear separation of simulated training feeds vs live server-side AI"
        />
        <dl className="divide-y divide-[#1F2A3F] text-xs">
          <div className="py-2.5 flex items-center justify-between gap-4">
            <dt className="text-[#94A3B8]">Persistence Layer</dt>
            <dd className="text-[#E2E8F0]">Browser localStorage (no sign-in)</dd>
          </div>
          <div className="py-2.5 flex items-center justify-between gap-4">
            <dt className="text-[#94A3B8]">SIEM Event Telemetry</dt>
            <dd>
              <SimulatedNotice compact />
            </dd>
          </div>
          <div className="py-2.5 flex items-center justify-between gap-4">
            <dt className="text-[#94A3B8]">VirusTotal & AbuseIPDB</dt>
            <dd>
              {threatIntelStatus?.liveEnabled ? (
                <span className="font-medium text-[#4ADE80]">
                  {threatIntelStatus.virusTotalConfigured ? 'VirusTotal Live' : 'VirusTotal Not Set'} ·{' '}
                  {threatIntelStatus.abuseIpDbConfigured ? 'AbuseIPDB Live' : 'AbuseIPDB Not Set'}
                </span>
              ) : (
                <SimulatedNotice compact text="SIMULATED (Add VT / AbuseIPDB keys in Secrets)" />
              )}
            </dd>
          </div>
          <div className="py-2.5 flex items-center justify-between gap-4">
            <dt className="text-[#94A3B8]">Securonix Manual Import</dt>
            <dd className="text-[#60A5FA] font-medium">
              Huawei WAF · GCP · SentinelOne
            </dd>
          </div>
          <div className="py-2.5 flex flex-wrap items-center justify-between gap-3">
            <dt className="text-[#94A3B8]">Securonix REST API Sync</dt>
            <dd className="flex items-center gap-3">
              <span
                className={`font-medium ${
                  securonixApiStatus?.configured ? 'text-[#4ADE80]' : 'text-[#FACC15]'
                }`}
              >
                {securonixApiStatus?.configured
                  ? `Connected (${securonixApiStatus.tenantHost})`
                  : 'Awaiting Secrets (SECURONIX_BASE_URL / TOKEN)'}
              </span>
              <button
                type="button"
                onClick={() => setSyncOpen(true)}
                className="px-2.5 py-1 text-[11px] font-medium rounded border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1 whitespace-nowrap"
              >
                <CloudDownload className="w-3 h-3 text-[#60A5FA]" />
                <span>Open Sync</span>
              </button>
            </dd>
          </div>
          <div className="py-2.5 flex items-center justify-between gap-4">
            <dt className="text-[#94A3B8]">AI SOC L1 Assistant</dt>
            <dd className="text-[#4ADE80] font-medium">Live Backend Service (Server-Managed)</dd>
          </div>
        </dl>
      </Panel>

      {/* Securonix Import History */}
      <Panel className="p-5 space-y-3">
        <SectionHeader
          title="Securonix Import History"
          subtitle="Review or remove manually imported Huawei WAF, GCP, and SentinelOne batches"
        />
        {state.importHistory.length === 0 ? (
          <p className="text-xs text-[#64748B]">
            No manual Securonix imports recorded yet. Use Import Securonix in Security Monitoring or Alert Management.
          </p>
        ) : (
          <div className="divide-y divide-[#1F2A3F]">
            {state.importHistory.map((batch) => (
              <div
                key={batch.id}
                className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[#60A5FA]">{batch.id}</span>
                    <span className="text-[#64748B]">·</span>
                    <span className="font-medium text-[#E2E8F0]">
                      {batch.integratedService}
                    </span>
                    <span className="text-[#64748B]">·</span>
                    <span className="text-[#94A3B8]">
                      {batch.importSource || 'Manual'} ({batch.format})
                    </span>
                    {batch.fileName && (
                      <>
                        <span className="text-[#64748B]">·</span>
                        <span className="font-mono text-[11px] text-[#94A3B8] truncate max-w-[200px]">
                          {batch.fileName}
                        </span>
                      </>
                    )}
                  </div>
                  <p className="text-[11px] text-[#94A3B8] mt-1 font-mono tabular-nums">
                    {batch.eventsImported} event(s) · {batch.alertsCreated} alert(s) ·{' '}
                    {formatTimestamp(batch.timestamp)}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => deleteImportBatch(batch.id)}
                  className="px-2.5 py-1.5 rounded-md border border-[#1F2A3F] hover:border-[#EF4444]/60 text-[#94A3B8] hover:text-[#F87171] inline-flex items-center gap-1.5 shrink-0"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Remove</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </Panel>

      {/* Data Backup & Reset */}
      <Panel className="p-5 space-y-4">
        <SectionHeader
          title="Local Data Backup & Reset"
          subtitle="Export your current investigations, incidents, and escalations or restore the default 10-scenario training dataset"
        />
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={handleDownloadBackup}
            className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Workspace JSON</span>
          </button>

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5"
          >
            <Upload className="w-3.5 h-3.5" />
            <span>Import Workspace JSON</span>
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept="application/json"
            onChange={handleFileChange}
            className="hidden"
          />

          {!confirmReset ? (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#0E1524] border border-[#EF4444]/50 hover:bg-[#2A1418] text-[#F87171] inline-flex items-center gap-1.5"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset Training Data</span>
            </button>
          ) : (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  resetAllData();
                  setConfirmReset(false);
                }}
                className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#DC2626] hover:bg-[#B91C1C] text-white"
              >
                Confirm Reset
              </button>
              <button
                type="button"
                onClick={() => setConfirmReset(false)}
                className="px-3 py-2 text-xs rounded-md border border-[#1F2A3F] text-[#CBD5E1]"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      </Panel>

      <SecuronixApiSyncModal
        open={syncOpen}
        onClose={() => setSyncOpen(false)}
      />
    </div>
  );
};
