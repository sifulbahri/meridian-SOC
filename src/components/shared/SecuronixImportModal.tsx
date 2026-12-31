import React, { useEffect, useMemo, useRef, useState } from 'react';
import { FileUp, Upload } from 'lucide-react';
import { useSoc } from '../../context/SocContext';
import { IntegratedService, Severity } from '../../types/soc';
import {
  SAMPLE_SECURONIX_PAYLOADS,
  parseSecuronixPayload,
} from '../../utils/securonixParser';
import { ModalDialog, SeverityLabel } from './SocPrimitives';
import { formatTimestamp } from '../../utils/socHelpers';

const SERVICE_OPTIONS: Array<IntegratedService | 'Auto'> = [
  'Auto',
  'Huawei WAF',
  'GCP',
  'SentinelOne',
];

export const SecuronixImportModal: React.FC<{
  open: boolean;
  onClose: () => void;
  defaultService?: IntegratedService | 'Auto';
}> = ({ open, onClose, defaultService = 'Auto' }) => {
  const { importSecuronixData, pushToast } = useSoc();

  const [serviceOverride, setServiceOverride] = useState<IntegratedService | 'Auto'>(
    defaultService
  );
  const [rawText, setRawText] = useState('');
  const [fileName, setFileName] = useState<string | undefined>(undefined);
  const [createAlerts, setCreateAlerts] = useState(true);
  const [alertMinSeverity, setAlertMinSeverity] = useState<Severity | 'All'>('All');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setServiceOverride(defaultService);
    }
  }, [open, defaultService]);

  const parsed = useMemo(
    () => parseSecuronixPayload(rawText, serviceOverride),
    [rawText, serviceOverride]
  );

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setRawText(reader.result);
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleLoadSample = (svc: IntegratedService) => {
    setServiceOverride(svc);
    setFileName(`sample-securonix-${svc.toLowerCase().replace(/\s+/g, '-')}.json`);
    setRawText(SAMPLE_SECURONIX_PAYLOADS[svc]);
  };

  const handleCommitImport = () => {
    if (parsed.rows.length === 0) {
      pushToast('No valid Securonix records to import', 'error');
      return;
    }
    importSecuronixData({
      rows: parsed.rows,
      format: parsed.format,
      fileName,
      createAlerts,
      alertMinSeverity,
    });
    setRawText('');
    setFileName(undefined);
    onClose();
  };

  const handleClose = () => {
    onClose();
  };

  const previewRows = parsed.rows.slice(0, 6);
  const servicesInPreview = Array.from(new Set(parsed.rows.map((r) => r.service)));

  return (
    <ModalDialog
      open={open}
      onClose={handleClose}
      title="Import Data Manually from Securonix"
      subtitle="Upload or paste Securonix Spotter exports (JSON, CSV, or CEF/Key-Value) from Huawei WAF, GCP, or SentinelOne."
      maxWidthClass="max-w-4xl"
    >
      <div className="space-y-4 text-xs">
        {/* Service Selector + Sample Loaders */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div>
            <label className="block text-[11px] font-medium text-[#94A3B8] mb-1.5">
              Integrated Service Source
            </label>
            <div className="flex items-center gap-1.5 flex-wrap">
              {SERVICE_OPTIONS.map((opt) => {
                const active = serviceOverride === opt;
                return (
                  <button
                    key={opt}
                    type="button"
                    onClick={() => setServiceOverride(opt)}
                    className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-[#3B82F6] text-white'
                        : 'bg-[#0E1524] border border-[#1F2A3F] text-[#CBD5E1] hover:border-[#3B82F6]'
                    }`}
                  >
                    {opt === 'Auto' ? 'Auto-Detect' : opt}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label className="block text-[11px] font-medium text-[#94A3B8] mb-1.5">
              Load Example Export (Training Format)
            </label>
            <div className="flex items-center gap-2 flex-wrap">
              {(['Huawei WAF', 'GCP', 'SentinelOne'] as IntegratedService[]).map((svc) => (
                <button
                  key={svc}
                  type="button"
                  onClick={() => handleLoadSample(svc)}
                  className="px-2.5 py-1.5 rounded-md bg-[#0E1524] border border-[#1F2A3F] hover:border-[#60A5FA] text-[#60A5FA] whitespace-nowrap"
                >
                  {svc} Sample
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* File Upload & Raw Paste Area */}
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <label htmlFor="securonix-raw" className="text-[11px] font-medium text-[#94A3B8]">
              Securonix Export Payload {fileName ? `· ${fileName}` : ''}
            </label>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="px-3 py-1.5 rounded-md bg-[#172033] border border-[#2D3C59] hover:border-[#3B82F6] text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>Upload CSV / JSON / LOG</span>
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.csv,.txt,.log"
              onChange={handleFileUpload}
              className="hidden"
            />
          </div>

          <textarea
            id="securonix-raw"
            rows={7}
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            placeholder='Paste Securonix JSON array/object, CSV with headers (eventTime, policyName, threatName, riskScore, sourceAddress, hostName, accountName, message), or CEF / key=value log lines...'
            className="w-full px-3 py-2.5 font-mono text-[11px] bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#E2E8F0] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
          />
        </div>

        {/* Import Options */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-3 rounded-md bg-[#0E1524] border border-[#1F2A3F]">
          <label className="flex items-start gap-2.5 cursor-pointer">
            <input
              type="checkbox"
              checked={createAlerts}
              onChange={(e) => setCreateAlerts(e.target.checked)}
              className="mt-0.5 accent-[#3B82F6]"
            />
            <span>
              <span className="block font-medium text-[#F1F5F9]">
                Also create Security Alerts for triage
              </span>
              <span className="block text-[11px] text-[#94A3B8]">
                Adds matching rows into Alert Management and links them to SIEM Events.
              </span>
            </span>
          </label>

          <div>
            <label className="block text-[11px] text-[#94A3B8] mb-1">
              Promote to Alerts Threshold
            </label>
            <select
              disabled={!createAlerts}
              value={alertMinSeverity}
              onChange={(e) => setAlertMinSeverity(e.target.value as Severity | 'All')}
              className="w-full px-2.5 py-1.5 bg-[#0B101B] border border-[#1F2A3F] rounded-md text-[#F1F5F9] disabled:opacity-40"
            >
              <option value="All">All imported rows</option>
              <option value="Medium">Medium, High & Critical</option>
              <option value="High">High & Critical only</option>
              <option value="Critical">Critical only</option>
            </select>
          </div>
        </div>

        {/* Parse Warnings */}
        {rawText.trim() && parsed.warnings.length > 0 && (
          <div className="p-3 rounded-md bg-[#1F1C10] border border-[#EAB308]/40 text-[11px] text-[#FACC15] space-y-1">
            {parsed.warnings.map((w, i) => (
              <p key={i}>{w}</p>
            ))}
          </div>
        )}

        {/* Live Parsed Preview */}
        {parsed.rows.length > 0 && (
          <div className="border border-[#1F2A3F] rounded-md overflow-hidden">
            <div className="px-3.5 py-2 bg-[#0E1524] border-b border-[#1F2A3F] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
              <span>
                Detected <span className="font-mono text-[#F1F5F9] tabular-nums">{parsed.rows.length}</span>{' '}
                record{parsed.rows.length === 1 ? '' : 's'} · Format:{' '}
                <span className="text-[#E2E8F0]">{parsed.format}</span>
              </span>
              <span>
                Services:{' '}
                <span className="text-[#60A5FA]">{servicesInPreview.join(', ')}</span>
              </span>
            </div>

            <div className="overflow-x-auto max-h-52">
              <table className="w-full text-left text-[11px]">
                <thead>
                  <tr className="border-b border-[#1F2A3F] text-[#64748B] bg-[#0B101B]">
                    <th className="py-2 px-3 font-medium whitespace-nowrap">Service</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">Severity</th>
                    <th className="py-2 px-3 font-medium">Title / Rule</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">Source IP</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">Host / Asset</th>
                    <th className="py-2 px-3 font-medium whitespace-nowrap">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2A3F]">
                  {previewRows.map((row) => (
                    <tr key={row.tempId} className="bg-[#111827]">
                      <td className="py-2 px-3 text-[#60A5FA] whitespace-nowrap font-medium">
                        {row.service}
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <SeverityLabel severity={row.severity} />
                      </td>
                      <td className="py-2 px-3 max-w-[240px]">
                        <p className="text-[#F1F5F9] truncate">{row.title}</p>
                        <p className="font-mono text-[10px] text-[#64748B] truncate">
                          {row.detectionRule}
                        </p>
                      </td>
                      <td className="py-2 px-3 font-mono text-[#CBD5E1] whitespace-nowrap">
                        {row.sourceIp}
                      </td>
                      <td className="py-2 px-3 font-mono text-[#CBD5E1] whitespace-nowrap max-w-[160px] truncate">
                        {row.hostname}
                      </td>
                      <td className="py-2 px-3 font-mono text-[#94A3B8] tabular-nums whitespace-nowrap">
                        {formatTimestamp(row.timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {parsed.rows.length > previewRows.length && (
              <div className="px-3.5 py-1.5 bg-[#0E1524] border-t border-[#1F2A3F] text-[11px] text-[#64748B]">
                Showing first {previewRows.length} of {parsed.rows.length} records.
              </div>
            )}
          </div>
        )}

        {/* Footer Buttons */}
        <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#1F2A3F]">
          <button
            type="button"
            onClick={handleClose}
            className="px-4 py-2 rounded-md border border-[#1F2A3F] text-[#CBD5E1] hover:bg-[#172033]"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={parsed.rows.length === 0}
            onClick={handleCommitImport}
            className="px-4 py-2 rounded-md bg-[#3B82F6] hover:bg-[#2563EB] disabled:opacity-40 text-white font-medium inline-flex items-center gap-1.5"
          >
            <FileUp className="w-3.5 h-3.5" />
            <span>
              Import {parsed.rows.length > 0 ? `${parsed.rows.length} Record${parsed.rows.length === 1 ? '' : 's'}` : 'Data'}
            </span>
          </button>
        </div>
      </div>
    </ModalDialog>
  );
};
