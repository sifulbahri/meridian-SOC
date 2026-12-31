import {
  AlertStatus,
  EventVerdict,
  IncidentStatus,
  IocType,
  Severity,
  SiemEvent,
  SiemPlatform,
  EventSourceType,
  ThreatIntelDossier,
} from '../types/soc';

export const SEVERITY_ORDER: Record<Severity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

export function severityColor(severity: Severity | 'Informational'): string {
  switch (severity) {
    case 'Critical':
      return '#EF4444';
    case 'High':
      return '#F97316';
    case 'Medium':
      return '#EAB308';
    case 'Low':
      return '#22C55E';
    default:
      return '#64748B';
  }
}

export function severityTextClass(severity: Severity | 'Informational'): string {
  switch (severity) {
    case 'Critical':
      return 'text-[#F87171]';
    case 'High':
      return 'text-[#FB923C]';
    case 'Medium':
      return 'text-[#FACC15]';
    case 'Low':
      return 'text-[#4ADE80]';
    default:
      return 'text-[#94A3B8]';
  }
}

export function alertStatusTextClass(status: AlertStatus): string {
  switch (status) {
    case 'New':
      return 'text-[#60A5FA]';
    case 'Investigating':
      return 'text-[#FACC15]';
    case 'True Positive':
      return 'text-[#F87171]';
    case 'False Positive':
      return 'text-[#94A3B8]';
    case 'Escalated':
      return 'text-[#FB923C]';
    case 'Resolved':
      return 'text-[#4ADE80]';
  }
}

export function eventVerdictTextClass(verdict: EventVerdict = 'Unreviewed'): string {
  switch (verdict) {
    case 'Suspicious':
      return 'text-[#FB923C]';
    case 'Evidence':
      return 'text-[#F87171]';
    case 'Benign':
      return 'text-[#4ADE80]';
    default:
      return 'text-[#94A3B8]';
  }
}

export function incidentStatusTextClass(status: IncidentStatus): string {
  switch (status) {
    case 'New':
    case 'Open':
      return 'text-[#60A5FA]';
    case 'Investigating':
      return 'text-[#FACC15]';
    case 'Pending Escalation':
      return 'text-[#FBBF24]';
    case 'Escalated to L2':
      return 'text-[#FB923C]';
    case 'Resolved':
    case 'Closed':
      return 'text-[#4ADE80]';
  }
}

export function formatRelativeTime(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.max(0, Math.floor(diffMs / 60_000));
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

export function formatTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function detectIocType(raw: string): IocType {
  const value = raw.trim();
  if (/^https?:\/\//i.test(value)) return 'URL';
  if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(value)) return 'IP';
  if (/^[a-fA-F0-9]{64}$/.test(value)) return 'SHA256';
  if (/^[a-fA-F0-9]{40}$/.test(value)) return 'SHA1';
  if (/^[a-fA-F0-9]{32}$/.test(value)) return 'MD5';
  return 'Domain';
}

function deterministicHash(str: string): number {
  let hash = 2166136261;
  for (let i = 0; i < str.length; i++) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return Math.abs(hash);
}

/**
 * Generates a clearly labeled SIMULATED Threat Intelligence dossier for training
 * when an analyst queries any arbitrary IP, domain, URL, or file hash.
 */
export function buildSimulatedDossier(rawIndicator: string): ThreatIntelDossier {
  const indicator = rawIndicator.trim();
  const type = detectIocType(indicator);
  const seed = deterministicHash(indicator.toLowerCase());
  const isInternalIp =
    type === 'IP' &&
    (indicator.startsWith('10.') ||
      indicator.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(indicator));

  const suspiciousKeywords =
    /(evil|mal|c2|beacon|drop|phish|update|xyz|top|ru|payload|rat|loader|login-verify)/i.test(
      indicator
    );

  let riskLevel: Severity | 'Informational' = 'Low';
  let malicious = seed % 4;
  let suspicious = seed % 3;
  let abuseScore = 4 + (seed % 18);

  if (isInternalIp) {
    riskLevel = 'Informational';
    malicious = 0;
    suspicious = 0;
    abuseScore = 0;
  } else if (suspiciousKeywords || seed % 11 === 0) {
    riskLevel = 'Critical';
    malicious = 18 + (seed % 26);
    suspicious = 4 + (seed % 6);
    abuseScore = 82 + (seed % 17);
  } else if (seed % 4 === 0) {
    riskLevel = 'High';
    malicious = 8 + (seed % 12);
    suspicious = 3 + (seed % 5);
    abuseScore = 60 + (seed % 25);
  } else if (seed % 3 === 0) {
    riskLevel = 'Medium';
    malicious = 2 + (seed % 5);
    suspicious = 2 + (seed % 4);
    abuseScore = 25 + (seed % 30);
  }

  const totalEngines = type === 'IP' || type === 'Domain' ? 94 : 74;
  const harmless = Math.max(0, Math.floor((totalEngines - malicious - suspicious) * 0.65));
  const undetected = Math.max(0, totalEngines - malicious - suspicious - harmless);

  const countries = [
    { code: 'DE', name: 'Germany', isp: 'Simulated Transit GmbH' },
    { code: 'NL', name: 'Netherlands', isp: 'Simulated Cloud Hosting BV' },
    { code: 'US', name: 'United States', isp: 'Simulated Data Services LLC' },
    { code: 'SG', name: 'Singapore', isp: 'Simulated Asia Backbone Pte' },
    { code: 'RO', name: 'Romania', isp: 'Simulated Edge Telecom SA' },
  ];
  const geo = isInternalIp
    ? { code: 'INT', name: 'RFC1918 Private Network', isp: 'Internal Corporate LAN' }
    : countries[seed % countries.length];

  const categories =
    riskLevel === 'Critical'
      ? ['Malware Staging', 'Suspicious Indicator', 'Training High-Risk']
      : riskLevel === 'High'
        ? ['Suspicious Activity', 'Scanner/Relay']
        : riskLevel === 'Medium'
          ? ['Low-Confidence Watchlist', 'Unverified Host']
          : isInternalIp
            ? ['Internal Asset']
            : ['Clean / Unobserved'];

  const nowIso = new Date().toISOString();

  return {
    id: `ti-sim-${seed}`,
    indicator,
    type,
    riskLevel,
    riskSummary: isInternalIp
      ? 'SIMULATED: Private RFC1918 internal IP address. External reputation scoring is not applicable; review internal SIEM and asset inventory.'
      : `SIMULATED: Synthetic training profile generated deterministically for ${type} indicator "${indicator}". Do not treat as live VirusTotal or AbuseIPDB intelligence.`,
    lastQueried: nowIso,
    simulated: true,
    virusTotal: {
      reputationScore: isInternalIp ? 0 : Math.max(-98, Math.min(25, 18 - malicious * 4 - suspicious * 2)),
      malicious,
      suspicious,
      harmless,
      undetected,
      totalEngines,
      categories,
      firstSeen: '2026-06-14',
      lastAnalysis: nowIso.slice(0, 10),
      vendors: [
        {
          engine: 'Simulated-Engine-Alpha',
          verdict: malicious > 5 ? 'malicious' : suspicious > 2 ? 'suspicious' : 'clean',
          category: categories[0],
        },
        {
          engine: 'Simulated-NetGuard',
          verdict: malicious > 10 ? 'malicious' : malicious > 2 ? 'suspicious' : 'undetected',
          category: riskLevel === 'Critical' ? 'c2-indicator' : 'heuristic',
        },
        {
          engine: 'Simulated-ThreatLens',
          verdict: suspicious > 1 ? 'suspicious' : 'clean',
          category: isInternalIp ? 'private-ip' : 'reputation',
        },
        {
          engine: 'Simulated-CoreAV',
          verdict: malicious > 14 ? 'malicious' : 'clean',
          category: malicious > 14 ? 'malware' : 'clean',
        },
      ],
    },
    abuseIpDb:
      type === 'IP'
        ? {
            abuseConfidenceScore: abuseScore,
            totalReports: isInternalIp ? 0 : Math.floor(abuseScore * 3.8),
            distinctUsers: isInternalIp ? 0 : Math.max(1, Math.floor(abuseScore * 0.72)),
            countryCode: geo.code,
            countryName: geo.name,
            isp: geo.isp,
            domain: isInternalIp ? 'internal.corp.local' : `node-${seed % 99}.example`,
            usageType: isInternalIp ? 'Private Network' : 'Data Center/Web Hosting/Transit',
            isWhitelisted: isInternalIp,
            lastReportedAt: isInternalIp ? 'N/A' : new Date(Date.now() - (seed % 360) * 60_000).toISOString(),
          }
        : undefined,
    relatedIndicators: isInternalIp ? [] : [`${indicator.slice(0, 18)}`, 'Training Reference Dataset'],
    analystNotes: [],
    findings: isInternalIp
      ? ['RFC1918 address excluded from public threat reputation scoring.', 'Check internal CMDB ownership and firewall logs.']
      : [
          `SIMULATED VT ratio: ${malicious}/${totalEngines} malicious, ${suspicious} suspicious.`,
          ...(type === 'IP'
            ? [`SIMULATED AbuseIPDB confidence: ${abuseScore}% (${geo.name}).`]
            : []),
          'Verify findings against real enterprise threat feeds in production environments.',
        ],
  };
}

export function generateSimulatedSiemEvent(): SiemEvent {
  const platforms: SiemPlatform[] = [
    'Microsoft Sentinel',
    'Wazuh',
    'Splunk',
    'IBM QRadar',
    'Securonix',
  ];
  const templates: Array<{
    sourceType: EventSourceType;
    severity: Severity;
    eventType: string;
    summary: string;
    hostname: string;
    username: string;
    sourceIp: string;
    destinationIp: string;
    rawLog: string;
  }> = [
    {
      sourceType: 'Firewall',
      severity: 'Medium',
      eventType: 'OutboundBlock',
      summary: 'Outbound DNS query to newly observed .xyz domain blocked by policy',
      hostname: 'FW-EDGE-01',
      username: 'CORP\\j.alvarez',
      sourceIp: '10.24.18.42',
      destinationIp: '198.51.100.23',
      rawLog: 'action=block proto=udp dport=53 query=metrics-upd.xyz rule=block-nrd',
    },
    {
      sourceType: 'Authentication',
      severity: 'High',
      eventType: 'AuthFailure',
      summary: 'Repeated SSH key failures targeting jump host LNX-BASTION-01',
      hostname: 'LNX-BASTION-01',
      username: 'admin',
      sourceIp: '45.155.205.93',
      destinationIp: '10.30.1.5',
      rawLog: 'sshd[8821]: Failed publickey for invalid user admin from 45.155.205.93 port 54012',
    },
    {
      sourceType: 'Endpoint',
      severity: 'Low',
      eventType: 'ProcessCreate',
      summary: 'Scheduled inventory script executed by SYSTEM on WKSTN-OPS-019',
      hostname: 'WKSTN-OPS-019',
      username: 'NT AUTHORITY\\SYSTEM',
      sourceIp: '10.24.12.19',
      destinationIp: '10.24.12.19',
      rawLog: 'EventID=1 Image=C:\\Windows\\System32\\cscript.exe Parent=services.exe',
    },
    {
      sourceType: 'Windows Server',
      severity: 'Medium',
      eventType: 'PrivilegeUse',
      summary: 'Special privileges assigned to new administrative session on SRV-DC01',
      hostname: 'SRV-DC01',
      username: 'CORP\\svc_backup',
      sourceIp: '10.10.2.15',
      destinationIp: '10.10.1.10',
      rawLog: 'EventID=4672 SubjectUserName=svc_backup PrivilegeList=SeBackupPrivilege',
    },
    {
      sourceType: 'Linux Server',
      severity: 'High',
      eventType: 'IntegrityAlert',
      summary: 'Unexpected modification detected in /etc/cron.d/ on LNX-APP-03',
      hostname: 'LNX-APP-03',
      username: 'root',
      sourceIp: '10.30.8.14',
      destinationIp: '10.30.8.14',
      rawLog: 'syscheck: File /etc/cron.d/sync_job modified mode=644 uid=0',
    },
    {
      sourceType: 'Network Device',
      severity: 'Low',
      eventType: 'LinkState',
      summary: 'Routine interface health check passed on SW-DMZ-CORE-01',
      hostname: 'SW-DMZ-CORE-01',
      username: 'svc_netops',
      sourceIp: '10.50.0.1',
      destinationIp: '10.50.0.20',
      rawLog: 'snmp: IF-MIB::ifOperStatus GigabitEthernet1/0/12 up(1)',
    },
  ];

  const tpl = templates[Math.floor(Math.random() * templates.length)];
  const platform = platforms[Math.floor(Math.random() * platforms.length)];
  return {
    id: `EVT-${Math.floor(9100 + Math.random() * 8800)}`,
    timestamp: new Date().toISOString(),
    platform,
    ...tpl,
    simulated: true,
  };
}

export function exportToCsv(filename: string, headers: string[], rows: Array<Array<string | number | undefined>>) {
  const escape = (val: string | number | undefined) => {
    const str = String(val ?? '');
    if (/[",\n]/.test(str)) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  };
  const csv = [headers.map(escape).join(','), ...rows.map((r) => r.map(escape).join(','))].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function nextSequentialId(prefix: string, existingIds: string[], fallbackStart: number): string {
  const nums = existingIds
    .map((id) => {
      const m = id.match(/(\d+)$/);
      return m ? parseInt(m[1], 10) : 0;
    })
    .filter((n) => n > 0);
  const max = nums.length ? Math.max(...nums) : fallbackStart;
  return `${prefix}-${String(max + 1).padStart(4, '0')}`;
}

export function parseRawLogFields(rawLog: string): Array<{ key: string; value: string }> {
  const trimmed = rawLog.trim();
  if (!trimmed) return [];

  // 1. JSON log payload
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const entries: Array<{ key: string; value: string }> = [];
        const flatten = (obj: Record<string, unknown>, prefix = '') => {
          for (const [k, v] of Object.entries(obj)) {
            const fullKey = prefix ? `${prefix}.${k}` : k;
            if (v && typeof v === 'object' && !Array.isArray(v)) {
              flatten(v as Record<string, unknown>, fullKey);
            } else if (Array.isArray(v)) {
              entries.push({ key: fullKey, value: JSON.stringify(v) });
            } else {
              entries.push({ key: fullKey, value: String(v ?? '') });
            }
          }
        };
        flatten(parsed as Record<string, unknown>);
        if (entries.length > 0) return entries.slice(0, 40);
      }
    } catch {
      // Fall through to KV / regex parsing
    }
  }

  // 2. CEF header + extension
  const fields: Array<{ key: string; value: string }> = [];
  let kvSource = trimmed;
  if (trimmed.startsWith('CEF:')) {
    const parts = trimmed.split('|');
    if (parts.length >= 7) {
      fields.push({ key: 'CEF.Version', value: parts[0].replace(/^CEF:/, '') });
      fields.push({ key: 'CEF.Vendor', value: parts[1] });
      fields.push({ key: 'CEF.Product', value: parts[2] });
      fields.push({ key: 'CEF.DeviceVersion', value: parts[3] });
      fields.push({ key: 'CEF.SignatureID', value: parts[4] });
      fields.push({ key: 'CEF.Name', value: parts[5] });
      fields.push({ key: 'CEF.Severity', value: parts[6] });
      kvSource = parts.slice(7).join('|');
    }
  }

  // 3. Key=Value pairs (supports quoted values)
  const kvRegex = /([A-Za-z0-9_.-]+)=("[^"]*"|'[^']*'|[^\s;|]+)/g;
  let match: RegExpExecArray | null;
  while ((match = kvRegex.exec(kvSource)) !== null) {
    const cleanVal = match[2].replace(/^["']|["']$/g, '');
    fields.push({ key: match[1], value: cleanVal });
    if (fields.length >= 40) break;
  }

  return fields;
}

export function extractEventIocs(evt: SiemEvent): Array<{ value: string; type: IocType }> {
  const seen = new Set<string>();
  const results: Array<{ value: string; type: IocType }> = [];

  const add = (raw: string) => {
    const val = raw.trim().replace(/[.,;:'")\]}>]+$/g, '');
    if (!val || val === '-' || val === 'N/A' || val === 'Unknown') return;
    const key = val.toLowerCase();
    if (seen.has(key)) return;
    const type = detectIocType(val);
    seen.add(key);
    results.push({ value: val, type });
  };

  if (evt.sourceIp) add(evt.sourceIp);
  if (evt.destinationIp) add(evt.destinationIp);

  const text = `${evt.summary} ${evt.rawLog}`;

  // URLs
  for (const m of text.match(/https?:\/\/[^\s"'<>]+/gi) || []) {
    add(m);
  }
  // IPv4
  for (const m of text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []) {
    add(m);
  }
  // Hashes (SHA256, SHA1, MD5)
  for (const m of text.match(/\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b/g) || []) {
    add(m);
  }
  // Domains (avoid filenames/extensions like .exe, .ps1, .dll, .log, .conf, .json, .txt)
  const domainMatches =
    text.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gov|edu|xyz|top|ru|cn|info|biz|co|me|dev|app|cloud|site|online|local)\b/gi) || [];
  for (const m of domainMatches) {
    if (!/^(?:25[0-5]|2[0-4]\d|1?\d?\d)\./.test(m)) {
      add(m);
    }
  }

  return results.slice(0, 16);
}
