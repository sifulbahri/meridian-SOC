import {
  IntegratedService,
  SecurityAlert,
  Severity,
  SiemEvent,
} from '../types/soc';
import { SEVERITY_ORDER } from './socHelpers';

export interface ParsedSecuronixRow {
  tempId: string;
  externalId?: string;
  timestamp: string;
  service: IntegratedService;
  severity: Severity;
  title: string;
  detectionRule: string;
  description: string;
  category: string;
  eventType: string;
  sourceIp: string;
  sourcePort: number;
  destinationIp: string;
  destinationPort: number;
  username: string;
  hostname: string;
  processName: string;
  parentProcess: string;
  commandLine: string;
  domain?: string;
  url?: string;
  fileHash?: string;
  mitreTactic: string;
  mitreTechniqueId: string;
  mitreTechniqueName: string;
  rawLog: string;
}

export interface ParseSecuronixResult {
  format: 'JSON' | 'CSV' | 'Key-Value / CEF';
  rows: ParsedSecuronixRow[];
  warnings: string[];
}

export const SAMPLE_SECURONIX_PAYLOADS: Record<IntegratedService, string> = {
  'Huawei WAF': JSON.stringify(
    [
      {
        eventTime: '2026-12-30T15:52:10Z',
        datasource: 'Huawei Cloud WAF',
        policyName: 'SNX-HWAF-SQLI-BLOCK-104',
        threatName: 'SQL Injection Attempt Blocked by Huawei WAF',
        riskScore: 88,
        category: 'Web Application Attack',
        action: 'block',
        sourceAddress: '185.220.101.47',
        sourcePort: 54321,
        destinationAddress: '203.0.113.45',
        destinationPort: 443,
        hostName: 'api.corp-portal.example',
        accountName: 'anonymous',
        requestUrl: 'https://api.corp-portal.example/v1/orders?id=1%20UNION%20SELECT%20password%20FROM%20users--',
        mitreTactic: 'Initial Access',
        mitreTechniqueId: 'T1190',
        mitreTechniqueName: 'Exploit Public-Facing Application',
        message: 'Huawei WAF rule 040021 detected union-based SQL injection signature in query parameter "id". Action: block.',
      },
      {
        eventTime: '2026-12-30T15:55:02Z',
        datasource: 'Huawei Cloud WAF',
        policyName: 'SNX-HWAF-CC-RATE-202',
        threatName: 'HTTP Flood / CC Rate Limit Triggered on Checkout',
        riskScore: 62,
        category: 'DDoS / Rate Limit',
        action: 'captcha',
        sourceAddress: '45.155.205.93',
        sourcePort: 41200,
        destinationAddress: '203.0.113.45',
        destinationPort: 443,
        hostName: 'shop.corp-portal.example',
        accountName: 'anonymous',
        requestUrl: 'https://shop.corp-portal.example/checkout',
        mitreTactic: 'Impact',
        mitreTechniqueId: 'T1498',
        mitreTechniqueName: 'Network Denial of Service',
        message: 'Huawei WAF anti-CC engine challenged 420 req/min burst from single source IP.',
      },
    ],
    null,
    2
  ),
  GCP: JSON.stringify(
    [
      {
        eventTime: '2026-12-30T15:48:33Z',
        datasource: 'Google Cloud Audit Logs',
        policyName: 'SNX-GCP-IAM-OWNER-GRANT-019',
        threatName: 'Privileged IAM Role Granted to External Account',
        riskScore: 93,
        category: 'Privilege Escalation',
        sourceAddress: '185.107.56.21',
        destinationAddress: '34.117.59.81',
        hostName: 'gcp-prod-billing-01',
        accountName: 'ext-contractor@external.example',
        processName: 'cloudresourcemanager.googleapis.com',
        commandLine: 'SetIamPolicy roles/owner member=user:ext-contractor@external.example',
        mitreTactic: 'Privilege Escalation',
        mitreTechniqueId: 'T1098.003',
        mitreTechniqueName: 'Account Manipulation: Additional Cloud Roles',
        message: 'GCP Cloud Audit Log recorded SetIamPolicy adding external user to roles/owner on project gcp-prod-billing-01.',
      },
      {
        eventTime: '2026-12-30T15:50:19Z',
        datasource: 'GCP VPC Flow / Cloud Storage',
        policyName: 'SNX-GCP-GCS-PUBLIC-BUCKET-044',
        threatName: 'Cloud Storage Bucket Exposed to allUsers',
        riskScore: 76,
        category: 'Data Exposure',
        sourceAddress: '10.128.0.14',
        destinationAddress: '172.217.16.208',
        hostName: 'gcs://prod-finance-exports',
        accountName: 'svc-data-pipeline@prod.iam.gserviceaccount.com',
        processName: 'storage.googleapis.com',
        commandLine: 'storage.buckets.setIamPolicy allUsers -> roles/storage.objectViewer',
        mitreTactic: 'Collection',
        mitreTechniqueId: 'T1530',
        mitreTechniqueName: 'Data from Cloud Storage',
        message: 'IAM policy update granted anonymous public read access to bucket prod-finance-exports.',
      },
    ],
    null,
    2
  ),
  SentinelOne: JSON.stringify(
    [
      {
        eventTime: '2026-12-30T15:44:05Z',
        datasource: 'SentinelOne Singularity EDR',
        policyName: 'SNX-S1-MALWARE-RANSOM-007',
        threatName: 'SentinelOne Blocked Suspicious Ransomware Behavior',
        riskScore: 96,
        category: 'Malware Detection',
        sourceAddress: '10.24.19.88',
        destinationAddress: '193.142.146.55',
        hostName: 'WKSTN-ACC-088',
        accountName: 'CORP\\e.mendez',
        processName: 'vssadmin.exe',
        parentProcess: 'invoice_updater.exe',
        commandLine: 'vssadmin.exe delete shadows /all /quiet',
        fileHash: '6f2a9c4d1e8b3a7f5029c4d8e1a6b7f3c9d0e2a4b6c8d1e3f5a7b9c0d2e4f6a8',
        mitreTactic: 'Impact',
        mitreTechniqueId: 'T1490',
        mitreTechniqueName: 'Inhibit System Recovery',
        message: 'SentinelOne Behavioral AI flagged shadow copy deletion attempt spawned by unsigned binary invoice_updater.exe. Status: mitigated (kill/quarantine).',
      },
      {
        eventTime: '2026-12-30T15:47:21Z',
        datasource: 'SentinelOne Singularity EDR',
        policyName: 'SNX-S1-LSASS-READ-031',
        threatName: 'Credential Dumping Access Attempt on LSASS',
        riskScore: 84,
        category: 'Credential Access',
        sourceAddress: '10.24.30.115',
        destinationAddress: '10.24.30.115',
        hostName: 'WKSTN-DEV-115',
        accountName: 'CORP\\l.tanaka',
        processName: 'procdump64.exe',
        parentProcess: 'powershell.exe',
        commandLine: 'procdump64.exe -accepteula -ma lsass.exe C:\\Temp\\lsass.dmp',
        mitreTactic: 'Credential Access',
        mitreTechniqueId: 'T1003.001',
        mitreTechniqueName: 'OS Credential Dumping: LSASS Memory',
        message: 'SentinelOne agent detected suspicious process read handle requesting PROCESS_VM_READ against lsass.exe.',
      },
    ],
    null,
    2
  ),
};

function pickString(obj: Record<string, unknown>, keys: string[]): string {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim()) return val.trim();
    if (typeof val === 'number' && Number.isFinite(val)) return String(val);
    // case-insensitive fallback
    const matchKey = Object.keys(obj).find((k) => k.toLowerCase() === key.toLowerCase());
    if (matchKey) {
      const mVal = obj[matchKey];
      if (typeof mVal === 'string' && mVal.trim()) return mVal.trim();
      if (typeof mVal === 'number' && Number.isFinite(mVal)) return String(mVal);
    }
  }
  return '';
}

function normalizeSeverity(rawSev: string, rawScore: string): Severity {
  const s = rawSev.toLowerCase();
  if (s.includes('crit') || s === 'p1' || s === 'severe') return 'Critical';
  if (s.includes('high') || s === 'p2') return 'High';
  if (s.includes('med') || s.includes('warn') || s === 'p3') return 'Medium';
  if (s.includes('low') || s.includes('info') || s === 'p4') return 'Low';

  const score = Number(rawScore);
  if (Number.isFinite(score) && score > 0) {
    if (score >= 85 || (score <= 10 && score >= 9)) return 'Critical';
    if (score >= 65 || (score <= 10 && score >= 7)) return 'High';
    if (score >= 40 || (score <= 10 && score >= 4)) return 'Medium';
    return 'Low';
  }
  return 'Medium';
}

function normalizeTimestamp(raw: string): string {
  if (!raw) return new Date().toISOString();
  const num = Number(raw);
  if (Number.isFinite(num) && num > 1_000_000_000) {
    const ms = num > 100_000_000_000 ? num : num * 1000;
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  const d = new Date(raw);
  if (!Number.isNaN(d.getTime())) return d.toISOString();
  return new Date().toISOString();
}

export function detectIntegratedService(
  rawText: string,
  override: IntegratedService | 'Auto'
): IntegratedService {
  if (override !== 'Auto') return override;
  const t = rawText.toLowerCase();
  if (
    t.includes('huawei') ||
    t.includes('hwaf') ||
    t.includes('waf') ||
    t.includes('anti-cc') ||
    t.includes('sql injection')
  ) {
    return 'Huawei WAF';
  }
  if (
    t.includes('sentinelone') ||
    t.includes('singularity') ||
    t.includes('s1-') ||
    t.includes('lsass') ||
    t.includes('vssadmin') ||
    t.includes('edr')
  ) {
    return 'SentinelOne';
  }
  if (
    t.includes('gcp') ||
    t.includes('google cloud') ||
    t.includes('googleapis') ||
    t.includes('setiampolicy') ||
    t.includes('cloud audit') ||
    t.includes('gcs://') ||
    t.includes('bigquery')
  ) {
    return 'GCP';
  }
  return 'GCP';
}

function defaultMitreForService(service: IntegratedService): {
  tactic: string;
  id: string;
  name: string;
} {
  if (service === 'Huawei WAF') {
    return {
      tactic: 'Initial Access',
      id: 'T1190',
      name: 'Exploit Public-Facing Application',
    };
  }
  if (service === 'SentinelOne') {
    return {
      tactic: 'Execution',
      id: 'T1204.002',
      name: 'User Execution: Malicious File',
    };
  }
  return {
    tactic: 'Persistence',
    id: 'T1098.003',
    name: 'Account Manipulation: Additional Cloud Roles',
  };
}

function recommendedStepsForService(service: IntegratedService, sourceIp: string): string[] {
  if (service === 'Huawei WAF') {
    return [
      `Review Huawei WAF attack signature, HTTP request URI, and blocked/challenged status.`,
      `Enrich attacker IP ${sourceIp} in Threat Intelligence for scanner or botnet reputation.`,
      'Verify whether any requests bypassed WAF rules and returned HTTP 200/500 responses on backend logs.',
      'Recommend rate-limiting or IP blacklist tuning if repeated bursts continue.',
    ];
  }
  if (service === 'SentinelOne') {
    return [
      'Inspect SentinelOne storyline, process tree, and mitigation status (detected vs mitigated).',
      'Check file hash reputation in Threat Intelligence and verify binary digital signature.',
      'Search fleet telemetry for matching process names, command lines, or SHA256 hashes.',
      'Escalate immediately to SOC L2 if persistence, LSASS access, or ransomware indicators remain active.',
    ];
  }
  return [
    'Review the full GCP Cloud Audit Log protoPayload including caller IP, principalEmail, and methodName.',
    'Confirm whether the IAM, firewall, or storage policy change aligns with an approved change ticket.',
    'Check Cloud Asset Inventory for unintended public exposure (e.g., allUsers or roles/owner).',
    'Escalate to SOC L2 if unauthorized privilege escalation or data exposure is confirmed.',
  ];
}

function recordToRow(
  obj: Record<string, unknown>,
  rawFallback: string,
  index: number,
  overrideService: IntegratedService | 'Auto'
): ParsedSecuronixRow {
  const combinedHint = `${JSON.stringify(obj)} ${rawFallback}`;
  const service = detectIntegratedService(combinedHint, overrideService);
  const mitreDefault = defaultMitreForService(service);

  const rawTime = pickString(obj, [
    'eventTime',
    'timestamp',
    'datetime',
    'time',
    'createdAt',
    'generationtime',
    'receiveTimestamp',
  ]);
  const rawSeverity = pickString(obj, ['severity', 'level', 'priority', 'criticality']);
  const rawRiskScore = pickString(obj, ['riskScore', 'riskscore', 'risk_score', 'score']);
  const severity = normalizeSeverity(rawSeverity, rawRiskScore);

  const title =
    pickString(obj, ['threatName', 'title', 'policyName', 'policyname', 'alertName', 'name', 'eventType']) ||
    `${service} Securonix Event #${index + 1}`;
  const detectionRule =
    pickString(obj, ['policyName', 'policyname', 'ruleName', 'ruleId', 'rule', 'signature']) ||
    `SNX-${service.replace(/\s+/g, '').toUpperCase()}-MANUAL-${String(index + 1).padStart(3, '0')}`;
  const description =
    pickString(obj, ['message', 'description', 'summary', 'details', 'threatDescription', 'action']) ||
    `Manually imported Securonix event from ${service}.`;
  const sourceIp =
    pickString(obj, ['sourceAddress', 'sourceIp', 'src', 'src_ip', 'ipaddress', 'clientIp', 'callerIp']) ||
    '0.0.0.0';
  const destinationIp =
    pickString(obj, ['destinationAddress', 'destinationIp', 'dst', 'dst_ip', 'targetIp', 'serverIp']) ||
    '0.0.0.0';
  const sourcePort = Number(pickString(obj, ['sourcePort', 'spt', 'src_port'])) || 0;
  const destinationPort = Number(pickString(obj, ['destinationPort', 'dpt', 'dst_port'])) || 443;
  const username =
    pickString(obj, ['accountName', 'accountname', 'username', 'user', 'suser', 'principalEmail', 'actor']) ||
    'unknown';
  const hostname =
    pickString(obj, [
      'hostName',
      'hostname',
      'resourceName',
      'resourcename',
      'dhost',
      'deviceName',
      'domain',
      'project',
    ]) || `${service.toLowerCase().replace(/\s+/g, '-')}-asset`;
  const processName =
    pickString(obj, ['processName', 'process', 'app', 'methodName', 'serviceName', 'filePath']) ||
    (service === 'Huawei WAF' ? 'huawei-waf-engine' : service === 'GCP' ? 'gcp-audit-api' : 'sentinelone-agent');
  const parentProcess = pickString(obj, ['parentProcess', 'parentImage', 'parent']) || 'N/A';
  const commandLine =
    pickString(obj, ['commandLine', 'cmd', 'requestUrl', 'url', 'uri', 'methodName', 'query']) ||
    description;
  const url = pickString(obj, ['requestUrl', 'url', 'uri']) || undefined;
  const fileHash = pickString(obj, ['fileHash', 'sha256', 'sha1', 'md5', 'hash']) || undefined;
  let domain = pickString(obj, ['domain', 'requestHost', 'sni']) || undefined;
  if (!domain && url) {
    try {
      domain = new URL(url).hostname;
    } catch {
      // ignore invalid URL
    }
  }

  const normalizedTime = normalizeTimestamp(rawTime);
  const explicitExternalId = pickString(obj, [
    'id',
    'eventId',
    'eventid',
    'violationId',
    'violationid',
    'alertId',
    'alertid',
    'incidentId',
    'uuid',
  ]);
  const externalId =
    explicitExternalId ||
    `snx:${normalizedTime}|${detectionRule}|${sourceIp}|${destinationIp}|${hostname}|${username}`;

  return {
    tempId: `imp-${Date.now()}-${index}`,
    externalId,
    timestamp: normalizedTime,
    service,
    severity,
    title,
    detectionRule,
    description,
    category: pickString(obj, ['category', 'threatCategory', 'eventCategory']) || `${service} Detection`,
    eventType: pickString(obj, ['eventType', 'action', 'operation', 'type']) || 'SecuronixImport',
    sourceIp,
    sourcePort,
    destinationIp,
    destinationPort,
    username,
    hostname,
    processName,
    parentProcess,
    commandLine,
    domain,
    url,
    fileHash,
    mitreTactic: pickString(obj, ['mitreTactic', 'tactic']) || mitreDefault.tactic,
    mitreTechniqueId: pickString(obj, ['mitreTechniqueId', 'techniqueId', 'mitreId']) || mitreDefault.id,
    mitreTechniqueName: pickString(obj, ['mitreTechniqueName', 'techniqueName']) || mitreDefault.name,
    rawLog: rawFallback || JSON.stringify(obj),
  };
}

function parseCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

function parseKvLine(line: string): Record<string, unknown> {
  const obj: Record<string, unknown> = {};
  const cefParts = line.split('|');
  if (line.startsWith('CEF:') && cefParts.length >= 7) {
    obj.deviceVendor = cefParts[1];
    obj.deviceProduct = cefParts[2];
    obj.policyName = cefParts[4];
    obj.threatName = cefParts[5];
    obj.severity = cefParts[6];
    const ext = cefParts.slice(7).join('|');
    const kvMatches = ext.matchAll(/(\w+)=((?:"[^"]*")|(?:\S+))/g);
    for (const m of kvMatches) {
      obj[m[1]] = m[2].replace(/^"|"$/g, '');
    }
    return obj;
  }

  const kvMatches = line.matchAll(/([a-zA-Z_][\w.-]*)=((?:"[^"]*")|(?:\S+))/g);
  for (const m of kvMatches) {
    obj[m[1]] = m[2].replace(/^"|"$/g, '');
  }
  if (!obj.message) {
    obj.message = line;
  }
  return obj;
}

export function parseSecuronixPayload(
  rawText: string,
  overrideService: IntegratedService | 'Auto'
): ParseSecuronixResult {
  const trimmed = rawText.trim();
  const warnings: string[] = [];
  if (!trimmed) {
    return { format: 'JSON', rows: [], warnings: ['Paste or upload a Securonix JSON, CSV, or CEF/Key-Value export.'] };
  }

  // 1. Try JSON
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      let items: unknown[] = [];
      if (Array.isArray(parsed)) {
        items = parsed;
      } else if (parsed && typeof parsed === 'object') {
        const record = parsed as Record<string, unknown>;
        const container =
          record.events || record.violations || record.results || record.data || record.records;
        items = Array.isArray(container) ? container : [record];
      }
      const rows = items
        .filter((i): i is Record<string, unknown> => Boolean(i) && typeof i === 'object')
        .map((obj, idx) => recordToRow(obj, JSON.stringify(obj), idx, overrideService));
      if (rows.length === 0) {
        warnings.push('JSON parsed successfully, but no event objects were found.');
      }
      return { format: 'JSON', rows, warnings };
    } catch {
      warnings.push('Input started like JSON but failed to parse; attempting line-based parsing.');
    }
  }

  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);

  // 2. Try CSV (first line has commas and looks like headers without key=value syntax)
  if (lines.length >= 2 && lines[0].includes(',') && !lines[0].includes('=')) {
    const headers = parseCsvLine(lines[0]);
    const rows: ParsedSecuronixRow[] = [];
    for (let i = 1; i < lines.length; i++) {
      const vals = parseCsvLine(lines[i]);
      if (vals.length === 1 && !vals[0]) continue;
      const obj: Record<string, unknown> = {};
      headers.forEach((h, colIdx) => {
        obj[h] = vals[colIdx] ?? '';
      });
      rows.push(recordToRow(obj, lines[i], i - 1, overrideService));
    }
    return { format: 'CSV', rows, warnings };
  }

  // 3. Fallback: CEF / Key-Value / raw log lines
  const rows = lines.map((line, idx) => {
    const obj = parseKvLine(line);
    return recordToRow(obj, line, idx, overrideService);
  });
  if (rows.length > 0) {
    warnings.push('Parsed as Key-Value / CEF raw log lines. Review extracted fields before importing.');
  }
  return { format: 'Key-Value / CEF', rows, warnings };
}

export function buildRecordsFromParsedRows(params: {
  rows: ParsedSecuronixRow[];
  batchId: string;
  createAlerts: boolean;
  alertMinSeverity: Severity | 'All';
  existingEventIds: string[];
  existingAlertIds: string[];
  existingExternalIds?: string[];
  importSource?: 'Manual' | 'API Sync' | 'Webhook Push';
}): { events: SiemEvent[]; alerts: SecurityAlert[]; duplicatesSkipped: number } {
  const {
    rows,
    batchId,
    createAlerts,
    alertMinSeverity,
    existingEventIds,
    existingAlertIds,
    existingExternalIds = [],
    importSource = 'Manual',
  } = params;

  const minOrder = alertMinSeverity === 'All' ? 0 : SEVERITY_ORDER[alertMinSeverity];
  const seenExternal = new Set(existingExternalIds.map((id) => id.toLowerCase()));

  const extractMax = (ids: string[], fallback: number) => {
    const nums = ids
      .map((id) => {
        const m = id.match(/(\d+)$/);
        return m ? parseInt(m[1], 10) : 0;
      })
      .filter((n) => n > 0);
    return nums.length ? Math.max(...nums) : fallback;
  };

  let evtCounter = extractMax(existingEventIds, 9500);
  let altCounter = extractMax(existingAlertIds, 1050);

  const events: SiemEvent[] = [];
  const alerts: SecurityAlert[] = [];
  let duplicatesSkipped = 0;

  const actionLabel =
    importSource === 'API Sync'
      ? 'Collected via Securonix API'
      : importSource === 'Webhook Push'
        ? 'Received via Collector Relay'
        : 'Alert Manually Imported';

  rows.forEach((row) => {
    const extKey = row.externalId ? row.externalId.toLowerCase() : '';
    if (extKey && seenExternal.has(extKey)) {
      duplicatesSkipped += 1;
      return;
    }
    if (extKey) {
      seenExternal.add(extKey);
    }

    evtCounter += 1;
    const evtId = `EVT-${evtCounter}`;
    let linkedAlertId: string | undefined;

    if (createAlerts && SEVERITY_ORDER[row.severity] >= minOrder) {
      altCounter += 1;
      linkedAlertId = `ALT-2026-${altCounter}`;
      alerts.push({
        id: linkedAlertId,
        title: row.title,
        detectionRule: row.detectionRule,
        description: row.description,
        category: row.category,
        severity: row.severity,
        status: 'New',
        sourceIp: row.sourceIp,
        sourcePort: row.sourcePort,
        destinationIp: row.destinationIp,
        destinationPort: row.destinationPort,
        username: row.username,
        hostname: row.hostname,
        processName: row.processName,
        parentProcess: row.parentProcess,
        commandLine: row.commandLine,
        domain: row.domain,
        url: row.url,
        fileHash: row.fileHash,
        timestamp: row.timestamp,
        mitreTactic: row.mitreTactic,
        mitreTechniqueId: row.mitreTechniqueId,
        mitreTechniqueName: row.mitreTechniqueName,
        siemSource: 'Securonix',
        eventSourceType: row.service,
        assetCriticality:
          row.severity === 'Critical' ? 'Critical' : row.severity === 'High' ? 'High' : 'Standard',
        activityTimeline: [
          {
            id: `tl-${linkedAlertId}-1`,
            timestamp: row.timestamp,
            actor: `Securonix (${row.service})`,
            action: actionLabel,
            detail: row.description,
          },
        ],
        relatedEventIds: [evtId],
        recommendedSteps: recommendedStepsForService(row.service, row.sourceIp),
        notes: [],
        integratedService: row.service,
        imported: true,
        importBatchId: batchId,
        externalId: row.externalId,
        simulated: false,
      });
    }

    events.push({
      id: evtId,
      timestamp: row.timestamp,
      platform: 'Securonix',
      sourceType: row.service,
      severity: row.severity,
      eventType: row.eventType,
      summary: `${row.title} — ${row.description}`.slice(0, 180),
      hostname: row.hostname,
      username: row.username,
      sourceIp: row.sourceIp,
      destinationIp: row.destinationIp,
      rawLog: row.rawLog,
      linkedAlertId,
      integratedService: row.service,
      imported: true,
      importBatchId: batchId,
      externalId: row.externalId,
      simulated: false,
    });
  });

  return { events, alerts, duplicatesSkipped };
}
