import { SecurityAlert } from '../types/soc';

export type SpotterIndex = 'activity' | 'violation' | 'incident' | 'tpi' | 'watchlist';

export type SpotterOperator =
  | '='
  | '!='
  | 'CONTAINS'
  | 'NOT CONTAINS'
  | 'STARTS WITH'
  | 'ENDS WITH'
  | 'IN'
  | 'EXISTS'
  | 'NOT EXISTS';

export type SpotterTimeframe = '15m' | '1h' | '24h' | '7d' | '30d' | 'none';

export type SpotterPipeType = 'none' | 'stats_count' | 'top' | 'rare' | 'chart_count';

export interface SpotterCondition {
  id: string;
  combinator: 'AND' | 'OR';
  field: string;
  operator: SpotterOperator;
  value: string;
}

export interface SpotterQueryConfig {
  index: SpotterIndex;
  resourceGroup: string;
  timeframe: SpotterTimeframe;
  conditions: SpotterCondition[];
  pipeType: SpotterPipeType;
  pipeFields: string;
  pipeLimit: number;
  sortDesc: boolean;
}

export interface SpotterFieldDef {
  field: string;
  label: string;
  group: 'Common' | 'Huawei WAF' | 'GCP' | 'SentinelOne' | 'Policy';
}

export const SPOTTER_FIELDS: SpotterFieldDef[] = [
  { field: 'sourceaddress', label: 'Source IP (sourceaddress)', group: 'Common' },
  { field: 'destinationaddress', label: 'Destination IP (destinationaddress)', group: 'Common' },
  { field: 'accountname', label: 'Username (accountname)', group: 'Common' },
  { field: 'devicehostname', label: 'Hostname (devicehostname)', group: 'Common' },
  { field: 'deviceaction', label: 'Action (deviceaction)', group: 'Common' },
  { field: 'eventoutcome', label: 'Outcome (eventoutcome)', group: 'Common' },
  { field: 'message', label: 'Message / Summary (message)', group: 'Common' },
  { field: 'resourcegroupname', label: 'Resource Group (resourcegroupname)', group: 'Common' },
  { field: 'requesturl', label: 'Request URL / Path (requesturl)', group: 'Huawei WAF' },
  { field: 'requestmethod', label: 'HTTP Method (requestmethod)', group: 'Huawei WAF' },
  { field: 'responsecode', label: 'HTTP Status Code (responsecode)', group: 'Huawei WAF' },
  { field: 'requestclientapplication', label: 'User-Agent (requestclientapplication)', group: 'Huawei WAF' },
  { field: 'customstring1', label: 'WAF Rule ID / Attack Type (customstring1)', group: 'Huawei WAF' },
  { field: 'categoryobject', label: 'Service / Method (categoryobject)', group: 'GCP' },
  { field: 'destinationhostname', label: 'Project / Target Host (destinationhostname)', group: 'GCP' },
  { field: 'customstring2', label: 'IAM Role / Resource (customstring2)', group: 'GCP' },
  { field: 'deviceprocessname', label: 'Process Name (deviceprocessname)', group: 'SentinelOne' },
  { field: 'destinationprocessname', label: 'Command Line (destinationprocessname)', group: 'SentinelOne' },
  { field: 'filehash', label: 'File Hash (filehash)', group: 'SentinelOne' },
  { field: 'filepath', label: 'File Path (filepath)', group: 'SentinelOne' },
  { field: 'policyname', label: 'Policy Name (policyname)', group: 'Policy' },
  { field: 'threatname', label: 'Threat Name (threatname)', group: 'Policy' },
  { field: 'categoryseverity', label: 'Severity (categoryseverity)', group: 'Policy' },
];

export const RESOURCE_GROUP_PRESETS = [
  { label: 'Any Resource Group', value: '' },
  { label: 'Huawei WAF', value: 'Huawei WAF' },
  { label: 'GCP Cloud Audit', value: 'GCP' },
  { label: 'SentinelOne EDR', value: 'SentinelOne' },
  { label: 'Microsoft Sentinel / Windows', value: 'Windows' },
  { label: 'Linux / SSH', value: 'Linux' },
];

export interface SpotterTemplate {
  id: string;
  name: string;
  category: 'Huawei WAF' | 'GCP' | 'SentinelOne' | 'General';
  description: string;
  config: SpotterQueryConfig;
}

export const SPOTTER_TEMPLATES: SpotterTemplate[] = [
  {
    id: 'tpl-waf-bot-scraping',
    name: 'Huawei WAF — Bot Scraping Fare Estimate',
    category: 'Huawei WAF',
    description:
      'Detects automated fare estimate scraping bursts, aggregating by source IP, User-Agent, and HTTP response code.',
    config: {
      index: 'activity',
      resourceGroup: 'Huawei WAF',
      timeframe: '7d',
      conditions: [
        {
          id: 'c1',
          combinator: 'AND',
          field: 'requesturl',
          operator: 'CONTAINS',
          value: '/fares/estimate',
        },
        {
          id: 'c2',
          combinator: 'AND',
          field: 'responsecode',
          operator: 'IN',
          value: '200, 429, 403',
        },
      ],
      pipeType: 'stats_count',
      pipeFields: 'sourceaddress, requestclientapplication, responsecode',
      pipeLimit: 50,
      sortDesc: true,
    },
  },
  {
    id: 'tpl-waf-web-attack-bypass',
    name: 'Huawei WAF — Web Attack Bypass Check (HTTP 200)',
    category: 'Huawei WAF',
    description:
      'Finds web attack alerts that were allowed or LOG_ONLY instead of blocked (403) so analysts spot bypasses fast.',
    config: {
      index: 'activity',
      resourceGroup: 'Huawei WAF',
      timeframe: '24h',
      conditions: [
        {
          id: 'c1',
          combinator: 'AND',
          field: 'responsecode',
          operator: 'IN',
          value: '200, 302, 500',
        },
        {
          id: 'c2',
          combinator: 'AND',
          field: 'deviceaction',
          operator: 'IN',
          value: 'ALLOW, LOG_ONLY',
        },
        {
          id: 'c3',
          combinator: 'AND',
          field: 'message',
          operator: 'CONTAINS',
          value: 'attack',
        },
      ],
      pipeType: 'stats_count',
      pipeFields: 'sourceaddress, requesturl, responsecode, deviceaction',
      pipeLimit: 50,
      sortDesc: true,
    },
  },
  {
    id: 'tpl-waf-top-attackers',
    name: 'Huawei WAF — Top Attacking Source IPs',
    category: 'Huawei WAF',
    description: 'Ranks external IP addresses triggering the highest volume of WAF policy hits.',
    config: {
      index: 'activity',
      resourceGroup: 'Huawei WAF',
      timeframe: '24h',
      conditions: [
        {
          id: 'c1',
          combinator: 'AND',
          field: 'sourceaddress',
          operator: 'EXISTS',
          value: '',
        },
      ],
      pipeType: 'top',
      pipeFields: 'sourceaddress',
      pipeLimit: 25,
      sortDesc: true,
    },
  },
  {
    id: 'tpl-gcp-iam-privesc',
    name: 'GCP — IAM Privilege Escalation & Key Creation',
    category: 'GCP',
    description: 'Hunts for sensitive IAM policy changes and service account key creation events.',
    config: {
      index: 'activity',
      resourceGroup: 'GCP',
      timeframe: '7d',
      conditions: [
        {
          id: 'c1',
          combinator: 'AND',
          field: 'categoryobject',
          operator: 'IN',
          value: 'SetIamPolicy, CreateServiceAccountKey, UpdateRole',
        },
      ],
      pipeType: 'stats_count',
      pipeFields: 'accountname, sourceaddress, categoryobject, destinationhostname',
      pipeLimit: 50,
      sortDesc: true,
    },
  },
  {
    id: 'tpl-gcp-bucket-exposure',
    name: 'GCP — Public Storage Exposure Check',
    category: 'GCP',
    description: 'Identifies bucket ACL/IAM updates granting broad or public access.',
    config: {
      index: 'activity',
      resourceGroup: 'GCP',
      timeframe: '7d',
      conditions: [
        {
          id: 'c1',
          combinator: 'AND',
          field: 'categoryobject',
          operator: 'CONTAINS',
          value: 'storage.buckets',
        },
        {
          id: 'c2',
          combinator: 'AND',
          field: 'message',
          operator: 'CONTAINS',
          value: 'allUsers',
        },
      ],
      pipeType: 'none',
      pipeFields: '',
      pipeLimit: 50,
      sortDesc: true,
    },
  },
  {
    id: 'tpl-s1-encoded-ps',
    name: 'SentinelOne — Encoded PowerShell Execution',
    category: 'SentinelOne',
    description: 'Hunts for hidden or Base64-encoded PowerShell execution on endpoints.',
    config: {
      index: 'activity',
      resourceGroup: 'SentinelOne',
      timeframe: '24h',
      conditions: [
        {
          id: 'c1',
          combinator: 'AND',
          field: 'deviceprocessname',
          operator: 'CONTAINS',
          value: 'powershell',
        },
        {
          id: 'c2',
          combinator: 'AND',
          field: 'destinationprocessname',
          operator: 'CONTAINS',
          value: '-enc',
        },
      ],
      pipeType: 'stats_count',
      pipeFields: 'devicehostname, accountname, deviceprocessname',
      pipeLimit: 50,
      sortDesc: true,
    },
  },
  {
    id: 'tpl-s1-malware-policy',
    name: 'SentinelOne — Threat Violations & Hashes',
    category: 'SentinelOne',
    description: 'Queries Securonix violation index for SentinelOne malware detections and hashes.',
    config: {
      index: 'violation',
      resourceGroup: 'SentinelOne',
      timeframe: '7d',
      conditions: [
        {
          id: 'c1',
          combinator: 'AND',
          field: 'filehash',
          operator: 'EXISTS',
          value: '',
        },
      ],
      pipeType: 'stats_count',
      pipeFields: 'policyname, devicehostname, filehash, deviceaction',
      pipeLimit: 50,
      sortDesc: true,
    },
  },
  {
    id: 'tpl-gen-bruteforce',
    name: 'General — Brute Force / Authentication Failures',
    category: 'General',
    description: 'Groups failed logins by source IP and targeted account to spot password spraying.',
    config: {
      index: 'activity',
      resourceGroup: '',
      timeframe: '24h',
      conditions: [
        {
          id: 'c1',
          combinator: 'AND',
          field: 'eventoutcome',
          operator: 'CONTAINS',
          value: 'fail',
        },
      ],
      pipeType: 'stats_count',
      pipeFields: 'sourceaddress, accountname, devicehostname',
      pipeLimit: 50,
      sortDesc: true,
    },
  },
];

function escapeSpotterValue(raw: string): string {
  return raw.replace(/\\/g, '\\\\').replace(/"/g, '\\"').trim();
}

function buildConditionClause(cond: SpotterCondition): string | null {
  const field = cond.field.trim();
  if (!field) return null;

  if (cond.operator === 'EXISTS') {
    return `${field} NOT NULL`;
  }
  if (cond.operator === 'NOT EXISTS') {
    return `${field} NULL`;
  }

  const rawVal = cond.value.trim();
  if (!rawVal) return null;

  if (cond.operator === 'IN') {
    const items = rawVal
      .split(/[,;\n]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => `"${escapeSpotterValue(s)}"`);
    if (items.length === 0) return null;
    return `${field} IN (${items.join(', ')})`;
  }

  const escaped = escapeSpotterValue(rawVal);
  switch (cond.operator) {
    case '=':
      return `${field} = "${escaped}"`;
    case '!=':
      return `${field} != "${escaped}"`;
    case 'CONTAINS':
      return `${field} CONTAINS "${escaped}"`;
    case 'NOT CONTAINS':
      return `${field} NOT CONTAINS "${escaped}"`;
    case 'STARTS WITH':
      return `${field} STARTS WITH "${escaped}"`;
    case 'ENDS WITH':
      return `${field} ENDS WITH "${escaped}"`;
    default:
      return `${field} = "${escaped}"`;
  }
}

export function buildSpotterQuery(config: SpotterQueryConfig): string {
  const baseClauses: string[] = [`index = ${config.index}`];

  if (config.resourceGroup.trim()) {
    const rg = escapeSpotterValue(config.resourceGroup);
    if (config.index === 'violation' || config.index === 'incident') {
      baseClauses.push(`AND resourcename CONTAINS "${rg}"`);
    } else {
      baseClauses.push(`AND resourcegroupname CONTAINS "${rg}"`);
    }
  }

  if (config.timeframe !== 'none') {
    const map: Record<Exclude<SpotterTimeframe, 'none'>, string> = {
      '15m': '15m',
      '1h': '1h',
      '24h': '24h',
      '7d': '7d',
      '30d': '30d',
    };
    baseClauses.push(`AND @eventtime > NOW-${map[config.timeframe]}`);
  }

  for (const cond of config.conditions) {
    const clause = buildConditionClause(cond);
    if (!clause) continue;
    baseClauses.push(`${cond.combinator} ${clause}`);
  }

  let query = baseClauses.join(' ');

  const pipeFieldList = config.pipeFields
    .split(',')
    .map((f) => f.trim())
    .filter(Boolean);

  if (config.pipeType === 'stats_count' && pipeFieldList.length > 0) {
    query += ` | STATS COUNT BY ${pipeFieldList.join(', ')}`;
    if (config.pipeLimit > 0) query += ` | ORDERBY ${config.sortDesc ? 'DESC' : 'ASC'} count | TOP ${config.pipeLimit}`;
  } else if (config.pipeType === 'top' && pipeFieldList.length > 0) {
    query += ` | TOP ${pipeFieldList.join(', ')}`;
    if (config.pipeLimit > 0) query += ` LIMIT ${config.pipeLimit}`;
  } else if (config.pipeType === 'rare' && pipeFieldList.length > 0) {
    query += ` | RARE ${pipeFieldList.join(', ')}`;
  } else if (config.pipeType === 'chart_count' && pipeFieldList.length > 0) {
    query += ` | CHART COUNT BY ${pipeFieldList.join(', ')}`;
  }

  return query;
}

export function explainSpotterQuery(config: SpotterQueryConfig): string[] {
  const notes: string[] = [];
  notes.push(`Searches the "${config.index}" Spotter index.`);
  if (config.resourceGroup.trim()) {
    notes.push(`Scopes events to resource group matching "${config.resourceGroup.trim()}".`);
  }
  if (config.timeframe !== 'none') {
    notes.push(`Filters to events from the last ${config.timeframe} using @eventtime.`);
  }
  for (const cond of config.conditions) {
    if (!cond.field.trim()) continue;
    if (cond.operator === 'EXISTS') {
      notes.push(`Requires ${cond.field} to be present (not null).`);
    } else if (cond.operator === 'NOT EXISTS') {
      notes.push(`Requires ${cond.field} to be missing (null).`);
    } else if (cond.value.trim()) {
      notes.push(`${cond.combinator} ${cond.field} ${cond.operator.toLowerCase()} "${cond.value.trim()}".`);
    }
  }
  if (config.pipeType === 'stats_count' && config.pipeFields.trim()) {
    notes.push(`Aggregates event counts grouped by ${config.pipeFields.trim()}.`);
  } else if (config.pipeType === 'top' && config.pipeFields.trim()) {
    notes.push(`Returns the top ${config.pipeLimit} values for ${config.pipeFields.trim()}.`);
  } else if (config.pipeType === 'rare' && config.pipeFields.trim()) {
    notes.push(`Highlights rare/uncommon values for ${config.pipeFields.trim()}.`);
  } else if (config.pipeType === 'chart_count' && config.pipeFields.trim()) {
    notes.push(`Charts event volume grouped by ${config.pipeFields.trim()}.`);
  }
  return notes;
}

export function buildConfigFromAlert(alert: SecurityAlert): SpotterQueryConfig {
  const conditions: SpotterCondition[] = [];
  const lowerRule = `${alert.detectionRule} ${alert.title}`.toLowerCase();

  if (alert.sourceIp && alert.sourceIp !== 'N/A' && alert.sourceIp !== '0.0.0.0') {
    conditions.push({
      id: `alt-src-${Date.now()}`,
      combinator: 'AND',
      field: 'sourceaddress',
      operator: '=',
      value: alert.sourceIp,
    });
  }

  if (alert.url) {
    try {
      const parsed = new URL(alert.url.startsWith('http') ? alert.url : `https://host${alert.url}`);
      conditions.push({
        id: `alt-url-${Date.now() + 1}`,
        combinator: 'AND',
        field: 'requesturl',
        operator: 'CONTAINS',
        value: parsed.pathname,
      });
    } catch {
      conditions.push({
        id: `alt-url-${Date.now() + 1}`,
        combinator: 'AND',
        field: 'requesturl',
        operator: 'CONTAINS',
        value: alert.url,
      });
    }
  } else if (lowerRule.includes('bot scraping')) {
    conditions.push({
      id: `alt-path-${Date.now() + 1}`,
      combinator: 'AND',
      field: 'requesturl',
      operator: 'CONTAINS',
      value: '/fares/estimate',
    });
  }

  if (alert.processName && alert.integratedService !== 'Huawei WAF') {
    conditions.push({
      id: `alt-proc-${Date.now() + 2}`,
      combinator: 'AND',
      field: 'deviceprocessname',
      operator: 'CONTAINS',
      value: alert.processName,
    });
  }

  if (alert.hostname && alert.integratedService !== 'Huawei WAF') {
    conditions.push({
      id: `alt-host-${Date.now() + 3}`,
      combinator: 'AND',
      field: 'devicehostname',
      operator: '=',
      value: alert.hostname,
    });
  }

  const resourceGroup =
    alert.integratedService || (alert.siemSource === 'Securonix' ? 'Huawei WAF' : '');

  const isWaf = resourceGroup === 'Huawei WAF' || lowerRule.includes('waf');

  return {
    index: 'activity',
    resourceGroup,
    timeframe: '7d',
    conditions,
    pipeType: 'stats_count',
    pipeFields: isWaf
      ? 'sourceaddress, requesturl, responsecode, deviceaction'
      : 'sourceaddress, devicehostname, accountname',
    pipeLimit: 50,
    sortDesc: true,
  };
}
