export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export type AlertStatus =
  | 'New'
  | 'Investigating'
  | 'False Positive'
  | 'True Positive'
  | 'Escalated'
  | 'Resolved';

export type EventVerdict = 'Unreviewed' | 'Suspicious' | 'Evidence' | 'Benign';

export type IncidentStatus =
  | 'New'
  | 'Open'
  | 'Investigating'
  | 'Pending Escalation'
  | 'Escalated to L2'
  | 'Resolved'
  | 'Closed';

export type IncidentPriority = 'P1 - Critical' | 'P2 - High' | 'P3 - Medium' | 'P4 - Low';

export type SiemPlatform =
  | 'Microsoft Sentinel'
  | 'Wazuh'
  | 'Splunk'
  | 'IBM QRadar'
  | 'Securonix';

export type IntegratedService = 'Huawei WAF' | 'GCP' | 'SentinelOne';

export type EventSourceType =
  | 'Endpoint'
  | 'Windows Server'
  | 'Linux Server'
  | 'Firewall'
  | 'Network Device'
  | 'Authentication'
  | 'Huawei WAF'
  | 'GCP'
  | 'SentinelOne';

export type EscalationCategory =
  | 'Suspected Malware'
  | 'Ransomware'
  | 'Suspicious Login'
  | 'Brute Force Attack'
  | 'Privilege Escalation'
  | 'Data Exfiltration'
  | 'Command and Control'
  | 'Suspicious Network Activity'
  | 'Unauthorized Access'
  | 'Other Security Incidents';

export type EscalationStatus =
  | 'Submitted'
  | 'Acknowledged'
  | 'In L2 Review'
  | 'More Info Requested'
  | 'Contained'
  | 'Closed';

export type IocType = 'IP' | 'Domain' | 'MD5' | 'SHA1' | 'SHA256' | 'URL';

export type NavSection =
  | 'overview'
  | 'monitoring'
  | 'alert-center'
  | 'alerts'
  | 'investigation'
  | 'threat-intel'
  | 'url-analysis'
  | 'huawei-waf'
  | 'securonix-query'
  | 'incidents'
  | 'escalations'
  | 'reports'
  | 'assistant'
  | 'settings';

export interface TimelineEntry {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  detail: string;
}

export interface AnalystNote {
  id: string;
  timestamp: string;
  author: string;
  content: string;
}

export interface SecurityAlert {
  id: string;
  title: string;
  detectionRule: string;
  description: string;
  category: string;
  severity: Severity;
  status: AlertStatus;
  sourceIp: string;
  sourcePort: number;
  destinationIp: string;
  destinationPort: number;
  username: string;
  hostname: string;
  processName: string;
  commandLine: string;
  parentProcess: string;
  fileHash?: string;
  domain?: string;
  url?: string;
  timestamp: string;
  mitreTactic: string;
  mitreTechniqueId: string;
  mitreTechniqueName: string;
  siemSource: SiemPlatform;
  eventSourceType: EventSourceType;
  assetCriticality: 'Critical' | 'High' | 'Standard';
  classificationReason?: string;
  activityTimeline: TimelineEntry[];
  relatedEventIds: string[];
  recommendedSteps: string[];
  notes: AnalystNote[];
  linkedIncidentId?: string;
  acknowledgedAt?: string;
  acknowledgedBy?: string;
  assignedTo?: string;
  integratedService?: IntegratedService;
  imported?: boolean;
  importBatchId?: string;
  externalId?: string;
  simulated: boolean;
}

export interface AlertSuppressionRule {
  id: string;
  matchField: 'detectionRule' | 'sourceIp' | 'hostname' | 'category';
  matchValue: string;
  reason: string;
  createdAt: string;
  createdBy: string;
  expiresAt: string | null;
}

export interface AlertStack {
  id: string;
  name: string;
  kind: 'Violations' | 'Violators';
  group: 'securonix' | 'custom';
  active?: boolean;
  filterService?: IntegratedService | 'All';
  filterSeverity?: Severity | 'All';
  filterKeyword?: string;
  timeWindow?: '24h' | '7d' | 'all';
  description?: string;
}

export interface SiemEvent {
  id: string;
  timestamp: string;
  platform: SiemPlatform;
  sourceType: EventSourceType;
  severity: Severity;
  eventType: string;
  summary: string;
  hostname: string;
  username: string;
  sourceIp: string;
  destinationIp: string;
  rawLog: string;
  linkedAlertId?: string;
  integratedService?: IntegratedService;
  imported?: boolean;
  importBatchId?: string;
  externalId?: string;
  verdict?: EventVerdict;
  investigationNotes?: AnalystNote[];
  simulated: boolean;
}

export interface ImportBatchRecord {
  id: string;
  timestamp: string;
  sourcePlatform: 'Securonix';
  importSource?: 'Manual' | 'API Sync' | 'Webhook Push';
  integratedService: IntegratedService | 'Mixed';
  format: 'JSON' | 'CSV' | 'Key-Value / CEF' | 'REST API';
  fileName?: string;
  eventsImported: number;
  alertsCreated: number;
  importedBy: string;
}

export interface VirusTotalVendor {
  engine: string;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'undetected';
  category: string;
}

export interface ThreatIntelDossier {
  id: string;
  indicator: string;
  type: IocType;
  riskLevel: Severity | 'Informational';
  riskSummary: string;
  lastQueried: string;
  simulated: boolean;
  dataSource?: 'Live API' | 'Partial Live API' | 'Simulated Training';
  providerStatus?: {
    virusTotal: 'live' | 'error' | 'not_configured' | 'skipped' | 'simulated';
    abuseIpDb: 'live' | 'error' | 'not_configured' | 'skipped' | 'simulated';
    virusTotalError?: string;
    abuseIpDbError?: string;
  };
  virusTotal: {
    reputationScore: number;
    malicious: number;
    suspicious: number;
    harmless: number;
    undetected: number;
    totalEngines: number;
    categories: string[];
    firstSeen: string;
    lastAnalysis: string;
    vendors: VirusTotalVendor[];
    asOwner?: string;
    country?: string;
  };
  abuseIpDb?: {
    abuseConfidenceScore: number;
    totalReports: number;
    distinctUsers: number;
    countryCode: string;
    countryName: string;
    isp: string;
    domain: string;
    usageType: string;
    isWhitelisted: boolean;
    isTor?: boolean;
    lastReportedAt: string;
  };
  relatedIndicators: string[];
  analystNotes: AnalystNote[];
  findings: string[];
}

export interface ThreatIntelHistoryItem {
  id: string;
  indicator: string;
  type: IocType;
  riskLevel: Severity | 'Informational';
  timestamp: string;
}

export interface UrlAnalysisRecord {
  id: string;
  url: string;
  method: string;
  statusCode: string;
  riskScore: number;
  severity: Severity | 'Informational';
  classification: string;
  topCategories: string[];
  findingsCount: number;
  timestamp: string;
  sourceLabel?: string;
}

export interface IncidentEvidence {
  id: string;
  timestamp: string;
  type: 'Log Excerpt' | 'Hash' | 'Network Capture' | 'Screenshot Ref' | 'Memory Artifact' | 'Threat Intel';
  label: string;
  value: string;
  addedBy: string;
}

export interface IncidentTicket {
  id: string;
  title: string;
  description: string;
  alertId: string;
  category: EscalationCategory;
  severity: Severity;
  priority: IncidentPriority;
  detectionTimestamp: string;
  sourceIp: string;
  destinationIp: string;
  affectedHostname: string;
  affectedUsername: string;
  investigationFindings: string;
  evidence: IncidentEvidence[];
  mitreTechnique: string;
  status: IncidentStatus;
  assignedAnalyst: string;
  createdAt: string;
  updatedAt: string;
  resolvedAt?: string;
  comments: AnalystNote[];
  history: TimelineEntry[];
  linkedEscalationId?: string;
  simulated: true;
}

export interface EscalationMessage {
  id: string;
  timestamp: string;
  sender: string;
  tier: 'SOC L1' | 'SOC L2';
  message: string;
}

export interface EscalationRecord {
  id: string;
  incidentId: string;
  incidentSummary: string;
  category: EscalationCategory;
  reasonForEscalation: string;
  severity: Severity;
  priority: IncidentPriority;
  affectedAssets: string;
  sourceIp: string;
  destinationIp: string;
  detectionTimestamp: string;
  investigationStepsPerformed: string;
  threatIntelFindings: string;
  evidenceCollected: string;
  mitreMapping: string;
  recommendedNextSteps: string;
  assignedL2Analyst: string;
  escalationTimestamp: string;
  status: EscalationStatus;
  slaMinutes: number;
  l2Feedback: string;
  communicationLog: EscalationMessage[];
  simulated: true;
}

export interface AssistantMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  contextLabel?: string;
  error?: boolean;
}

export interface SocSettings {
  analystName: string;
  analystRole: string;
  shift: 'Day Shift (06:00–14:00)' | 'Swing Shift (14:00–22:00)' | 'Night Shift (22:00–06:00)';
  streamEnabled: boolean;
  streamIntervalSeconds: number;
  slaTargetsMinutes: Record<Severity, number>;
  defaultSiemFilter: SiemPlatform | 'All';
}

export interface SocState {
  alerts: SecurityAlert[];
  siemEvents: SiemEvent[];
  incidents: IncidentTicket[];
  escalations: EscalationRecord[];
  threatIntelDossiers: Record<string, ThreatIntelDossier>;
  threatIntelHistory: ThreatIntelHistoryItem[];
  assistantMessages: AssistantMessage[];
  importHistory: ImportBatchRecord[];
  urlAnalysisHistory?: UrlAnalysisRecord[];
  spotterQueryHistory?: SavedSpotterQuery[];
  alertCenterReadIds?: string[];
  alertSuppressions?: AlertSuppressionRule[];
  alertStacks?: AlertStack[];
  wafChecklistState?: Record<string, string[]>;
  settings: SocSettings;
}

export interface SavedSpotterQuery {
  id: string;
  label: string;
  query: string;
  index: string;
  timestamp: string;
  alertId?: string;
}
