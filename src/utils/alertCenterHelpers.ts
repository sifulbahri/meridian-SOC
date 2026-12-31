import { AlertSuppressionRule, SecurityAlert, Severity } from '../types/soc';
import { SEVERITY_ORDER } from './socHelpers';

export type SlaHealth = 'Breached' | 'At Risk' | 'On Track' | 'Closed';

export interface AlertSlaStatus {
  health: SlaHealth;
  targetMinutes: number;
  elapsedMinutes: number;
  remainingMinutes: number;
  percentUsed: number;
}

const CLOSED_ALERT_STATUSES = new Set(['Resolved', 'False Positive']);

export function computeAlertSla(
  alert: SecurityAlert,
  slaTargetsMinutes: Record<Severity, number>,
  nowMs: number = Date.now()
): AlertSlaStatus {
  const targetMinutes = Math.max(1, slaTargetsMinutes[alert.severity] || 60);
  if (CLOSED_ALERT_STATUSES.has(alert.status)) {
    return {
      health: 'Closed',
      targetMinutes,
      elapsedMinutes: 0,
      remainingMinutes: targetMinutes,
      percentUsed: 0,
    };
  }

  const createdMs = new Date(alert.timestamp).getTime();
  const elapsedMinutes = Number.isNaN(createdMs)
    ? 0
    : Math.max(0, Math.round((nowMs - createdMs) / 60_000));
  const remainingMinutes = targetMinutes - elapsedMinutes;
  const percentUsed = Math.round((elapsedMinutes / targetMinutes) * 100);

  let health: SlaHealth = 'On Track';
  if (remainingMinutes < 0) {
    health = 'Breached';
  } else if (percentUsed >= 75) {
    health = 'At Risk';
  }

  return {
    health,
    targetMinutes,
    elapsedMinutes,
    remainingMinutes,
    percentUsed,
  };
}

export function formatDurationCompact(minutes: number): string {
  const abs = Math.abs(Math.round(minutes));
  if (abs < 60) return `${abs}m`;
  const hrs = Math.floor(abs / 60);
  const mins = abs % 60;
  if (hrs < 24) return mins > 0 ? `${hrs}h ${mins}m` : `${hrs}h`;
  const days = Math.floor(hrs / 24);
  const remHrs = hrs % 24;
  return remHrs > 0 ? `${days}d ${remHrs}h` : `${days}d`;
}

export function isSuppressionActive(rule: AlertSuppressionRule, nowMs: number = Date.now()): boolean {
  if (!rule.expiresAt) return true;
  const exp = new Date(rule.expiresAt).getTime();
  return !Number.isNaN(exp) && exp > nowMs;
}

export function findMatchingSuppression(
  alert: SecurityAlert,
  rules: AlertSuppressionRule[],
  nowMs: number = Date.now()
): AlertSuppressionRule | null {
  for (const rule of rules) {
    if (!isSuppressionActive(rule, nowMs)) continue;
    const needle = rule.matchValue.trim().toLowerCase();
    if (!needle) continue;
    const fieldVal = String(alert[rule.matchField] || '').toLowerCase();
    if (fieldVal === needle || (rule.matchField !== 'sourceIp' && fieldVal.includes(needle))) {
      return rule;
    }
  }
  return null;
}

export function isAlertOpen(alert: SecurityAlert): boolean {
  return !CLOSED_ALERT_STATUSES.has(alert.status);
}

export function isAlertUnacknowledged(alert: SecurityAlert): boolean {
  return isAlertOpen(alert) && !alert.acknowledgedAt;
}

export function computeUrgencyScore(
  alert: SecurityAlert,
  slaTargetsMinutes: Record<Severity, number>,
  nowMs: number = Date.now()
): number {
  let score = SEVERITY_ORDER[alert.severity] * 100;
  if (isAlertOpen(alert)) score += 250;
  if (isAlertUnacknowledged(alert)) score += 120;
  const sla = computeAlertSla(alert, slaTargetsMinutes, nowMs);
  if (sla.health === 'Breached') score += 200;
  else if (sla.health === 'At Risk') score += 100;
  if (alert.status === 'New') score += 60;
  else if (alert.status === 'True Positive') score += 80;
  else if (alert.status === 'Escalated') score += 40;
  return score;
}

export function slaHealthTextClass(health: SlaHealth): string {
  switch (health) {
    case 'Breached':
      return 'text-[#F87171]';
    case 'At Risk':
      return 'text-[#FB923C]';
    case 'On Track':
      return 'text-[#4ADE80]';
    case 'Closed':
      return 'text-[#64748B]';
  }
}

export function suppressionFieldLabel(field: AlertSuppressionRule['matchField']): string {
  switch (field) {
    case 'detectionRule':
      return 'Detection Rule';
    case 'sourceIp':
      return 'Source IP';
    case 'hostname':
      return 'Hostname';
    case 'category':
      return 'Category';
  }
}
