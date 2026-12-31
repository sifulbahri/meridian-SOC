import React from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  Info,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { AlertStatus, IncidentStatus, Severity } from '../../types/soc';
import {
  alertStatusTextClass,
  incidentStatusTextClass,
  severityTextClass,
} from '../../utils/socHelpers';

export const SeverityLabel: React.FC<{
  severity: Severity | 'Informational';
  showIcon?: boolean;
}> = ({ severity, showIcon = true }) => {
  const iconClass = 'w-3.5 h-3.5 shrink-0';
  const Icon =
    severity === 'Critical'
      ? AlertOctagon
      : severity === 'High'
        ? ShieldAlert
        : severity === 'Medium'
          ? AlertTriangle
          : severity === 'Low'
            ? ShieldCheck
            : Info;

  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${severityTextClass(severity)}`}
    >
      {showIcon && <Icon className={iconClass} aria-hidden="true" />}
      <span>{severity}</span>
    </span>
  );
};

export const AlertStatusLabel: React.FC<{ status: AlertStatus }> = ({ status }) => (
  <span className={`text-xs font-medium whitespace-nowrap ${alertStatusTextClass(status)}`}>
    {status}
  </span>
);

export const IncidentStatusLabel: React.FC<{ status: IncidentStatus }> = ({ status }) => (
  <span className={`text-xs font-medium whitespace-nowrap ${incidentStatusTextClass(status)}`}>
    {status}
  </span>
);

export const SimulatedNotice: React.FC<{ compact?: boolean; text?: string }> = ({
  compact = false,
  text,
}) => (
  <span
    className={`font-mono text-[11px] font-medium tracking-wide text-[#FACC15] ${
      compact ? 'whitespace-nowrap' : ''
    }`}
  >
    {text || 'SIMULATED DATA'}
  </span>
);

export const Panel: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => (
  <div
    className={`bg-[#111827] border border-[#1F2A3F] rounded-lg print-surface ${className}`}
  >
    {children}
  </div>
);

export const SectionHeader: React.FC<{
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}> = ({ title, subtitle, actions }) => (
  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
    <div className="min-w-0">
      <h2 className="text-base font-semibold text-[#F1F5F9] tracking-tight print-heading">
        {title}
      </h2>
      {subtitle && (
        <p className="text-xs text-[#94A3B8] mt-0.5 print-muted">{subtitle}</p>
      )}
    </div>
    {actions && <div className="flex items-center gap-2 shrink-0 flex-wrap">{actions}</div>}
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}> = ({ title, description, actionLabel, onAction }) => (
  <div className="flex flex-col items-center justify-center text-center py-12 px-6 border border-dashed border-[#1F2A3F] rounded-lg bg-[#0E1524]">
    <p className="text-sm font-medium text-[#E2E8F0]">{title}</p>
    <p className="text-xs text-[#94A3B8] mt-1 max-w-md">{description}</p>
    {actionLabel && onAction && (
      <button
        type="button"
        onClick={onAction}
        className="mt-4 px-4 py-2 text-xs font-medium rounded-md bg-[#3B82F6] hover:bg-[#2563EB] text-white transition-colors whitespace-nowrap"
      >
        {actionLabel}
      </button>
    )}
  </div>
);

export const ModalDialog: React.FC<{
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
  maxWidthClass?: string;
}> = ({ open, title, subtitle, onClose, children, maxWidthClass = 'max-w-lg' }) => {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 animate-panel-in"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className={`w-full ${maxWidthClass} bg-[#111827] border border-[#2D3C59] rounded-lg max-h-[90vh] flex flex-col`}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-[#1F2A3F]">
          <div>
            <h3 className="text-sm font-semibold text-[#F1F5F9]">{title}</h3>
            {subtitle && <p className="text-xs text-[#94A3B8] mt-0.5">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 rounded-md text-[#94A3B8] hover:text-white hover:bg-[#172033] transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
};
