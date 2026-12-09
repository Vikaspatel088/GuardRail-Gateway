import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

export const Panel: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => (
  <section className={`bg-surface border border-hairline rounded-lg ${className}`}>{children}</section>
);

export const PanelHeader: React.FC<{
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}> = ({ title, subtitle, actions }) => (
  <div className="px-5 py-3.5 border-b border-hairline flex flex-wrap items-center justify-between gap-2">
    <div>
      <h3 className="text-xs font-semibold uppercase tracking-[0.08em] text-secondary">{title}</h3>
      {subtitle && <p className="text-xs text-muted mt-0.5">{subtitle}</p>}
    </div>
    {actions && <div className="flex items-center gap-2">{actions}</div>}
  </div>
);

export const StatTile: React.FC<{
  label: string;
  value: string;
  caption: string;
  scopeTag?: string;
  icon?: React.ReactNode;
  tone?: 'default' | 'sage' | 'copper' | 'amber' | 'danger';
  unavailable?: boolean;
}> = ({ label, value, caption, scopeTag, icon, tone = 'default', unavailable = false }) => {
  const toneClass =
    unavailable
      ? 'text-muted'
      : tone === 'sage'
      ? 'text-sage'
      : tone === 'copper'
      ? 'text-copper'
      : tone === 'amber'
      ? 'text-amber-400'
      : tone === 'danger'
      ? 'text-danger'
      : 'text-ink';

  return (
    <div className="bg-surface border border-hairline rounded-lg p-4 flex flex-col justify-between">
      <div className="flex items-start justify-between gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-[0.08em] text-secondary">
          {label}
        </span>
        {icon && <span className="text-muted shrink-0">{icon}</span>}
      </div>
      <div className={`mt-2.5 text-2xl font-semibold font-mono tabular-nums tracking-tight ${toneClass}`}>
        {unavailable ? '—' : value}
      </div>
      <div className="mt-1.5 flex items-center justify-between gap-2 text-xs text-muted">
        <span>{unavailable ? 'Telemetry unavailable' : caption}</span>
        {scopeTag && (
          <span className="font-mono text-[10px] uppercase tracking-wider text-muted border border-hairline px-1.5 py-0.5 rounded">
            {scopeTag}
          </span>
        )}
      </div>
    </div>
  );
};

export const StatusIndicator: React.FC<{
  decision: string;
}> = ({ decision }) => {
  const norm = decision.toLowerCase();
  let label = decision.toUpperCase();
  let dotClass = 'bg-amber-400';
  let textClass = 'text-amber-400 border-amber-400/30 bg-amber-400/10';

  if (norm === 'allow' || norm === 'active') {
    label = norm === 'active' ? 'Active' : 'ALLOW';
    dotClass = 'bg-sage';
    textClass = 'text-sage border-sage/30 bg-sage/10';
  } else if (norm === 'block' || norm === 'blocked_injection' || norm === 'revoked') {
    label = norm === 'revoked' ? 'Revoked' : norm === 'block' ? 'BLOCKED' : decision.toUpperCase();
    dotClass = 'bg-danger';
    textClass = 'text-danger border-danger/30 bg-danger/10';
  } else if (norm === 'cached') {
    label = 'CACHED';
    dotClass = 'bg-copper';
    textClass = 'text-copper border-copper/30 bg-copper/10';
  } else if (norm === 'flagged' || norm === 'flagged_injection') {
    label = norm === 'flagged' ? 'FLAGGED' : decision.toUpperCase();
    dotClass = 'bg-amber-400';
    textClass = 'text-amber-400 border-amber-400/30 bg-amber-400/10';
  } else if (norm === 'rate_limited') {
    label = 'RATE_LIMITED';
    dotClass = 'bg-copper';
    textClass = 'text-copper border-copper/30 bg-copper/10';
  } else if (norm === 'budget_exceeded') {
    label = 'BUDGET_CAP';
    dotClass = 'bg-danger';
    textClass = 'text-danger border-danger/30 bg-danger/10';
  } else if (norm === 'error') {
    label = 'ERROR';
    dotClass = 'bg-danger';
    textClass = 'text-danger border-danger/30 bg-danger/10';
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[11px] font-mono font-medium ${textClass}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${dotClass}`} aria-hidden="true" />
      {label}
    </span>
  );
};

export const AlertBanner: React.FC<{
  message: string;
  variant?: 'error' | 'warning';
  onRetry?: () => void;
}> = ({ message, variant = 'error', onRetry }) => {
  const tone =
    variant === 'warning'
      ? 'border-amber-400/40 border-l-amber-400 text-amber-400 bg-amber-400/10'
      : 'border-danger/40 border-l-danger text-danger bg-danger/10';

  return (
    <div
      role="alert"
      className={`flex flex-wrap items-center justify-between gap-3 border border-l-4 rounded-md px-4 py-2.5 text-xs ${tone}`}
    >
      <div className="flex items-center gap-2">
        <AlertTriangle className="w-4 h-4 shrink-0" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-hairline-strong bg-elevated hover:bg-surface text-ink font-medium transition-colors"
        >
          <RefreshCw className="w-3 h-3" />
          Retry
        </button>
      )}
    </div>
  );
};

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="px-6 py-10 text-center space-y-2">
    <p className="text-sm font-medium text-ink">{title}</p>
    <p className="text-xs text-secondary max-w-md mx-auto leading-relaxed">{description}</p>
    {action && <div className="pt-2">{action}</div>}
  </div>
);
