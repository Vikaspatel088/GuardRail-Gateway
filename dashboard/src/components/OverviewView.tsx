import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { ApiKeyItem, GatewayStatsResponse, RequestLogResponse } from '../types';
import {
  Panel,
  PanelHeader,
  StatTile,
  StatusIndicator,
  AlertBanner,
  EmptyState,
} from './ui/Primitives';
import { Activity, DollarSign, ShieldAlert, Zap, ArrowRight, RefreshCw } from 'lucide-react';

interface OverviewViewProps {
  onNavigate?: (tab: 'overview' | 'traffic' | 'playground' | 'policy' | 'keys') => void;
}

function deriveAuditDecision(row: RequestLogResponse): string {
  if (row.decision) return row.decision;
  if (row.status_code === 429) return 'rate_limited';
  if (row.status_code === 400 || row.status_code === 403) return 'block';
  if (row.status_code >= 500) return 'error';
  if (row.cache_status === 'hit') return 'cached';
  return 'allow';
}

export const OverviewView: React.FC<OverviewViewProps> = ({ onNavigate }) => {
  const { adminToken } = useAuth();
  const [stats, setStats] = useState<GatewayStatsResponse | null>(null);
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [recentRequests, setRecentRequests] = useState<RequestLogResponse[] | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!adminToken) return;
    try {
      const headers = { Authorization: `Bearer ${adminToken}` };
      const [statsResp, keysResp, reqResp] = await Promise.all([
        fetch('/admin/stats', { headers }),
        fetch('/admin/keys', { headers }),
        fetch('/admin/requests?limit=100', { headers }).catch(() => null),
      ]);

      if (!statsResp.ok) {
        setStats(null);
        setError(`Failed to load gateway stats (HTTP ${statsResp.status}).`);
      } else {
        const statsData: GatewayStatsResponse = await statsResp.json();
        if (statsData && typeof statsData.total_requests === 'number') {
          setStats(statsData);
        }
        setError(null);
      }

      if (keysResp.ok) {
        const keysData: ApiKeyItem[] = await keysResp.json();
        if (Array.isArray(keysData)) {
          setKeys(keysData);
        }
      }

      if (reqResp && reqResp.ok) {
        const ct = reqResp.headers.get('content-type') || '';
        if (ct.includes('application/json')) {
          const reqData: RequestLogResponse[] = await reqResp.json();
          if (Array.isArray(reqData)) {
            setRecentRequests(reqData);
          }
        }
      }
    } catch {
      setStats(null);
      setError('Unable to reach gateway admin API.');
    } finally {
      setIsLoading(false);
    }
  }, [adminToken]);

  useEffect(() => {
    if (!adminToken) return;
    loadData();
    const interval = setInterval(loadData, 5000);
    return () => clearInterval(interval);
  }, [adminToken, loadData]);

  const spendByKeyId = useMemo(
    () =>
      new Map<number, number>(
        (stats?.key_stats ?? []).map((ks) => [ks.id, ks.monthly_spend_usd ?? 0])
      ),
    [stats]
  );

  const activeKeys = useMemo(() => keys.filter((k) => k.active), [keys]);
  const revokedCount = keys.length - activeKeys.length;

  const decisionSummary = useMemo(() => {
    if (!recentRequests || recentRequests.length === 0) return [];
    const counts = new Map<string, number>();
    for (const row of recentRequests) {
      const d = deriveAuditDecision(row);
      counts.set(d, (counts.get(d) ?? 0) + 1);
    }
    const total = recentRequests.length;
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([decision, count]) => ({
        decision,
        count,
        pct: Math.round((count / total) * 1000) / 10,
      }));
  }, [recentRequests]);

  const piiBreakdown = useMemo(() => {
    if (!recentRequests || recentRequests.length === 0) return [];
    const counts = new Map<string, number>();
    for (const row of recentRequests) {
      for (const [entity, c] of Object.entries(row.pii_counts || {})) {
        if (c > 0) counts.set(entity, (counts.get(entity) ?? 0) + c);
      }
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [recentRequests]);

  const modelBreakdown = useMemo(() => {
    if (!recentRequests || recentRequests.length === 0) return [];
    const counts = new Map<string, number>();
    for (const row of recentRequests) {
      counts.set(row.model, (counts.get(row.model) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [recentRequests]);

  if (isLoading) {
    return (
      <div className="space-y-6" aria-busy="true" aria-label="Loading overview telemetry">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 bg-surface border border-hairline rounded-lg animate-pulse" />
          ))}
        </div>
        <div className="h-56 bg-surface border border-hairline rounded-lg animate-pulse" />
      </div>
    );
  }

  const statsUnavailable = stats === null;
  const currentMonth = new Date().toISOString().slice(0, 7);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">
            Gateway Operations Overview
          </h2>
          <p className="text-xs text-secondary mt-0.5">
            Live proxy posture, budget utilization, and aggregated enforcement decisions. Polls every 5s.
          </p>
        </div>
        <button
          type="button"
          onClick={loadData}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-hairline bg-surface hover:bg-elevated text-xs font-medium text-ink transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5 text-secondary" />
          Refresh
        </button>
      </div>

      {error && <AlertBanner message={error} onRetry={loadData} />}

      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatTile
          label="Total Requests"
          value={stats ? stats.total_requests.toLocaleString() : '0'}
          caption="All audited inbound calls"
          scopeTag="ALL TIME"
          tone="default"
          unavailable={statsUnavailable}
          icon={<Activity className="w-4 h-4 text-sage" />}
        />
        <StatTile
          label="Attack Block Rate"
          value={stats ? `${stats.blocked_rate.toFixed(1)}%` : '0.0%'}
          caption={stats ? `${stats.blocked_requests} requests blocked` : '0 requests blocked'}
          scopeTag="400 / 403 / 429"
          tone={stats && stats.blocked_requests > 0 ? 'danger' : 'default'}
          unavailable={statsUnavailable}
          icon={<ShieldAlert className="w-4 h-4 text-danger" />}
        />
        <StatTile
          label="Estimated Cost Saved"
          value={stats ? `$${stats.estimated_cost_saved_usd.toFixed(4)}` : '$0.0000'}
          caption={stats ? `Total spend: $${stats.total_cost_usd.toFixed(4)}` : 'Total spend: $0.0000'}
          scopeTag="CACHE HIT"
          tone="sage"
          unavailable={statsUnavailable}
          icon={<DollarSign className="w-4 h-4 text-sage" />}
        />
        <StatTile
          label="p95 Gateway Overhead"
          value={stats ? `${stats.p95_overhead_ms.toFixed(1)} ms` : '0.0 ms'}
          caption={`${stats?.active_keys_count ?? activeKeys.length} active keys`}
          scopeTag="RECENT 200"
          tone="amber"
          unavailable={statsUnavailable}
          icon={<Zap className="w-4 h-4 text-amber-400" />}
        />
      </div>

      {/* Security Decisions + Models & PII Row (from real /admin/requests?limit=100) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Panel className="lg:col-span-2">
          <PanelHeader
            title="Decision Distribution"
            subtitle={
              recentRequests
                ? `Computed across last ${recentRequests.length} persisted audit records`
                : 'Recent audit endpoint unavailable'
            }
            actions={
              onNavigate && (
                <button
                  type="button"
                  onClick={() => onNavigate('traffic')}
                  className="inline-flex items-center gap-1 text-xs text-sage hover:underline"
                >
                  Inspect feed <ArrowRight className="w-3 h-3" />
                </button>
              )
            }
          />
          {!recentRequests ? (
            <div className="p-6 text-xs text-muted">
              Recent audit breakdown unavailable from gateway right now.
            </div>
          ) : decisionSummary.length === 0 ? (
            <EmptyState
              title="No request telemetry recorded yet"
              description="Send a chat completion request to /v1/chat/completions or test protections in Playground to populate real decision distributions."
            />
          ) : (
            <div className="p-5 space-y-4">
              {/* Proportional Segmented SVG Bar */}
              <div
                className="w-full h-3 rounded bg-sunken border border-hairline overflow-hidden flex"
                role="img"
                aria-label="Decision distribution bar"
              >
                {decisionSummary.map((item) => {
                  const bg =
                    item.decision === 'allow'
                      ? 'bg-sage'
                      : item.decision === 'block' || item.decision === 'error' || item.decision === 'budget_exceeded'
                      ? 'bg-danger'
                      : item.decision === 'cached' || item.decision === 'rate_limited'
                      ? 'bg-copper'
                      : 'bg-amber-400';
                  return (
                    <div
                      key={item.decision}
                      className={bg}
                      style={{ width: `${Math.max(item.pct, 2)}%` }}
                      title={`${item.decision}: ${item.count} (${item.pct}%)`}
                    />
                  );
                })}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                {decisionSummary.map((item) => (
                  <div
                    key={item.decision}
                    className="bg-sunken border border-hairline rounded-md px-3 py-2 flex items-center justify-between gap-2"
                  >
                    <StatusIndicator decision={item.decision} />
                    <span className="font-mono text-xs tabular-nums text-ink">
                      {item.count} <span className="text-muted">({item.pct}%)</span>
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Panel>

        <Panel>
          <PanelHeader
            title="Models & Redacted PII"
            subtitle="Observed across recent 100 requests"
          />
          {!recentRequests || (modelBreakdown.length === 0 && piiBreakdown.length === 0) ? (
            <div className="p-6 text-xs text-secondary">
              No model calls or PII redactions recorded yet.
            </div>
          ) : (
            <div className="p-5 space-y-4 text-xs">
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-muted mb-2">
                  Routed Models
                </div>
                <div className="space-y-1.5">
                  {modelBreakdown.map(([model, count]) => (
                    <div key={model} className="flex items-center justify-between font-mono">
                      <span className="text-ink truncate">{model}</span>
                      <span className="text-secondary tabular-nums">{count}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="border-t border-hairline pt-3">
                <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-muted mb-2">
                  PII Entities Intercepted
                </div>
                {piiBreakdown.length === 0 ? (
                  <span className="text-muted">None intercepted in recent window</span>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {piiBreakdown.map(([entity, count]) => (
                      <span
                        key={entity}
                        className="font-mono text-[11px] px-2 py-0.5 rounded bg-copper/10 border border-copper/30 text-copper"
                      >
                        {entity}: {count}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </Panel>
      </div>

      {/* Per-Key Budget & Usage Panel */}
      <Panel>
        <PanelHeader
          title="Active API Keys & Budget Consumption"
          subtitle={`UTC billing period: ${currentMonth}`}
          actions={
            revokedCount > 0 && (
              <span className="text-xs text-muted">
                {revokedCount} revoked {revokedCount === 1 ? 'key' : 'keys'} hidden (manage in API Keys)
              </span>
            )
          }
        />
        <div className="divide-y divide-hairline">
          {activeKeys.length === 0 ? (
            <EmptyState
              title="No active API keys provisioned"
              description="Provision a scoped key in the API Keys tab to enforce RPM limits, monthly spend caps, and PII/injection policies."
              action={
                onNavigate && (
                  <button
                    type="button"
                    onClick={() => onNavigate('keys')}
                    className="px-3.5 py-1.5 rounded-md bg-sage text-sage-ink text-xs font-semibold hover:opacity-90"
                  >
                    Manage API Keys
                  </button>
                )
              }
            />
          ) : (
            activeKeys.map((k) => {
              const monthlySpend = spendByKeyId.get(k.id) ?? 0;
              const budget = k.monthly_budget_usd || 0;
              const pct = budget > 0 ? Math.min(100, (monthlySpend / budget) * 100) : 0;
              const barColor =
                pct >= 90 ? 'bg-danger' : pct >= 70 ? 'bg-amber-400' : 'bg-sage';

              return (
                <div key={k.id} className="px-5 py-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span className="text-sm font-medium text-ink">{k.name}</span>
                      <span className="font-mono text-xs text-sage">{k.key_prefix}...</span>
                      <StatusIndicator decision={k.active ? 'active' : 'revoked'} />
                    </div>
                    <div className="text-right font-mono text-xs tabular-nums">
                      <span className="text-secondary">Limit: {k.rate_limit_rpm} RPM</span>
                      <span className="ml-4 text-ink">
                        {budget > 0
                          ? `$${monthlySpend.toFixed(4)} / $${budget.toFixed(2)}`
                          : `$${monthlySpend.toFixed(4)} / Unlimited`}
                      </span>
                    </div>
                  </div>
                  {budget > 0 && (
                    <div className="w-full h-1.5 bg-sunken rounded overflow-hidden border border-hairline">
                      <div
                        className={`h-full ${barColor} transition-all`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </Panel>
    </div>
  );
};
