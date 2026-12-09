import React, { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { GatewayStatsResponse, ApiKeyItem } from '../types';
import { DollarSign, Activity, Zap, ShieldAlert, RefreshCw } from 'lucide-react';

export const OverviewView: React.FC = () => {
  const { adminToken } = useAuth();
  const [stats, setStats] = useState<GatewayStatsResponse | null>(null);
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!adminToken) return;
    try {
      const [statsResp, keysResp] = await Promise.all([
        fetch('/admin/stats', { headers: { Authorization: `Bearer ${adminToken}` } }),
        fetch('/admin/keys', { headers: { Authorization: `Bearer ${adminToken}` } }),
      ]);

      if (!statsResp.ok) {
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
    } catch {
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

  if (isLoading) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 animate-pulse">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="h-28 bg-gray-900 border border-gray-800 rounded-xl" />
        ))}
      </div>
    );
  }

  const spendByKeyId = new Map<number, number>(
    (stats?.key_stats ?? []).map((ks) => [ks.id, ks.monthly_spend_usd ?? 0])
  );

  return (
    <div className="space-y-6">
      {error && (
        <div
          role="alert"
          className="flex items-center justify-between bg-rose-950/60 border border-rose-800 rounded-xl px-4 py-3 text-xs text-rose-300"
        >
          <span>{error}</span>
          <button
            onClick={loadData}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-rose-900/70 hover:bg-rose-800 text-rose-100"
          >
            <RefreshCw className="w-3 h-3" /> Retry
          </button>
        </div>
      )}

      {/* Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-gray-400">Total Requests</span>
            <Activity className="w-5 h-5 text-emerald-400" />
          </div>
          <div className="mt-3 text-2xl font-bold text-gray-100 font-mono">
            {stats?.total_requests?.toLocaleString() ?? 0}
          </div>
          <span className="text-xs text-gray-500 mt-1 block">Live aggregated inbound volume</span>
        </div>

        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-gray-400">Attack Block Rate</span>
            <ShieldAlert className="w-5 h-5 text-rose-400" />
          </div>
          <div className="mt-3 text-2xl font-bold text-rose-400 font-mono">
            {`${(stats?.blocked_rate ?? 0).toFixed(1)}%`}
          </div>
          <span className="text-xs text-gray-500 mt-1 block">{stats?.blocked_requests ?? 0} requests blocked</span>
        </div>

        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-gray-400">Estimated Cost Saved</span>
            <DollarSign className="w-5 h-5 text-sky-400" />
          </div>
          <div className="mt-3 text-2xl font-bold text-sky-400 font-mono">
            ${(stats?.estimated_cost_saved_usd ?? 0).toFixed(4)}
          </div>
          <span className="text-xs text-gray-500 mt-1 block">
            Total spend: ${(stats?.total_cost_usd ?? 0).toFixed(4)}
          </span>
        </div>

        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-gray-400">p95 Gateway Overhead</span>
            <Zap className="w-5 h-5 text-amber-400" />
          </div>
          <div className="mt-3 text-2xl font-bold text-amber-400 font-mono">
            {(stats?.p95_overhead_ms ?? 0).toFixed(1)} ms
          </div>
          <span className="text-xs text-gray-500 mt-1 block">
            {stats?.active_keys_count ?? keys.filter((k) => k.active).length} active keys
          </span>
        </div>
      </div>

      {/* Per-Key Budget & Usage Bars */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 shadow-xl space-y-4">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-gray-300">Active API Keys & Budget Consumption</h3>
        <div className="divide-y divide-gray-800">
          {keys.length === 0 ? (
            <p className="text-xs text-gray-500 py-4">No active API keys found.</p>
          ) : (
            keys.map((k) => {
              const monthlySpend = spendByKeyId.get(k.id) ?? 0;
              const budget = k.monthly_budget_usd || 0;
              const pct = budget > 0 ? Math.min(100, (monthlySpend / budget) * 100) : 0;
              const barColor =
                pct >= 90 ? 'bg-rose-500' : pct >= 70 ? 'bg-amber-500' : 'bg-emerald-500';
              return (
                <div key={k.id} className="py-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span className="text-sm font-medium text-gray-200">{k.name}</span>
                      <span className="font-mono text-xs text-emerald-400">{k.key_prefix}...</span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-medium border ${
                          k.active
                            ? 'bg-emerald-950 text-emerald-400 border-emerald-800'
                            : 'bg-rose-950 text-rose-400 border-rose-800'
                        }`}
                      >
                        {k.active ? 'Active' : 'Revoked'}
                      </span>
                    </div>
                    <div className="text-right">
                      <span className="text-xs text-gray-400">Limit: {k.rate_limit_rpm} RPM</span>
                      <span className="ml-4 text-xs font-mono text-gray-200">
                        {budget > 0
                          ? `$${monthlySpend.toFixed(4)} / $${budget.toFixed(2)}`
                          : `$${monthlySpend.toFixed(4)} / Unlimited`}
                      </span>
                    </div>
                  </div>
                  {budget > 0 && (
                    <div className="w-full h-1.5 bg-gray-950 rounded-full overflow-hidden border border-gray-800">
                      <div className={`h-full ${barColor} transition-all`} style={{ width: `${pct}%` }} />
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
