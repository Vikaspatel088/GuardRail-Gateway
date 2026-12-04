import React, { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { GatewayStats, ApiKeyItem } from '../types';
import { DollarSign, Activity, Zap, ShieldAlert } from 'lucide-react';

export const OverviewView: React.FC = () => {
  const { adminToken } = useAuth();
  const [stats, setStats] = useState<GatewayStats | null>(null);
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    if (!adminToken) return;

    const loadData = async () => {
      try {
        const [statsResp, keysResp] = await Promise.all([
          fetch('/admin/stats', { headers: { Authorization: `Bearer ${adminToken}` } }),
          fetch('/admin/keys', { headers: { Authorization: `Bearer ${adminToken}` } }),
        ]);

        if (statsResp.ok) setStats(await statsResp.json());
        if (keysResp.ok) setKeys(await keysResp.json());
      } finally {
        setIsLoading(false);
      }
    };

    loadData();
    const interval = setInterval(loadData, 5000);
    return () => clearInterval(interval);
  }, [adminToken]);

  if (isLoading) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 animate-pulse">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="h-28 bg-gray-900 border border-gray-800 rounded-xl" />
        ))}
      </div>
    );
  }

  return (
    <div className="space-y-6">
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
            {stats ? `${(stats.blocked_requests / Math.max(1, stats.total_requests) * 100).toFixed(1)}%` : '0.0%'}
          </div>
          <span className="text-xs text-gray-500 mt-1 block">{stats?.blocked_requests ?? 0} injections blocked</span>
        </div>

        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-gray-400">Estimated Cost Saved</span>
            <DollarSign className="w-5 h-5 text-sky-400" />
          </div>
          <div className="mt-3 text-2xl font-bold text-sky-400 font-mono">
            ${stats?.cost_saved_usd ? stats.cost_saved_usd.toFixed(4) : '0.0000'}
          </div>
          <span className="text-xs text-gray-500 mt-1 block">{stats?.tokens_saved?.toLocaleString() ?? 0} cached tokens</span>
        </div>

        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl shadow-lg">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-gray-400">p95 Gateway Overhead</span>
            <Zap className="w-5 h-5 text-amber-400" />
          </div>
          <div className="mt-3 text-2xl font-bold text-amber-400 font-mono">
            {stats?.p95_overhead_ms ? stats.p95_overhead_ms.toFixed(1) : '0.0'} ms
          </div>
          <span className="text-xs text-gray-500 mt-1 block">Excluding provider upstream delay</span>
        </div>
      </div>

      {/* Per-Key Budget & Usage Bars */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 shadow-xl space-y-4">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-gray-300">Active API Keys & Budget Consumption</h3>
        <div className="divide-y divide-gray-800">
          {keys.length === 0 ? (
            <p className="text-xs text-gray-500 py-4">No active API keys found.</p>
          ) : (
            keys.map((k) => (
              <div key={k.id} className="py-3 flex items-center justify-between">
                <div>
                  <span className="text-sm font-medium text-gray-200">{k.name}</span>
                  <span className="ml-3 font-mono text-xs text-emerald-400">{k.key_prefix}...</span>
                </div>
                <div className="text-right">
                  <span className="text-xs text-gray-400">Limit: {k.rate_limit_rpm} RPM</span>
                  <span className="ml-4 text-xs font-mono text-gray-200">
                    Budget: {k.monthly_budget_usd ? `$${k.monthly_budget_usd}` : 'Unlimited'}
                  </span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
