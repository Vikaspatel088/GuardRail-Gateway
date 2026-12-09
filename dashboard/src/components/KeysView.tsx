import React, { useEffect, useState } from 'react';
import { ApiKeyItem, CreateKeyResponse } from '../types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Panel, StatusIndicator, AlertBanner, EmptyState } from './ui/Primitives';
import { Plus, Key, Ban, Check, Copy, Search, ShieldCheck } from 'lucide-react';

export const KeysView: React.FC = () => {
  const { adminToken } = useAuth();
  const { notify } = useToast();
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'revoked'>('all');

  const [isModalOpen, setIsModalOpen] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [newKeyName, setNewKeyName] = useState('');
  const [rateLimitRpm, setRateLimitRpm] = useState(60);
  const [burst, setBurst] = useState(10);
  const [monthlyBudget, setMonthlyBudget] = useState(100);
  const [createdPlaintext, setCreatedPlaintext] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const resetModalForm = () => {
    setNewKeyName('');
    setRateLimitRpm(60);
    setBurst(10);
    setMonthlyBudget(100);
  };

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isModalOpen) {
        setIsModalOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isModalOpen]);

  const fetchKeys = async () => {
    if (!adminToken) return;
    setError(null);
    try {
      const resp = await fetch('/admin/keys', {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      if (!resp.ok) {
        setError(`Failed to load API keys (HTTP ${resp.status}).`);
        return;
      }
      const data: ApiKeyItem[] = await resp.json();
      setKeys(data);
    } catch {
      setError('Unable to reach gateway while loading API keys.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchKeys();
  }, [adminToken]);

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminToken || isSubmitting) return;
    setIsSubmitting(true);
    setError(null);
    try {
      const resp = await fetch('/admin/keys', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          name: newKeyName.trim(),
          rate_limit_rpm: rateLimitRpm,
          burst: burst,
          monthly_budget_usd: monthlyBudget,
        }),
      });

      if (!resp.ok) {
        setError(`Failed to create API key (HTTP ${resp.status}).`);
        return;
      }
      const result: CreateKeyResponse = await resp.json();
      setCreatedPlaintext(result.plaintext_key);
      resetModalForm();
      notify(`Provisioned key "${result.name}"`, 'success');
      fetchKeys();
    } catch {
      setError('Network error while creating API key.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRevokeKey = async (id: number, keyName?: string) => {
    if (!adminToken) return;
    if (!confirm('Are you sure you want to revoke this API key? This action is permanent.')) {
      return;
    }
    setError(null);

    try {
      const resp = await fetch(`/admin/keys/${id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminToken}` },
      });

      if (!resp.ok) {
        setError(`Failed to revoke key (HTTP ${resp.status}).`);
        return;
      }
      setKeys((prev) => prev.map((k) => (k.id === id ? { ...k, active: false } : k)));
      notify(keyName ? `Revoked key "${keyName}"` : 'API key revoked', 'warning');
    } catch {
      setError('Network error while revoking key.');
    }
  };

  const copyToClipboard = () => {
    if (createdPlaintext) {
      navigator.clipboard?.writeText(createdPlaintext);
      setCopied(true);
      notify('Plaintext key copied to clipboard', 'info');
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const filteredKeys = keys.filter((k) => {
    if (statusFilter === 'active' && !k.active) return false;
    if (statusFilter === 'revoked' && k.active) return false;
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return k.name.toLowerCase().includes(q) || k.key_prefix.toLowerCase().includes(q);
  });

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">API Key Management</h2>
          <p className="text-xs text-secondary mt-0.5">
            Provision SHA-256 hashed client keys with isolated rate limits, spend caps, and security policies.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            resetModalForm();
            setCreatedPlaintext(null);
            setIsModalOpen(true);
          }}
          className="inline-flex items-center gap-2 bg-sage hover:opacity-90 text-sage-ink px-4 py-2 rounded-md font-semibold text-xs transition-opacity"
        >
          <Plus className="w-4 h-4" aria-hidden="true" />
          Create API Key
        </button>
      </div>

      {/* Hashing / Storage Notice */}
      <div className="flex items-start gap-2.5 bg-surface border border-hairline rounded-md px-4 py-2.5 text-xs text-secondary">
        <ShieldCheck className="w-4 h-4 text-sage shrink-0 mt-0.5" aria-hidden="true" />
        <span>
          Gateway stores only SHA-256 digests (<code className="font-mono text-ink">key_hash</code>).
          Plaintext secrets (<code className="font-mono text-ink">gr_live_...</code>) are shown{' '}
          <strong className="text-ink font-medium">once on creation</strong> and cannot be
          retrieved again from <code className="font-mono text-ink">GET /admin/keys</code>.
        </span>
      </div>

      {error && <AlertBanner message={error} onRetry={fetchKeys} />}

      {/* Filter Bar */}
      <Panel className="p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            {(['all', 'active', 'revoked'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setStatusFilter(tab)}
                className={`px-3 py-1 rounded-md text-xs font-medium capitalize border transition-colors ${
                  statusFilter === tab
                    ? 'bg-elevated text-sage border-hairline-strong'
                    : 'bg-sunken text-secondary border-hairline hover:text-ink'
                }`}
              >
                {tab}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search
              className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Filter keys by name or prefix"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search key name or prefix..."
              className="w-full bg-sunken border border-hairline rounded-md pl-8 pr-3 py-1.5 text-xs text-ink placeholder:text-muted focus:border-sage focus:outline-none"
            />
          </div>
        </div>
      </Panel>

      {/* Keys Table */}
      <Panel className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-ink">
            <thead className="bg-sunken text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary border-b border-hairline">
              <tr>
                <th className="px-4 py-3">Key Name</th>
                <th className="px-4 py-3">Key Prefix</th>
                <th className="px-4 py-3">Rate Limit</th>
                <th className="px-4 py-3">Monthly Cap</th>
                <th className="px-4 py-3">Policy</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {filteredKeys.map((k) => (
                <tr key={k.id} className="hover:bg-elevated/50 transition-colors">
                  <td className="px-4 py-3 font-medium text-ink">{k.name}</td>
                  <td className="px-4 py-3 font-mono text-sage">{k.key_prefix}...</td>
                  <td className="px-4 py-3 font-mono text-secondary tabular-nums">
                    {k.rate_limit_rpm} RPM (burst {k.burst})
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums">
                    {k.monthly_budget_usd ? `$${k.monthly_budget_usd.toFixed(2)}` : 'Unlimited'}
                  </td>
                  <td className="px-4 py-3 font-mono text-muted">
                    {k.pii_mode} / {k.injection_mode}
                  </td>
                  <td className="px-4 py-3">
                    <StatusIndicator decision={k.active ? 'active' : 'revoked'} />
                  </td>
                  <td className="px-4 py-3 text-right">
                    {k.active && (
                      <button
                        type="button"
                        onClick={() => handleRevokeKey(k.id, k.name)}
                        className="text-danger hover:underline text-xs font-medium inline-flex items-center gap-1"
                      >
                        <Ban className="w-3.5 h-3.5" aria-hidden="true" />
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {isLoading ? (
          <div className="px-4 py-8 text-center text-xs text-muted border-t border-hairline">
            Loading API keys...
          </div>
        ) : filteredKeys.length === 0 ? (
          <div className="border-t border-hairline">
            <EmptyState
              title={keys.length === 0 ? 'No API keys provisioned yet.' : 'No matching API keys.'}
              description={
                keys.length === 0
                  ? 'Create a scoped client key to begin routing requests through GuardRail Gateway.'
                  : 'Clear your search query or status filter to inspect all keys.'
              }
            />
          </div>
        ) : null}
      </Panel>

      {/* Provision / One-Time Disclosure Modal */}
      {isModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={createdPlaintext ? 'API Key Generated' : 'Provision New API Key'}
          onClick={() => setIsModalOpen(false)}
          className="fixed inset-0 bg-black/65 flex items-center justify-center z-50 p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-surface border border-hairline-strong w-full max-w-md rounded-lg p-6 shadow-2xl space-y-5"
          >
            {!createdPlaintext ? (
              <form onSubmit={handleCreateKey} className="space-y-4">
                <h3 className="text-base font-semibold text-ink">Provision New API Key</h3>
                <div>
                  <label
                    htmlFor="newKeyNameInput"
                    className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary mb-1"
                  >
                    Key Label
                  </label>
                  <input
                    id="newKeyNameInput"
                    type="text"
                    required
                    value={newKeyName}
                    onChange={(e) => setNewKeyName(e.target.value)}
                    placeholder="e.g. Production Backend"
                    className="w-full bg-sunken border border-hairline rounded-md px-3 py-2 text-sm text-ink placeholder:text-muted focus:border-sage focus:outline-none"
                  />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label
                      htmlFor="rateLimitRpmInput"
                      className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary mb-1"
                    >
                      RPM Limit
                    </label>
                    <input
                      id="rateLimitRpmInput"
                      type="number"
                      min={1}
                      max={100000}
                      value={rateLimitRpm}
                      onChange={(e) => setRateLimitRpm(Number(e.target.value))}
                      className="w-full bg-sunken border border-hairline rounded-md px-3 py-2 text-sm font-mono text-ink focus:border-sage focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="burstInput"
                      className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary mb-1"
                    >
                      Burst
                    </label>
                    <input
                      id="burstInput"
                      type="number"
                      min={1}
                      max={10000}
                      value={burst}
                      onChange={(e) => setBurst(Number(e.target.value))}
                      className="w-full bg-sunken border border-hairline rounded-md px-3 py-2 text-sm font-mono text-ink focus:border-sage focus:outline-none"
                    />
                  </div>
                </div>
                <div>
                  <label
                    htmlFor="monthlyBudgetInput"
                    className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary mb-1"
                  >
                    Monthly Budget (USD)
                  </label>
                  <input
                    id="monthlyBudgetInput"
                    type="number"
                    min={0}
                    step="0.01"
                    value={monthlyBudget}
                    onChange={(e) => setMonthlyBudget(Number(e.target.value))}
                    className="w-full bg-sunken border border-hairline rounded-md px-3 py-2 text-sm font-mono text-ink focus:border-sage focus:outline-none"
                  />
                </div>
                <div className="flex justify-end gap-3 pt-3 border-t border-hairline">
                  <button
                    type="button"
                    onClick={() => {
                      resetModalForm();
                      setIsModalOpen(false);
                    }}
                    className="px-4 py-2 text-xs font-medium text-secondary hover:text-ink"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={isSubmitting || !newKeyName.trim()}
                    className="px-4 py-2 text-xs font-semibold bg-sage hover:opacity-90 text-sage-ink rounded-md disabled:opacity-50"
                  >
                    {isSubmitting ? 'Generating...' : 'Generate Key'}
                  </button>
                </div>
              </form>
            ) : (
              <div className="space-y-4">
                <div className="flex items-center gap-2 text-sage">
                  <Key className="w-5 h-5" aria-hidden="true" />
                  <h3 className="text-base font-semibold text-ink">API Key Generated</h3>
                </div>
                <p className="text-xs text-amber-400 bg-amber-400/10 border border-amber-400/30 p-3 rounded-md leading-relaxed">
                  Please copy this key immediately. For security reasons, the plaintext will NEVER be
                  shown again.
                </p>
                <div className="bg-sunken border border-hairline p-3 rounded-md flex items-center justify-between gap-2">
                  <code className="text-xs font-mono text-ink break-all">{createdPlaintext}</code>
                  <button
                    type="button"
                    onClick={copyToClipboard}
                    aria-label="Copy API key"
                    className="p-1.5 hover:bg-elevated rounded text-secondary hover:text-ink shrink-0"
                  >
                    {copied ? (
                      <Check className="w-4 h-4 text-sage" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setCreatedPlaintext(null);
                    setIsModalOpen(false);
                  }}
                  className="w-full py-2 bg-elevated hover:bg-sunken border border-hairline text-xs font-semibold rounded-md text-ink transition-colors"
                >
                  Done
                </button>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
