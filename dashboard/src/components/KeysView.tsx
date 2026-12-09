import React, { useEffect, useState } from 'react';
import { ApiKeyItem, CreateKeyResponse } from '../types';
import { useAuth } from '../context/AuthContext';
import { Plus, Key, Ban, Check, Copy } from 'lucide-react';

export const KeysView: React.FC = () => {
  const { adminToken } = useAuth();
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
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
          name: newKeyName,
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
      fetchKeys();
    } catch {
      setError('Network error while creating API key.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRevokeKey = async (id: number) => {
    if (!adminToken) return;
    if (!confirm('Are you sure you want to revoke this API key? This action is permanent.')) return;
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
    } catch {
      setError('Network error while revoking key.');
    }
  };

  const copyToClipboard = () => {
    if (createdPlaintext) {
      navigator.clipboard.writeText(createdPlaintext);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header bar */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-gray-100">API Key Management</h2>
          <p className="text-sm text-gray-400">
            Create high-entropy client keys, configure limits, and assign spend budgets.
          </p>
        </div>
        <button
          onClick={() => {
            resetModalForm();
            setCreatedPlaintext(null);
            setIsModalOpen(true);
          }}
          className="flex items-center gap-2 bg-emerald-600 hover:bg-emerald-500 text-white px-4 py-2 rounded-lg font-medium text-sm transition-colors shadow-lg"
        >
          <Plus className="w-4 h-4" /> Create API Key
        </button>
      </div>

      {error && (
        <div role="alert" className="bg-rose-950/60 border border-rose-800 text-rose-300 text-xs rounded-xl px-4 py-2.5">
          {error}
        </div>
      )}

      {/* Keys Table */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm text-gray-300">
          <thead className="bg-gray-950 text-xs uppercase text-gray-400 border-b border-gray-800">
            <tr>
              <th className="px-4 py-3">Key Name</th>
              <th className="px-4 py-3">Key Prefix</th>
              <th className="px-4 py-3">Rate Limit</th>
              <th className="px-4 py-3">Monthly Cap</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-800">
            {isLoading ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-gray-500">
                  Loading API keys...
                </td>
              </tr>
            ) : keys.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-gray-500">
                  No API keys provisioned yet.
                </td>
              </tr>
            ) : (
              keys.map((k) => (
                <tr key={k.id} className="hover:bg-gray-800/50 transition-colors">
                  <td className="px-4 py-3 font-medium text-gray-200">{k.name}</td>
                  <td className="px-4 py-3 font-mono text-xs text-emerald-400">{k.key_prefix}...</td>
                  <td className="px-4 py-3 text-xs text-gray-300">
                    {k.rate_limit_rpm} RPM (burst {k.burst})
                  </td>
                  <td className="px-4 py-3 text-xs font-mono">
                    {k.monthly_budget_usd ? `$${k.monthly_budget_usd.toFixed(2)}` : 'Unlimited'}
                  </td>
                  <td className="px-4 py-3">
                    {k.active ? (
                      <span className="px-2 py-0.5 rounded-full text-xs bg-emerald-950 text-emerald-400 border border-emerald-800">
                        Active
                      </span>
                    ) : (
                      <span className="px-2 py-0.5 rounded-full text-xs bg-rose-950 text-rose-400 border border-rose-800">
                        Revoked
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    {k.active && (
                      <button
                        onClick={() => handleRevokeKey(k.id)}
                        className="text-rose-400 hover:text-rose-300 text-xs font-medium inline-flex items-center gap-1"
                      >
                        <Ban className="w-3.5 h-3.5" /> Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
          </table>
        </div>
      </div>

      {/* Creation Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-gray-900 border border-gray-800 w-full max-w-md rounded-2xl p-6 shadow-2xl space-y-6">
            {!createdPlaintext ? (
              <form onSubmit={handleCreateKey} className="space-y-4">
                <h3 className="text-lg font-bold text-gray-100">Provision New API Key</h3>
                <div>
                  <label className="block text-xs font-medium text-gray-400 mb-1">Key Label</label>
                  <input
                    type="text"
                    required
                    value={newKeyName}
                    onChange={(e) => setNewKeyName(e.target.value)}
                    placeholder="e.g. Production Backend"
                    className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-sm text-gray-200 focus:outline-none focus:ring-1 focus:ring-emerald-500"
                  />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-medium text-gray-400 mb-1">RPM Limit</label>
                    <input
                      type="number"
                      min={1}
                      max={100000}
                      value={rateLimitRpm}
                      onChange={(e) => setRateLimitRpm(Number(e.target.value))}
                      className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-sm text-gray-200"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-gray-400 mb-1">Burst</label>
                    <input
                      type="number"
                      min={1}
                      max={10000}
                      value={burst}
                      onChange={(e) => setBurst(Number(e.target.value))}
                      className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-sm text-gray-200"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-gray-400 mb-1">
                    Monthly Budget (USD)
                  </label>
                  <input
                    type="number"
                    min={0}
                    step="0.01"
                    value={monthlyBudget}
                    onChange={(e) => setMonthlyBudget(Number(e.target.value))}
                    className="w-full bg-gray-950 border border-gray-800 rounded-lg px-3 py-2 text-sm text-gray-200"
                  />
                </div>
                <div className="flex justify-end gap-3 pt-4">
                  <button
                    type="button"
                    onClick={() => {
                      resetModalForm();
                      setIsModalOpen(false);
                    }}
                    className="px-4 py-2 text-sm text-gray-400 hover:text-gray-200"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={isSubmitting || !newKeyName.trim()}
                    className="px-4 py-2 text-sm font-medium bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg disabled:opacity-50"
                  >
                    {isSubmitting ? 'Generating...' : 'Generate Key'}
                  </button>
                </div>
              </form>
            ) : (
              <div className="space-y-4">
                <div className="flex items-center gap-2 text-emerald-400">
                  <Key className="w-5 h-5" />
                  <h3 className="text-lg font-bold">API Key Generated</h3>
                </div>
                <p className="text-xs text-amber-300 bg-amber-950/50 border border-amber-900/50 p-3 rounded-lg">
                  Please copy this key immediately. For security reasons, the plaintext will NEVER be
                  shown again.
                </p>
                <div className="bg-gray-950 border border-gray-800 p-3 rounded-lg flex items-center justify-between">
                  <code className="text-xs font-mono text-gray-200 break-all">{createdPlaintext}</code>
                  <button
                    onClick={copyToClipboard}
                    aria-label="Copy API key"
                    className="ml-2 p-1.5 hover:bg-gray-800 rounded text-gray-400 hover:text-gray-200"
                  >
                    {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                  </button>
                </div>
                <button
                  onClick={() => setIsModalOpen(false)}
                  className="w-full py-2 bg-gray-800 hover:bg-gray-700 text-sm font-medium text-gray-200 rounded-lg"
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
