import React, { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { ApiKeyItem } from '../types';
import { Save, Check } from 'lucide-react';

const PII_ENTITY_TYPES = [
  'email',
  'phone',
  'aadhaar',
  'pan',
  'credit_card',
  'secret',
] as const;

export const PolicyView: React.FC = () => {
  const { adminToken } = useAuth();
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState<number | null>(null);
  const [piiMode, setPiiMode] = useState('mask');
  const [piiTypeConfig, setPiiTypeConfig] = useState<Record<string, string>>({});
  const [piiTypeDirty, setPiiTypeDirty] = useState(false);
  const [injectionMode, setInjectionMode] = useState('block');
  const [restorePii, setRestorePii] = useState(true);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const syncPolicyFromKey = (key: ApiKeyItem) => {
    setSelectedKeyId(key.id);
    setPiiMode(key.pii_mode);
    setPiiTypeConfig({ ...(key.pii_type_config || {}) });
    setPiiTypeDirty(false);
    setInjectionMode(key.injection_mode);
    setRestorePii(key.restore_pii);
  };

  useEffect(() => {
    if (!adminToken) return;
    setIsLoading(true);
    setError(null);
    fetch('/admin/keys', { headers: { Authorization: `Bearer ${adminToken}` } })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((data: ApiKeyItem[]) => {
        setKeys(data);
        if (data.length > 0) {
          syncPolicyFromKey(data[0]);
        }
      })
      .catch((err) => {
        setKeys([]);
        setError(`Failed to load API keys (${err instanceof Error ? err.message : 'network error'}).`);
      })
      .finally(() => {
        setIsLoading(false);
      });
  }, [adminToken]);

  const handleKeyChange = (nextKeyId: number) => {
    setSaved(false);
    setError(null);
    const nextKey = keys.find((k) => k.id === nextKeyId);
    if (nextKey) {
      syncPolicyFromKey(nextKey);
    } else {
      setSelectedKeyId(nextKeyId);
    }
  };

  const handlePiiTypeChange = (entityType: string, action: string) => {
    setPiiTypeDirty(true);
    setPiiTypeConfig((prev) => {
      const next = { ...prev };
      if (!action || action === 'inherit') {
        delete next[entityType];
      } else {
        next[entityType] = action;
      }
      return next;
    });
  };

  const handleSave = async () => {
    if (!adminToken || !selectedKeyId || isSaving) return;

    if (injectionMode === 'off' || piiMode === 'off') {
      if (!confirm('Warning: Lowering security protections will disable core guardrails. Proceed?')) {
        return;
      }
    }

    setIsSaving(true);
    setError(null);
    try {
      const payload: Record<string, unknown> = {
        pii_mode: piiMode,
        injection_mode: injectionMode,
        restore_pii: restorePii,
      };
      if (piiTypeDirty || Object.keys(piiTypeConfig).length > 0) {
        payload.pii_type_config = piiTypeConfig;
      }

      const resp = await fetch(`/admin/keys/${selectedKeyId}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify(payload),
      });

      if (!resp.ok) {
        setError(`Failed to apply policy changes (HTTP ${resp.status}).`);
        return;
      }

      const updatedKey: ApiKeyItem = await resp.json();
      setKeys((prev) => prev.map((k) => (k.id === updatedKey.id ? updatedKey : k)));
      syncPolicyFromKey(updatedKey);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } catch {
      setError('Unable to reach gateway while saving policy.');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h2 className="text-xl font-bold text-gray-100">Guardrail Policy Configuration</h2>
        <p className="text-sm text-gray-400">
          Configure per-key privacy policies, injection thresholds, and streaming placeholder restoration.
        </p>
      </div>

      {error && (
        <div role="alert" className="bg-rose-950/60 border border-rose-800 text-rose-300 text-xs rounded-xl px-4 py-2.5">
          {error}
        </div>
      )}

      <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 shadow-xl space-y-6">
        <div>
          <label
            htmlFor="policyKeySelect"
            className="block text-xs font-semibold uppercase tracking-wider text-gray-400 mb-2"
          >
            Select Target Key
          </label>
          <select
            id="policyKeySelect"
            value={selectedKeyId ?? ''}
            onChange={(e) => handleKeyChange(Number(e.target.value))}
            className="w-full bg-gray-950 border border-gray-800 rounded-lg text-sm text-gray-200 px-3 py-2.5"
          >
            {keys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.name} ({k.key_prefix}...)
              </option>
            ))}
          </select>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2">
          <div className="space-y-2">
            <label
              htmlFor="piiModeSelect"
              className="block text-xs font-semibold uppercase tracking-wider text-gray-400"
            >
              PII Redaction Strategy
            </label>
            <select
              id="piiModeSelect"
              value={piiMode}
              onChange={(e) => setPiiMode(e.target.value)}
              className="w-full bg-gray-950 border border-gray-800 rounded-lg text-sm text-gray-200 px-3 py-2"
            >
              <option value="mask">Mask ([TYPE_N_SALT])</option>
              <option value="hash">Cryptographic SHA-256 Hash</option>
              <option value="block">Block Request on PII Presence</option>
              <option value="off">Disabled (Warning: Raw PII Upstream)</option>
            </select>
          </div>

          <div className="space-y-2">
            <label
              htmlFor="injectionModeSelect"
              className="block text-xs font-semibold uppercase tracking-wider text-gray-400"
            >
              Injection Defense Policy
            </label>
            <select
              id="injectionModeSelect"
              value={injectionMode}
              onChange={(e) => setInjectionMode(e.target.value)}
              className="w-full bg-gray-950 border border-gray-800 rounded-lg text-sm text-gray-200 px-3 py-2"
            >
              <option value="block">Block High Confidence Injections</option>
              <option value="flag">Flag & Audit Only</option>
              <option value="off">Disabled</option>
            </select>
          </div>
        </div>

        <div className="flex items-center gap-3 pt-2">
          <input
            type="checkbox"
            id="restorePiiCheck"
            checked={restorePii}
            onChange={(e) => setRestorePii(e.target.checked)}
            className="rounded bg-gray-950 border-gray-800 text-emerald-500 focus:ring-emerald-500 w-4 h-4"
          />
          <label htmlFor="restorePiiCheck" className="text-sm text-gray-300">
            Reconstruct redacted PII values in client streaming output (zero raw PII reaches provider)
          </label>
        </div>

        <div className="pt-2 space-y-3">
          <div className="text-xs font-semibold uppercase tracking-wider text-gray-400">
            Per-Entity PII Overrides
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
            {PII_ENTITY_TYPES.map((entityType) => (
              <div key={entityType} className="bg-gray-950 border border-gray-800 rounded-lg p-2.5 space-y-1">
                <label
                  htmlFor={`piiType_${entityType}`}
                  className="block text-[11px] font-mono uppercase text-gray-400"
                >
                  {entityType}
                </label>
                <select
                  id={`piiType_${entityType}`}
                  value={piiTypeConfig[entityType] ?? 'inherit'}
                  onChange={(e) => handlePiiTypeChange(entityType, e.target.value)}
                  className="w-full bg-gray-900 border border-gray-800 rounded text-xs text-gray-200 px-2 py-1"
                >
                  <option value="inherit">Inherit ({piiMode})</option>
                  <option value="mask">mask</option>
                  <option value="hash">hash</option>
                  <option value="block">block</option>
                  <option value="off">off</option>
                </select>
              </div>
            ))}
          </div>
        </div>

        <div className="pt-4 border-t border-gray-800 flex justify-end">
          <button
            onClick={handleSave}
            disabled={isLoading || isSaving || !selectedKeyId || keys.length === 0}
            className="flex items-center gap-2 bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-sm py-2.5 px-6 rounded-lg transition-colors shadow-lg disabled:opacity-50"
          >
            {saved ? <Check className="w-4 h-4" /> : <Save className="w-4 h-4" />}
            {isSaving ? 'Applying...' : saved ? 'Saved Successfully' : 'Apply Policy Changes'}
          </button>
        </div>
      </div>
    </div>
  );
};
