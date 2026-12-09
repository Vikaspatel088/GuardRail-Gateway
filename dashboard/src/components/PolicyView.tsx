import React, { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ApiKeyItem } from '../types';
import { Panel, PanelHeader, StatusIndicator, AlertBanner } from './ui/Primitives';
import { Save, Check, RotateCcw, ShieldAlert } from 'lucide-react';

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
  const { notify } = useToast();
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
        const sorted = [...data].sort((a, b) => Number(b.active) - Number(a.active));
        setKeys(sorted);
        if (sorted.length > 0) {
          syncPolicyFromKey(sorted.find((k) => k.active) ?? sorted[0]);
        }
      })
      .catch((err) => {
        setKeys([]);
        setError(
          `Failed to load API keys (${err instanceof Error ? err.message : 'network error'}).`
        );
      })
      .finally(() => {
        setIsLoading(false);
      });
  }, [adminToken]);

  const selectedKey = keys.find((k) => k.id === selectedKeyId) ?? null;
  const hasDisabledEntityOverride = Object.values(piiTypeConfig).some((v) => v === 'off');

  const isDirty = (() => {
    if (!selectedKey) return false;
    if (piiMode !== selectedKey.pii_mode) return true;
    if (injectionMode !== selectedKey.injection_mode) return true;
    if (restorePii !== selectedKey.restore_pii) return true;
    if (piiTypeDirty) {
      const orig = selectedKey.pii_type_config || {};
      const normCurr = Object.keys(piiTypeConfig)
        .sort()
        .map((k) => [k, piiTypeConfig[k]]);
      const normOrig = Object.keys(orig)
        .sort()
        .map((k) => [k, orig[k]]);
      if (JSON.stringify(normCurr) !== JSON.stringify(normOrig)) return true;
    }
    return false;
  })();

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
    setSaved(false);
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

  const handleDiscard = () => {
    if (selectedKey) {
      syncPolicyFromKey(selectedKey);
      setSaved(false);
    }
  };

  const handleSave = async () => {
    if (!adminToken || !selectedKeyId || isSaving) return;

    if (injectionMode === 'off' || piiMode === 'off' || hasDisabledEntityOverride) {
      if (
        !confirm(
          'Warning: Lowering security protections (or disabling a per-entity PII rule) will weaken core guardrails. Proceed?'
        )
      ) {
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
      notify(`Policy updated for "${updatedKey.name}"`, 'success');
      setTimeout(() => setSaved(false), 2500);
    } catch {
      setError('Unable to reach gateway while saving policy.');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl mx-auto">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">
            Guardrail Policy Configuration
          </h2>
          <p className="text-xs text-secondary mt-0.5">
            Enforce per-key privacy redaction, prompt-injection policies, and streaming PII reconstruction.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {isDirty && (
            <span className="font-mono text-[11px] px-2.5 py-1 rounded border border-amber-400/40 bg-amber-400/10 text-amber-400">
              Unsaved changes
            </span>
          )}
          {saved && !isDirty && (
            <span className="font-mono text-[11px] px-2.5 py-1 rounded border border-sage/40 bg-sage/10 text-sage">
              Synced cleanly
            </span>
          )}
        </div>
      </div>

      {error && <AlertBanner message={error} />}

      {/* Target Key Selector */}
      <Panel>
        <PanelHeader
          title="Target Client Key"
          actions={
            selectedKey && (
              <StatusIndicator decision={selectedKey.active ? 'active' : 'revoked'} />
            )
          }
        />
        <div className="p-5 space-y-3">
          <div>
            <label
              htmlFor="policyKeySelect"
              className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary mb-1.5"
            >
              Select Target Key
            </label>
            <select
              id="policyKeySelect"
              value={selectedKeyId ?? ''}
              onChange={(e) => handleKeyChange(Number(e.target.value))}
              className="w-full bg-sunken border border-hairline rounded-md text-sm font-mono text-ink px-3 py-2.5 focus:border-sage focus:outline-none"
            >
              {keys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.name} ({k.key_prefix}...){k.active ? '' : ' [Revoked]'}
                </option>
              ))}
            </select>
          </div>
          {selectedKey && !selectedKey.active && (
            <p className="text-xs text-danger">
              This key is revoked. Updating policy will store metadata only and will not reactivate
              authentication.
            </p>
          )}
        </div>
      </Panel>

      {/* Group 1 & 2: PII & Injection Controls */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <Panel>
          <PanelHeader
            title="Privacy & PII Handling"
            subtitle="Evaluated before caching and upstream calls"
          />
          <div className="p-5 space-y-4">
            <div>
              <label
                htmlFor="piiModeSelect"
                className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary mb-1.5"
              >
                PII Redaction Strategy
              </label>
              <select
                id="piiModeSelect"
                value={piiMode}
                onChange={(e) => {
                  setSaved(false);
                  setPiiMode(e.target.value);
                }}
                className="w-full bg-sunken border border-hairline rounded-md text-xs text-ink px-3 py-2 focus:border-sage focus:outline-none"
              >
                <option value="mask">Mask ([TYPE_N_SALT])</option>
                <option value="hash">Cryptographic SHA-256 Hash</option>
                <option value="block">Block Request on PII Presence</option>
                <option value="off">Disabled (Warning: Raw PII Upstream)</option>
              </select>
              <p className="text-[11px] text-muted mt-1.5 leading-relaxed">
                Mask assigns per-request salted placeholders. Block rejects requests immediately with HTTP 400.
              </p>
            </div>

            <div className="flex items-start gap-2.5 pt-2 border-t border-hairline">
              <input
                type="checkbox"
                id="restorePiiCheck"
                checked={restorePii}
                onChange={(e) => {
                  setSaved(false);
                  setRestorePii(e.target.checked);
                }}
                className="mt-0.5 rounded bg-sunken border border-hairline-strong accent-sage w-4 h-4 cursor-pointer shrink-0"
              />
              <label htmlFor="restorePiiCheck" className="text-xs text-ink leading-relaxed cursor-pointer">
                Reconstruct redacted PII values in client streaming output (zero raw PII reaches provider)
              </label>
            </div>
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Injection Defense Policy"
            subtitle="L1 Heuristics + SHA-256 L2 classifier"
          />
          <div className="p-5 space-y-4">
            <div>
              <label
                htmlFor="injectionModeSelect"
                className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary mb-1.5"
              >
                Injection Defense Policy
              </label>
              <select
                id="injectionModeSelect"
                value={injectionMode}
                onChange={(e) => {
                  setSaved(false);
                  setInjectionMode(e.target.value);
                }}
                className="w-full bg-sunken border border-hairline rounded-md text-xs text-ink px-3 py-2 focus:border-sage focus:outline-none"
              >
                <option value="block">Block High Confidence Injections</option>
                <option value="flag">Flag & Audit Only</option>
                <option value="off">Disabled</option>
              </select>
              <p className="text-[11px] text-muted mt-1.5 leading-relaxed">
                Block mode rejects scores &ge; 0.85 with HTTP 400 and flags scores between 0.60 and 0.85.
              </p>
            </div>

            {(piiMode === 'off' || injectionMode === 'off' || hasDisabledEntityOverride) && (
              <div className="flex items-start gap-2 bg-amber-400/10 border border-amber-400/30 rounded-md p-2.5 text-[11px] text-amber-400">
                <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                <span>
                  Disabling a guardrail or per-entity PII rule weakens protection for traffic using this key and prompts confirmation on save.
                </span>
              </div>
            )}
          </div>
        </Panel>
      </div>

      {/* Group 3: Per-Entity Overrides */}
      <Panel>
        <PanelHeader
          title="Per-Entity PII Overrides"
          subtitle="Override global PII redaction strategy for specific entity validators (any 'block' rejects upstream calls)"
        />
        <div className="p-5 grid grid-cols-2 sm:grid-cols-3 gap-3">
          {PII_ENTITY_TYPES.map((entityType) => (
            <div
              key={entityType}
              className="bg-sunken border border-hairline rounded-md p-3 space-y-1.5"
            >
              <label
                htmlFor={`piiType_${entityType}`}
                className="block text-[11px] font-mono uppercase tracking-wider text-secondary"
              >
                {entityType}
              </label>
              <select
                id={`piiType_${entityType}`}
                value={piiTypeConfig[entityType] ?? 'inherit'}
                onChange={(e) => handlePiiTypeChange(entityType, e.target.value)}
                className="w-full bg-surface border border-hairline rounded text-xs font-mono text-ink px-2 py-1.5 focus:border-sage focus:outline-none"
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

        <div className="px-5 py-4 border-t border-hairline flex flex-wrap items-center justify-between gap-3 bg-sunken/40">
          <button
            type="button"
            onClick={handleDiscard}
            disabled={!isDirty || isSaving}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-secondary hover:text-ink disabled:opacity-40 transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            Discard Changes
          </button>

          <button
            type="button"
            onClick={handleSave}
            disabled={isLoading || isSaving || !selectedKeyId || keys.length === 0}
            className="inline-flex items-center gap-2 bg-sage hover:opacity-90 text-sage-ink font-semibold text-xs py-2.5 px-5 rounded-md transition-opacity disabled:opacity-50"
          >
            {saved ? (
              <Check className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Save className="w-4 h-4" aria-hidden="true" />
            )}
            {isSaving ? 'Applying...' : saved ? 'Saved Successfully' : 'Apply Policy Changes'}
          </button>
        </div>
      </Panel>
    </div>
  );
};
