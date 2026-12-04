import React, { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { ApiKeyItem } from '../types';
import { Save, Check } from 'lucide-react';

export const PolicyView: React.FC = () => {
  const { adminToken } = useAuth();
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState<number | null>(null);
  const [piiMode, setPiiMode] = useState('mask');
  const [injectionMode, setInjectionMode] = useState('block');
  const [restorePii, setRestorePii] = useState(true);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (!adminToken) return;
    fetch('/admin/keys', { headers: { Authorization: `Bearer ${adminToken}` } })
      .then((r) => r.json())
      .then((data) => {
        setKeys(data);
        if (data.length > 0) setSelectedKeyId(data[0].id);
      });
  }, [adminToken]);

  const handleSave = async () => {
    if (!adminToken || !selectedKeyId) return;

    if (injectionMode === 'off' || piiMode === 'off') {
      if (!confirm('Warning: Lowering security protections will disable core guardrails. Proceed?')) {
        return;
      }
    }

    const resp = await fetch(`/admin/keys/${selectedKeyId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        pii_mode: piiMode,
        injection_mode: injectionMode,
        restore_pii: restorePii,
      }),
    });

    if (resp.ok) {
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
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

      <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 shadow-xl space-y-6">
        <div>
          <label className="block text-xs font-semibold uppercase tracking-wider text-gray-400 mb-2">Select Target Key</label>
          <select
            value={selectedKeyId ?? ''}
            onChange={(e) => setSelectedKeyId(Number(e.target.value))}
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
            <label className="block text-xs font-semibold uppercase tracking-wider text-gray-400">PII Redaction Strategy</label>
            <select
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
            <label className="block text-xs font-semibold uppercase tracking-wider text-gray-400">Injection Defense Policy</label>
            <select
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

        <div className="pt-4 border-t border-gray-800 flex justify-end">
          <button
            onClick={handleSave}
            className="flex items-center gap-2 bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-sm py-2.5 px-6 rounded-lg transition-colors shadow-lg"
          >
            {saved ? <Check className="w-4 h-4" /> : <Save className="w-4 h-4" />}
            {saved ? 'Saved Successfully' : 'Apply Policy Changes'}
          </button>
        </div>
      </div>
    </div>
  );
};
