import React, { useCallback, useEffect, useState, useRef } from 'react';
import { RequestLogResponse, TelemetryEvent } from '../types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Panel, StatusIndicator, AlertBanner } from './ui/Primitives';
import { Play, Pause, Filter, Search, RefreshCw, X, Copy } from 'lucide-react';

function mapAuditLogToTelemetry(row: RequestLogResponse): TelemetryEvent {
  const piiEntries = Object.entries(row.pii_counts || {}).filter(([, count]) => count > 0);
  const decisions = (row.decisions || {}) as Record<string, unknown>;
  const pipeline = Array.isArray(decisions.pipeline) ? decisions.pipeline.map(String) : [];
  const derivedDecision =
    row.decision ||
    (row.status_code === 429
      ? String(decisions.reason || '').includes('budget')
        ? 'budget_exceeded'
        : 'rate_limited'
      : row.status_code === 400 || row.status_code === 403
      ? 'block'
      : row.status_code >= 500
      ? 'error'
      : row.cache_status === 'hit'
      ? 'cached'
      : pipeline.includes('injection_flagged') ||
        pipeline.includes('flagged_injection') ||
        (row.injection_score ?? 0) >= 0.6
      ? 'flagged'
      : 'allow');

  return {
    event_id: `audit_${row.id}`,
    timestamp: row.created_at,
    request_id: row.request_id,
    key_id: row.key_id,
    key_prefix:
      row.key_prefix ?? (typeof decisions.key_prefix === 'string' ? decisions.key_prefix : null),
    model: row.model,
    decision: derivedDecision,
    status_code: row.status_code,
    pii_detected: piiEntries.length > 0,
    pii_types: piiEntries.map(([piiType]) => piiType),
    injection_detected:
      derivedDecision === 'flagged' || String(decisions.reason || '').includes('injection'),
    injection_confidence: row.injection_score,
    injection_reason: typeof decisions.reason === 'string' ? decisions.reason : null,
    latency_ms: row.latency_ms,
    overhead_ms: row.overhead_ms,
    tokens_prompt: row.prompt_tokens ?? 0,
    tokens_completion: row.completion_tokens ?? 0,
    estimated_cost_usd: row.cost_usd,
  };
}

export const LiveTrafficView: React.FC = () => {
  const { adminToken } = useAuth();
  const { notify } = useToast();
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [isPaused, setIsPaused] = useState(false);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedEvent, setSelectedEvent] = useState<TelemetryEvent | null>(null);
  const [connectionStatus, setConnectionStatus] = useState<'connected' | 'disconnected' | 'connecting'>('connecting');
  const [streamError, setStreamError] = useState<string | null>(null);
  const [reconnectNonce, setReconnectNonce] = useState(0);
  const bufferRef = useRef<TelemetryEvent[]>([]);
  const isPausedRef = useRef(isPaused);

  useEffect(() => {
    isPausedRef.current = isPaused;
  }, [isPaused]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSelectedEvent(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const mergeEvents = useCallback((incoming: TelemetryEvent[]) => {
    setEvents((prev) => {
      const seen = new Set<string>();
      const merged: TelemetryEvent[] = [];
      for (const item of [...incoming, ...prev]) {
        if (!seen.has(item.request_id)) {
          seen.add(item.request_id);
          merged.push(item);
        }
      }
      return merged.slice(0, 200);
    });
  }, []);

  useEffect(() => {
    if (!adminToken) return;

    let isSubscribed = true;
    const controller = new AbortController();

    const backfillRecentRequests = async () => {
      try {
        const resp = await fetch('/admin/requests?limit=50', {
          headers: { Authorization: `Bearer ${adminToken}` },
          signal: controller.signal,
        });
        const contentType = resp.headers.get('content-type') || '';
        if (resp.ok && contentType.includes('application/json')) {
          const rows: RequestLogResponse[] = await resp.json();
          if (isSubscribed && Array.isArray(rows) && rows.length > 0) {
            mergeEvents(rows.map(mapAuditLogToTelemetry));
          }
        }
      } catch {
        // Backfill is best-effort alongside live SSE stream
      }
    };

    const connectSSE = async () => {
      setConnectionStatus('connecting');
      setStreamError(null);
      try {
        const response = await fetch('/admin/feed', {
          headers: { Authorization: `Bearer ${adminToken}` },
          signal: controller.signal,
        });

        if (response.status === 401 || response.status === 403) {
          if (isSubscribed) {
            setConnectionStatus('disconnected');
            setStreamError('Unauthorized for live stream (HTTP 401/403). Check admin token.');
          }
          return;
        }

        if (!response.ok || !response.body) {
          if (isSubscribed) {
            setConnectionStatus('disconnected');
            setStreamError(`Telemetry stream unavailable (HTTP ${response.status}).`);
          }
          return;
        }

        setConnectionStatus('connected');
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (isSubscribed) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n\n');
          buffer = lines.pop() || '';

          for (const block of lines) {
            const dataLine = block.split('\n').find((l) => l.startsWith('data: '));
            if (dataLine) {
              try {
                const parsed: TelemetryEvent = JSON.parse(dataLine.replace('data: ', ''));
                if (!isPausedRef.current) {
                  mergeEvents([parsed]);
                } else {
                  bufferRef.current = [parsed, ...bufferRef.current].slice(0, 200);
                }
              } catch {
                // Heartbeat comment or partial line
              }
            }
          }
        }
      } catch {
        if (isSubscribed && !controller.signal.aborted) {
          setConnectionStatus('disconnected');
          setStreamError('Live telemetry stream disconnected.');
        }
      }
    };

    backfillRecentRequests();
    connectSSE();

    return () => {
      isSubscribed = false;
      controller.abort();
    };
  }, [adminToken, reconnectNonce, mergeEvents]);

  const togglePause = () => {
    if (isPaused) {
      setEvents((prev) => [...bufferRef.current, ...prev].slice(0, 200));
      bufferRef.current = [];
    }
    setIsPaused(!isPaused);
  };

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredEvents = events.filter((ev) => {
    if (statusFilter !== 'all' && ev.decision !== statusFilter) return false;
    if (!normalizedQuery) return true;
    const haystack = [
      ev.request_id,
      ev.key_prefix ?? 'system',
      ev.model,
      ev.decision,
      ...ev.pii_types,
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(normalizedQuery);
  });

  const handleCopyRequestId = (reqId: string) => {
    navigator.clipboard?.writeText(reqId);
    notify('Request ID copied to clipboard', 'info');
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">Live Traffic & Telemetry</h2>
          <p className="text-xs text-secondary mt-0.5">
            Real-time SSE stream and audit backfill. Logs carry metadata only; raw prompts and PII are omitted.
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs font-mono">
          <span
            className={`w-2 h-2 rounded-full ${
              connectionStatus === 'connected'
                ? 'bg-sage'
                : connectionStatus === 'connecting'
                ? 'bg-amber-400'
                : 'bg-danger'
            }`}
            aria-hidden="true"
          />
          <span className="text-secondary capitalize">{connectionStatus}</span>
          {connectionStatus === 'disconnected' && (
            <button
              type="button"
              onClick={() => setReconnectNonce((n) => n + 1)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-hairline bg-surface hover:bg-elevated text-ink"
            >
              <RefreshCw className="w-3 h-3" />
              Reconnect
            </button>
          )}
        </div>
      </div>

      {/* Filter Toolbar */}
      <Panel className="p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 flex-1 min-w-0">
            <button
              type="button"
              onClick={togglePause}
              className={`inline-flex items-center gap-2 px-3.5 py-1.5 rounded-md font-medium text-xs transition-colors border ${
                isPaused
                  ? 'bg-sage text-sage-ink border-sage font-semibold'
                  : 'bg-elevated hover:bg-sunken text-ink border-hairline'
              }`}
            >
              {isPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
              {isPaused ? 'Resume Stream' : 'Pause Stream'}
            </button>

            <div className="flex items-center gap-2">
              <Filter className="w-3.5 h-3.5 text-muted" aria-hidden="true" />
              <label htmlFor="trafficDecisionFilter" className="sr-only">
                Filter by decision
              </label>
              <select
                id="trafficDecisionFilter"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="bg-sunken border border-hairline rounded-md text-xs text-ink px-3 py-1.5 focus:border-sage focus:outline-none"
              >
                <option value="all">All Decisions</option>
                <option value="allow">Allowed</option>
                <option value="block">Blocked</option>
                <option value="flagged">Flagged</option>
                <option value="cached">Cached</option>
                <option value="rate_limited">Rate Limited</option>
                <option value="budget_exceeded">Budget Exceeded</option>
                <option value="error">Upstream Error</option>
              </select>
            </div>

            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search
                className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                aria-label="Search telemetry events"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by request ID, key prefix, model, or PII..."
                className="w-full bg-sunken border border-hairline rounded-md pl-8 pr-3 py-1.5 text-xs text-ink placeholder:text-muted focus:border-sage focus:outline-none"
              />
            </div>
          </div>

          <span className="text-xs font-mono text-muted tabular-nums">
            {filteredEvents.length} {filteredEvents.length === 1 ? 'event' : 'events'}
          </span>
        </div>
      </Panel>

      {streamError && (
        <AlertBanner
          message={streamError}
          onRetry={() => setReconnectNonce((n) => n + 1)}
        />
      )}

      {/* Traffic Table */}
      <Panel className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-ink">
            <thead className="bg-sunken text-[11px] font-semibold uppercase tracking-[0.06em] text-secondary border-b border-hairline">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Request ID</th>
                <th className="px-4 py-3">Key Prefix</th>
                <th className="px-4 py-3">Model</th>
                <th className="px-4 py-3">Decision</th>
                <th className="px-4 py-3">PII Entities</th>
                <th className="px-4 py-3">Overhead</th>
                <th className="px-4 py-3 text-right">Tokens</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {filteredEvents.map((ev) => (
                <tr
                  key={ev.event_id}
                  tabIndex={0}
                  onClick={() => setSelectedEvent(ev)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedEvent(ev);
                    }
                  }}
                  className="hover:bg-elevated/60 cursor-pointer transition-colors"
                >
                  <td className="px-4 py-3 font-mono text-secondary tabular-nums whitespace-nowrap">
                    {new Date(ev.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="px-4 py-3 font-mono text-ink whitespace-nowrap">
                    {ev.request_id.slice(0, 16)}...
                  </td>
                  <td className="px-4 py-3 font-mono text-sage whitespace-nowrap">
                    {ev.key_prefix || 'system'}
                  </td>
                  <td className="px-4 py-3 font-mono text-secondary whitespace-nowrap">
                    {ev.model}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <StatusIndicator decision={ev.decision} />
                  </td>
                  <td className="px-4 py-3 font-mono">
                    {ev.pii_detected ? (
                      <span className="text-copper font-medium">{ev.pii_types.join(', ')}</span>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums whitespace-nowrap">
                    {ev.overhead_ms.toFixed(1)}ms
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums text-right whitespace-nowrap">
                    {ev.tokens_prompt + ev.tokens_completion}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {filteredEvents.length === 0 && (
          <div className="px-4 py-8 text-center text-xs text-secondary border-t border-hairline">
            {events.length === 0 ? (
              <>
                No matching requests observed in live stream yet. Send a request to{' '}
                <code className="font-mono text-ink">/v1/chat/completions</code> or run a test in
                Playground.
              </>
            ) : (
              'No events match your current decision or search filter.'
            )}
          </div>
        )}
      </Panel>

      {/* Request Detail Drawer */}
      {selectedEvent && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Telemetry Event Details"
          onClick={() => setSelectedEvent(null)}
          className="fixed inset-0 bg-black/60 flex justify-end z-50"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-surface border-l border-hairline-strong w-full max-w-lg h-full p-6 space-y-5 overflow-y-auto"
          >
            <div className="flex items-center justify-between border-b border-hairline pb-4">
              <div>
                <h3 className="text-base font-semibold text-ink">Telemetry Event Details</h3>
                <p className="text-xs text-muted mt-0.5">
                  {new Date(selectedEvent.timestamp).toLocaleString()}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close detail drawer"
                onClick={() => setSelectedEvent(null)}
                className="p-1.5 rounded-md border border-hairline text-secondary hover:text-ink hover:bg-elevated"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-4 text-xs">
              <div className="bg-sunken border border-hairline rounded-md p-3 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="text-muted block uppercase tracking-wider text-[10px] mb-1">
                    Request ID
                  </span>
                  <span className="font-mono text-ink break-all">{selectedEvent.request_id}</span>
                </div>
                <button
                  type="button"
                  aria-label="Copy request ID"
                  onClick={() => handleCopyRequestId(selectedEvent.request_id)}
                  className="p-1.5 rounded border border-hairline hover:bg-elevated text-secondary hover:text-ink shrink-0"
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="bg-sunken border border-hairline rounded-md p-3">
                  <span className="text-muted block uppercase tracking-wider text-[10px] mb-1.5">
                    Decision
                  </span>
                  <StatusIndicator decision={selectedEvent.decision} />
                </div>
                <div className="bg-sunken border border-hairline rounded-md p-3">
                  <span className="text-muted block uppercase tracking-wider text-[10px] mb-1.5">
                    Model / Status
                  </span>
                  <span className="font-mono text-ink">
                    {selectedEvent.model} (HTTP {selectedEvent.status_code})
                  </span>
                </div>
              </div>

              <div className="bg-sunken border border-hairline rounded-md p-3 space-y-1.5">
                <span className="text-muted block uppercase tracking-wider text-[10px]">
                  Injection Defense Evaluation
                </span>
                {selectedEvent.injection_detected ? (
                  <div className="text-danger space-y-1 font-mono">
                    <div>
                      Reason: {selectedEvent.injection_reason || 'Detector threshold exceeded'}
                    </div>
                    <div>
                      Confidence:{' '}
                      {selectedEvent.injection_confidence != null
                        ? `${(selectedEvent.injection_confidence * 100).toFixed(1)}%`
                        : 'N/A'}
                    </div>
                  </div>
                ) : (
                  <span className="text-secondary">
                    Allowed (confidence:{' '}
                    {selectedEvent.injection_confidence != null
                      ? `${(selectedEvent.injection_confidence * 100).toFixed(1)}%`
                      : 'N/A'}
                    )
                  </span>
                )}
              </div>

              <div className="bg-sunken border border-hairline rounded-md p-3 space-y-1.5">
                <span className="text-muted block uppercase tracking-wider text-[10px]">
                  PII Redactions (Metadata Only)
                </span>
                {selectedEvent.pii_detected ? (
                  <div className="flex flex-wrap gap-1.5 pt-0.5">
                    {selectedEvent.pii_types.map((t) => (
                      <span
                        key={t}
                        className="font-mono px-2 py-0.5 rounded bg-copper/10 border border-copper/30 text-copper"
                      >
                        {t}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="text-secondary">None detected</span>
                )}
              </div>

              <div className="grid grid-cols-2 gap-3 font-mono">
                <div className="bg-sunken border border-hairline rounded-md p-3">
                  <span className="text-muted font-sans block uppercase tracking-wider text-[10px] mb-1">
                    Total Latency
                  </span>
                  <span className="text-sm font-semibold text-ink tabular-nums">
                    {selectedEvent.latency_ms.toFixed(2)} ms
                  </span>
                </div>
                <div className="bg-sunken border border-hairline rounded-md p-3">
                  <span className="text-muted font-sans block uppercase tracking-wider text-[10px] mb-1">
                    Gateway Overhead
                  </span>
                  <span className="text-sm font-semibold text-sage tabular-nums">
                    {selectedEvent.overhead_ms.toFixed(2)} ms
                  </span>
                </div>
                <div className="bg-sunken border border-hairline rounded-md p-3">
                  <span className="text-muted font-sans block uppercase tracking-wider text-[10px] mb-1">
                    Token Breakdown
                  </span>
                  <span className="text-ink tabular-nums">
                    {selectedEvent.tokens_prompt} in / {selectedEvent.tokens_completion} out
                  </span>
                </div>
                <div className="bg-sunken border border-hairline rounded-md p-3">
                  <span className="text-muted font-sans block uppercase tracking-wider text-[10px] mb-1">
                    Estimated Cost
                  </span>
                  <span className="text-ink tabular-nums">
                    ${selectedEvent.estimated_cost_usd.toFixed(6)}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
