import React, { useEffect, useState, useRef } from 'react';
import { TelemetryEvent } from '../types';
import { useAuth } from '../context/AuthContext';
import { Play, Pause, Filter, ShieldAlert, CheckCircle, AlertTriangle, Database } from 'lucide-react';

export const LiveTrafficView: React.FC = () => {
  const { adminToken } = useAuth();
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [isPaused, setIsPaused] = useState(false);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [selectedEvent, setSelectedEvent] = useState<TelemetryEvent | null>(null);
  const [connectionStatus, setConnectionStatus] = useState<'connected' | 'disconnected' | 'connecting'>('connecting');
  const bufferRef = useRef<TelemetryEvent[]>([]);
  const isPausedRef = useRef(isPaused);

  useEffect(() => {
    isPausedRef.current = isPaused;
  }, [isPaused]);

  useEffect(() => {
    if (!adminToken) return;

    let isSubscribed = true;
    const controller = new AbortController();

    const connectSSE = async () => {
      setConnectionStatus('connecting');
      try {
        const response = await fetch('/admin/feed', {
          headers: {
            Authorization: `Bearer ${adminToken}`,
          },
          signal: controller.signal,
        });

        if (!response.ok || !response.body) {
          setConnectionStatus('disconnected');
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
                  setEvents((prev) => [parsed, ...prev].slice(0, 200));
                } else {
                  bufferRef.current = [parsed, ...bufferRef.current].slice(0, 200);
                }
              } catch {
                // Heartbeat or malformed comment
              }
            }
          }
        }
      } catch {
        if (isSubscribed) setConnectionStatus('disconnected');
      }
    };

    connectSSE();

    return () => {
      isSubscribed = false;
      controller.abort();
    };
  }, [adminToken]);

  const togglePause = () => {
    if (isPaused) {
      setEvents((prev) => [...bufferRef.current, ...prev].slice(0, 200));
      bufferRef.current = [];
    }
    setIsPaused(!isPaused);
  };

  const filteredEvents = events.filter((ev) => {
    if (statusFilter === 'all') return true;
    return ev.decision === statusFilter;
  });

  const getDecisionBadge = (decision: string) => {
    switch (decision) {
      case 'allow':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-950 text-emerald-400 border border-emerald-800">
            <CheckCircle className="w-3 h-3" /> ALLOW
          </span>
        );
      case 'block':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium bg-rose-950 text-rose-400 border border-rose-800">
            <ShieldAlert className="w-3 h-3" /> BLOCKED
          </span>
        );
      case 'cached':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium bg-sky-950 text-sky-400 border border-sky-800">
            <Database className="w-3 h-3" /> CACHED
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium bg-amber-950 text-amber-400 border border-amber-800">
            <AlertTriangle className="w-3 h-3" /> {decision.toUpperCase()}
          </span>
        );
    }
  };

  return (
    <div className="space-y-4">
      {/* Control Bar */}
      <div className="flex items-center justify-between bg-gray-900 border border-gray-800 p-4 rounded-xl shadow-lg">
        <div className="flex items-center gap-4">
          <button
            onClick={togglePause}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium text-sm transition-colors ${
              isPaused
                ? 'bg-emerald-600 hover:bg-emerald-500 text-white'
                : 'bg-gray-800 hover:bg-gray-700 text-gray-200'
            }`}
          >
            {isPaused ? <Play className="w-4 h-4" /> : <Pause className="w-4 h-4" />}
            {isPaused ? 'Resume Stream' : 'Pause Stream'}
          </button>

          <div className="flex items-center gap-2">
            <Filter className="w-4 h-4 text-gray-400" />
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="bg-gray-800 border border-gray-700 rounded-lg text-sm text-gray-200 px-3 py-1.5 focus:outline-none focus:ring-1 focus:ring-emerald-500"
            >
              <option value="all">All Decisions</option>
              <option value="allow">Allowed</option>
              <option value="block">Blocked</option>
              <option value="cached">Cached</option>
              <option value="rate_limited">Rate Limited</option>
              <option value="budget_exceeded">Budget Exceeded</option>
            </select>
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs">
          <div
            className={`w-2 h-2 rounded-full ${
              connectionStatus === 'connected'
                ? 'bg-emerald-500 animate-pulse'
                : connectionStatus === 'connecting'
                ? 'bg-amber-500'
                : 'bg-rose-500'
            }`}
          />
          <span className="text-gray-400 capitalize">{connectionStatus}</span>
        </div>
      </div>

      {/* Traffic Table */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm text-gray-300">
            <thead className="bg-gray-950 text-xs uppercase text-gray-400 border-b border-gray-800">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Request ID</th>
                <th className="px-4 py-3">Key Prefix</th>
                <th className="px-4 py-3">Model</th>
                <th className="px-4 py-3">Decision</th>
                <th className="px-4 py-3">PII</th>
                <th className="px-4 py-3">Overhead</th>
                <th className="px-4 py-3">Tokens</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-gray-500">
                    No matching requests observed in live stream yet.
                  </td>
                </tr>
              ) : (
                filteredEvents.map((ev) => (
                  <tr
                    key={ev.event_id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-gray-800/60 cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-3 text-xs text-gray-400">
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-gray-300">
                      {ev.request_id.slice(0, 16)}...
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-emerald-400">
                      {ev.key_prefix || 'system'}
                    </td>
                    <td className="px-4 py-3 text-xs text-gray-300">{ev.model}</td>
                    <td className="px-4 py-3">{getDecisionBadge(ev.decision)}</td>
                    <td className="px-4 py-3 text-xs">
                      {ev.pii_detected ? (
                        <span className="text-rose-400 font-semibold">{ev.pii_types.join(', ')}</span>
                      ) : (
                        <span className="text-gray-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-xs font-mono">{ev.overhead_ms.toFixed(1)}ms</td>
                    <td className="px-4 py-3 text-xs font-mono">
                      {ev.tokens_prompt + ev.tokens_completion}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Detail Modal / Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex justify-end z-50">
          <div className="bg-gray-900 border-l border-gray-800 w-full max-w-lg h-full p-6 space-y-6 overflow-y-auto">
            <div className="flex items-center justify-between border-b border-gray-800 pb-4">
              <h3 className="text-lg font-semibold text-gray-100">Telemetry Event Details</h3>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-gray-400 hover:text-gray-200"
              >
                ✕
              </button>
            </div>

            <div className="space-y-4 text-sm font-mono">
              <div>
                <span className="text-gray-500 block text-xs">Request ID</span>
                <span className="text-gray-200">{selectedEvent.request_id}</span>
              </div>
              <div>
                <span className="text-gray-500 block text-xs">Decision</span>
                {getDecisionBadge(selectedEvent.decision)}
              </div>
              <div>
                <span className="text-gray-500 block text-xs">Injection Details</span>
                {selectedEvent.injection_detected ? (
                  <div className="text-rose-400 space-y-1">
                    <div>Reason: {selectedEvent.injection_reason}</div>
                    <div>Confidence: {(selectedEvent.injection_confidence! * 100).toFixed(1)}%</div>
                  </div>
                ) : (
                  <span className="text-gray-400">None detected</span>
                )}
              </div>
              <div>
                <span className="text-gray-500 block text-xs">PII Redactions</span>
                {selectedEvent.pii_detected ? (
                  <span className="text-rose-400">{selectedEvent.pii_types.join(', ')}</span>
                ) : (
                  <span className="text-gray-400">None</span>
                )}
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <span className="text-gray-500 block text-xs">Total Latency</span>
                  <span className="text-gray-200">{selectedEvent.latency_ms.toFixed(2)} ms</span>
                </div>
                <div>
                  <span className="text-gray-500 block text-xs">Gateway Overhead</span>
                  <span className="text-emerald-400">{selectedEvent.overhead_ms.toFixed(2)} ms</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
