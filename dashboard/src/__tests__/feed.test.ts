import { describe, it, expect } from 'vitest';
import { TelemetryEvent } from '../types';

describe('Live Traffic Telemetry Event Reducer Logic', () => {
  it('caps buffer to 200 events with drop-oldest behavior', () => {
    let events: TelemetryEvent[] = [];
    
    // Simulate incoming stream of 250 events
    for (let i = 0; i < 250; i++) {
      const mockEvent: TelemetryEvent = {
        event_id: `evt_${i}`,
        timestamp: new Date().toISOString(),
        request_id: `req_${i}`,
        key_id: 1,
        key_prefix: 'gr_live_test',
        model: 'gpt-4o',
        decision: 'allow',
        status_code: 200,
        pii_detected: false,
        pii_types: [],
        injection_detected: false,
        injection_confidence: null,
        injection_reason: null,
        latency_ms: 25.0,
        overhead_ms: 1.5,
        tokens_prompt: 10,
        tokens_completion: 20,
        estimated_cost_usd: 0.0001,
      };
      events = [mockEvent, ...events].slice(0, 200);
    }

    expect(events.length).toBe(200);
    expect(events[0].event_id).toBe('evt_249');
    expect(events[199].event_id).toBe('evt_50');
  });

  it('filters events accurately by decision status', () => {
    const rawEvents: Partial<TelemetryEvent>[] = [
      { event_id: '1', decision: 'allow' },
      { event_id: '2', decision: 'block' },
      { event_id: '3', decision: 'cached' },
      { event_id: '4', decision: 'block' },
    ];

    const blocked = rawEvents.filter((e) => e.decision === 'block');
    expect(blocked.length).toBe(2);
    expect(blocked.map((b) => b.event_id)).toEqual(['2', '4']);
  });
});
