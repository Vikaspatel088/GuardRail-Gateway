export interface TelemetryEvent {
  event_id: string;
  timestamp: string;
  request_id: string;
  key_id: number | null;
  key_prefix: string | null;
  model: string;
  decision: 'allow' | 'block' | 'cached' | 'rate_limited' | 'budget_exceeded';
  status_code: number;
  pii_detected: boolean;
  pii_types: string[];
  injection_detected: boolean;
  injection_confidence: number | null;
  injection_reason: string | null;
  latency_ms: number;
  overhead_ms: number;
  tokens_prompt: number;
  tokens_completion: number;
  estimated_cost_usd: number;
}

export interface ApiKeyItem {
  id: number;
  name: string;
  key_prefix: string;
  rate_limit_rpm: number;
  burst: number;
  monthly_budget_usd: number | null;
  active: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface GatewayStats {
  total_requests: number;
  allowed_requests: number;
  blocked_requests: number;
  cached_requests: number;
  cache_hit_rate: number;
  tokens_saved: number;
  cost_saved_usd: number;
  active_keys_count: number;
  p95_overhead_ms: number;
}
