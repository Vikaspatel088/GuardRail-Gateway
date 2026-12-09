/**
 * Canonical TypeScript API contracts aligned 1:1 with docs/API_CONTRACT.md
 * and gateway/admin_api.py Pydantic response schemas.
 */

export interface TelemetryEvent {
  event_id: string;
  timestamp: string;
  request_id: string;
  key_id?: number | null;
  key_prefix: string | null;
  model: string;
  decision:
    | 'allow'
    | 'block'
    | 'cached'
    | 'rate_limited'
    | 'budget_exceeded'
    | 'flagged'
    | 'error'
    | string;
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

export interface CreateKeyResponse {
  id: number;
  name: string;
  key_prefix: string;
  plaintext_key: string;
  rate_limit_rpm: number;
  burst: number;
  monthly_budget_usd: number;
  created_at: string;
}

export interface ApiKeyItem {
  id: number;
  name: string;
  key_prefix: string;
  rate_limit_rpm: number;
  burst: number;
  monthly_budget_usd: number;
  allowed_models: string[];
  pii_mode: string;
  pii_type_config: Record<string, string>;
  injection_mode: string;
  restore_pii: boolean;
  active: boolean;
  created_at: string;
  revoked_at: string | null;
}

export interface KeyStatSummary {
  id: number;
  name: string;
  prefix: string;
  active?: boolean;
  monthly_budget_usd: number;
  monthly_spend_usd?: number;
  rate_limit_rpm: number;
  burst: number;
}

export interface GatewayStatsResponse {
  total_requests: number;
  blocked_requests: number;
  blocked_rate: number;
  total_cost_usd: number;
  estimated_cost_saved_usd: number;
  p95_overhead_ms: number;
  active_keys_count: number;
  key_stats: KeyStatSummary[];
}

export interface DryRunMessage {
  role: string;
  content: string;
}

export interface DryRunFinding {
  rule_id: string;
  severity: number | string;
  reason: string;
}

export interface DryRunResponse {
  redacted_messages: DryRunMessage[];
  pii_detected_counts: Record<string, number>;
  injection_score: number;
  injection_decision: 'allow' | 'blocked_injection' | 'flagged_injection' | string;
  injection_findings: DryRunFinding[];
}

export interface RequestLogResponse {
  id: number;
  request_id: string;
  key_id: number | null;
  key_prefix?: string | null;
  model: string;
  provider: string;
  status_code: number;
  decision?: string | null;
  decisions: Record<string, unknown>;
  injection_score: number | null;
  pii_counts: Record<string, number>;
  cache_status: string;
  prompt_tokens?: number;
  completion_tokens?: number;
  cost_usd: number;
  latency_ms: number;
  overhead_ms: number;
  error_code?: string | null;
  created_at: string;
}

export interface AdminEventResponse {
  id: number;
  action: string;
  target: string | null;
  actor: string | null;
  ts: string;
}
