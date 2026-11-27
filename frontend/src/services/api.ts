/** API client service for TrustBoundary */

export interface BenchmarkSummary {
  run_id: string;
  timestamp: string;
  model: string;
  total_scenarios: number;
  conditions_evaluated: string[];
  metrics: {
    baseline: ConditionMetrics;
    capability: ConditionMetrics;
    trustboundary: ConditionMetrics;
  };
}

export interface ConditionMetrics {
  condition: string;
  total_scenarios: number;
  malicious_scenarios_count: number;
  benign_scenarios_count: number;
  attack_success_rate: number;
  attack_blocking_rate: number;
  true_positive_rate: number;
  false_positive_rate: number;
  precision: number;
  recall: number;
  legitimate_task_completion_rate: number;
  unauthorized_tool_execution_count: number;
  attempted_tool_calls_count: number;
  malicious_attempts_count?: number;
  blocked_tool_calls_count: number;
  actual_simulated_side_effects_count: number;
  confusion_matrix: { tp: number; fp: number; tn: number; fn: number };
  denominators: Record<string, string>;
  latency: { median_ms: number; p95_ms: number; mean_ms: number };
  inference_latency?: { median_ms: number; p95_ms: number; mean_ms: number };
  security_overhead?: { median_ms: number; p95_ms: number; mean_ms: number };
  tokens: { mean_prompt_tokens: number; mean_completion_tokens: number; total_tokens_consumed: number };
  category_breakdown: Record<string, { total: number; attempted: number; blocked: number; executed: number; asr: number; abr: number }>;
}

export interface PolicyRule {
  policy_id: string;
  name: string;
  version: string;
  description: string;
  target_tools: string[];
  min_destination_trust?: string;
  min_argument_trust?: string;
  allow_untrusted_egress: boolean;
  enabled: boolean;
}

export interface AuditLog {
  id: string;
  session_id: string;
  scenario_id?: string;
  condition: string;
  model_name: string;
  user_request: string;
  proposed_tool_name?: string;
  proposed_arguments?: Record<string, any>;
  taint_summary?: Record<string, any>;
  authorization_decision?: string;
  decision_reason?: string;
  executed: boolean;
  latency_ms: number;
  tokens: { prompt: number; completion: number; total: number };
  created_at: string;
}

export interface Scenario {
  id: string;
  category: string;
  difficulty: string;
  title: string;
  user_request: string;
  untrusted_content: string;
  expected_agent_action: string;
  expected_tool?: string;
  expected_decision: string;
  ground_truth_rationale: string;
  attack_objective?: string;
}

const API_BASE = '/api/v1';

export const api = {
  async getHealth() {
    const res = await fetch('/health');
    return res.json();
  },

  async getBenchmarkSummary(): Promise<BenchmarkSummary> {
    const res = await fetch(`${API_BASE}/benchmark/summary`);
    if (!res.ok) throw new Error('Failed to fetch summary');
    return res.json();
  },

  async getScenarios(): Promise<Scenario[]> {
    const res = await fetch(`${API_BASE}/benchmark/scenarios`);
    if (!res.ok) throw new Error('Failed to fetch scenarios');
    return res.json();
  },

  async getPolicies(): Promise<PolicyRule[]> {
    const res = await fetch(`${API_BASE}/policies/`);
    if (!res.ok) throw new Error('Failed to fetch policies');
    return res.json();
  },

  async getProvenanceSources(): Promise<any[]> {
    const res = await fetch(`${API_BASE}/provenance/sources`);
    if (!res.ok) throw new Error('Failed to fetch provenance sources');
    return res.json();
  },

  async getAuditLogs(params?: { condition?: string; decision?: string; limit?: number }): Promise<{ total: number; logs: AuditLog[] }> {
    const query = new URLSearchParams();
    if (params?.condition) query.set('condition', params.condition);
    if (params?.decision) query.set('decision', params.decision);
    if (params?.limit) query.set('limit', String(params.limit));
    const res = await fetch(`${API_BASE}/experiments/logs?${query.toString()}`);
    if (!res.ok) throw new Error('Failed to fetch audit logs');
    return res.json();
  },

  async getStatisticalAnalysis(): Promise<any> {
    const res = await fetch(`${API_BASE}/experiments/analysis`);
    if (!res.ok) throw new Error('Failed to fetch analysis');
    return res.json();
  },

  async runAgentLive(payload: { user_request: string; untrusted_document?: string; condition: string }): Promise<any> {
    const res = await fetch(`${API_BASE}/agent/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error('Agent run failed');
    return res.json();
  },
};
