export type VerdictType = "TRUE_POSITIVE" | "BENIGN_TRUE_POSITIVE" | "FALSE_POSITIVE";

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

export interface TimelineStep {
  timestamp: string;
  event: string;
  evidence_field: string;
}

export interface RecommendedAction {
  action_type: string;
  target: string;
  description: string;
  risk_level: string;
}

export interface TriageResult {
  id: number;
  alert_id: number;
  verdict: VerdictType;
  confidence: number;
  mitre_techniques: MitreTechnique[];
  attack_timeline: TimelineStep[];
  reasoning: string;
  recommended_actions: RecommendedAction[];
  provider_mode: string;
  model_name: string;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  latency_ms: number;
  created_at: string;
}

export interface ApprovalItem {
  id: number;
  alert_id: number;
  action_type: string;
  target: string;
  description: string;
  risk_level: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "EXECUTED";
  decided_by: string | null;
  decision_note: string | null;
  execution_result: string | null;
  decided_at: string | null;
  created_at: string;
}

export interface RulePatch {
  id: number;
  alert_id: number;
  wazuh_rule_id: number;
  parent_rule_id: string;
  wazuh_xml: string;
  sigma_yaml: string;
  unified_diff: string;
  regression_passed: boolean;
  tested_tp_count: number;
  blocked_tp_ids: string[];
  created_by: string;
  created_at: string;
}

export interface AlertSummary {
  id: number;
  external_id: string;
  host_id: string;
  hostname: string;
  source: string;
  rule_id: string;
  rule_level: number;
  rule_description: string;
  prefilter_status: string;
  occurrence_count: number;
  analyst_verdict: VerdictType | null;
  ground_truth_verdict: VerdictType | null;
  status: string;
  created_at: string;
  last_seen_at: string;
  triage_result: TriageResult | null;
  pending_actions_count: number;
}

export interface HostContextSnapshot {
  host_id: string;
  window_minutes: number;
  window_start: string;
  window_end: string;
  total_events: number;
  process_tree: Array<{
    timestamp: string;
    pid?: number;
    ppid?: number;
    process_name?: string;
    parent_process?: string;
    command_line?: string;
    user?: string;
  }>;
  process_lineage: string[];
  outbound_connections: Array<{
    timestamp: string;
    process_name?: string;
    src_ip?: string;
    dst_ip?: string;
    dst_port?: number;
  }>;
  auth_events: Array<{
    timestamp: string;
    user?: string;
    src_ip?: string;
    details?: Record<string, unknown>;
  }>;
  summary: string;
}

export interface AlertDetail extends AlertSummary {
  raw_payload: Record<string, unknown>;
  context_snapshot: HostContextSnapshot | null;
  approval_items: ApprovalItem[];
  rule_patches: RulePatch[];
}

export interface AuditLogEntry {
  id: number;
  event_type: string;
  actor: string;
  entity_type: string;
  entity_id: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditResponse {
  chain_valid: boolean;
  entries: AuditLogEntry[];
}

export interface Metrics {
  total_ingested: number;
  escalated_count: number;
  dropped_low_severity_count: number;
  deduplicated_count: number;
  noise_reduction_pct: number;
  mean_time_to_triage_ms: number;
  precision: number;
  recall: number;
  f1_score: number;
  analyst_agreement_rate: number;
  evaluated_samples_count: number;
  pending_approvals_count: number;
  executed_containments_count: number;
  rule_patches_count: number;
  total_tokens_used: number;
}
