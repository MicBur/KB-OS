export type Severity = "low" | "medium" | "high" | "critical";

export interface HealthResponse {
  status: string;
  os: string;
  version: string;
  enforcement_mode: "simulation" | "enforce";
  ai_mode: "none" | "local_heuristic" | "gemini";
  auto_contain: boolean;
  gemini_configured: boolean;
  gemini_model: string;
  organization: string;
  cpu_percent: number;
  memory_percent: number;
  timestamp: string;
}

export interface MetricsResponse {
  total_events: number;
  open_incidents: number;
  high_critical_incidents: number;
  active_blocks: number;
  pending_approvals: number;
  tarpit_hits: number;
  honeypot_hits: number;
  vector_entries: number;
  graph_nodes: number;
  graph_edges: number;
  hermes_skills: number;
  hermes_memories: number;
  agents_online: number;
  agents_total: number;
  cpu_percent: number;
  memory_percent: number;
  enforcement_mode: "simulation" | "enforce";
  ai_mode: "none" | "local_heuristic" | "gemini";
  auto_contain: boolean;
  gemini_configured: boolean;
}

export interface SanitizedTelemetry {
  incident_id: string;
  source_ip_ref: string;
  is_external_source: boolean;
  target_host_pseudonym: string;
  host_tags: string[];
  event_count: number;
  event_types: string[];
  target_ports: number[];
  deobfuscated_indicators: string[];
  sanitized_samples: string[];
  redactions_applied: string[];
  injection_flags: string[];
}

export interface GeminiActionRecommendation {
  action: string;
  target: string;
  duration_seconds: number;
  rationale: string;
}

export interface GeminiIncidentAnalysis {
  summary_de: string;
  attack_category: string;
  severity: Severity;
  confidence: number;
  mitre_tactics: string[];
  mitre_techniques: string[];
  prompt_injection_detected: boolean;
  nis2_relevant: boolean;
  recommended_actions: GeminiActionRecommendation[];
  analyst_notes_de: string;
}

export interface AnalysisExecutionMetadata {
  provider: "hermes_deterministic" | "local_heuristic" | "gemini";
  model: string;
  stored_on_server: boolean;
  sanitization: SanitizedTelemetry;
  analysis: GeminiIncidentAnalysis;
  analyzed_at: string;
}

export interface IncidentRecord {
  id: string;
  source_ip: string;
  target_host: string;
  host_tags: string[];
  title: string;
  status: string;
  severity: Severity;
  threat_score: number;
  event_count: number;
  event_types: string[];
  target_ports: number[];
  mitre_techniques: string[];
  matched_skills: string[];
  hermes_hit_count: number;
  vector_similar: Array<{ doc_id: string; title: string; score: number }>;
  graph_peer_ips: string[];
  first_seen: string;
  last_seen: string;
  analysis: AnalysisExecutionMetadata | null;
}

export interface TelemetryEventRecord {
  id: string;
  incident_id: string | null;
  source_ip: string;
  target_host: string;
  target_port: number | null;
  protocol: string;
  event_type: string;
  sensor: string;
  username: string | null;
  payload: string;
  mitre_techniques: string[];
  signal_score: number;
  timestamp: string;
}

export interface BlockEntry {
  id: string;
  target: string;
  scope: "ip" | "subnet" | "tarpit_route";
  reason: string;
  incident_id: string | null;
  status: string;
  mode: string;
  enforcer_command: string;
  created_at: string;
  expires_at: string | null;
}

export interface ApprovalRequest {
  id: string;
  incident_id: string | null;
  action: string;
  target: string;
  reason: string;
  requested_by: string;
  host_tags: string[];
  duration_seconds: number;
  status: "pending" | "approved" | "rejected" | "executed";
  decided_by: string | null;
  decision_note: string | null;
  created_at: string;
  decided_at: string | null;
}

export interface AllowlistEntry {
  cidr: string;
  label: string;
  locked: boolean;
  created_at: string;
}

export interface AgentRecord {
  agent_id: string;
  hostname: string;
  os_type: string;
  ip_address: string;
  tags: string[];
  enforcement_mode: string;
  active_local_bans: number;
  cpu_percent: number;
  memory_percent: number;
  version: string;
  last_seen: string;
  status: "online" | "stale";
}

export interface Nis2Report {
  incident_id: string;
  organization: string;
  generated_at: string;
  classification: string;
  nis2_notification_recommended: boolean;
  severity: Severity;
  mitre_techniques: string[];
  markdown: string;
  json_payload: Record<string, unknown>;
}

export interface AbuseReport {
  incident_id: string;
  attacker_ip: string;
  generated_at: string;
  subject: string;
  body_text: string;
  indicators: string[];
}

export interface AdminIpEntry {
  cidr: string;
  label: string;
  locked: boolean;
  is_loopback: boolean;
  created_at: string;
}

export interface AdminIpsResponse {
  entries: AdminIpEntry[];
  allowed_cidrs: { v4: string[]; v6: string[] };
}

export interface VectorSearchHit {
  doc_id: string;
  kind: string;
  title: string;
  snippet: string;
  score: number;
  metadata: Record<string, unknown>;
  updated_at: string;
}

export interface GraphNode {
  id: string;
  node_type: string;
  label: string;
  properties: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  rel_type: string;
  weight: number;
}

export interface SubgraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  shared_campaigns: Array<{
    ioc_id: string;
    ioc_type: string;
    ioc_label: string;
    attacker_count: number;
    attacker_ips: string[];
  }>;
}

export interface HermesSkillPlaybook {
  id: string;
  title: string;
  description: string;
  event_types: string[];
  mitre_techniques: string[];
  base_ttl_seconds: number;
  checklist_de: string[];
  file_path: string;
}

export interface HermesThreatMemoryEntry {
  id: string;
  title: string;
  tags: string[];
  created_at: string;
  last_seen: string;
  source_ip: string;
  hit_count: number;
  mitre_techniques: string[];
  edl_active: boolean;
  content: string;
}
