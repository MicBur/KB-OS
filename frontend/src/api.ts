import type {
  AbuseReport,
  AdminIpEntry,
  AdminIpsResponse,
  AgentRecord,
  AllowlistEntry,
  ApprovalRequest,
  BlockEntry,
  HealthResponse,
  HermesSkillPlaybook,
  HermesThreatMemoryEntry,
  IncidentRecord,
  MetricsResponse,
  Nis2Report,
  SubgraphResponse,
  TelemetryEventRecord,
  VectorSearchHit,
} from "./types";

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    const msg = await res.text();
    throw new Error(msg || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => req<HealthResponse>("/api/health"),
  metrics: () => req<MetricsResponse>("/api/metrics"),
  incidents: () => req<IncidentRecord[]>("/api/incidents?limit=40"),
  events: () => req<TelemetryEventRecord[]>("/api/events?limit=60"),
  blocks: () => req<BlockEntry[]>("/api/blocks?active_only=true&limit=100"),
  approvals: () => req<ApprovalRequest[]>("/api/approvals"),
  allowlist: () => req<AllowlistEntry[]>("/api/allowlist"),
  agents: () => req<AgentRecord[]>("/api/agents"),
  analyzeIncident: (id: string, deep = true) =>
    req<{ incident: IncidentRecord }>(`/api/incidents/${encodeURIComponent(id)}/analyze`, {
      method: "POST",
      body: JSON.stringify({ deep }),
    }),
  decideApproval: (id: string, approved: boolean, note: string) =>
    req<{ approval: ApprovalRequest }>(`/api/approvals/${encodeURIComponent(id)}/decide`, {
      method: "POST",
      body: JSON.stringify({ approved, decided_by: "sysadmin", note }),
    }),
  addBlock: (target: string, duration_seconds: number, reason: string, scope: "ip" | "subnet" = "ip") =>
    req<BlockEntry>("/api/blocks", {
      method: "POST",
      body: JSON.stringify({ target, duration_seconds, reason, scope }),
    }),
  revokeBlock: (target: string) =>
    req<{ revoked: number }>(`/api/blocks/${encodeURIComponent(target)}`, {
      method: "DELETE",
    }),
  addAllowlist: (cidr: string, label: string) =>
    req<AllowlistEntry>("/api/allowlist", {
      method: "POST",
      body: JSON.stringify({ cidr, label }),
    }),
  removeAllowlist: (cidr: string) =>
    req<{ removed: string }>(`/api/allowlist?cidr=${encodeURIComponent(cidr)}`, {
      method: "DELETE",
    }),
  nis2Report: (id: string) => req<Nis2Report>(`/api/incidents/${encodeURIComponent(id)}/reports/nis2`),
  abuseReport: (id: string) => req<AbuseReport>(`/api/incidents/${encodeURIComponent(id)}/reports/abuse`),
  simulate: (scenario: "ssh_tarpit" | "web_scan" | "killchain" | "prompt_injection") =>
    req<{ simulated: number }>("/api/lab/simulate", {
      method: "POST",
      body: JSON.stringify({ scenario }),
    }),
  adminIps: () => req<AdminIpsResponse>("/api/admin-ips"),
  addAdminIp: (cidr: string, label: string) =>
    req<{ entry: AdminIpEntry }>("/api/admin-ips", {
      method: "POST",
      body: JSON.stringify({ cidr, label }),
    }),
  removeAdminIp: (cidr: string) =>
    req<{ removed: string }>(`/api/admin-ips?cidr=${encodeURIComponent(cidr)}`, {
      method: "DELETE",
    }),
  vectorSearch: (q: string) =>
    req<{ query: string; count: number; hits: VectorSearchHit[] }>(
      `/api/vector/search?q=${encodeURIComponent(q)}&limit=12`
    ),
  subgraph: (center?: string) =>
    req<SubgraphResponse>(
      center ? `/api/graph/subgraph?center=${encodeURIComponent(center)}` : "/api/graph/subgraph"
    ),
  hermesSkills: () => req<HermesSkillPlaybook[]>("/api/hermes/skills"),
  createHermesSkill: (payload: {
    id: string;
    title: string;
    description: string;
    event_types: string[];
    mitre_techniques: string[];
    base_ttl_seconds: number;
    edl_export: boolean;
    checklist_de: string[];
  }) =>
    req<HermesSkillPlaybook>("/api/hermes/skills", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  hermesMemories: () => req<HermesThreatMemoryEntry[]>("/api/hermes/memory"),
};
