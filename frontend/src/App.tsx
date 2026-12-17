import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import type {
  AbuseReport,
  AdminIpsResponse,
  AgentRecord,
  AllowlistEntry,
  ApprovalRequest,
  BlockEntry,
  GraphNode,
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

type Tab = "overview" | "graph" | "hermes" | "blocks" | "approvals" | "admin" | "fleet" | "reports";

const NODE_COLORS: Record<string, string> = {
  ip: "#ff3b5c",
  host: "#00e5ff",
  port: "#ffb300",
  technique: "#b388ff",
  user: "#00e676",
  payload_hash: "#ff80ab",
  incident: "#64b5f6",
  skill: "#80cbc4",
};

function ThreatGraphSvg({
  graph,
  onSelectCenter,
}: {
  graph: SubgraphResponse | null;
  onSelectCenter: (nodeId: string) => void;
}) {
  if (!graph || graph.nodes.length === 0) {
    return <div className="mono">Noch keine Graph-Knoten vorhanden – starte ein Lab-Szenario.</div>;
  }
  const nodes = graph.nodes.slice(0, 36);
  const w = 720;
  const h = 420;
  const cx = w / 2;
  const cy = h / 2;
  const rOuter = 165;
  const rInner = 82;

  const pos = new Map<string, { x: number; y: number }>();
  const ipsAndHosts = nodes.filter((n) => n.node_type === "ip" || n.node_type === "host" || n.node_type === "incident");
  const others = nodes.filter((n) => !ipsAndHosts.includes(n));

  ipsAndHosts.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(1, ipsAndHosts.length);
    pos.set(n.id, { x: cx + rInner * Math.cos(angle), y: cy + rInner * Math.sin(angle) });
  });
  others.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(1, others.length) + 0.2;
    pos.set(n.id, { x: cx + rOuter * Math.cos(angle), y: cy + rOuter * Math.sin(angle) });
  });

  return (
    <svg viewBox={`0 0 ${w} ${h}`} style={{ width: "100%", height: "420px", background: "#030509", borderRadius: 10, border: "1px solid var(--border)" }}>
      {graph.edges.map((e) => {
        const s = pos.get(e.source);
        const t = pos.get(e.target);
        if (!s || !t) return null;
        return (
          <g key={e.id}>
            <line x1={s.x} y1={s.y} x2={t.x} y2={t.y} stroke="#2a3a54" strokeWidth={Math.min(3, 1 + e.weight * 0.4)} />
          </g>
        );
      })}
      {nodes.map((n: GraphNode) => {
        const p = pos.get(n.id);
        if (!p) return null;
        const fill = NODE_COLORS[n.node_type] ?? "#8fa3bf";
        return (
          <g key={n.id} style={{ cursor: "pointer" }} onClick={() => onSelectCenter(n.id)}>
            <circle cx={p.x} cy={p.y} r={n.node_type === "ip" || n.node_type === "host" ? 13 : 9} fill={fill} fillOpacity={0.22} stroke={fill} strokeWidth={2} />
            <text x={p.x} y={p.y + 22} textAnchor="middle" fill="#cfe0f5" fontSize="10" fontFamily="monospace">
              {n.label.slice(0, 18)}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export default function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [events, setEvents] = useState<TelemetryEventRecord[]>([]);
  const [blocks, setBlocks] = useState<BlockEntry[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>([]);
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [adminIps, setAdminIps] = useState<AdminIpsResponse | null>(null);
  const [graphData, setGraphData] = useState<SubgraphResponse | null>(null);
  const [graphCenter, setGraphCenter] = useState<string | undefined>(undefined);
  const [skills, setSkills] = useState<HermesSkillPlaybook[]>([]);
  const [memories, setMemories] = useState<HermesThreatMemoryEntry[]>([]);
  const [vecQuery, setVecQuery] = useState("");
  const [vecHits, setVecHits] = useState<VectorSearchHit[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [nis2, setNis2] = useState<Nis2Report | null>(null);
  const [abuse, setAbuse] = useState<AbuseReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [adminStatus, setAdminStatus] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const [manualIp, setManualIp] = useState("");
  const [manualReason, setManualReason] = useState("Manuelle Perimeter-Sperre");
  const [allowCidr, setAllowCidr] = useState("");
  const [allowLabel, setAllowLabel] = useState("");

  const [adminCidrInput, setAdminCidrInput] = useState("");
  const [adminLabelInput, setAdminLabelInput] = useState("");

  const [skillId, setSkillId] = useState("");
  const [skillTitle, setSkillTitle] = useState("");
  const [skillDesc, setSkillDesc] = useState("");
  const [skillEvents, setSkillEvents] = useState("ssh_failed_login");
  const [skillTtl, setSkillTtl] = useState("7200");

  const refreshAll = useCallback(async () => {
    try {
      const [h, m, incs, evts, blks, aprs, allows, ags, adm, sub, sks, mems] = await Promise.all([
        api.health(),
        api.metrics(),
        api.incidents(),
        api.events(),
        api.blocks(),
        api.approvals(),
        api.allowlist(),
        api.agents(),
        api.adminIps(),
        api.subgraph(graphCenter),
        api.hermesSkills(),
        api.hermesMemories(),
      ]);
      setHealth(h);
      setMetrics(m);
      setIncidents(incs);
      setEvents(evts);
      setBlocks(blks);
      setApprovals(aprs);
      setAllowlist(allows);
      setAgents(ags);
      setAdminIps(adm);
      setGraphData(sub);
      setSkills(sks);
      setMemories(mems);
      setSelectedIncidentId((prev) => prev ?? (incs[0]?.id ?? null));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verbindungsfehler zu KB Shield Core");
    }
  }, [graphCenter]);

  useEffect(() => {
    void refreshAll();
    const timer = window.setInterval(() => void refreshAll(), 5000);

    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${window.location.host}/ws/live`);
    ws.onmessage = () => {
      void refreshAll();
    };
    return () => {
      window.clearInterval(timer);
      ws.close();
    };
  }, [refreshAll]);

  const selectedIncident = incidents.find((i) => i.id === selectedIncidentId) ?? incidents[0] ?? null;

  const runSim = async (scenario: "ssh_tarpit" | "web_scan" | "killchain" | "prompt_injection") => {
    setBusy(scenario);
    try {
      await api.simulate(scenario);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation fehlgeschlagen");
    } finally {
      setBusy(null);
    }
  };

  const handleAnalyze = async (id: string) => {
    setBusy("analyze");
    try {
      await api.analyzeIncident(id, true);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analyse fehlgeschlagen");
    } finally {
      setBusy(null);
    }
  };

  const handleLoadReports = async (id: string) => {
    setBusy("reports");
    try {
      const [n, a] = await Promise.all([api.nis2Report(id), api.abuseReport(id)]);
      setNis2(n);
      setAbuse(a);
      setTab("reports");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Berichtserstellung fehlgeschlagen");
    } finally {
      setBusy(null);
    }
  };

  const pendingApprovals = approvals.filter((a) => a.status === "pending");

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-dot" />
          <div>
            <h1>KB Shield OS — Zero-AI Active Defense, Graph &amp; 44G Threat-Intel</h1>
            <small>{health?.organization ?? "Verbinde mit Core..."}</small>
          </div>
        </div>
        <div className="badges">
          <span className={`pill ${health?.enforcement_mode === "enforce" ? "green" : "amber"}`}>
            MODUS: {(health?.enforcement_mode ?? "loading").toUpperCase()}
          </span>
          <span className={`pill ${health?.ai_mode === "none" ? "green" : "cyan"}`}>
            {health?.ai_mode === "none"
              ? "ZERO-AI: HERMES + GRAPH + VEKTOR"
              : health?.gemini_configured
                ? `GEMINI: ${health.gemini_model}`
                : "LOKALE HEURISTIK"}
          </span>
          <span className="pill">
            GRAPH: {metrics?.graph_nodes ?? 0}K/{metrics?.graph_edges ?? 0}E • VEKTOR: {metrics?.vector_entries ?? 0}
          </span>
          <span className="pill">
            CPU {metrics?.cpu_percent?.toFixed(0) ?? 0}% • RAM {metrics?.memory_percent?.toFixed(0) ?? 0}%
          </span>
        </div>
      </header>

      {error && <div className="error-banner">{error}</div>}

      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Ereignisse gesamt</div>
          <div className="kpi-value">{metrics?.total_events ?? 0}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Offene Vorfälle</div>
          <div className="kpi-value" style={{ color: "var(--red)" }}>
            {metrics?.open_incidents ?? 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Aktive Sperren</div>
          <div className="kpi-value" style={{ color: "var(--amber)" }}>
            {metrics?.active_blocks ?? 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Tarpit &amp; Honeypots</div>
          <div className="kpi-value" style={{ color: "var(--cyan)" }}>
            {(metrics?.tarpit_hits ?? 0) + (metrics?.honeypot_hits ?? 0)}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Freigaben offen</div>
          <div className="kpi-value" style={{ color: "var(--purple)" }}>
            {metrics?.pending_approvals ?? 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Agenten Online</div>
          <div className="kpi-value" style={{ color: "var(--green)" }}>
            {metrics?.agents_online ?? 0}/{metrics?.agents_total ?? 0}
          </div>
        </div>
      </section>

      <div className="tabs-row">
        <nav className="tabs">
          <button className={`tab-btn ${tab === "overview" ? "active" : ""}`} onClick={() => setTab("overview")}>
            Vorfälle &amp; Triage
          </button>
          <button className={`tab-btn ${tab === "graph" ? "active" : ""}`} onClick={() => setTab("graph")}>
            Graph &amp; Vektor-DB ({metrics?.graph_nodes ?? 0})
          </button>
          <button className={`tab-btn ${tab === "hermes" ? "active" : ""}`} onClick={() => setTab("hermes")}>
            Hermes Memory &amp; 44G EDL ({memories.length})
          </button>
          <button className={`tab-btn ${tab === "blocks" ? "active" : ""}`} onClick={() => setTab("blocks")}>
            Sperren &amp; Allowlist ({blocks.length})
          </button>
          <button className={`tab-btn ${tab === "approvals" ? "active" : ""}`} onClick={() => setTab("approvals")}>
            Freigabe-Queue ({pendingApprovals.length})
          </button>
          <button className={`tab-btn ${tab === "admin" ? "active" : ""}`} onClick={() => setTab("admin")}>
            Admin-Zugriff ({(adminIps?.entries ?? []).filter((e) => !e.is_loopback).length})
          </button>
          <button className={`tab-btn ${tab === "fleet" ? "active" : ""}`} onClick={() => setTab("fleet")}>
            Host-Agenten ({agents.length})
          </button>
          <button className={`tab-btn ${tab === "reports" ? "active" : ""}`} onClick={() => setTab("reports")}>
            NIS-2 &amp; Abuse-Reports
          </button>
        </nav>

        <div className="lab-bar">
          <button className="btn primary" disabled={busy !== null} onClick={() => void runSim("ssh_tarpit")}>
            Lab: SSH-Tarpit
          </button>
          <button className="btn primary" disabled={busy !== null} onClick={() => void runSim("web_scan")}>
            Lab: Web-Scan
          </button>
          <button className="btn primary" disabled={busy !== null} onClick={() => void runSim("killchain")}>
            Lab: Kill-Chain
          </button>
          <button className="btn primary" disabled={busy !== null} onClick={() => void runSim("prompt_injection")}>
            Lab: Prompt-Injection
          </button>
        </div>
      </div>

      {tab === "overview" && (
        <div className="grid-2">
          <div>
            <div className="card">
              <h2>Korrelierte Angriffe (Incidents)</h2>
              <div className="list">
                {incidents.length === 0 && <div className="mono">Noch keine Angriffe registriert – starte eine Lab-Simulation oben rechts.</div>}
                {incidents.map((inc) => (
                  <div
                    key={inc.id}
                    className={`item ${selectedIncident?.id === inc.id ? "selected" : ""}`}
                    onClick={() => setSelectedIncidentId(inc.id)}
                  >
                    <div className="row-between">
                      <strong>{inc.title}</strong>
                      <span className={`sev ${inc.severity}`}>{inc.severity} ({inc.threat_score})</span>
                    </div>
                    <div className="row-between mono" style={{ marginTop: 6, color: "var(--muted)" }}>
                      <span>Quelle: {inc.source_ip} → Ziel: {inc.target_host}</span>
                      <span>Events: {inc.event_count} | MITRE: {inc.mitre_techniques.join(", ") || "-"}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="card">
              <h2>Live-Telemetrie-Stream</h2>
              <table>
                <thead>
                  <tr>
                    <th>Sensor</th>
                    <th>Typ</th>
                    <th>Quelle</th>
                    <th>Ziel:Port</th>
                    <th>Score</th>
                  </tr>
                </thead>
                <tbody>
                  {events.slice(0, 12).map((e) => (
                    <tr key={e.id}>
                      <td className="mono">{e.sensor}</td>
                      <td className="mono">{e.event_type}</td>
                      <td className="mono">{e.source_ip}</td>
                      <td className="mono">{e.target_host}:{e.target_port ?? "-"}</td>
                      <td className="mono">{e.signal_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <div className="row-between" style={{ marginBottom: 12 }}>
              <h2 style={{ margin: 0 }}>Gemini-Dossier &amp; DSGVO-Beweis</h2>
              {selectedIncident && (
                <div style={{ display: "flex", gap: 8 }}>
                  <button className="btn primary" disabled={busy !== null} onClick={() => void handleAnalyze(selectedIncident.id)}>
                    Tiefenanalyse
                  </button>
                  <button className="btn" disabled={busy !== null} onClick={() => void handleLoadReports(selectedIncident.id)}>
                    Berichte
                  </button>
                </div>
              )}
            </div>

            {!selectedIncident && <div className="mono">Wähle links einen Vorfall aus.</div>}
            {selectedIncident && (
              <div className="list">
                <div className="item" style={{ cursor: "default" }}>
                  <div className="row-between">
                    <strong>{selectedIncident.analysis?.analysis.attack_category ?? "Noch nicht analysiert"}</strong>
                    <span className="pill cyan">
                      {selectedIncident.analysis ? `${selectedIncident.analysis.provider} (${selectedIncident.analysis.model})` : "pending"}
                    </span>
                  </div>
                  <p style={{ lineHeight: 1.45, marginBottom: 8 }}>
                    {selectedIncident.analysis?.analysis.summary_de ?? "Klicke auf Tiefenanalyse."}
                  </p>
                  <div className="mono" style={{ color: "var(--muted)" }}>
                    {selectedIncident.analysis?.analysis.analyst_notes_de}
                  </div>
                  <div className="mono" style={{ color: "var(--cyan)", marginTop: 8 }}>
                    Hermes Hits: {selectedIncident.hermes_hit_count}x | Playbooks: {selectedIncident.matched_skills.join(", ") || "-"}
                  </div>
                  {selectedIncident.graph_peer_ips.length > 0 && (
                    <div className="mono" style={{ color: "var(--amber)", marginTop: 4 }}>
                      Graph-Pivot (gemeinsame IOCs): {selectedIncident.graph_peer_ips.join(", ")}
                    </div>
                  )}
                  {selectedIncident.analysis?.analysis.prompt_injection_detected && (
                    <div className="pill red" style={{ marginTop: 8, display: "inline-block" }}>
                      PROMPT-INJECTION IM LOG ERKANNT &amp; NEUTRALISIERT
                    </div>
                  )}
                </div>

                {selectedIncident.analysis && (
                  <div className="item" style={{ cursor: "default" }}>
                    <strong>DSGVO / PII-Redaktion vor KI-Übergabe (store=False)</strong>
                    <div className="mono" style={{ color: "var(--green)", marginTop: 6 }}>
                      Maskiert: {selectedIncident.analysis.sanitization.redactions_applied.join(", ") || "keine PII erkannt"}
                    </div>
                    {selectedIncident.analysis.sanitization.deobfuscated_indicators.length > 0 && (
                      <div className="mono" style={{ color: "var(--amber)", marginTop: 6 }}>
                        Deobfuskiert: {selectedIncident.analysis.sanitization.deobfuscated_indicators.join(" | ")}
                      </div>
                    )}
                    <pre className="code-box" style={{ marginTop: 8 }}>
                      {selectedIncident.analysis.sanitization.sanitized_samples.join("\n")}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "graph" && (
        <div className="grid-2">
          <div className="card">
            <div className="row-between" style={{ marginBottom: 10 }}>
              <h2 style={{ margin: 0 }}>Threat Knowledge Graph (Neo4j-Prinzip ohne KI)</h2>
              {graphCenter && (
                <button className="btn" onClick={() => setGraphCenter(undefined)}>
                  Alle Knoten zeigen
                </button>
              )}
            </div>
            <div className="mono" style={{ color: "var(--muted)", marginBottom: 8 }}>
              Klicke auf einen Knoten (IP=Rot, Host=Cyan, Port=Amber, MITRE=Lila), um Nachbarn zu fokussieren.
            </div>
            <ThreatGraphSvg graph={graphData} onSelectCenter={(id) => setGraphCenter(id)} />

            <h2 style={{ marginTop: 16 }}>Koordinierte Kampagnen (2-Hop Shared-IOC Pivot)</h2>
            <table>
              <thead>
                <tr>
                  <th>Typ</th>
                  <th>Gemeinsamer Indikator</th>
                  <th>Angreifer-IPs</th>
                </tr>
              </thead>
              <tbody>
                {(graphData?.shared_campaigns ?? []).length === 0 && (
                  <tr><td colSpan={3} className="mono">Noch keine Multi-IP Kampagnen erkannt.</td></tr>
                )}
                {(graphData?.shared_campaigns ?? []).map((c) => (
                  <tr key={c.ioc_id}>
                    <td className="mono">{c.ioc_type}</td>
                    <td className="mono">{c.ioc_label}</td>
                    <td className="mono">{c.attacker_ips.join(", ")} ({c.attacker_count}x)</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card">
            <h2>Lokale Vektordatenbank (Zero-AI N-Gram Ähnlichkeitssuche)</h2>
            <div className="input-row">
              <input
                style={{ flex: 1 }}
                placeholder="Suche nach Payload, CVE, Befehl, MITRE (z. B. DownloadString, modbus, UNION)..."
                value={vecQuery}
                onChange={(e) => setVecQuery(e.target.value)}
              />
              <button
                className="btn primary"
                onClick={async () => {
                  if (vecQuery.trim().length < 2) return;
                  const res = await api.vectorSearch(vecQuery.trim());
                  setVecHits(res.hits);
                }}
              >
                Vektor-Suche
              </button>
            </div>
            <div className="list">
              {vecHits.length === 0 && (
                <div className="mono" style={{ color: "var(--muted)" }}>
                  Gib einen Suchbegriff ein – findet ähnliche Angriffe, Payloads &amp; Playbooks in &lt; 2 ms.
                </div>
              )}
              {vecHits.map((h) => (
                <div key={h.doc_id} className="item" style={{ cursor: "default" }}>
                  <div className="row-between">
                    <strong>{h.title}</strong>
                    <span className="pill cyan">{(h.score * 100).toFixed(1)}% ({h.kind})</span>
                  </div>
                  <div className="mono" style={{ color: "var(--muted)", marginTop: 6 }}>{h.snippet}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === "hermes" && (
        <div className="grid-2">
          <div>
            <div className="card">
              <h2>44-Gbit/s Firewall EDL-Threat-Feed (Fortinet / Sophos / Palo Alto / OPNsense)</h2>
              <div className="mono" style={{ color: "var(--muted)", marginBottom: 8 }}>
                Bestehende Enterprise-Firewalls können diese automatisch gepflegte Sperrliste alle 60s ziehen:
              </div>
              <pre className="code-box">
                Plain-Text EDL: {window.location.origin}/api/feeds/edl.txt{"\n"}
                JSON Feed:      {window.location.origin}/api/feeds/edl.json{"\n"}
                Suricata SPAN:  POST {window.location.origin}/api/ingest/suricata-eve{"\n"}
                NetFlow 44G:    UDP Port 2055 &amp; POST {window.location.origin}/api/ingest/flow
              </pre>
            </div>

            <div className="card">
              <h2>Hermes Threat Memory (JSON-Wissensspeicher)</h2>
              <table>
                <thead>
                  <tr>
                    <th>IP</th>
                    <th>Treffer</th>
                    <th>MITRE</th>
                    <th>Tags / Verlauf</th>
                  </tr>
                </thead>
                <tbody>
                  {memories.length === 0 && (
                    <tr><td colSpan={4} className="mono">Noch keine Angreifer-Erinnerungen gespeichert.</td></tr>
                  )}
                  {memories.map((m) => (
                    <tr key={m.id}>
                      <td className="mono">{m.source_ip || m.id}</td>
                      <td className="mono">{m.hit_count}x</td>
                      <td className="mono">{m.mitre_techniques.join(", ") || "-"}</td>
                      <td>{m.content}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <h2>Hermes Markdown-Playbooks (Hot-Reload `skills/*.md`)</h2>
            <div className="input-row">
              <input placeholder="ID (z. B. rdp_lockdown)" value={skillId} onChange={(e) => setSkillId(e.target.value)} />
              <input placeholder="Titel" value={skillTitle} onChange={(e) => setSkillTitle(e.target.value)} />
              <input placeholder="Event-Typen (kommagetrennt)" value={skillEvents} onChange={(e) => setSkillEvents(e.target.value)} />
              <input placeholder="TTL Sek." value={skillTtl} onChange={(e) => setSkillTtl(e.target.value)} />
            </div>
            <div className="input-row">
              <input style={{ flex: 1 }} placeholder="Beschreibung & Maßnahmen..." value={skillDesc} onChange={(e) => setSkillDesc(e.target.value)} />
              <button
                className="btn success"
                onClick={async () => {
                  if (!skillId.trim() || !skillTitle.trim()) return;
                  await api.createHermesSkill({
                    id: skillId.trim(),
                    title: skillTitle.trim(),
                    description: skillDesc.trim() || skillTitle.trim(),
                    event_types: skillEvents.split(",").map((s) => s.trim()).filter(Boolean),
                    mitre_techniques: [],
                    base_ttl_seconds: Number(skillTtl) || 3600,
                    edl_export: true,
                    checklist_de: [skillDesc.trim() || "Alarm durch SysAdmin prüfen"],
                  });
                  setSkillId("");
                  setSkillTitle("");
                  setSkillDesc("");
                  await refreshAll();
                }}
              >
                Skill speichern
              </button>
            </div>
            <div className="list">
              {skills.map((sk) => (
                <div key={sk.id} className="item" style={{ cursor: "default" }}>
                  <div className="row-between">
                    <strong>{sk.title}</strong>
                    <span className="pill">TTL {sk.base_ttl_seconds}s</span>
                  </div>
                  <div className="mono" style={{ color: "var(--muted)", marginTop: 4 }}>
                    Events: {sk.event_types.join(", ")} | MITRE: {sk.mitre_techniques.join(", ") || "-"}
                  </div>
                  <div style={{ marginTop: 6 }}>{sk.description}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === "blocks" && (
        <div className="grid-2">
          <div className="card">
            <h2>Aktive Blocklist (eBPF/XDP + nftables + Agenten)</h2>
            <div className="input-row">
              <input placeholder="IP oder CIDR (z. B. 203.0.113.9)" value={manualIp} onChange={(e) => setManualIp(e.target.value)} />
              <input placeholder="Grund" value={manualReason} onChange={(e) => setManualReason(e.target.value)} />
              <button
                className="btn danger"
                onClick={async () => {
                  if (!manualIp.trim()) return;
                  await api.addBlock(manualIp.trim(), 3600, manualReason, manualIp.includes("/") ? "subnet" : "ip");
                  setManualIp("");
                  await refreshAll();
                }}
              >
                Sofort sperren
              </button>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Ziel</th>
                  <th>Scope</th>
                  <th>Status</th>
                  <th>Enforcer-Befehl</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {blocks.map((b) => (
                  <tr key={b.id}>
                    <td className="mono">{b.target}</td>
                    <td className="mono">{b.scope}</td>
                    <td><span className="pill amber">{b.status}</span></td>
                    <td className="mono">{b.enforcer_command}</td>
                    <td>
                      <button className="btn" onClick={async () => { await api.revokeBlock(b.target); await refreshAll(); }}>
                        Entsperren
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card">
            <h2>Anti-Lockout Allowlist</h2>
            <div className="input-row">
              <input placeholder="CIDR (z. B. 192.168.178.1/32)" value={allowCidr} onChange={(e) => setAllowCidr(e.target.value)} />
              <input placeholder="Bezeichnung" value={allowLabel} onChange={(e) => setAllowLabel(e.target.value)} />
              <button
                className="btn success"
                onClick={async () => {
                  if (!allowCidr.trim() || !allowLabel.trim()) return;
                  await api.addAllowlist(allowCidr.trim(), allowLabel.trim());
                  setAllowCidr("");
                  setAllowLabel("");
                  await refreshAll();
                }}
              >
                Schützen
              </button>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Netz/IP</th>
                  <th>Beschreibung</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {allowlist.map((a) => (
                  <tr key={a.cidr}>
                    <td className="mono">{a.cidr}</td>
                    <td>{a.label}</td>
                    <td>
                      {a.locked ? (
                        <span className="pill">GESCHÜTZT</span>
                      ) : (
                        <button className="btn" onClick={async () => { await api.removeAllowlist(a.cidr); await refreshAll(); }}>
                          Entfernen
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "approvals" && (
        <div className="card">
          <h2>Human-in-the-Loop Freigabe (High-Impact Gegenmaßnahmen)</h2>
          <table>
            <thead>
              <tr>
                <th>Aktion</th>
                <th>Ziel</th>
                <th>Grund</th>
                <th>Status</th>
                <th>Entscheidung</th>
              </tr>
            </thead>
            <tbody>
              {approvals.map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.action}</td>
                  <td className="mono">{a.target}</td>
                  <td>{a.reason}</td>
                  <td><span className="pill">{a.status}</span></td>
                  <td>
                    {a.status === "pending" ? (
                      <div style={{ display: "flex", gap: 8 }}>
                        <button className="btn success" onClick={async () => { await api.decideApproval(a.id, true, "Freigegeben via Cockpit"); await refreshAll(); }}>
                          Freigeben
                        </button>
                        <button className="btn danger" onClick={async () => { await api.decideApproval(a.id, false, "Abgelehnt via Cockpit"); await refreshAll(); }}>
                          Ablehnen
                        </button>
                      </div>
                    ) : (
                      <span className="mono">{a.decided_by ?? "-"}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "admin" && (
        <div className="grid-2">
          <div>
            <div className="card">
              <h2>Feste Admin-IPs (SSH Port 22 &amp; Cockpit Port 8443)</h2>
              <p className="mono" style={{ color: "var(--muted)", marginTop: 0 }}>
                Nur diese explizit hinterlegten Vor-Ort-Workstations dürfen auf SSH (:22) und Web-Cockpit (:8443) zugreifen. Nach außen wird nichts geöffnet (`policy drop`).
              </p>
              {adminStatus && <div className="pill cyan" style={{ marginBottom: 12, display: "inline-block" }}>{adminStatus}</div>}

              <table>
                <thead>
                  <tr>
                    <th>Feste Admin-IP / CIDR</th>
                    <th>Bezeichnung / Platz</th>
                    <th>Schutz</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {(adminIps?.entries ?? []).map((entry) => (
                    <tr key={entry.cidr}>
                      <td className="mono"><strong>{entry.cidr}</strong></td>
                      <td>{entry.label}</td>
                      <td>
                        <span className={`pill ${entry.is_loopback ? "cyan" : "green"}`}>
                          {entry.is_loopback ? "LOOPBACK" : "FEST ERLAUBT"}
                        </span>
                      </td>
                      <td>
                        {!entry.locked && !entry.is_loopback && (
                          <button
                            className="btn danger"
                            onClick={async () => {
                              try {
                                await api.removeAdminIp(entry.cidr);
                                setAdminStatus(`Admin-IP ${entry.cidr} entfernt & Kernel-Regeln aktualisiert.`);
                                await refreshAll();
                              } catch (err) {
                                setAdminStatus(err instanceof Error ? err.message : "Entfernen fehlgeschlagen");
                              }
                            }}
                          >
                            Entfernen
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="card">
              <h2>Aktive Kernel-Firewall-Sets (nftables `admin_v4` / `admin_v6`)</h2>
              <div className="mono" style={{ marginBottom: 6 }}>
                IPv4 erlaubt: {(adminIps?.allowed_cidrs.v4 ?? []).join(", ")}
              </div>
              <div className="mono">
                IPv6 erlaubt: {(adminIps?.allowed_cidrs.v6 ?? []).join(", ")}
              </div>
            </div>
          </div>

          <div className="card">
            <h2>Neue feste Admin-IP hinterlegen</h2>
            <div className="list">
              <p className="mono" style={{ color: "var(--muted)", marginTop: 0 }}>
                Trage hier eine weitere feste Admin-IP ein (z. B. Arbeitsplatz des Administrators). Bei der SSD-Ersteinrichtung am Gerät fragt <code>sudo kb-install</code> (bzw. <code>sudo kb-admin-ip</code>) die Admin-IP direkt am Terminal ab.
              </p>
              <div className="input-row">
                <input
                  style={{ flex: 1 }}
                  placeholder="Feste Admin-IP / CIDR (z. B. 192.168.178.50 oder 10.10.20.5/32)"
                  value={adminCidrInput}
                  onChange={(e) => setAdminCidrInput(e.target.value)}
                />
              </div>
              <div className="input-row">
                <input
                  style={{ flex: 1 }}
                  placeholder="Bezeichnung (z. B. Bruder Admin-Workstation)"
                  value={adminLabelInput}
                  onChange={(e) => setAdminLabelInput(e.target.value)}
                />
              </div>
              <button
                className="btn success"
                onClick={async () => {
                  if (!adminCidrInput.trim()) return;
                  try {
                    await api.addAdminIp(adminCidrInput.trim(), adminLabelInput.trim() || "Admin-Workstation");
                    setAdminStatus(`Admin-IP ${adminCidrInput.trim()} gespeichert & in nftables aktiviert.`);
                    setAdminCidrInput("");
                    setAdminLabelInput("");
                    await refreshAll();
                  } catch (err) {
                    setAdminStatus(err instanceof Error ? err.message : "Ungültige IP/CIDR");
                  }
                }}
              >
                Admin-IP speichern &amp; aktivieren
              </button>
            </div>
          </div>
        </div>
      )}

      {tab === "fleet" && (
        <div className="card">
          <h2>Geschützte Hosts &amp; Agenten-Flotte</h2>
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>OS</th>
                <th>IP</th>
                <th>Modus</th>
                <th>Lokale Bans</th>
                <th>CPU / RAM</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {agents.length === 0 && (
                <tr>
                  <td colSpan={7} className="mono">Noch keine Agenten-Heartbeats empfangen.</td>
                </tr>
              )}
              {agents.map((ag) => (
                <tr key={ag.agent_id}>
                  <td><strong>{ag.hostname}</strong></td>
                  <td className="mono">{ag.os_type}</td>
                  <td className="mono">{ag.ip_address}</td>
                  <td className="mono">{ag.enforcement_mode}</td>
                  <td className="mono">{ag.active_local_bans}</td>
                  <td className="mono">{ag.cpu_percent.toFixed(0)}% / {ag.memory_percent.toFixed(0)}%</td>
                  <td><span className={`pill ${ag.status === "online" ? "green" : "red"}`}>{ag.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "reports" && (
        <div className="grid-2">
          <div className="card">
            <div className="row-between" style={{ marginBottom: 10 }}>
              <h2 style={{ margin: 0 }}>NIS-2 / BSI Meldungsentwurf</h2>
              {selectedIncident && (
                <button className="btn primary" onClick={() => void handleLoadReports(selectedIncident.id)}>
                  Für ausgewählten Vorfall erzeugen
                </button>
              )}
            </div>
            <pre className="code-box">{nis2?.markdown ?? "Bitte einen Vorfall auswählen und Bericht erzeugen."}</pre>
          </div>
          <div className="card">
            <h2>ISP / CERT Abuse-Report</h2>
            <div className="mono" style={{ marginBottom: 8 }}>{abuse?.subject ?? ""}</div>
            <pre className="code-box">{abuse?.body_text ?? "Noch kein Abuse-Report generiert."}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
