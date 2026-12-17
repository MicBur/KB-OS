# KB Shield OS — ISO 27001 / ISB-Freigabepaket & Betriebsarchitektur

**Zweck:** Dokumentationsgrundlage für die interne Sicherheitsprüfung und Freigabe durch den Informationssicherheitsbeauftragten (ISB) im kommunalen Versorgungsbetrieb (KRITIS / NIS-2).

---

## 1. Systemeinordnung (Non-Blocking Adjunct statt Inline-Firewall)
* **Wichtige Abgrenzung:** **KB Shield OS** ersetzt **nicht** die vorhandene, zertifizierte 44-Gbit/s-Perimeter-Firewall, sondern arbeitet als **rückwirkungsfreier Out-of-Band-Sensor** für:
  1. Eigene **Deception-/Honeypot-Fallen** (SSH-Tarpit, Fake-Admin-Web-Portale, Fake-Modbus-/ICS-Köder),
  2. Passiven **NetFlow- / IPFIX-** (`UDP 2055`) & **Switch-SPAN/Suricata-EVE-JSON**-Empfang zur 44-Gbit/s-Metadaten-Skalierung,
  3. Korrelation mit Linux-/Windows-/K3s-Host-Telemetrie,
  4. Bereitstellung einer **External Dynamic List (EDL)** (`/api/feeds/edl.txt`), aus der die bestehende 44-Gbit/s-Firewall nach eigener Policy Sperrregeln übernimmt.
* **Ausfallsicherheit:** Da KB Shield nicht im produktiven Datenpfad hängt, verursacht ein Ausfall oder Neustart des Sensors **0 % Netzunterbrechung**.

---

## 2. Einhaltung der Zero-AI-Unternehmensrichtlinie
* **Standardmodus (`KB_AI_MODE=none`):** Es wird **keinerlei generative KI oder Cloud-KI** verwendet. Keine Logs, IPs oder Nutzernamen verlassen das Unternehmensnetz.
* **Deterministische Analyse-Engines:**
  1. **Hermes Memory Vault (`data/hermes-memory/`):** Transparente, Git-versionierbare Markdown-Playbooks (`skills/*.md`) und JSON-Angreifergedächtnisse (`memory/*.json`) mit deterministischer Wiederholungstäter-Eskalation (TTL-Verlängerung).
  2. **Neo4j-artiger Threat Knowledge Graph (`graph_store.py`):** Verbindet Angreifer-IPs, Ziel-Hosts, Ports, Benutzerkonten, MITRE-ATT&CK-Techniken und SHA-256-Payload-Hashes für sofortiges **2-Hop-Kampagnen-Pivoting**.
  3. **Lokale Vektordatenbank (`vector_store.py`):** Deterministische 256-dim Char-N-Gram-/Token-Hashing-Vektoren in SQLite für schnelle Ähnlichkeitssuche über Vorfälle und Payloads (ohne neuronale Netze).

---

## 3. Technische Schutzleitplanken (ISO 27001 Annex A.8 / KRITIS)
* **Anti-Lockout Allowlist (`policy.py`):** Loopback (`127.0.0.0/8`, `::1`), Link-Local, Multicast, Gateways und definierte Management-Netze sind hart gegen Sperrungen geschützt.
* **Strikte OT-/SCADA-Schutzregel:** Systeme mit Tags `ot-critical`, `scada`, `plc`, `ics`, `leittechnik` dürfen niemals automatisch isoliert oder umkonfiguriert werden (`OT_CRITICAL_PROTECTION`).
* **Human-in-the-Loop Freigabe:** Host-Quarantäne, Kontosperren und Subnetz-Blöcke werden niemals ohne ausdrückliche Admin-Freigabe im Cockpit ausgeführt.
* **Strikte feste Admin-IP-Bindung (`nftables` + `kb-ssh-gate`):** Sowohl Port `22` (SSH) als auch Port `8443` (Cockpit) sind standardmäßig geschlossen (`policy drop`), Passwort-Login deaktiviert (`Ed25519` Key-only) und ausschließlich für explizit hinterlegte Vor-Ort-Admin-IPs freigeschaltet (`sudo kb-install` / `sudo kb-admin-ip`). Nach außen wird nichts geöffnet.
* **Revisionssicheres Audit-Log & NIS-2-Export:** Jede Regelentscheidung, Sperre und Freigabe wird mit Zeitstempel und Akteur in SQLite protokolliert; strukturierte BSI-/NIS-2-Berichtsentwürfe stehen pro Vorfall bereit.

---

## 4. Patch-Management & Software Bill of Materials (SBOM)
* **Gehärtetes Minimal-OS:** Eigenkompilierter gehärteter LTS-Kernel (`6.12.122-kb-hardened` mit AppArmor, Landlock, `FORTIFY_SOURCE`, `BPF_JIT_ALWAYS_ON`) auf Ubuntu-24.04-Minimal-Basis mit automatisierten, signierten Sicherheitsupdates (`unattended-upgrades`).
* **Automatisierter SBOM-Export:** Jeder ISO-Build erzeugt unter `/opt/kbshield/sbom/` sowie `os-builder/dist/` vollständige Paketlisten:
  * `sbom-dpkg.tsv` (alle installierten Systempakete inkl. exakter Version/Architektur)
  * `sbom-python.json` (alle Python-Abhängigkeiten inkl. exakter Versionen)

---

## 5. Empfohlener 3-Phasen-Freigabetest im Betrieb
1. **Shadow-Phase (Woche 1–2):** KB Shield im `simulation`-Modus an Syslog + NetFlow anbinden; bestehende 44-Gbit/s-Firewall protokolliert EDL-Treffer nur im Audit-Log (keine Blockade).
2. **Deception-Validation (Woche 3):** Prüfung auf 0 % Fehlalarme bei Honeypot-/Tarpit- und NetFlow-Treffern durch IT-Betrieb & ISB.
3. **Produktiv-EDL:** Freischaltung des `/api/feeds/edl.txt`-Abrufs auf der 44-Gbit/s-Firewall mit zeitlich begrenzter TTL (z. B. 1–24 h).
