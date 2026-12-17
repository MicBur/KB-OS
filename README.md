<p align="center">
  <img src="docs/images/kb-os-banner.jpg" alt="KB-OS — KB Shield OS Banner" width="100%" />
</p>

<h1 align="center">KB-OS (KB Shield Linux 1.0)</h1>

<p align="center">
  <strong>Gehärtete Zero-AI-Linux-Security-Appliance, Deception-Tarpits &amp; 44-Gbit/s-SOAR-Plattform</strong><br/>
  Mit eigenem Linux-6.12-Kernel • Hermes Memory Vault • Deterministischer 256d-Vektor-DB • Threat Knowledge Graph • eBPF/XDP • Feste Admin-IP-Bindung
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Kernel-6.12.122--kb--hardened-00e5ff?style=flat-square&logo=linux" alt="Linux Kernel"/>
  <img src="https://img.shields.io/badge/Policy-Zero--AI%20Default-10b981?style=flat-square" alt="Zero AI"/>
  <img src="https://img.shields.io/badge/Scale-44%20Gbit%2Fs%20Out--of--Band%20EDL-f59e0b?style=flat-square" alt="44G EDL"/>
  <img src="https://img.shields.io/badge/Compliance-ISO%2027001%20%2F%20KRITIS%20%2F%20NIS--2-6366f1?style=flat-square" alt="Compliance"/>
  <img src="https://img.shields.io/badge/Image-401%20MB%20Universal%20MBR%2BUEFI%20ISO-ec4899?style=flat-square" alt="ISO"/>
</p>

---

## Was ist KB-OS?

**KB-OS (`KB Shield OS`)** ist ein maßgeschneidertes, gehärtetes Linux-Betriebssystem samt Active-Defense- und SOAR-Kontrollebene, entwickelt für **kommunale Versorger, KRITIS-Umgebungen und Unternehmensnetze bis 44 Gbit/s** – testbar im Heim-Labor auf einem **HP EliteDesk 800 G3 Mini**, alten Laptop, Windows-PC oder K3s-Cluster.

Statt teure, fremde Blocklisten blind einzukaufen oder auf intransparente Cloud-KI zu setzen, kombiniert **KB-OS** eigene Angreifer-Fallen mit deterministischer Echtzeit-Korrelation:

* **Eigene echte Honigtopf-/Tarpit-Fallen statt zugekaufter Listen:** SSH-Tarpit (Port `2222`, bremst Brute-Force-Bots endlos aus), HTTP-Admin-/SCADA-Honeypot (`8088`) und TCP-/Modbus-Köder (`2323`, `5020`). Jeder Treffer hat **0 % Fehlalarmquote**.
* **44-Gbit/s-fähig durch Non-Blocking Out-of-Band-Architektur:** KB-OS bremst keine Glasfaserleitung aus. Es empfängt passiv **NetFlow v5 (`UDP 2055`)**, **Syslog (`UDP 5514`)** und **Suricata-SPAN/Mirror-EVE-JSON** und speist bestätigte Angreifer-IPs über eine **External Dynamic List (`/api/feeds/edl.txt`)** zurück an deine bestehende 44-Gbit/s-Hardware-Firewall.
* **Striktes Zero-AI (`KB_AI_MODE=none`):** 100 % lokal, deterministisch, erklärbar und ohne Cloud-Datenabfluss.
* **Hermes Memory + Vektor-DB + Knowledge Graph:** Dateibasierte Markdown-Playbooks (`skills/*.md` mit Hot-Reload), JSON-Angreifergedächtnis mit automatischer Wiederholungstäter-Eskalation, **256-dim Char-N-Gram Vektor-Ähnlichkeitssuche** und ein **Neo4j-artiger Property-Graph** für sofortiges **2-Hop-Kampagnen-Pivoting**.
* **Strikte feste Admin-IP-Bindung (`Strict Local-Only`):** SSH (Port `22`) und Web-Cockpit (Port `8443`) sind per `nftables` (`policy drop`) komplett geschlossen und nur für explizit hinterlegte Vor-Ort-Admin-IPs (`192.168.0.24` bzw. bei Ersteinrichtung via `sudo kb-install` / `sudo kb-admin-ip` gesetzte Admin-IP) sowie `Ed25519`-Key-Auth erreichbar. Nach außen wird nichts geöffnet.

---

## Warum KB-OS statt nur „Super-Firewall + teure Security-Pakete“?

Viele Unternehmen – auch kommunale Versorger – betreiben bereits eine teure, zertifizierte Perimeter-Firewall (z. B. für **44 Gbit/s**) und zahlen zusätzlich **30.000 bis 50.000+ € im Jahr** für Update-/Threat-Intel-Abonnements oder Managed-Blocklisten. Trotzdem bleiben entscheidende Lücken offen – genau dort setzt KB-OS an:

| Kriterium | Klassische Super-Firewall + Kauf-Feed | KB-OS (Ergänzung als Out-of-Band-Sensor) |
| :--- | :--- | :--- |
| **Woher kommen die Sperrlisten?** | Fremde Listen („Was hat gestern andere Konzerne angegriffen?“). Neue Angreifer auf dein eigenes Netz fehlen anfangs. | **Eigene echte Honigtopf-/Tarpit-Fallen** vor Ort + lokaler EDL-Feed (`/api/feeds/edl.txt`). Wer *dein* Netz abtastet, wird sofort gesperrt. |
| **Fehlalarm-Quote (False Positives)** | Heuristiken/Signatur-Feeds können legitimen Kunden- oder API-Traffic versehentlich blocken. | **0 % Fehlalarme auf Deception-Ports:** Kein Mitarbeiter oder Kunde greift zufällig auf das SSH-Tarpit (`2222`) oder den Fake-Modbus-Port (`5020`) des Sensors zu. |
| **Sichtbarkeit im Innennetz („Ost-West“)** | Sieht primär den Internet-Übergang („Nord-Süd“). Interne Ausbreitung bleibt oft unsichtbar. | **Host-Agenten + SPAN/NetFlow:** Erkennt Base64-PowerShell auf Windows (`4625`/`4648`), SSH-Scans im Linux-/K3s-Netz und SMB/SCADA-Probes intern. |
| **Erkennung von Botnetzen (wechselnde IPs)** | IP-A und IP-B wirken wie zwei getrennte Kleinvorfälle und rutschen unter Schwellwerten durch. | **Threat Knowledge Graph (2-Hop Pivot) + 256d-Vektor-DB:** Verbindet verschiedene IPs über identische Exploit-Payloads, Zielkonten oder MITRE-Muster sofort zur Kampagne. |
| **44-Gbit/s-Engpass & Kosten** | Hardware-Firewall mit tiefen L7-/AI-Add-ons skaliert extrem teuer bei 44 Gbit/s. | **Rückwirkungsfreier Zusatz-Sensor (`Non-Blocking`):** Kostet praktisch nichts (alter Mini-PC/Server), bremst die 44-Gbit/s-Leitung um **0 ms** und liefert fertige Sperrlisten an die Hardware-Firewall zurück. |

### Konkrete Praxis-Beispiele

#### Beispiel 1: Der neue Scanner, den noch keine teure Kauf-Liste kennt
> **Problem:** Ein unbekannter Angreifer-Server mietet sich heute eine frische Cloud-IP und beginnt, Firmen in Norddeutschland abzutasten. Keine gekaufte 50.000-€-Blockliste kennt diese IP bisher.
>
> **Mit KB-OS:** Sobald der Scanner auf deinem System nur *einmal* an Port `2222` (SSH-Tarpit) oder `8088` (Fake-Admin-Portal mit `/.env`-Köder) anklopft, wird er vom Tarpit im `4,0 s`-Takt festgehalten, im **Hermes Memory** (`memory/attacker_<IP>.json`) gespeichert und sofort in **`/api/feeds/edl.txt`** aufgenommen. Deine bestehende 44-Gbit/s-Firewall lädt diese Liste alle 60 Sekunden und blockt die IP sofort in Hardware – noch bevor derselbe Scanner produktive Webserver erreicht.

#### Beispiel 2: Obfuskierte PowerShell & „Ost-West“-Bewegung im Büro-/Servernetz
> **Problem:** Ein Mitarbeiter klickt auf einen präparierten Anhang. Auf dem Windows-PC startet heimlich ein Base64-verschlüsseltes PowerShell-Skript (`-EncodedCommand ...`), gefolgt von Login-Versuchen auf benachbarten Servern. Da kein Byte über die Internet-Firewall nach draußen geht, schlägt die Perimeter-Firewall keinen Alarm.
>
> **Mit KB-OS:** Der **KB Windows Agent** erfasst das Security-Event (`4625`/`4648`/PowerShell), der Sanitizer decodiert UTF-16LE/Base64 lokal (`DownloadString` / `IEX`), die **Vektor-DB** erkennt per 256-dim Character-N-Gram-Cosine-Similarity (`< 2 ms`) die Verwandtschaft zu bekannten Dropper-Mustern, und der Admin erhält eine **Human-in-the-Loop Freigabeanfrage** (`isolate_host`) samt fertigem BSI-/NIS-2-Berichtsentwurf.

#### Beispiel 3: Rotierende Botnetz-IPs trotz „IP-Hopping“ enttarnen
> **Problem:** Um einfache Rate-Limits auszutricksen, sendet IP `198.51.100.11` um 10:00 Uhr eine SQL-Injection (`UNION SELECT password FROM users--`), und um 10:05 Uhr greift IP `203.0.113.88` denselben Endpunkt mit demselben Exploit-String und Zielnutzer `portal_admin` an.
>
> **Mit KB-OS:** Im **Threat Knowledge Graph** hängen beide IPs über gemeinsame Nachbarknoten (`payload_hash: sha256:...`, `user: portal_admin`, `port: TCP/8088`) zusammen. Das **2-Hop Shared-IOC Pivoting** markiert beide automatisch als koordinierte Kampagne. Kehrt eine dieser IPs später wieder zurück (`hit_count >= 2`), eskaliert das **Hermes Memory Playbook** (`skills/*.md`) die Sperrzeit automatisch (Standard-Multiplikator: Faktor `4`).

#### Beispiel 4: 44 Gbit/s Durchsatz ohne einen einzigen Engpass
> **Problem:** „Ein kleiner Linux-Rechner kann niemals 44 Gigabit pro Sekunde routen!“ – Richtig, das soll er auch gar nicht.
>
> **Mit KB-OS:** KB-OS hängt **nicht inline** zwischen Glasfaser und Firmennetz, sondern **parallel (Out-of-Band)**:
> 1. Der Core-Switch bzw. die 44-Gbit/s-Firewall spiegelt Metadaten passiv per **NetFlow v5 (`UDP 2055`)**, **Syslog (`UDP 5514`)** oder **Suricata-SPAN-EVE-JSON** an den KB-OS-Rechner.
> 2. Die Produktivpakete laufen weiter ungebremst mit voller Leitungsgeschwindigkeit über die zertifizierte Hardware-Firewall.
> 3. KB-OS wertet Scans, Tarpits und Anomalien aus und stellt das Ergebnis als schlanke Plain-Text-Sperrliste (`/api/feeds/edl.txt`) bereit – welche die Hardware-Firewall selbst in ihren ASIC-Chips durchsetzt.

---

## Warum man KB-OS trotz strenger Richtlinien („Keine KI“, ISO 27001, KRITIS) einsetzen darf

Gerade in Versorgungsunternehmen, KRITIS-Betrieben und Behörden lehnen Informationssicherheitsbeauftragte (ISB) Eigenentwicklungen oder Cloud-KI-Tools normalerweise ab. KB-OS wurde exakt für diese Hürden konstruiert (siehe auch [ISB-Freigabepaket](docs/ISB_ISO27001_FREIGABEPAKET.md)):

1. **Striktes „Zero-AI“-Design (`KB_AI_MODE=none` ab Werk):**
   * Im Standardbetrieb nutzt KB-OS **keinerlei generative KI, keine Cloud-API und keine neuronalen Black-Box-Modelle** (`gemini_configured: false`).
   * Kein einziges Log, keine IP-Adresse, kein Hostname und kein Benutzername verlässt das Unternehmensnetz.
   * Alle Triage-Entscheidungen basieren auf **100 % deterministischen, reproduzierbaren Regeln**: Git-versionierbare Klartext-Playbooks in Markdown (**Hermes Memory** `skills/*.md`), JSON-Gedächtnisse (`memory/*.json`), mathematisches `blake2b`-Feature-Hashing (**256d-Vektor-DB**) und ein lokaler Graph (**SQLite Property-Graph**). Jeder Audit-Prüfer kann exakt nachlesen, *warum* eine Regel gegriffen hat.
   *(Nur falls explizit in einem privaten Testlabor gewünscht, lässt sich opt-in Gemini 4 mit `store=False` und vorgeschalteter DSGVO-PII-Redaktion zuschalten.)*

2. **Bestehende Zertifizierung bleibt 100 % erhalten (`0 % Inline-Ausfallrisiko`):**
   * KB-OS ersetzt **nicht** die vorhandene, ISO-zertifizierte 44-Gbit/s-Firewall, sondern arbeitet als **rückwirkungsfreier Passiv-Sensor (Adjunct)**.
   * Fällt der KB-OS-Rechner komplett aus oder wird gewartet, entsteht **keine Sekunde Netzunterbrechung** – der Datenverkehr läuft komplett weiter über die vorhandene Firewall.

3. **Technische Schutzleitplanken für kritische Infrastruktur (`policy.py`):**
   * **Harter OT-/SCADA-Schutz (`OT_CRITICAL_PROTECTION`):** Systeme mit Tags wie `ot-critical`, `scada`, `plc`, `ics` oder `leittechnik` werden vom Code her **niemals automatisch isoliert, gesperrt oder verändert**.
   * **Anti-Lockout-Garantie (`ALLOWLIST_LOCKOUT_GUARD`):** Loopback (`127.0.0.0/8`, `::1`), Link-Local, Multicast, Gateways und Management-Subnetze lassen sich technisch nicht aussperren.
   * **Human-in-the-Loop Freigabepflicht:** Weitreichende Maßnahmen (`isolate_host`, `lock_account`, `block_subnet`) werden grundsätzlich angehalten und erst nach bewusster **Admin-Freigabe** im Cockpit ausgeführt.

4. **Volle Revisionssicherheit & Audit-Nachweise (ISO 27001 / NIS-2):**
   * **Vollständige Software Bill of Materials (SBOM):** Jeder ISO-Build liefert exakte Listen aller `270` Systempakete (`sbom-dpkg.tsv`) und Python-Bibliotheken (`sbom-python.json`).
   * **Signierte Patches & OS-Härtung:** Minimales Ubuntu-24.04-Basis-OS mit automatischen, signierten Sicherheitsupdates (`unattended-upgrades`), AppArmor, Landlock und gehärtetem Kernel `6.12.122-kb-hardened`.
   * **Audit-Log & Meldeentwürfe:** Jede Aktion wird revisionssicher mit Zeitstempel und Akteur protokolliert; pro Vorfall stehen fertige **NIS-2-/BSI-Berichte (§ 32 BSIG)** sowie **ISP-Abuse-Entwürfe** bereit.
   * **Strikte Vor-Ort Admin-IP-Bindung (`nftables` + `kb-admin-ip`):** Wartungszugang (`Port 22` SSH & `Port 8443` Cockpit) ist für alle fremden Netze und nach außen vollständig geschlossen (`policy drop`), Passwort-Login deaktiviert (`Ed25519` Key-only) und nur für fest hinterlegte Admin-Workstations erlaubt (bei SSD-Einrichtung per `sudo kb-install` individuell festlegbar).

5. **Rechtssichere Abwehr (kein verbotener Hackback):**
   * Sämtliche Abwehrmaßnahmen finden **ausschließlich auf eigenen Systemen und am eigenen Perimeter** statt (Pakete verwerfen via `nftables`/eBPF/EDL, eigene Tarpit-Antworten auf eigene Lockvogel-Ports, ordentliche Abuse-Meldungen an den Provider des Angreifers). Es erfolgen **keine** illegalen Gegenschläge auf fremde Server (§§ 202a ff., 303a/b StGB bleiben gewahrt).

6. **Risikofreier 3-Phasen-Test für die interne Freigabe (ISB):**
   * **Phase 1 (Woche 1–2 – Shadow-Modus):** KB-OS läuft passiv (`KB_ENFORCEMENT_MODE=simulation`), erhält Syslog/NetFlow, die 44-Gbit/s-Firewall protokolliert EDL-Treffer **nur im Log** (keine einzige echte Blockade).
   * **Phase 2 (Woche 3 – Deception-Prüfung):** Gemeinsame Kontrolle mit dem ISB, dass Deception-/Tarpit-Treffer `0 %` Fehlalarme liefern.
   * **Phase 3 (Produktiv-EDL):** Aktive Übernahme der EDL mit zeitlich begrenzter TTL (z. B. `1–24 h`).

---

## Systemarchitektur

<p align="center">
  <img src="docs/images/kb-os-architecture.jpg" alt="KB-OS Out-of-Band 44G Architecture" width="100%" />
</p>

| Schicht | Technologie in KB-OS | Aufgabe |
| :--- | :--- | :--- |
| **Custom Linux OS** | Ubuntu 24.04 Minimal (`debootstrap`) + Kernel `6.12.122-kb-hardened` | AppArmor, Landlock, Yama, `FORTIFY_SOURCE`, `SLAB_FREELIST_HARDENED`, `BPF_JIT_ALWAYS_ON`, UEFI+BIOS Hybrid-ISO |
| **Kernel-Paketfilter** | `table inet kb` (`nftables`) + eBPF/XDP (`kb_xdp.c` + `bpftool`) | Wire-Speed RX-Drops, Zeit-TTL-Bans (`block_v4`/`block_v6`), feste Admin-IP-Bindung (`admin_v4`/`admin_v6`) |
| **Deception-Sensoren** | `asyncio` Tarpit & Honeypots (`backend/kb_tarpit/`) | SSH-Tarpit (`2222`), Fake-Web-Login (`8088`), Telnet/ICS-Modbus-Decoys (`2323`/`5020`) |
| **44G-Telemetry** | NetFlow v5 (`UDP 2055`), Syslog (`UDP 5514`), Suricata EVE-JSON | Passives Scanning/Lateral-Movement-Tracking ohne Inline-Latenz + `/api/feeds/edl.txt` Feed |
| **Zero-AI Intelligence** | Hermes Memory (`skills/*.md`, `memory/*.json`) + `LocalVectorStore` + `ThreatGraphStore` | Playbook-Matching, Wiederholungstäter-Eskalation, N-Gram-Payload-Suche, 2-Hop-IOC-Clustering |
| **Schutzleitplanken** | `PolicyEngine` (`backend/kb_core/policy.py`) | Anti-Lockout-Allowlist, strikter **OT-/SCADA-Schutz**, Human-in-the-Loop Freigabe-Queue, NIS-2-/Abuse-Reports |
| **Flotten-Agenten** | Linux/K3s DaemonSet (`kb-daemonset.yaml`), Windows Agent (`Install-KBAgent.ps1`) | Sync von zentralen Blocklisten in lokale Host-Firewalls (`nftables` / Defender Firewall) + Log-Tailing |

---

## Live-Einblicke ins Dark-OLED SOC Cockpit

<table>
  <tr>
    <td width="50%">
      <strong>Vorfälle, Korrelation &amp; Deterministische Hermes-Triage</strong><br/>
      <img src="docs/images/cockpit-incidents.png" alt="KB Shield Cockpit Incidents" />
    </td>
    <td width="50%">
      <strong>Threat Knowledge Graph (2-Hop Pivot) &amp; 256d-Vektor-DB</strong><br/>
      <img src="docs/images/cockpit-graph-vector.png" alt="Threat Knowledge Graph and Vector DB" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Hermes Memory Vault, Hot-Reload Playbooks &amp; 44G EDL Feeds</strong><br/>
      <img src="docs/images/cockpit-hermes-edl.png" alt="Hermes Memory and 44G EDL" />
    </td>
    <td width="50%">
      <strong>Strikte feste Admin-IP-Bindung (SSH `:22` &amp; Cockpit `:8443`)</strong><br/>
      <img src="docs/images/cockpit-admin-ips.png" alt="Fixed Admin-IP Access Manager" />
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <strong>Appliance Live-Konsole direkt am Monitor (`tty1` über UEFI-Framebuffer / Legacy-BIOS)</strong><br/>
      <img src="docs/images/tty1-live-console.png" alt="KB Shield Linux tty1 Live TUI Console" width="100%" />
    </td>
  </tr>
</table>

---

## Download & USB-Installation (Rufus / balenaEtcher / `dd`)

Das fertige, bootfähige Universal-MBR+UEFI-Image (**`kbos-x86_64.iso`**, ca. `401 MB`) sowie die vollständige **ISO-27001-SBOM** (`sbom-dpkg.tsv`, `sbom-python.json`) und `SHA256SUMS.txt` liegen direkt im Bereich **[GitHub Releases](https://github.com/MicBur/KB-OS/releases)**!

### 1. USB-Stick unter Windows erstellen
* **Mit Rufus (Universal-Modus für alte ASUS/Acer-Notebooks & neue PCs):**
  1. `kbos-x86_64.iso` bei *Startart → Auswahl* laden.
  2. **Partitionsschema:** **`MBR`** *(Zielsystem `BIOS oder UEFI`)* und **Dateisystem:** **`FAT32`** wählen.
  3. Auf **START** klicken:
     * **Für ältere Laptops (z. B. alte ASUS/Acer-Notebooks) empfohlen:** **`Im ISO-Abbild-Modus schreiben`** – formatiert den gesamten Stick sauber als aktives `FAT32`-MBR inkl. `/EFI/BOOT/BOOTX64.EFI`, den nahezu jedes alte BIOS/UEFI erkennt.
     * **Alternativ (`Im DD-Abbild-Modus schreiben`):** Nutzt das eingebaute bootfähige `0x80` DOS-MBR + `34 MB` FAT32-ESP-Layout direkt 1:1.
* **Mit balenaEtcher:**
  1. **Flash from file** → `kbos-x86_64.iso` wählen → Ziel-USB-Stick wählen → **Flash!**

> **Tipp falls ein älteres ASUS-/Acer-Notebook den USB-Stick im Boot-Menü (`Esc` / `F12`) nicht zeigt:**
> * Stick in einen **schwarzen USB-2.0-Port** stecken (nicht in den blauen USB-3.0-Port).
> * Im BIOS (`F2`): **`Secure Boot Control = Disabled`**, **`Fast Boot = Disabled`**, anschließend nach Neustart (`F10`) **`Launch CSM = Enabled`** aktivieren (ggf. unter *Hard Drive BBS Priorities* den USB-Stick nach oben schieben).
> * Rufus im **ISO-Abbild-Modus (`MBR` + `FAT32`)** nutzen.

### 2. USB-Stick unter Linux erstellen
```bash
sudo dd if=kbos-x86_64.iso of=/dev/sdX bs=4M status=progress oflag=sync
```

### 3. Starten & dauerhaft auf SSD/NVMe installieren
1. USB-Stick am Test-Laptop, Server oder **HP EliteDesk 800 G3 Mini** einstecken, Netzwerkkabel anschließen und vom USB-Stick booten.
2. Auf dem Monitor (`tty1`) startet automatisch die Live-Konsole mit aktueller LAN-IP und Cockpit-URL (`http://<IP>:8443`).
3. Optional dauerhaft auf die interne Festplatte/SSD installieren:
   ```bash
   sudo kb-install
   ```
4. Remote-Updates direkt vom Windows-Entwicklungs-PC einspielen:
   ```powershell
   .\deploy\push-to-appliance.ps1 -TargetHost <IP-DER-BOX> -User kb -RebuildFrontend
   ```

---

## ISO 27001 / KRITIS / NIS-2 Compliance

Details zur rückwirkungsfreien Einbindung neben bestehenden 44-Gbit/s-Firewalls, Zero-AI-Compliance, OT-/SCADA-Schutzregeln und dem empfohlenen 3-Phasen-Testlauf für den Informationssicherheitsbeauftragten (ISB) findest du hier:

* [docs/ISB_ISO27001_FREIGABEPAKET.md](docs/ISB_ISO27001_FREIGABEPAKET.md)
* [os-builder/README.md](os-builder/README.md) (Anleitung zum eigenen ISO-/Kernel-Build in WSL2 Ubuntu)

---

## Verifizierte Qualität & Tests

* **Backend / Policy / Hermes / Vector / Graph (`pytest`):** `15/15` automatisierte Tests bestanden (`tests/test_*.py`).
* **Frontend Production Build (`tsc && vite build`):** `0` Fehler.
* **Live-QEMU/KVM-Boot des finalen `kbos-x86_64.iso`:**
  * Kernel `6.12.122-kb-hardened`, `ID=kbshield`
  * `/api/health` (`ai_mode="none"`, `enforcement_mode="enforce"`)
  * Web-Cockpit HTML, `/api/feeds/edl.txt`, `/api/graph/subgraph`
  * Key-only Fixed-IP SSH (`kb@127.0.0.1`), `bpftool` + XDP & aktive `nftables` `table inet kb` (`admin_v4`/`admin_v6`) erfolgreich verifiziert.

---

> **Rechtlicher Hinweis:** KB-OS ist ausschließlich für autorisierte **rein defensive Netzwerksicherheit** (Perimeterschutz, Tarpits, Deception, lokale Host-Isolation, Incident-Korrelation & NIS-2-/Abuse-Dokumentation) konzipiert. Es führt keine offensiven Gegenangriffe (Hackbacks) auf fremde Systeme durch.
