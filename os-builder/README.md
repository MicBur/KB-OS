# KB Shield Linux 1.0 (`KB Shield OS`) — OS Build & USB Deployment Guide

## 1. Bootfähiges USB-ISO bauen (in WSL2 Ubuntu)
Mit eigenem gehärtetem Linux-6.12-Kernel (`--compile-kernel`, ca. 3–5 Min auf 24 Kernen) oder schnellem Ubuntu-LTS-Kernel (`--distro-kernel`):

```bash
cd /mnt/e/anti-hacker/os-builder
sudo ./build-kbos-iso.sh --compile-kernel
```

Das fertige hybride UEFI+BIOS-Image liegt danach unter:
`os-builder/dist/kbos-x86_64.iso`

Dein öffentlicher SSH-Key (`id_ed25519.pub`) wird beim Build automatisch in `/root/.ssh/authorized_keys` und `/home/kb/.ssh/authorized_keys` eingebettet.

## 2. Auf USB-Stick schreiben
- **Windows mit Rufus (empfohlen für ältere ASUS/Acer-Notebooks & moderne PCs):**
  - **Standard-ISO-Modus:** Partitionsschema **`MBR`** (Zielsystem `BIOS oder UEFI`), Dateisystem **`FAT32`** → **START**. *(Erstellt eine klassische aktive `FAT32`-MBR-Partition inkl. `/EFI/BOOT/BOOTX64.EFI`, die auch sehr wählerische ältere ASUS-BIOS-Laptops sofort erkennen!)*
  - **Alternativ DD-Abbild-Modus:** Funktioniert ebenfalls (die ISO nutzt jetzt ein reines bootfähiges `0x80` DOS-MBR + FAT32-ESP-Hybridlayout ohne Apple HFS+ oder GPT-Endlängenfehler).
- **Windows mit balenaEtcher / Linux `dd`:**
  ```bash
  sudo dd if=os-builder/dist/kbos-x86_64.iso of=/dev/sdX bs=4M status=progress oflag=sync
  ```

### Älteres ASUS / Acer Notebook erkennt USB-Stick im Bootmenü (`Esc` / `F12`) nicht?
1. Stick an einen **schwarzen USB-2.0-Anschluss** stecken (ältere Laptops haben vor dem OS-Start oft keinen USB-3.0-xHCI-Boot-Treiber für blaue Buchsen).
2. Im BIOS (`F2` beim Einschalten):
   - *Security* → **`Secure Boot Control`** = **`Disabled`**
   - *Boot* → **`Fast Boot`** = **`Disabled`**
   - *Boot* → **`Launch CSM`** = **`Enabled`** (erscheint oft erst nach Speichern & Neustart `F10` mit deaktiviertem Fast Boot!)
   - Falls der Stick unter *Hard Drive BBS Priorities* versteckt ist, dort auf Option `#1` setzen.
3. Im Zweifel mit **Rufus im ISO-Modus (`MBR` + `FAT32`)** statt DD-Modus beschreiben.

## 3. Auf Test-Laptop oder HP EliteDesk 800 G3 Mini starten & installieren
1. Netzwerkkabel anschließen (an Router/Switch oder direkt an den Entwicklungs-PC).
2. Vom USB-Stick booten. Auf dem Bildschirm (`tty1`) startet sofort das Live-TUI-Dashboard mit der aktuellen LAN-IP und Port `8443`.
3. **Optional dauerhaft auf interne SSD/NVMe installieren:**
   Im Terminal oder per SSH ausführen:
   ```bash
   sudo kb-install
   ```
4. **Live vom Entwicklungs-PC weiterentwickeln & aktualisieren:**
   ```powershell
   .\deploy\push-to-appliance.ps1 -TargetHost <IP-des-Laptops> -User kb -RebuildFrontend
   ```

## 4. Strikte feste Admin-IP-Bindung (`admin_v4` / `kb-install` / `kb-admin-ip`)
- Standardmäßig blockiert `nftables` alle eingehenden Verbindungen (`policy drop`).
- Sowohl SSH (Port `22`) als auch das Web-Cockpit (Port `8443`) akzeptieren ausschließlich explizit hinterlegte feste Admin-IPs (`192.168.0.24/32` vorkonfiguriert + jede weitere bei der Ersteinrichtung gesetzte Admin-Workstation) sowie `Ed25519`-Key-Auth. Nach außen wird nichts geöffnet.
- **Ersteinrichtung für weitere Standorte / Admins:** Beim Aufruf von `sudo kb-install` (SSD-Installation) wird die feste Admin-IP für den jeweiligen Standort direkt interaktiv abgefragt und dauerhaft in `/etc/nftables.conf` & `/etc/kbshield/kb.env` gespeichert. Alternativ lässt sich jederzeit `sudo kb-admin-ip wizard` bzw. der Cockpit-Tab **Admin-Zugriff** nutzen.
