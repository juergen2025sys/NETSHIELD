# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 18:34 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 9 |
| Kandidaten gesamt | **11828** |
| davon GitHub (Topics+Code) | **11629** |
| davon GitLab | **199** |
| davon Awesome-Lists | **2440** |
| Tools/Libraries vor Eval gefiltert | **620** |
| davon Hard-Reject (awesome-Liste etc.) | **160** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6175** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **1058** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1048** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **1047** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **126** |
| Abgelehnte Repositories (dieser Run) | **1047** |
| davon GitLab abgelehnt | **1** |
| Feeds gesamt (aktiv) | **126** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182746** |
| SQLite-Refresh-Cache-Hits | **79/126** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **717** |
| Repo zu alt (>30d) | **150** |
| IP-Datei veraltet (>21d, Proxy >5d) | **92** |
| Falsche Größe (<30 / >2,000,000 IPs) | **80** |
| Overlap mit HQ-Feeds zu gering (<20%) | **5** |
| Sonstige | **3** |
| Download fehlgeschlagen | **2** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnnyxmas/ScanCannon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kvx17/kvxputer` | GITHUB | IP-Datei 61d alt |
| `openprx/prx-sd` | GITHUB | IP-Datei 259d alt |
| `klonet-it/ip-threat-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `klonet-it/ip-threat-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `NotaInutilis/Super-SEO-Spam-Suppressor` | GITHUB | Größe: 0 IPs |
| `Aetherinox/csf-firewall` | GITHUB | IP-Datei 429d alt |
| `Malone-Global-University/MU` | GITHUB | IP-Datei 85d alt |
| `aw-junaid/Kali-Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickspaargaren/no-google` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tominarievo/sitechecker` | GITHUB | Größe: 0 IPs |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `xalgorix/xalgorix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudofox/mojang-blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samugit83/redamon` | GITHUB | Größe: 0 IPs |
| `praetorian-inc/brutus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corydave/FLCC-CourseContent` | GITHUB | IP-Datei 40d alt |
| `7h30th3r0n3/Evil-M5Project` | GITHUB | IP-Datei 851d alt |
| `musicislife08/TelegramGroupsAdmin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burakbasal/burakbasal.github.io` | GITHUB | Größe: 0 IPs |
| `HCDestroyer/horus-flow` | GITHUB | IP-Datei 59d alt |
| `Alex8791-cyber/cognithor` | GITHUB | IP-Datei 219d alt |
| `move6729/operational-stack` | GITHUB | Größe: 0 IPs |
| `JoeSz/Exopite-Anti-Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berk-kucuk/Maze-Security` | GITHUB | Größe: 0 IPs |
| `FelixIsaac/whatsapp-mcp-extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulAHAD968/EV-Charging-Ecosystem-SOC-OCPP-1.6-J---prototype` | GITHUB | IP-Datei 22d alt |
| `teal33t/osint-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x7AK7/RedVector` | GITHUB | Größe: 0 IPs |
| `We5ter/Scanners-Box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kbysuser/DevProject` | GITHUB | IP-Datei 117d alt |
| `CurrenlyDying/OPSEC-DEMON` | GITHUB | IP-Datei 26d alt |
| `random-robbie/cloud-cidr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ganesh030106/LIL_FIREWALL` | GITHUB | IP-Datei 43d alt |
| `Timepass046/gh-repo-clone-leebaird-discover` | GITHUB | Zu alt: 1189d |
| `reisonr/BLOCK_PFSENSE` | GITHUB | IP-Datei 685d alt |
| `wintermanc3r/honey` | GITHUB | Zu alt: 3500d |
| `indranio/bot` | GITHUB | Zu alt: 595d |
| `aseec-lab/llms-for-code-analysis` | GITHUB | Zu alt: 830d |
| `maus-me/minecraft_scanners` | GITHUB | Zu alt: 797d |
| `danielsolo707/AI-Agent-Security` | GITHUB | Zu alt: 95d |
| `Jeryoss/jed-guardrail-lab` | GITHUB | Zu alt: 105d |
| `TWRoloff/ENHANCED-SHAI-HULUD-SECURITY-SCANNER-PIPELINE` | GITHUB | Zu alt: 443d |
| `yuri-gagarin/sh-node-project-check` | GITHUB | Zu alt: 433d |
| `starmtp/IOCs` | GITHUB | IP-Datei 618d alt |
| `wanleung/hklug-sitegen` | GITHUB | IP-Datei 58d alt |
| `vvuefdl/Blacklist-IP-Repository` | GITHUB | Zu alt: 96d |
| `rahmec/librachain` | GITHUB | Zu alt: 1300d |
| `FeridMehtiyev/Hybrid-Cloud-Security-Operations-Center-SOC-Laboratory` | GITHUB | Zu alt: 187d |
| `BlackVenom7405/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShuhaibRiyaj/suricata-threat-detection` | GITHUB | Zu alt: 205d |
| `HydraDragonAntivirus/HydraDragonAntivirus` | GITHUB | IP-Datei 24d alt |
| `jrm360seclab/aodin-vo1d-malware` | GITHUB | Zu alt: 135d |
| `Kernelization/Bots` | GITHUB | Zu alt: 3423d |
| `Towfienes/TDTU-Coursework` | GITHUB | Zu alt: 38d |
| `mohamedabolyazeed/Ethical-Hacking` | GITHUB | Zu alt: 60d |
| `nhannht/AdvantageNetworkStimulator` | GITHUB | Zu alt: 1883d |
| `NishantKr97/Cloud-Computing---Data-Security` | GITHUB | Zu alt: 2600d |
| `nucats-soc/manor` | GITHUB | Zu alt: 42d |
| `welchsec/Fetch_IOCs_Daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinne-1/cyber-portfolio-cybersigil` | GITHUB | Größe: 0 IPs |
| `PipettingBeaver/us-spam-csv` | GITHUB | Größe: 0 IPs |
| `dancharlton9/gambling-blocklist` | GITHUB | Größe: 0 IPs |
| `snove999/emby-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csdznwrk/profiling-blocklist` | GITHUB | IP-Datei 161d alt |
| `49de46af/blacklist_rf` | GITHUB | Overlap zu gering: 0.0% |
| `ExtazY75R/instagram-ip-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DDViDI/invizible-youtube-blocklist` | GITHUB | Größe: 0 IPs |
| `csdznwrk/telemetry-blocklist-plus` | GITHUB | IP-Datei 156d alt |
| `oxbaimao/whitecat-tg-assistant-commercial-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oasis-open/cti-python-stix2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `40net-cloud/fortinet-azure-solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awesx/battlefield-1-talvana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/cs-haproxy-spoa-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ollioddi/crowdsec-local-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-xgs-npu` | GITHUB | Größe: 0 IPs |
| `NycolazSec/tcpcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nguyenduytan/NDT-Proxy-Scraper` | GITHUB | Proxy-Spiegel: 96.9% schon bekannt (max. 95%) |
| `nmaguiar/socksd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cryptostrapon/npm-install-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/Ransomware-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llm011/buddy-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dzaal/StingyScan-for-Plesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WSandwitch/nginx_xproxy_module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Steowbrth/Cobalt-Strike-csload-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aghdetngf/cybervault-cve-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `happylippo/traefik-authentik-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexar76/warden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pollora/portcullis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mouadhhhallem/nova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TarelGo/tarelgo-captchai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apt-6/atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ella-Bakshi/ai-attacker-threat-research` | GITHUB | Overlap zu gering: 1.9% |
| `rebizzz/aur-sentry` | GITHUB | IP-Datei 73d alt |
| `UwUiSky/iYokai-DS-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fir3n0x/edgeshot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erreur32/BanviewR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Soul-Ninja/APIGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kennethrediger1-max/iot-scanner` | GITHUB | IP-Datei 27d alt |
| `Harshitraiii2005/breakpoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VandyckLN/mandacaru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poq79/zedr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marlboro62/ha-crowdsec-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Benjamin-Italiaander/fortigate-threatfeeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `powerup33/azure-sentinel-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/NanoAV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andersonnuss/f2b-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnnaBamsey/threat-hunt-password-spray-to-persistence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasare1637-rgb/RMM-Abuse-Detection-Prevention` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karrthiknamasani-bot/ticket-booking-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onlyysaurabh/rto-scam-analysis` | GITHUB | Größe: 0 IPs |
| `jaysinko/jayblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jptalusan/backfeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c4c0nym/IntelScope` | GITHUB | Größe: 1 IPs |
| `pj3018815-rgb/ti-blocklist-de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nohatag/discord-bot-gestion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `areebadilawer38-svg/OOP-01-URL-Safety-Checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RicardoSantinhoHorta/ssh-log-analyzer` | GITHUB | Download-Fehler |
| `BoxingOctopusCreative/SquirrelBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiez1337/booruplane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yiruma96/deception-intel-wiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kurosaki8250/sdn-firewall-ryu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeviOrg/Devi-Discord-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zigorminsk-debug/ip-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/network-protocol-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnnaBamsey/threat-hunt-operation-silkloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasare1637-rgb/MDE-Malware-Analysis-Detection-Investigation-Remediation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitvijayan/kql-threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhananilShirpurkar/Cipher-Watch` | GITHUB | IP-Datei 91d alt |
| `Uday2356/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasare1637-rgb/Device-Code-Flow-Attack---Microsoft-Entra-ID-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InoriHimea/timenotch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `revaworkspk-dot/ai-reels-bot` | GITHUB | IP-Datei 9d alt |
| `kasare1637-rgb/RMM-Attack-Simulation-and-Defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oDerPaul/node64-to-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanielBandarica02/Honeypot-AI-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshayraj1798/secops-enrichment-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zzackllack/Ingress-Abuse-Reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArizNodesOP/ArizNodes-Vps-Deployer-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oddargen/discord-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasare1637-rgb/BEC-CFO---Phishing-SOC-LAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcaigrp/cipher-toolbox` | GITHUB | IP-Datei 7d alt |
| `ArsIS-02/OpenCTI-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybrd0ne/suru-edu` | GITHUB | Größe: 0 IPs |
| `nilaydeotale/adversary-intel-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bermudd95/cti-threat-intelligence-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sairhinexa/ghidra-mcp-by-sai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khw315/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lab271/sluis` | GITHUB | Größe: 0 IPs |
| `rogonzo/purple-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavan25417/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Boneman23/Attacking-password-by-Bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AtulPatankar5/Fraud-detection-banking-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wendelltwumasi/cip-a106-lab2-controlled-dynamic-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anamulhoqjidan/NetShieldX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-A23126552280/Bot-IoT-5pc-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ElleryHe/FeedCourier` | GITHUB | Größe: 0 IPs |
| `michaelwetyyy/bot-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hassannaeem453256-ctrl/csf-regex-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shrihan25-spec/ioc-sysmon-enricher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamamh66/adaptive-honeypot-deception` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boolybmc/booly-syndicate-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frank-Igbokwe/honeypot-omaha-batch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazaa-arch/mcp-honeypot-auth-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teylerboal-dev/bounty-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanhloi2055-blip/phish-guardian-ollama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rysti0402/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `businessboard30-ship-it/PRIME-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferasdukmak01/LLMNR-Credential-Harvesting-Attack-and-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoussamBen79/cyber-arena-rl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krischun1992/reputation-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayeshaalamexe/ds311-phishguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mariamtemitope887-pixel/-Threat-Modeling-Risk-Assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hove-io/m365-edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/javahttp3viaSOCKS5UDP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threadlinqs-cmd/intelthreadlinqs-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kjm0719/AegisSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/Gnyida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanketpund4046/threat-lens-ioc-correlator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aidarshakirovr/honeypot-lab` | GITHUB | Größe: 0 IPs |
| `hexagonecyber/honeypot-cowrie-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sehranrasooljan/suricata-block-anydesk-bittorrent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RowShack/MonStack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arish-Varghese/firewall-rule-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juanjatib-byte/analizzatore-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TYFSADIK/netc2-isac-testbed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J0hnA/ops-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandbox-quantum/switch` | GITHUB | Größe: 0 IPs |
| `tribixbite/CleverKeys` | GITHUB | Größe: 0 IPs |
| `zenstory-ai/zenstory` | GITHUB | Größe: 0 IPs |
| `Lore-Hex/quill-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vox-browser/vox` | GITHUB | IP-Datei 40d alt |
| `BachoSeven/dotfiles` | GITHUB | IP-Datei 1884d alt |
| `krishna3163/best-root-apps-for-android` | GITHUB | IP-Datei 44d alt |
| `xwtk/hmg_nemesis` | GITHUB | Größe: 0 IPs |
| `misakano7545/workbuddy2api-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbourdeau/cyphersolver` | GITHUB | Größe: 0 IPs |
| `BaaRai/ARTEX` | GITHUB | Größe: 0 IPs |
| `floflo777/open-crypto-puzzles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luyuwang957-stack/guardac-minecraft-anti-enhancement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `udaysharmadev/Gravitas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `speed47/qpxtool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secretsifter/secretsifter-burp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pullboxapp/pullbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ohdearapp/ohdear-php-sdk` | GITHUB | IP-Datei 485d alt |
| `SiaFoundation/renterd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wesmar/kvc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bidhata/Hiby-R1-Mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunil-gumatimath/credsclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ullaakut/cameradar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `testssl/testssl.sh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ilias1988/Hacking-Cheatsheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onedr0p/cluster-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hcloud-k8s/terraform-hcloud-kubernetes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devstaff-crete/DevStaff-Heraklion` | GITHUB | IP-Datei 3979d alt |
| `PatchMon/PatchMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulncheck-oss/initial-access-community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wwoast/redpanda-lineage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zylc369/OpenSecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaosenlin12-creator/MotionSites` | GITHUB | Größe: 0 IPs |
| `zynthian/zynthian-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `themanaworld/tmwa-server-data` | GITHUB | IP-Datei 3859d alt |
| `wazuh/wazuh-documentation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nordstjernen-web/southstar-browser` | GITHUB | IP-Datei 30d alt |
| `Correia-jpv/fucking-the-book-of-secret-knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reconurge/reconcrawl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zacheryph/k8s-gitops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `l3a0/claude-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamElabsWork/project-wing-aiml-chapter-1-project-2` | GITHUB | Download-Fehler |
| `ACDevkit/Kerosene` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ersinkoc/Agora` | GITHUB | Größe: 0 IPs |
| `openprx/sylvode` | GITHUB | Größe: 0 IPs |
| `jeonggyukim/pyathena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx` | GITHUB | IP-Datei 6d alt |
| `icardei/gensec-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `el-j/encoderCraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rustfs/auto-testing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/sylvode-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/voice_talk_realtime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HolmHaensel/omcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jedi-master-council/agentic-security-demos` | GITHUB | IP-Datei 41d alt |
| `opensource-hisense/SmartTV-SeriesVidaaU7_NT` | GITHUB | IP-Datei 1156d alt |
| `sidharth-v-s/AdaptixBOFKit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruifung/rfhome-infrastructure` | GITHUB | IP-Datei 402d alt |
| `wu4f/cs475-src` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudycelekli/rudycelekli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poyrazK/faas` | GITHUB | Größe: 0 IPs |
| `stevewm/homelab` | GITHUB | IP-Datei 196d alt |
| `murchie85/murchie85.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bacosta-d/box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ljacobsson/wgo-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eugen68/FTDX10_FTX-1_Network_Remote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hqorgs/statushq` | GITHUB | IP-Datei 22d alt |
| `mrdkap/Amber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hydrogenfluoride233/Essence-Odyssey` | GITHUB | IP-Datei 37d alt |
| `auarunkumar1/mugil-ide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yousefebrahimi0/starred-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yucatan/VectorSigma` | GITHUB | IP-Datei 2839d alt |
| `iam-py-test/cloudflare-usage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David-Cabeza/OpenCovers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turler/Mi-12s-pro-ksu-lineageos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anamorph-Labs/VENUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ninsei-Labs/sdk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekylibre/fourmy` | GITHUB | IP-Datei 29d alt |
| `Knoir-0/toolbox` | GITHUB | IP-Datei 25d alt |
| `AdhityaSreenivas/Feedback_engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enuminous/papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `namann5/Packet_analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cashorcardsir/fictional-waddle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tadki/godot-qa-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4uJIuH/umbrella-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RealRatnadwip/PaidX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdultyFlix/NJAVTV-Pornstars` | GITHUB | IP-Datei 221d alt |
| `fulfilium/suzatary-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iyeasin722/BLACK-MESSENGER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai-ecoverse/slicc-kernel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nashingofteeth/nile` | GITHUB | IP-Datei 22d alt |
| `545e/snmk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qu-gg/linewise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wakeawakee/ShieldVault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kylian-MB/mydomo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kure1919/drift2alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hirebrianm/gossipgrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dangkhoabach/ScreenHelm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asciimoth/ghrepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmiland/deb.tmiland.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NewGraphEnvironment/fresh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DTCurrie/houserules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muji29-coder/Own` | GITHUB | Größe: 0 IPs |
| `nunreasonable/gentoo-install-alderlake-blackwell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merimenjason/dora-enzo-arcade` | GITHUB | Größe: 0 IPs |
| `mikemadern/marielle-madern` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infn-argus/argus-knowledge-hub` | GITHUB | IP-Datei 64d alt |
| `chid617209-diviner/Away-From-Home-VN-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CorneliusKauffmann/fitscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thv0n9K1nG/TryHackMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afifzamankhan-lab/proj250` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xmatt11/x-combot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farmmer938-lgtm/autonomous-zero-baht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a2hlab/westlake-harness` | GITHUB | IP-Datei 66d alt |
| `xvxvxvxvvxvxvvxvxv/Voxelia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josealm77/miniguardian-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GiaThinh110605/IUH_Campus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syedmohdbarzgar/lingo` | GITHUB | IP-Datei 25d alt |
| `omniversodigital/omniversodigital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Schneewolf-Labs/math` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nguyenhau442001/Hou-Humanoid` | GITHUB | Größe: 0 IPs |
| `agamlatiff/merantalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaadarsh1337/aaadarsh1337` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arievilo-dev/ATA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ElevenSoul/ElevenTDX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minhllk24/SAP-to-Vietnam-Traceability-Bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jacob5800/UltimateDraws` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaka86mm/gufo-tp2-hy4-flash` | GITHUB | IP-Datei 74d alt |
| `erkamyaman/validatorjs-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Beacon-K/Helply` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CompertMe/laravel-password-policy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benscha/ClickFixObserver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hemant5harma/PeerNotes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcbelton/proofkin` | GITHUB | Größe: 0 IPs |
| `Zerovant-Labs/ZekCap` | GITHUB | Größe: 0 IPs |
| `mingmingzhichu/hotdogb-mainline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pavithran-R-A/Cutlyra` | GITHUB | IP-Datei 69d alt |
| `24h9496/armada-axon30-31pro-port` | GITHUB | Größe: 0 IPs |
| `Xyzerk/infinix-x680-root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bokk3/Strudel-techno` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qingshanjiluo/music3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syedmouaazfarrukh/pg-popgen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jurienbay/bass-trainer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xX-its-amit-Xx/functionfollowsform` | GITHUB | Größe: 0 IPs |
| `Jack4B/twierdza_telefon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TechSavageWorks/Configuration-Inspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sanjana002/Java-Backend-Notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `perfidy-joke8633/Sugar-Phone-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Militiamarie/Iamapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theforgottenmanofwild/WhatCode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dereksparks1982/dkmediawindow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpt4omni/unsolved-crypto-puzzles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adalberto069/Adalberto069` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dugongue/MathProofs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zakker111/multiplayer_voxel_game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wellavelino/province` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsoehner/skills-backup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohitrajdeo/lpu-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keyanskv/keyanskv.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CthulhuOnIce/Decaynet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hammakordani/hammakordani` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hammakordani/AEGIS-README` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open201miles/doc-services` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riteshsah235/nexuslife` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cainstudio/CAIN-42-Superorganism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infoohangwacommunity-ctrl/WAXPREP-VERSION-UNKNOWN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aRealGem/predval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sourcetf/XChaCha20-BLAKE3-SIV` | GITHUB | Größe: 0 IPs |
| `ptiede/BPFitter.jl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alqayadhia123/AMP-Trust-Pharmacy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thetillhoff/webscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radegast-edr/radegast-console-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cihan-atas/Hacking-Cheatsheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khizarali07/PopCorn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadusamahoyrr/EdgeFlow-IDS` | GITHUB | IP-Datei 35d alt |
| `uwent/wisp3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JilsonMagno/Viva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Benjamin-Italiaander/opensnitch-threatfeeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Douhab-Illies/ZeroDay-IA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BasilSaeedBari/DCN_Project_2026_Habib` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stealthX0/spectrix` | GITHUB | Größe: 0 IPs |
| `jameswood-01/WIRELESS-PENTEST-LAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EcoreAi/adabox-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShehanGunawardhana/lms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coderbluck12/phishguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moongas-org/moongas-mediascripts-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalNickel67/LumaTV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arpita-31/ScamGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hariharen9/Shelf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maheen-Joga/Maheen-Joga` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abihf/labhf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoelGeorge2006/Trana-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nubi305/Amika-Watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gillonline01313/workerpool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ORNL/oscar-video-guides` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Moris2255/lastlook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itotm/biblioviva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arturomed31-cyber/roblox-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrafulS22001/Embedded-systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SanchitaThakare/SHIELDX_AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aman1245678/ai-scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SarhaKab/mobile-app-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataParade-io/LeftBlock` | GITHUB | IP-Datei 64d alt |
| `volmir/personal_finance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `megamegamega/cutsign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gshiven10-netizen/VOXA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasare1637-rgb/CTF-Ransomeware-SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumitrao9/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ydkhatri/mac_apt` | GITHUB | IP-Datei 2989d alt |
| `dogoncouch/logdissect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/avml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zdhenard42/SOC-Multitool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yamato-Security/WELA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morluto/rea` | GITHUB | Größe: 0 IPs |
| `yelp/osxcollector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomcyber/playbooks` | GITHUB | IP-Datei 506d alt |
| `Security-Onion-Solutions/security-onion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfoss/PSRecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biggiesmallsAG/nightHawkResponse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SwiftOnSecurity/sysmon-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `counteractive/incident-response-plan-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `log2timeline/dftimewolf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rizinorg/cutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rough007/CDQR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForensicArtifacts/artifacts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viper-framework/viper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swisscom/PowerGRR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uber-common/metta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/timesketch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matanolabs/matano` | GITHUB | IP-Datei 1282d alt |
| `mgreen27/Invoke-LiveResponse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jensvoid/lorg` | GITHUB | IP-Datei 4917d alt |
| `Invoke-IR/PowerForensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mozilla/MozDef` | GITHUB | IP-Datei 2064d alt |
| `tclahr/uac` | GITHUB | IP-Datei 104d alt |
| `504ensicsLabs/LiME` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alphasoc/flightsim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `volatilityfoundation/volatility3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dfirtrack/dfirtrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rWard0g/HELK` | GITHUB | IP-Datei 3047d alt |
| `JPCERTCC/MalConfScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alpine-sec/SPECTR3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:dlarochette/flint-netport` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chrislowles/bog` | GITHUB | Größe: 0 IPs |
| `abdulmoeedsiddiqi/Argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlmeans/connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimonArnold007/AstroGuard-SIEM-for-Rockets-and-Aerospace-Operational-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulsharma582/azure-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neuralwiz/nyaninja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Professor947/Custom-Niche-Perfumes-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodie4004-coder/grok-desk-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arngory/niko-resolvers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmanldn/smoothcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cpyatescy-cmd/orebound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jahseeel-cmyk/New-Upgraded-Solfeggio-Frequencies-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benweese/home-budget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hazell-lab/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AaronPG095/AI-Dev-Workflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hshaoob/OhmWard-careers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nhlakaniphomazibuko63-gif/backend-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manishekhawat/OpenTimeWindow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Allan-Davincs/tapsa-Muhas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anggada-pujakarya/pakai-jalan` | GITHUB | Größe: 0 IPs |
| `malikalok1212212-coder/malik-ganteng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlueDragon4251/G5TC-Management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fateh75/the-last-era-farewell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RYO-1313/Event-viewr-investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airdropgodx24/toolgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itzebe/blackheart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RonanVale/raudor-litepaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kepvion/Kepvion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Volatella/antColony-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abudalrzak80/ALYMAN-TOOL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meteoriskitalia-netizen/MeteoRisk-Light-v2` | GITHUB | Größe: 0 IPs |
| `sinahosseinzadeh97/AgentOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sahanilesh/modern-interia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fmsouza/bucketkeep` | GITHUB | Größe: 0 IPs |
| `nasiridrishi/lacuna` | GITHUB | Größe: 0 IPs |
| `Nazmus-Sadat-21/Railway_Ticket_Client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubbleyt702/ORBIT-PKG-SENDER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Manish-verma3922/CodeVyuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aadya-agarwal/Fam-fios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rawhideron/Goodman_reunion-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wert-coder/sodium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lasting-trace/lasting-trace` | GITHUB | IP-Datei 7d alt |
| `22004500210058-lgtm/LJ-University` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nguyennhatmai/wedding-invitation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poluru155/shelfswap-agent-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TuanSoCode/3M-Rows-Retail-Data-Modeling-and-Integrity-Audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nrajesh0/NavyMaths` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityamehta98/Job-Buddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UShouldRun/ebpf-netsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daillusorisch/deepseek-request-compression-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zohaib-qureshi/xoprose` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pmipheta/final_project_CS50P` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TerryBTF/teamote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VivekSingh081102/Placement_Portal_Site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sasinim5/infinity-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forgesworn/kithmoot` | GITHUB | IP-Datei 95d alt |
| `lordvacuum5/police-chase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arifegulsah/Rag-vs-NoRag-LLM-based-IDS-Assistant-for-IoT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theyappie/yappie-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `steve-morin/mordevs-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wjw67510/solana-meme-ai-researcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamon8888/basemind` | GITHUB | Größe: 0 IPs |
| `oldhawk007xd/oldhawk-line` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersafetywitharbaz/cyber-safety-with-arbaz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6cclab/gcp-local` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparrowxtech/sparrowxdbs` | GITHUB | Größe: 0 IPs |
| `sivamaheshwaran3-sys/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nico-scheibe/xyntal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahimmustafiq-art/autonomous-case-resolution-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stockfintechdev-hue/stockFintechMainWeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s7-hub/manulab-protected` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dannyp-dev/internship-job-watcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kubainter/botex-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amtechfront/SmokeShop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wdvn/mini` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mithilesh-24/PET-Application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Payamsoltanzadeh/Payamsoltanzadeh.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ix-mhzx/ix-mhzx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lusignan/lusignan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kamalesh1970/AR-Payment-Matching-Follow-up-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mughal/trantor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bryn1/konstant-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iukea1/iukea1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elkhabibullaev05-alt/ai-kids-video-agent` | GITHUB | IP-Datei 48d alt |
| `bbaranoff/interface` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baelinc/map_of_lights` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjaydeep/Sales-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bermudd95/bermudd95` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmad18189/unifonic_whatsapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashutoshkr188-code/media` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agentcitylabs/ethglobal2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xvlerma/fabrica-documentales` | GITHUB | Größe: 0 IPs |
| `Rzbck/FitBoyRepack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huyhuy23022004/DT124` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dawdles-6-sailor/Wild-Life-Leaked-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clobber171188choicer/As-One-We-Survive-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinodvicki/60-day-data-ai-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedyaakoubi/MohamedYakoubi_WaelRiahi_LSI3_DAR_FerForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashmakwana61/prosloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glogai/glog-sarif-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhaveshdeveloper2007/kitbridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chabupelik/Chabupelik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inboost-dev/inboost-longrun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caliberaitech783-beep/caliber-mis` | GITHUB | IP-Datei 41d alt |
| `YuutoDuong/evidence-networks-for-gw190728` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WeBake/KAGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hassanraza-ai/AI-Learning-Roadmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AceMedia/iga-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PoppyCat1665/voyagescript` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kooks-arraign783/Belmonts-Curse-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiddenty/netpulse` | GITHUB | Größe: 0 IPs |
| `mappings-copings-1145/Void-Diver-Escape-From-The-Abyss-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colonels7juncoes/WTF-Waifu-Tactical-Force-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aycooper1-png/Game-Trial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuckjudgment-17/ILL-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HabibaSherif107/IT-help-desk-vercel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aishwaryamammella-ai/TataPlay_Retention_Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shan-droid770/zahan-baileys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glazeenjoy65170/Tempus-Triad-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Greg-2600/netweather` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tristan-Toye/agentic-software-development` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carved1/patchpulse_final_mvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasare1637-rgb/SOC-Home-Lab-Impossible-Travel-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EugenSleptsov/prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rizonesoft/Conclave-SDK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modcron/modcron-nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giannik/Intelli.Docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momojdy/tiss-admin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuhammadRavaMulyana/Auto-Analyze-Camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17yyamada-tech/dealwire_dailyupdate` | GITHUB | Größe: 0 IPs |
| `m4tteq-commits/LECTUREcompanion` | GITHUB | Größe: 0 IPs |
| `harshkoli1255/ARGUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kh0s3/airport_radar_bird_detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `razzaqinspires/verifiable-software-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vemboy200/powershades-cloud-stub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albert234544-pixel/advance-link-shortner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `delimits84698tingling/Skyclimbers-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balrogbob/Minicraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iFabbro/marco-fabroni-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yownas/text-to-slop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishna-01108/nextslot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fruitsaladwindowsai-zammy/WFS-RustGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/abdelrahmanabuzed-onepice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luochen1975/2026myvt2` | GITHUB | Größe: 4 IPs |
| `mudot/notable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrendanJamesLynskey/Inference_Architecture_Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NelsonPython/publications` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kalidada18/kalidada18` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priyanshu8586/Media-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albertvladimirskiy/forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Geeky-ash/Premier-League` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EssoToni/cybersecurity-soc-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foenix2018/pink-war` | GITHUB | IP-Datei 24d alt |
| `apexrajveer-creator/siidekick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshiit-rana/Autonomous-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Janja76/mobaweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adhin37/ai-top-writer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Field-and-Vine/website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anish2804/tripwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jyotirmoy-006/s.promptwar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdog960/Primal-Knight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yongdenghuang/sub2api-iqtest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HAMADMU/ah_tech_website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bromenie2026-commits/Cointracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichaelVanhoutte1/roof-funnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bobandrey37/pentest-ai-chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `philvass/marketdesign-track-collectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmartinezm11/gap-analysis-ransomhouse-barcelona` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itzMANAV07/TwinPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `didigassner/alpenexpress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D1shant09/local_job_finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozknScalebor/kurultay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hsluash/gitlab-graphrag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcoinresearchkit/stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sripadkaparthi777/PROJECT-B13` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JinwooCode/shopintent-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crusifixknight/metalarper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stolid58605spring/Neo-Junk-City-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arthur926564/cal-newport-deepwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrzejsokolowski/starsector-rulebook-renewed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arian041/SentinelAV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slotsandclots/The-World-As-It-Should-Be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bnsweev3237-wq/workshop-pos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr4kt0s/mirrorhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `higekibaka/cot-lang-bench` | GITHUB | Größe: 0 IPs |
| `mykolatsivka/sonyakh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Netdex/pi-vctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatheusSantos50/projeto-1-csv-para-bd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yushanwebdev/yustack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aatmanpandya/text-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hrtar0305/NovelFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aradhya2708/the-commons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mxxdvck/phishNil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GHLists/new-go-modules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Onoiro/sportmemo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaxSidePj/CrptRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravikesh4/backend-system-design-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2urn/works` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizan69-don/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OGD09/radiolack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishnpatel0/baz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lugondev/video-skills` | GITHUB | Größe: 0 IPs |
| `SamerthSeth/amr-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afolabisecures/NETWORKWALKS-B084-WK4-PENETRATION-TESTING-AND-VULNERABILITY-ASSESSMENT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kblauer/poke-tcg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hidrofiber/emporobot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drakestapleton/omega-complexity` | GITHUB | Größe: 0 IPs |
| `ForAllCodeSouls/hotspot-panel-magisk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aradhyags7/O.L.I.V.E.R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VFacure/Stellaris-Multithreading` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajaykumar82474/Ai-Scam-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MEZTKING/Minecraft-Server-Master` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tioan/nixlab-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lukaszzychal/lumi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesbas/foundry-m365-method6b-apim-chargeback` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asyroful12/proyek-saya-menemaca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aldrinsui/db_adapter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timarjackson22/Ruta-dele` | GITHUB | Größe: 0 IPs |
| `MStarvik/multirotor-simulator` | GITHUB | Größe: 0 IPs |
| `MuhammadHamzaWaqar1317/Focuscut-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DEKHTIARJonathan/nix-config-macos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohaib-iftikhar-de/legal-document-automation-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mekschiedu/readoh-consulting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bittugora/openlovepdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abasiono23/Knowzoneai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flober81/ai-discovery-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maliktuwaidan/agentic-project-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `felipeosouza/trabalho_seg_ddos` | GITHUB | Größe: 0 IPs |
| `Pablokaer/BeeHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dan-netrunner/netrunners-blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `athoune/perquisition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riasat38/goponAlap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `g39088902/A-Share-Investment-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fwagtx/FTWorthTv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cosylanguages/COSYdata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thecreativeunitinfo-cmd/TCU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MikesRuthless12/freally-sourcerer` | GITHUB | Größe: 0 IPs |
| `fernangz/palaciobelavista.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prabeshx12/clanpulse-coc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beafn28/binoracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blandest-liner22392/Curious-Sorceress-Grimoire-Of-Sex-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smart-ai-systems/SafeTv-Panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FHunor05/Synthaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-oidc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LandonDunkerly/comp331-java-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dexter-us/rustel-vst3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whatsthatbrother/aleng` | GITHUB | Größe: 0 IPs |
| `Artem-Kornilov-pro/ml-log-anomaly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwmcdonald74-max/Azure-Secure-2-Tier-Web-Application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankishaskills-code/Typing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skylab-kulubu/e-skylab-keycloak` | GITHUB | Größe: 0 IPs |
| `datavisionzero/pacanido` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MorphIQ-Labs/morphiq-numerics` | GITHUB | IP-Datei 62d alt |
| `stpat720/CrossSync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geortsam/AI_Hotel_Intelligence_Platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikita-p-naik/Bank-Marketing-Campaign-Exploratory-Data-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `papawattu/coxswain` | GITHUB | IP-Datei 53d alt |
| `baberwaldhruv/Melodex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lightrock/hic2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riatchu/Lyrastria` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VarunGawali/Low-Latency-Limit-Order-Book` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sohan1606/sentinelai-siem` | GITHUB | Größe: 0 IPs |
| `shivamdwivedicse/ScamShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaryaTawfik/reportingandsupporting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adrobyshevski-cyber/storyaudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0MJB0/secure-infra-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Igdddjdvddhy/ipa-signer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bssapro889/atlasbssnahrello` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rayaan-Raza/TraceLearn` | GITHUB | Größe: 0 IPs |
| `Harish-1411/CampusX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abut93390-jaundice/Online-404-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yogesht1520/Security-Engineering-Portfolio` | GITHUB | IP-Datei 35d alt |
| `Rizbartg13/solsleuth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a06342637/2apis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legroomshieing40687/Midnight-Channel-Revival` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasare1637-rgb/CTF-SOC-Operation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brain-body-cognition/phrenic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beltus344/Beltus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sasha52653/algopipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevSavegg/thai-qgen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shishukant28/ResolveIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `starbudweiser/mREVIEW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankeshbit/DeadlineX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowfox-rubait/lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karthik0809/system-design-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minibike522wilds/EXODUS-Leaked-Dev-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shehroz410/shieldmail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Join-xiaobai/FUSEvolve-Med` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iffaattar-07/cyber-escape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stella112/tendr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drakestapleton/yang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reginaldcoronado/corona-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhirryy/threatintel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kiff/cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiveMagnus/HiveSkills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProDataMan/CAREN-Act` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FoundFirstND/foundfirst-growth-hub-wp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kkieranm/openai-compat-plugin-cc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allthingsaman/Advisor-Vidur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lewei-data/concentric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuciusSpiro/Pantheon` | GITHUB | IP-Datei 60d alt |
| `silvanalig95-cmd/Rimworld-Helper` | GITHUB | Größe: 0 IPs |
| `himandro/trading-platform-cpp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ramsithgamage/buyorsell-be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `perezangelo/AnonLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jyotir07/mediaForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dewasurya16/GUARDIAN-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StackAlphas/backtester` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wobo-ai/Summer2027-Internships` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `localhostjohn/astra-infrastructure-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Team-Visored/Team-Visored` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bristinWild/locobrain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeltraxGT/Gmail-Dectection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boda888/marketing-automation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wylde-dimensions/lendloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fullstackgtm/canon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZeroTrace-tech/crispy-giggle` | GITHUB | Größe: 0 IPs |
| `marpau0755/cyphai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ROKOLabs/platform-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yolol100/HostingerDeployBridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhananjayyy09/AutoSOC` | GITHUB | Größe: 0 IPs |
| `codeyq/pounce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `intellicalabs/q-shake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `distrobogormurah-cell/tailscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saimmunawar212-cyber/cyber-trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhishek-0706/ai-scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loaful/git-slot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christopherwc/netplanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pohib/us3fult00l` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tjdwls101010/Agentic-Video` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozykhan/impossible-mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaltonBuilds/homelab-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tiryoh/shxray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsdyer/asn-canada` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FerdouFR/info.a2preport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shramee/agentic-markets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gopalesprit6-bit/personal-ai-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Th3BandA1d3/commander-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DineshSethu001/techCare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2017ht66087/Redude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kkarora12/Alpha-Nexora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prabakaranc98/systems-discovery` | GITHUB | Größe: 0 IPs |
| `koppensb/ai-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `assettechnologies2026/asset-tech-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Panmoni/preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aia-runtime/sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LalaHuseynova/sdp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a32116150-ctrl/verify402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hostelry-50-bristled/Abyss-Hunter-Lust-Awakening-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sundries-634galling/INTERNS-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HomelanderDevteam/Homelander-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aravinthsenthil23/TNPSC---Academy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `srushtisavadi/Comparative-Analysis-of-Business-driven-VAE-models-for-customer-segmentation-in-e-commerce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasayone/empataso-tds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cevinkollins-ux/the-reel-deal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gvitolocs/startim1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TaKakun33/PPKApp-PresensiPraktikum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uzbekich67/solo-joba` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hammad511/IS-PBL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x-krizn/minuteman-v-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baudelioandalon/digitalterrakey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infodreamscapehub-bit/solarteamcore` | GITHUB | IP-Datei 8d alt |
| `lvexol/SentinelAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Bitcoin-Linux-Build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shreyasnarahari/bare-metal-agent` | GITHUB | Größe: 0 IPs |
| `khiem192704-web/Fraud-Detection---Risk-management` | GITHUB | Größe: 1 IPs |
| `iamtanzir/Hacking-Prompt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayusc/gold_flash_tool` | GITHUB | Größe: 0 IPs |
| `phishscope-ops/phishscope-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PURNACHANDRARAOPARCHURI/sentinelAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bijanbijane/Audiocode` | GITHUB | Größe: 0 IPs |
| `oxkrypton/Halon` | GITHUB | Größe: 0 IPs |
| `aptaanf/n-queen_p1_2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phash/protrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghostnode-labs/ghostenode` | GITHUB | Größe: 0 IPs |
| `YungRaj/hydrogen-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DBC-Juanma/qg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vibheeshan/AI-Scam-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sinam2001/olist-ecommerce-sql-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaka456/redmi_pad_se_xun_linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Agastya05/MareLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajkumar0rk/Crypto-HFT-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riteshjaiswal0028-rgb/Scholarpress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joelin818818/cf-probe-select` | GITHUB | IP-Datei 94d alt |
| `zoy283/agy-pii-masker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diyorbeknematov28042007-dotcom/Yuristim27.11.2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xyrelix/Tutela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pdez90/methane_AMMBEC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khangtran94/datadriven-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jqit-pty-ltd/my-agentic-fleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pOmelchenko/radxa_dragon_q6a` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avanee-sh/seimweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alchemist-Aloha/tb322fc-archlinux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syeargin/TMA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybercris/VagaPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kb-bell/kb-bell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vin-vlad/vin-vlad.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legitkarma69-ship-it/Minima` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NataliyaKuziv/shop-and-joy-ecommerce-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rickbump/savartus-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdithyaPatil7077/Phisping-website-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bsdevda/cyber-job-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oyesanyf/rfchunt` | GITHUB | IP-Datei 54d alt |
| `Huylighting/huylighting-custom-dns-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadalisaim/portfolio-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavan25417/pavan25417` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishupandey852/CloudGuard-SOC-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hirly-Me/Product-Manager-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hirly-Me/Cybersecurity-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threatwatch0x/threatwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juliocataldo/cybersecurity-expert-roadmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LautaroOrellano/cyber-ai-daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrimelPJ/snare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hirly-Me/Data-Science-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrYellowOwl/SentinelAndroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NguyenThanhPhucne/Artificial-Intelligence-and-Machine-Learning` | GITHUB | Größe: 0 IPs |
| `longkum/trending-agent-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mithles-o5/ImmuneMesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yung-megafone/dmrcrack-preservation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlueShield-Ch4rl13/BlueShield-Ch4rl13` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piero2011/smartguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `betterix/league-voice-recorder-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airplanestar888/Coincast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoangviet47206/cybersecurity-home-lab` | GITHUB | Größe: 0 IPs |
| `rahulgarg55/northstar-digital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EriusCalrissian/BlocklistDedupe` | GITHUB | Overlap zu gering: 0.0% |
| `RobiBisht/Network-Security-Monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeeGeeGames/heavy-rig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Noktomezo/RussiaFancyLists` | GITHUB | Overlap zu gering: 0.1% |
| `UncleJS/tool_wireshark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brojangles24/BlocklistAggregate` | GITHUB | Größe: 0 IPs |
| `clemensv/bskyhygiene` | GITHUB | Größe: 0 IPs |
| `gsoultan/gateon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krizaka/sovkora` | GITHUB | Größe: 0 IPs |
| `LY-UtkarshMishra-09/AegisVeto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshdurbin/surge-configs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epicgamesfortnite1388-blip/netpulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdsiddi/abdsiddi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Divyanshu-Mishra-24/NETRA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsdyer/takedown-watcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crescentmoongr/crescentmoongr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alex-matthews/home-ops` | GITHUB | IP-Datei 199d alt |
| `Joset2844/HistorialPlanta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenTubeX/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulRasheed03/helang-edr` | GITHUB | Größe: 0 IPs |
| `SylphxAI/talos-images` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devaharsha28/Terbium-65-simulator` | GITHUB | IP-Datei 24d alt |
| `Ikziriv/ntod-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tradoooo/ambre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pjh555/macos-appstore-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonfye2015/ClaudeXP-Gemini` | GITHUB | IP-Datei 46d alt |
| `cyberconsultant3199/OSINT-discover` | GITHUB | Zu alt: 2746d |
| `honeyvig/discover` | GITHUB | Zu alt: 324d |
| `storytold/artcraft-services` | GITHUB | IP-Datei 316d alt |
| `Homeless-Xu/HomeLess-HomeLAB` | GITHUB | Zu alt: 134d |
| `indieweb/wiki` | GITHUB | IP-Datei 25d alt |
| `Seis05640/Art` | GITHUB | Zu alt: 55d |
| `shidg/note` | GITHUB | IP-Datei 102d alt |
| `brucevsked/vskeddemolist` | GITHUB | IP-Datei 2424d alt |
| `AdityaxDeore/artcraft-all` | GITHUB | Zu alt: 50d |
| `hyegonKim/ArtCraft` | GITHUB | IP-Datei 36d alt |
| `flipchan/Nohidy` | GITHUB | Zu alt: 3225d |
| `ITRoasters/Web-Filter-Categories` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javajungto/techdocs` | GITHUB | Zu alt: 858d |
| `ghcetraro/business_security` | GITHUB | Zu alt: 130d |
| `Lucas-Cardoso-Gomes/ProtechTech` | GITHUB | Größe: 0 IPs |
| `tanbir254/CTF` | GITHUB | Zu alt: 126d |
| `njajaldoang/1dra` | GITHUB | Zu alt: 591d |
| `Nikita4305/CyberGuard_AI` | GITHUB | Zu alt: 152d |
| `Dxg125/Bogus` | GITHUB | Zu alt: 76d |
| `rohaan2802/OS_Repository` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PurvaSJadhav/SPPU-IT-labs` | GITHUB | Zu alt: 503d |
| `PQuang207/tf-idf-cosine-similarity-search-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aksh-ai/exploit_and_tools_dev` | GITHUB | Zu alt: 2557d |
| `aaw20904/linux_shell_system` | GITHUB | Zu alt: 255d |
| `Mayur710/nids-app` | GITHUB | IP-Datei 190d alt |
| `petikvx/VXDevl` | GITHUB | Zu alt: 1835d |
| `weberlu88/2022-CCoE` | GITHUB | Zu alt: 1214d |
| `Gabi-comm/CLOUDPLUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joved-git/howto-howto` | GITHUB | Zu alt: 56d |
| `frank87r/Rossi-Cybersecurity2024` | GITHUB | Zu alt: 667d |
| `st93642/pt-journal` | GITHUB | Zu alt: 367d |
| `rsajob/docs` | GITHUB | Zu alt: 3320d |
| `HollowMan6/RAG` | GITHUB | Zu alt: 749d |
| `icsalgado/tracks` | GITHUB | Zu alt: 913d |
| `JacopoCeravolo/STIX-LLM-comparison` | GITHUB | Zu alt: 550d |
| `CWE-CAPEC/CWE-Content-Development-Repository` | GITHUB | IP-Datei 349d alt |
| `allenabishekGithub/Security_Incident_Mgmt_Response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ty700/TAMU_Courses` | GITHUB | Zu alt: 583d |
| `oldengremlin/AS12593-BLOCK` | GITHUB | IP-Datei 151d alt |
| `wancharle/vlc-subtitle-explorer` | GITHUB | Zu alt: 3184d |
| `chenxiang2019/Excalibur` | GITHUB | Zu alt: 1224d |
| `kaifarikman/matmod-CloudContext` | GITHUB | Zu alt: 208d |
| `ActorExpose/hakddos` | GITHUB | Zu alt: 2490d |
| `killvxk/Toolbox-1` | GITHUB | Zu alt: 3446d |
| `leo-swe/BSU` | GITHUB | IP-Datei 410d alt |
| `rezcape/A-SOC-K1-SOAR` | GITHUB | Zu alt: 184d |
| `vfaddey/Java_lab_7` | GITHUB | Zu alt: 926d |
| `shortstack/short-stack.net` | GITHUB | Zu alt: 66d |
| `vFelicia/CS448B-Fall2024` | GITHUB | Zu alt: 727d |
| `TryAgainC/myself` | GITHUB | Zu alt: 605d |
| `talhaf952/Paid-Courses-Free-` | GITHUB | Zu alt: 673d |
| `robotmikhro/word-word` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ACM-NITK/CyberSecurity-SMP-2018` | GITHUB | Zu alt: 3068d |
| `camcount/letgo` | GITHUB | Zu alt: 341d |
| `porhong/letgo` | GITHUB | Zu alt: 361d |
| `mbhatt1/competitionscratch` | GITHUB | Zu alt: 145d |
| `mahfuj735/Kaggle-Competition` | GITHUB | Größe: 0 IPs |
| `SKYGOD07/AI-Agent-Security---Multi-Step-Tool-Attacks` | GITHUB | Zu alt: 97d |
| `Shiv-aurora/open-ai-agent-security-competition` | GITHUB | Zu alt: 97d |
| `UXCentury/spy-detector` | GITHUB | Zu alt: 210d |
| `Eugenius-Lesmana/Kaggle-Competitions` | GITHUB | Zu alt: 82d |
| `ProjektX19831983/ALFA-CORE-PRO-ULTRA` | GITHUB | Zu alt: 68d |
| `nikoro256/ai-agent-security` | GITHUB | Zu alt: 98d |
| `hotaq/Competetive` | GITHUB | Zu alt: 61d |
| `artyom-88/artyom-88.github.io` | GITHUB | Zu alt: 251d |
| `OpenLinkSoftware/Documentation` | GITHUB | Zu alt: 145d |
| `RustyDust/npmcheck` | GITHUB | Zu alt: 443d |
| `olle/npmprobe` | GITHUB | Zu alt: 31d |
| `jnasw/HeatPumpBaselinePrediction` | GITHUB | Zu alt: 332d |
| `AIBIAlab/AIBIAlab.github.io` | GITHUB | Zu alt: 95d |
| `Klokinator/Cryoverse_Library` | GITHUB | IP-Datei 316d alt |
| `tamiotsiuopen/kbee` | GITHUB | Zu alt: 229d |
| `BstWPY/WildGraphBench` | GITHUB | Zu alt: 209d |
| `mozartfish/search-engine` | GITHUB | Zu alt: 308d |
| `terminalai/writingAnalysis` | GITHUB | Zu alt: 172d |
| `andre15silva/LMEIC-A` | GITHUB | Zu alt: 725d |
| `Simpag/Search-Engines-Course` | GITHUB | Zu alt: 984d |
| `tetsuji16/hacker-news` | GITHUB | Zu alt: 225d |
| `graysonstorer/deep-learning-final-project` | GITHUB | Zu alt: 217d |
| `Exalt24/wordpress-elementor-lab` | GITHUB | Größe: 0 IPs |
| `Warwoyo/datadumyojs` | GITHUB | Zu alt: 168d |
| `ksr-in/major-projects` | GITHUB | Zu alt: 418d |
| `smaurice101/raspberrypitss` | GITHUB | IP-Datei 202d alt |
| `Svaaan/Matrise` | GITHUB | Zu alt: 105d |
| `markku636/ai-security-monitor` | GITHUB | Zu alt: 35d |
| `MeiYue158/ai-agent-security-multi-step-tool-attacks` | GITHUB | Zu alt: 104d |
| `HVVSATHWIK/AI-Agent-Security` | GITHUB | Zu alt: 140d |
| `uzairlol/AI-Agent-Security` | GITHUB | Zu alt: 161d |
| `kiganyamburu/ai-agent-security` | GITHUB | Zu alt: 164d |
| `Sam-wiz/kaggle-multi-step-openai-comp` | GITHUB | Zu alt: 66d |
| `siljepettersson/AI-agent-security-multi-step-tool-attacks-silver` | GITHUB | IP-Datei 138d alt |
| `Yugo0000999921/ai-agent-sdk` | GITHUB | Zu alt: 103d |
| `dLounce/AI-Agent-Security---Multi-Step-Tool-Attacks` | GITHUB | Zu alt: 112d |
| `yuri-gagarin/sh-vscode-check` | GITHUB | Zu alt: 432d |
| `HTTPS-GitHub-n/Creating-Crafting-Recipes-` | GITHUB | Zu alt: 879d |
| `HTTPS-GitHub-n/Communication-Protocol` | GITHUB | Zu alt: 879d |
| `HTTPS-GitHub-n/TRANSWIKI` | GITHUB | Zu alt: 879d |
| `zijistark/ck2utils` | GITHUB | Zu alt: 803d |
| `Naragorn/OblivionWalkers` | GITHUB | IP-Datei 39d alt |
| `csandoval63/BO2-Raw-files` | GITHUB | Zu alt: 3827d |
| `rob531/zo-sentinel` | GITHUB | IP-Datei 106d alt |
| `Chou2021/training-free-fsod` | GITHUB | Zu alt: 182d |
| `MoAlborati/AIC-X-Crowdstrike-Hackathon-Track-3` | GITHUB | Zu alt: 55d |
| `lunrongchen/Setrend` | GITHUB | Zu alt: 3834d |
| `Sheep-Hunter/prowler-viewer` | GITHUB | IP-Datei 26d alt |
| `DurishettyAnirudh/AI-Code-Remediation-Microservice` | GITHUB | Zu alt: 375d |
| `losdelfuego/deadly.team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HughXuechen/paper-repo-BlockchainGameOverviewLDA` | GITHUB | Zu alt: 916d |
| `n1k0m0/AmigaEmulator` | GITHUB | Zu alt: 35d |
| `mozilla/fxa` | GITHUB | IP-Datei 578d alt |
| `decal/werdlists` | GITHUB | Zu alt: 844d |
| `potatoaimer44/Intrusion-Detection-System` | GITHUB | Zu alt: 846d |
| `Sphinxes0o0/ntools` | GITHUB | Zu alt: 384d |
| `Darshan060224/T14-AI` | GITHUB | Zu alt: 173d |
| `AI-secure/PolyGuard` | GITHUB | Zu alt: 536d |
| `Xayan/Rules.txt` | GITHUB | Zu alt: 110d |
| `malwareinfosec/FiddleZAP` | GITHUB | Zu alt: 1867d |
| `IBM/dsce-sample-apps` | GITHUB | IP-Datei 65d alt |
| `smcvey/tcz` | GITHUB | Zu alt: 508d |
| `mongodb/docs` | GITHUB | IP-Datei 277d alt |
| `PrabashanaDev/ollama-multi-agent` | GITHUB | Zu alt: 186d |
| `Merlin-Studio/AWS-US-Federal-Agency-Example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FFchopon/AIR` | GITHUB | Zu alt: 133d |
| `swarup-developer/zero_hour_assault_src` | GITHUB | Zu alt: 194d |
| `ADWMC/helm-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xe1phix/ParrotSec-Linux-Hardening-Project` | GITHUB | Zu alt: 109d |
| `robotjsorg/AI_Hackathon_RAG_chatbot` | GITHUB | Zu alt: 770d |
| `canihavethisone/cis_security_hardening_windows` | GITHUB | Zu alt: 121d |
| `Cherry-CIC/MVP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suddenabnormalsecrets/timesketch` | GITHUB | Zu alt: 570d |
| `trashguy/tcz` | GITHUB | Zu alt: 3397d |
| `vz-creates/fn-developer-rules` | GITHUB | Zu alt: 198d |
| `goodhanded/scrape` | GITHUB | Zu alt: 635d |
| `sandsmark/scp-wiki` | GITHUB | Zu alt: 2291d |
| `thepeoplesrealty100-ops/Enterprise-Application` | GITHUB | Zu alt: 46d |
| `nasbench/SEDR-Internals` | GITHUB | Zu alt: 1881d |
| `mongodb/docs-app-services` | GITHUB | Zu alt: 494d |
| `SpaceCowboyServer/Pirate` | GITHUB | Zu alt: 851d |
| `priyanshu-bellum/cixciplatform` | GITHUB | IP-Datei 127d alt |
| `Siradankullanici/HydraDragonAntivirusLinux` | GITHUB | Zu alt: 770d |
| `hshrivastava123/PG-Diploma-DITISS-Project-March-2024` | GITHUB | Zu alt: 840d |
| `Fleshmung/Nyanotrasen` | GITHUB | Zu alt: 1052d |
| `seroperson/urlopt4s` | GITHUB | Zu alt: 478d |
| `machination-of-ruin/errorgate-beyond-ruined` | GITHUB | Zu alt: 509d |
| `snykMathesOrg/anki` | GITHUB | Zu alt: 551d |
| `AbdulazizAlghoraibi/ai-security-reviewer` | GITHUB | Zu alt: 235d |
| `1momoh/yellowslot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devaprog/pdf-CDR` | GITHUB | Zu alt: 251d |
| `funky-station/funky-station` | GITHUB | IP-Datei 507d alt |
| `Siradankullanici/HydraDragonAVHaiku` | GITHUB | Zu alt: 771d |
| `Vault-Overseers/EE-Nuclear14` | GITHUB | Zu alt: 910d |
| `bgrubbs1/ugreen-story-reel` | GITHUB | Zu alt: 40d |
| `inful/promptprotector` | GITHUB | Zu alt: 39d |
| `Lehi-Innovation/boardgame-rules` | GITHUB | IP-Datei 30d alt |
| `mahee96/sonar-java` | GITHUB | Zu alt: 664d |
| `The-Cyber-Instructor-Community/Coding-Bootcamp-Capstone-Projects` | GITHUB | Zu alt: 58d |
| `994AK/mc-sever` | GITHUB | Zu alt: 176d |
| `CharlesHoskinson/defiformal` | GITHUB | Zu alt: 35d |
| `gndev-vn/aosa` | GITHUB | Zu alt: 84d |
| `qpwo/rules` | GITHUB | Zu alt: 129d |
| `JerenzeLevi/cyber-exercise-2026` | GITHUB | Zu alt: 91d |
| `dominicofthebears/PDFMalwareDetector` | GITHUB | Zu alt: 1421d |
| `930731haohao-afk/kaggle-agent` | GITHUB | Zu alt: 97d |
| `PrathameshR15/MST-Academy-Copilot` | GITHUB | Zu alt: 95d |
| `BITHLP/SafeToolBench` | GITHUB | Zu alt: 186d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,251 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,828 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 999 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,199 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,679 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,595 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,394 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,224 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 359 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 860 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `telekom_security_listbot` | GITHUB | 543 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper` | GITHUB | 54,630 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,599 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,857 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,846 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,731 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,174 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,783 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 174,290 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 78,243 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 331,605 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 248,904 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,516 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,309 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,721 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,967 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 33,362 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,122 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 804 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 158,682 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,914 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 379,184 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,660 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 314,522 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 762 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 594,641 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 7 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 74 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 78 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 82 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 334,449 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 307,417 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 64,801 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 155,947 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,511 | 48.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 183,649 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,104 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,332 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,116 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,155 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 576 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 653 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 500 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 798 | 6.0% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 9,821 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,651 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,117 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,387 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,102 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 828 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 210 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,807 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,043 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,116 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 528 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,747 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,344 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,364 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,127 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,037 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 389,872 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,511 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 200 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 141 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,882 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,113 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,447 | 2.4% | 0 | 2026-12-06 |
| `soc_easi_cti_ipblocklist` | GITHUB | 119,551 | 57.2% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 177,968 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 130 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 855 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 18:34 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.1 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.2 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 7.6 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,348 |
| 3-Vorfilter | 9,147 |
| 4-Pruefplatz | 1,607 |
| 5-Bewertung | 1,059 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 345 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 246 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 154 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 94 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 92 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 67 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,165 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,848 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 460 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 223 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 158 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 122 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,607 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 717 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 150 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 92 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 80 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 6 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 5 |