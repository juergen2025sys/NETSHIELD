# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 19:56 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 11 |
| Kandidaten gesamt | **10187** |
| davon GitHub (Topics+Code) | **10009** |
| davon GitLab | **178** |
| davon Awesome-Lists | **2422** |
| Tools/Libraries vor Eval gefiltert | **964** |
| davon Hard-Reject (awesome-Liste etc.) | **150** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3048** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **1266** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1261** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **1260** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **111** |
| Abgelehnte Repositories (dieser Run) | **1260** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **113** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **183163** |
| SQLite-Refresh-Cache-Hits | **108/111** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **1049** |
| Falsche Größe (<30 / >2,000,000 IPs) | **108** |
| IP-Datei veraltet (>21d, Proxy >5d) | **95** |
| Overlap mit HQ-Feeds zu gering (<20%) | **6** |
| Download fehlgeschlagen | **1** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `mwr_cybersec_ai_driven_attack_tracker` | 28,356 | 1 % | 0.0 % | 1 T | 11,133 | – | ❌ Overlap 1 % < 55 % |
| `olizimmermann_decoyra_threatfeed_nginx_deny` | 1,062 | 67 % | 0.0 % | 0 T | 0 | – | ❌ wirkt wie Kopie (kaum eigene IPs) |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `olizimmermann_decoyra_threatfeed_nginx_deny` | [olizimmermann/decoyra-threatfeed](https://github.com/olizimmermann/decoyra-threatfeed) | GITHUB | 1,062 | 66.7% | 0.0% | 0 | 🆕 NEU |
| `mwr_cybersec_ai_driven_attack_tracker` | [MWR-CyberSec/ai-driven-attack-tracker](https://github.com/MWR-CyberSec/ai-driven-attack-tracker) | GITHUB | 28,356 | 0.6% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frangelbarrera/OSINT-BIBLE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Defensive-Networks/ARTEX_IOC_FEED` | GITHUB | Overlap zu gering: 0.6% |
| `cybershujin/Threat-Actors-use-of-Artifical-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NethServer/nethsecurity` | GITHUB | Größe: 0 IPs |
| `amayer1983/docksentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AffPapa/neantik` | GITHUB | IP-Datei 35d alt |
| `profullstack/threatcrush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dev-Lahrani/Thor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khanh0209q/NextDNS-Config-Set-And-Forget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-netreport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TRXAlpha/ghost-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rookiestar28/ComfyUI-OpenClaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAdvaita/Darkweb_Watchdog_Threat_Intel_Platform` | GITHUB | IP-Datei 26d alt |
| `Entware/entware-packages` | GITHUB | IP-Datei 878d alt |
| `helixmap/sigwood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samrasmail681-sys/solana-pump-fun-sniper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogeshojha/rengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOpsNews/news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aabyss-Team/Threat-Broadcast-Plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjackwills/havn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modern-python/that-depends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdfgjijkdtfh-cmyk/AQW-Packet-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mondoohq/installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caido-community/scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iorate/ublacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splorp/wordpress-comment-blocklist` | GITHUB | Größe: 0 IPs |
| `VibeTensor/attestix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toborrm9/malicious_extension_sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peasoft/NoMoreWalls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hevnsnt/CVEngine` | GITHUB | IP-Datei 11d alt |
| `limbowatch/limbowatch` | GITHUB | IP-Datei 30d alt |
| `erkamyaman/safe-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dubblebyte/free-mtproto-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `share-daily/node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safetylab/ShadowSecurityScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CryptoGenNepal/CVE-KEV-RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xVyper/Mihra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohammadaz2/v2rayConfigsForYou` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `little-XI-ZHUO/BigRiceScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telesphera/flowsphera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SalamoneJack/NetLedger` | GITHUB | IP-Datei 35d alt |
| `Bes-js/public-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfazioli/netfox-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-mcp` | GITHUB | Größe: 0 IPs |
| `KKingZero/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamDignitas/dignitas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedilabs/terraform-aws-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baniur/Writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucas-albers-lz4/fwlive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardojoserf/botnet-ssh-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BestBcz/SteamWatcherX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-archive-extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astroicers/Athena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kikobeats/abusive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gary23w/sentinels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakeshrm/osquery-defender-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boode-hub/4NTL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quidli/connect-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkwall-dev/inkwall` | GITHUB | Größe: 0 IPs |
| `VajraSecurity/vajra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Snuffy2/aiopnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeiserX/statix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/soc-stack` | GITHUB | Größe: 0 IPs |
| `dhaupin/crashtest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardocasares/next-https` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zts10086/kmf-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xbitx/DEDSEC_PROC-HACKER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShmalexM/Vigil-at-Home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peerhub-org/peerhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modem7/crowdsec-troubleshooter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buildplan/cs-caddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heidrickla/ha-glkvm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-security-radar` | GITHUB | IP-Datei 36d alt |
| `pakdekro/DrawMeAStix` | GITHUB | IP-Datei 115d alt |
| `stevenboyd78/sdsctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adlerre/mod_repudiator` | GITHUB | IP-Datei 79d alt |
| `mortennordbye/lawless-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitalCyberSoft/glinet-sshkeymanagement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BryceOB13/cutscene` | GITHUB | Größe: 0 IPs |
| `bartytime4life/MEGALODON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zzmzm/tiyi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ozark-Connect/unifi-network-app-categories` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marioclep/mikrotik-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JerryCauser/tcp-exists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozerozdas/bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peteliao/btfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merv3guler/cyber-news-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `visiongaiatechnology/gedefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgofferj/mailblocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sngvy/IPSUMInstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/i2cncit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raxwqx/SIREN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foxwaf/foxwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psyklopp/Cybersecurity-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `j-dahl7/entra-device-code-phishing-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Patrick-Kelley/ARTEX-NSM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teamdepi-s/Network-Traffic-Analysis-C2-Exfiltration-Detection-for-SOC` | GITHUB | IP-Datei 61d alt |
| `solo2121/security-engineering-lab` | GITHUB | IP-Datei 125d alt |
| `oxbfnohom/malware-hunt-and-removal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoC-MS/ALSO-Microsoft-Security-WindowsServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ethical-Security-Organization/AegisX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/firec2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tbortolossi/FW-Monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `odin1024/jianwei-pinpoint` | GITHUB | Größe: 9 IPs |
| `DallaSamuel/CyberJKD-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luno-pr/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siddarthb07/corvex` | GITHUB | IP-Datei 30d alt |
| `Zhengyuuuui/Pharos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `barbacane-dev/parapet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mjvmsteixeira/wazuh-community-rulesets` | GITHUB | IP-Datei 67d alt |
| `barnabys-drew/tapwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DealAppSeo/hyperdag-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THeplayws/Encryptix-Crypter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdrijoanmaruf/Phishing_Email_Detector` | GITHUB | Größe: 0 IPs |
| `serhat-dirik/parasol-agent-prod` | GITHUB | Größe: 0 IPs |
| `vanwthanhh/velora-threat-vector-mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JayHackPro/JaySift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackalex1/proxmox_Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oweitman/ioBroker.fail2bancontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ca7ai/Mirage-HoneyPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikeminer/devfridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itstyren/LERC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tecno-consultores/RoSGrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `terminalcollective/feed-the-rat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WormW/codex2api-incident-2026-11` | GITHUB | Größe: 1 IPs |
| `AixLnyt/8591-view-booster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ticfinack/edr-graph` | GITHUB | IP-Datei 286d alt |
| `cwit-ae/Verlux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-agent-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HorusTheSonOfOsiris/fireman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxim/lsrules-gen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evil1morty/antibot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jfqd/dnsbl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d4rkpr10r-Labs/licenselens` | GITHUB | IP-Datei 90d alt |
| `ig-labs/InfoGuard-Threat-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louay009/redefining-hacking-obsidian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Admin12121/venom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyzzklk/Community-DDoS-and-Botnet-Malware-Archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnonimusShamshiAlex/bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PumbaLP/CrowdSec-Smart-AbuseIPDB-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodyTseng/fayan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamm2904/MTFLASH_TOOL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zakariasalhi12/Za_Warudo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leading-AI-IO/the-japan-breach-registry-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `franzramadhan/dvarapala` | GITHUB | IP-Datei 33d alt |
| `jejex0/tld-abuse-intel` | GITHUB | Größe: 0 IPs |
| `nigelhorne/blacklist-milter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saad484/GSBP-CP-For-PV-Systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalmjt/emerging-attackers` | GITHUB | Download-Fehler |
| `ProfeLionel/cyberwatch-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voidrelic-security/xworm-analysis-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blueefalcon9/cmdjsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tertiarycourses/C28-Security-and-Governance-for-AI-Agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oluwatosinogunjimi/KQL-Query` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `replaycourt/hat-tip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xbtMelchizedek/agentwork` | GITHUB | Größe: 0 IPs |
| `TanbirRamim/pr-doorman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ella-Bakshi/ai-attacker-threat-research` | GITHUB | Overlap zu gering: 1.9% |
| `2025AI263/Malicious-URLS-Detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamidjarouch/network-traffic-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WinSe7en/mist-userid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Notekunn/firewall-gitops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3xondev/optimizer-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrM002/NexusSwitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thesirix/BackDoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MirraLis/Aufheben` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arian24b/wpguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch1ffr3punk/Pollux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ogulcantekines/SiberRecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brandupai/honeylock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osty-dev/osty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NullSpace-BitCradle/Threat_Intelligence_Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corifeo/VulnFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acidvegas/bogonwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaltonMcauliffe/Wireshark-Data-Exfiltration-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EDY075/WAR_ROOM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thesubtlety/breach-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cityssm/express-abuse-points` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sethosauruss/segmented-security-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tenthlook/panel-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marlboro62/ha-AbuseIPDB-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hvalero2001-commits/ARE` | GITHUB | IP-Datei 11d alt |
| `charlestephen/unifi-technitium-chunked-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lexx1ngs/C2Panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samebenezer-p/AegisGraph_CTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LostDiscipleAkaza/HawkEyes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nesaris/MapMyLAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SH1FT-W/unifi-dreamrouter7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urbanescavenger/CFPick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h0me5k1n/dvr-iptv-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishikawaakira/Shenron` | GITHUB | IP-Datei 103d alt |
| `CraftedSignal/threat-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HelixNewton/tuoni-android-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyzzklk/amplifilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ranjilaleoni-svg/gsdnode-analysis` | GITHUB | Größe: 0 IPs |
| `chaseakub/rattlecheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestroyerComply8/registry-health-scanner-utility-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whiteknightonhorse/provek` | GITHUB | IP-Datei 107d alt |
| `eric-rolph/foley-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fishing-agents/oneplus-coloros-oos-lineageos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xulab-collective/VCut2DAW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkjoplin/palm-phone-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arumes31/fgt-webhook-shaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thatskriptkid/thatskriptkid.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krunixbase/seedtools-enterprise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apjapj/Barnacle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amdumdee-labs/global-threat-intel` | GITHUB | IP-Datei 318d alt |
| `Ashukr321/web-security-essentials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aUpadhyay28/Cyber-Threat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SUDARSHANCHAUDHARI/PortScanLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `signorrayan/RustScanPy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OOPSpam/blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spatie/laravel-honeypot-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrCaiola/spam-call-lookup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hetaireia/janissary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `almegdad/dotnet-vulncheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainzonks/spoke` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xCyberLiTech/SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Developmi/hardened` | GITHUB | IP-Datei 131d alt |
| `Marlboro62/ha-crowdsec-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmscaf/workload_galaxy` | GITHUB | Größe: 0 IPs |
| `DannyRuizB/firewallscope` | GITHUB | IP-Datei 121d alt |
| `sr00t3d/scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdixser/SX-C2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayet-bouhlali/SSH-BRUTEFORCE` | GITHUB | Overlap zu gering: 0.0% |
| `tr4ube/peekfeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faithesohe/phishing-email-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhavarth257/Autonomous_swarm_bots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esutwo/EdTechBlockFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JotaQC/fail2ban-ip-observations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kibet-Cleo/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/Threat-Intelligence-MCP` | GITHUB | Größe: 0 IPs |
| `asama-ai-labs/redpool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammaddani/toolgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonhny-santos/local-port-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uthrahh/shieldmm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eddimun/cyberspin-cti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARMANA06FR/EDL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotKisukeSano/T-Honeypot-Deployment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blockchain-Oracle/tsuneni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gustavobergercangiani/logsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zzackllack/Ingress-Abuse-Reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vatsalgupta799-pixel/MailSentra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khanu123/ai-phishing-analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dfrancislyondflabc-tech/agentic-recall` | GITHUB | IP-Datei 88d alt |
| `shalevyakobov10-dev/polymarket_paper_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nilaydeotale/adversary-intel-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shitoxq/SOC-Threat-feeds-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mihaicata/intel` | GITHUB | Größe: 0 IPs |
| `ziad3laa/bash-network-scanner` | GITHUB | Größe: 0 IPs |
| `joseruimemory/Copista-mini` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raazdarapp/raazdar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedaKarrach/mcpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaghaf-404/Pandemonium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igor0982/wazuh-detection-engineering-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheAICompanyLabs/mcp-proxy-open-source` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cheshire32/Android-TrojanSpy-Frezrik-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fayzrft99-dev/DEPI-NTA-C2-Detection` | GITHUB | Größe: 0 IPs |
| `Hadi-builds/CAI601460_BankGuard_AI_F26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Silvacy/SOC-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneLiteFeatherNET/Lanius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dadapy04/cekdulu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshvardhan-31/SecureCore-RV32I` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x1jiang/ckks-hal-sso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `midasbal/Mooch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manojm2004/palo-alto-ngfw-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e888ie/open-source-sensitive-info-sanitizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VP-one/rutealab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Grinizz/routeros_configuration_script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberjunky/home-assistant-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georgielovejuice/kimlab-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirhossein-nazemi/mikrotik-routeros-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neilson-hub/manual-redes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clementcazes/mirai-botnet-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-PY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberchitta/literate-monero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladivostok1017/synaptics-impostor` | GITHUB | Größe: 0 IPs |
| `annapurnageeks/rathunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netztaucher/NT-Forensik-Repair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidthuong/webserver-ir-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ambilive-dev/ScanBackDoors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sr00t3d/unwrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-PHP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenmwara/threat-hunt-php2shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/ShadowPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `systemslibrarian/crypto-lab-subverted-cipher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javier3822007/xcpe-mecool-km2plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-Lua` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azudev4/repo-vet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oauramos/s26mini-lineageos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hproxy-com/n8n-nodes-hproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsik22/cybertissue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Y-elakkaoui/home-soc-lab` | GITHUB | IP-Datei 31d alt |
| `vscode228/aegis-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samyxo-bv/ringwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArtistS24/blackbox-siem-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cokovali10-sketch/SpectreShield` | GITHUB | IP-Datei 90d alt |
| `Vimal-Mudalagi/IoT-Security-Assessment-and-Lateral-Movement-Prevention` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fennek115/Vitriol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/proxymate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lrnzsp/globalvisions-agent-data-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlsullivan11/umbra-wiki` | GITHUB | IP-Datei 113d alt |
| `fabriziosalmi/tanstack-compromise-checker` | GITHUB | IP-Datei 201d alt |
| `qo/nyx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SupaOhm/MA-ZeroPhish-Experiments` | GITHUB | IP-Datei 67d alt |
| `valerie2201/phishing-email-investigations` | GITHUB | Größe: 0 IPs |
| `wafaa0FA/ai-phishing-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Airamc76/Centinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgilles-azure/nsg-rule-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sivamaniPITTALA/data-plane-security-p4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PedroC2892/PortScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ImadAtouani/portscanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xivizley/xivizley` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arsalan-arshad/ai-act-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestinyO-O/CageSight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redoracle/RedOracle_Articles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FAlhumaid/DFIR_Radar_RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickw-c03/incident-response-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STongeren/telco-cert-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frickl/rspamd-rcptwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gbao112025-alt/abuse-insight-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venom9974/throttle-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmichel2e-art/sauti-voice-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siddhushete/rapid-fire-broadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefanpejcic/virtual-patching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `runfali/waf-log-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/harvesting-istrusted` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chopmob-cloud/algovoi-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `otoinobuo/waf-exclusion-loss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mciver87/aws-waf-wcu-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertpakalns/tricko-assets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/windows-firewall-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somethingwithproof/cloudflare-ufw-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arish-Varghese/firewall-rule-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Auhgnetics/Firewall-Dropper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voxpelli/lsrules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-agent-ip-reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veilleio/veille-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Melidovskiy/are-you-russian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leshm0321/AI-Network-Protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gufranco/ip-vulture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FFraud-com/ffraud-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbotrtx/intrusion-detection-auto-blocking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getlarkwright/netip-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberfirepulse/CAMT-Updates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PROONGIT/Threat-Hunting-AI--MLOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BudhraniM/ai-cybersecurity-incident-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thqcyberdivision/thqcyberdivision.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munifaomisi/SOC-CTI-Phishing-and-Account-Takeover-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WinterGate-IC/WIC-MAD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sherifrahim/TFII` | GITHUB | IP-Datei 120d alt |
| `masharif46/Enterprise-Cybersecurity-Operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subrat243/Wazuh-Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samet-ari/edr-wazuh-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AgreeableAK/wazuh-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JhonCaleroArevalo/infrastructure-engineering-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedri77/edr-visual-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wafaa0FA/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduardoklein/soc-lab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noobie017/SOC-Detection-Engineering-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Za1ph3r/wazuh-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OrangeBox-Labs/Wazuh` | GITHUB | IP-Datei 31d alt |
| `TanZero7/wazuh-endpoint-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ER723/soc-log-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donxud/Cybersecurity-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diorjuraev/cybersecelite-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getahun-tech/ai-adversary-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nemesisatwork/threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leandroer/KQL-Templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leandroer/Sentinel-Analytics-Rules` | GITHUB | IP-Datei 68d alt |
| `trymhaak/Alert-Product-Mapping-XDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dominikhoefling/gapsio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wvoviiivovw/observatory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hauptem/F5-LTM-iRule-based-DoD-Banners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Valentin-Auger-Laboratoire/poc-reseau-teleradiologie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bearyjd/couvre-feu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazim/mudi7-cellscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sholovii/asuswrt-loe-power-monitor` | GITHUB | Größe: 0 IPs |
| `yiheng8023/home-edge-bootstrap-public` | GITHUB | IP-Datei 143d alt |
| `ql4b/terraform-aws-x402-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwoitzik/terraform-azurerm-firewall-forced-tunneling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marciosaraujo/azure-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sujeetkumar122/corp-azure-enterprise-hub-spoke-topology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erikgraa/firewall-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedBM1099/azure-hub-spoke-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tttaufiqqq/azure-private-link-dns` | GITHUB | Größe: 0 IPs |
| `PremKPG/azure-hub-spoke-landing-zone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonathan-vella/azure-networking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Taeyangmoon/azure-security-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devinlaws50-wq/terraform-azure-hub-spoke-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kabelo3/Yellow-Cockatoo-Threat-Intelligence-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `senbascans-cloud/Guardian-Security-Suite-Threat-Scanner-IP-Dataset` | GITHUB | Overlap zu gering: 7.1% |
| `42Destin/ioc-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/ultraguard` | GITHUB | IP-Datei 23d alt |
| `jacobdjwilson/securityincident` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cuckoosandbox/cuckoo` | GITHUB | IP-Datei 3494d alt |
| `abusesa/abusehelper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EclecticIQ/OpenTAXII` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ocmdev/rita` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aboutsecurity/rastrea2r` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csirtgadgets/bearded-avenger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SupportIntelligence/Icewater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InQuest/python-iocextract` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenbrannon/IOCextractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dougiep16/actortrackr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S03D4-164/Hiryu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silascutler/MalPipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CylanceSPEAR/CyBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BinaryDefense/goatrider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlsecproject/tiq-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/Loki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlsecproject/combine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/Fenrir` | GITHUB | IP-Datei 1818d alt |
| `jheise/threatcmd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kx499/ostip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QTek/QRadio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stratosphereips/Manati` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syphon1c/Threatelligence` | GITHUB | IP-Datei 4568d alt |
| `TheHive-Project/Cortex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kbandla/APTnotes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAXIIProject/yeti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/signature-base` | GITHUB | IP-Datei 22d alt |
| `byt3smith/malstrom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre/cti` | GITHUB | IP-Datei 30d alt |
| `Netflix/Scumblr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sroberts/jager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jheise/threatcrowd_api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tripwire/tardis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustinAzoff/ssh-auth-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xlfe/cowrie2neo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pidydx/PyIOCe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angr/angr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sycurelab/DECAF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RachaelTourere/wg2-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yyyyyyynw/IERG4220Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lnmx7/discord-thanks-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshu7906/VulnRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeizerSec/KeizerSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fidemcheck/fidem-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anvecon/pdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladimir7xr/smstools3_handler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chartmann1590/homelab-the-right-way` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tisankandev/vetdeps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dragosmiron/pangolin-traefik-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-img-cloud/opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David-f6/attack-defense-lab` | GITHUB | Größe: 0 IPs |
| `inayan60/fortigate-session-observer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Paketov/Ransom_R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rangarajusaivivek/Unknown-Not-Absent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rangarajusaivivek/portproof` | GITHUB | Größe: 1 IPs |
| `DealAppSeo/trustshell` | GITHUB | IP-Datei 28d alt |
| `Premlawand/fw-rule-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RosettaQuantum/nyx5` | GITHUB | IP-Datei 23d alt |
| `ActiveLore/Persistent-Firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Medina-Telemetry-Systems/detections-public` | GITHUB | Größe: 0 IPs |
| `djalson/EDIVN-LAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladimir7xr/opnsense-esp8266-trng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitchfen/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesgober/bouncer-io` | GITHUB | IP-Datei 43d alt |
| `vamamurin/tapama-lab` | GITHUB | Größe: 0 IPs |
| `marcosblg/rulescope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pintortiedt926-cyber/tg-re-proxy-rust-Keenetic` | GITHUB | Größe: 0 IPs |
| `doit4everyone/utmstack-lab` | GITHUB | IP-Datei 22d alt |
| `etreby/opnsense-wanquota` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `readystack-dev/crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjinks/wazuh-ar-ipset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshithrao20/leak-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeiraOMG0/s20_analysis_report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shawn-Nichol/Cybersecurity-Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omooii/Bond-Your-Promise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fiderail/fiderail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CTW2000/trust2-hotstuff-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D34THW4RN/DDoS-Skeleton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rafael-TOZATO/lab-malware-python-ransomware-keylogger-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnsibleArtisan4711/it-betrieb-uebungen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaScoozie/SynapseTechLab-LabManagement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelitesystem/permission-email-vs-spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelitesystem/email-spam-rule-scorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PARTSI14/maritime-fortigate-it-ot-detections` | GITHUB | Größe: 0 IPs |
| `faisalcyberx/snort-wazuh-integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Martinez-EvoX/HomeLab-Network-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Temucraft/mod-temucraft-account-wide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damien-delepine/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberblob/SpamBayes_Rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jerry-TechLearner/network-traffic-analysis-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mangesh-Bhattacharya/sdn-dos-dm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samtech-Network/SamTech-Wireshark-Traffic-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fanyicharllson/ethical-hacking-lab-01-recon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parler-haut-interagir-librement/reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/addon-gf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/addon-cf7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elmahdaouia241-lang/uits-lab-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiba-jl/soc-intelligent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stukenov/spam-call-blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `droleary/public-ipset` | GITHUB | Größe: 1 IPs |
| `shizukutanaka/Orange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaynegraham/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vertigosint/pivothunter` | GITHUB | Größe: 0 IPs |
| `namandhakad712/Mirage` | GITHUB | IP-Datei 9d alt |
| `chopmob-cloud/algovoi-atb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noareyenoar/zapproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fslrm123/agent-passport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josephchay/gemini-spam-quantum-computing-research-proposals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/rulehawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/ruleforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ernestdefoe/trust-levels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mangesh-Bhattacharya/soc-incident-response-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ar4bnet-MK/attack-inbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rRon1n/vulcan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `torvi10997/iot-botnet-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesky1/orvyn-pass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GinCz/GinCz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CR1MS0N-Operator/c4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShashankS1011/Sentinel-IP` | GITHUB | IP-Datei 34d alt |
| `produckx/ESP32-S3_Apple_Juice_Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gioxx/spam-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CadWAF/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joe-shenouda/iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khanu123/phishing-triage-automation` | GITHUB | Größe: 0 IPs |
| `EAnge1o/skillloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nachiketsg5535-star/wazuh-snort-idps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THANH-DAO-PTY-LTD/BIXSO-Social-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SlateGitOrg/scrubplan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/tor-ddos-wip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caixeta7/phishcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdixser/SX-DDoS-Panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `winxtxrgit/loghunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibondarenko1/fortigate-lab-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beliveedits/silence-cutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ITArtGuy/Security-Ops-Center-HomeLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PriyankaDaggubati-png/siem-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PriyankaDaggubati-png/cybersecurity-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TYFSADIK/netc2-isac-testbed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eris-Margeta/adventurevale-malware-analysis` | GITHUB | Größe: 3 IPs |
| `yechielb2000/niffler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threadlinqs-cmd/intelthreadlinqs-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moritz-poth/CineMosaic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hor1zonx64/ImmortalC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jaskaranbandral-07/Offensive-Defensive-Security-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willowswt/telegram-osint-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreij6/wingman-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoangtuvungcao/hydra_botnet_p2p` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anicommits/edge-evidence-graphs-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IlhamXkyo/niwo-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankitpipalia/rmx1901-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DecryptionKey/security-fundamentals-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredchilada/AL4-DropperURLs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pcranay/kaisa-firewall-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNITRONIX/tb520fu-unbrick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bugblunder/beacon-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enrico0202/FireDoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baharerol/stealth-like-botnet-sna-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rknightion/sf2loki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matheus-oliv-dev/ChimeraGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vraj-Bharambe/jsinv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunxu/discavium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doguyilmaz/tapster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kryptokrates/nektar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankaboot-source/boucle` | GITHUB | Größe: 0 IPs |
| `BrendanJamesLynskey/Inference_Architecture_Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arunabha-compbio/shh-resveratrol-structural-dynamics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tungnguyenlam/tinycut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soubhagya-behera/Reachloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhmtkcn/peyk-dns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saimkhoja/cosmetic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nordicnode/freebuff-changelog` | GITHUB | IP-Datei 64d alt |
| `NareshMaddela021/NM7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IndianOpinion/post-embeddings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drivennagency/theartoflynn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hussainsaddamhnd133-beep/Funding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prollytrell/prollytrell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daveey/hermes-mods` | GITHUB | IP-Datei 32d alt |
| `thony32/neoenvycontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garrinchaps/tactical-intelligence-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aditi-03111/EcoVision` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yshi41/math-worlds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KingClaszzz/tandem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eugene-U/wofi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Galoco/vibroacoustic-intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MontrealAI/CRYPTOGENESIS` | GITHUB | Größe: 0 IPs |
| `ysathyasai/Java_CBP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corten-run/corten` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jedi-master-council/agentic-security-demos` | GITHUB | IP-Datei 40d alt |
| `Asutorufa/oort` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vishwa-Pragnan2004/Vishwa-Pragnan2004` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `surya-teja0518/cortex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeEvansTech/talos-cluster` | GITHUB | Größe: 0 IPs |
| `perfidy-joke8633/Sugar-Phone-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aeharding/asknever` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamidmatiny/JANUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soleil0815/samonboarding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daglar-dragomirov/glitchmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opscrew-hub/opscrew` | GITHUB | Größe: 0 IPs |
| `JoeHershkie/gatehouse` | GITHUB | Größe: 0 IPs |
| `sentriflow/sentriflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kxinha/MicWatch-KDE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raj7039/soc-automation-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nnitheesh863-maker/Keychain-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roalexandru/farhand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badawycs26/Akhivex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sreerajraveendran/nurseconnect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kpdhuang/tidepool` | GITHUB | Größe: 0 IPs |
| `earlykisses/llm-obseverbility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manoharhunt25/STOCK-WATCH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iv-abhishek/kenni-dsc-signer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nepryoon/ocor` | GITHUB | IP-Datei 84d alt |
| `elvisteg/carebrief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcomartinellione-create/Movienaitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ys30/Climate-Grid-Stress-Prediction` | GITHUB | Größe: 0 IPs |
| `dreamkinRU/drmAIcu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devantler-tech/ksail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wobo-ai/Remote-Tech-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheMhezaTrust/River-Edge-Village` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wobo-ai/New-Grad-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wobo-ai/Summer2027-Internships` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dean-plude/freemac` | GITHUB | Größe: 0 IPs |
| `BOCALTD/Housy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LongTermSupport/go-qa-ci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Unborne-Fetus/Crackshot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goldiemonster/ScamSentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aniruddhaadak80/ChhobiCut` | GITHUB | Größe: 0 IPs |
| `philipota/java-db-sealed-sets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siva-krishna05/TataPlay_Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `har-001/JhatCut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tusch001/beeyondminds` | GITHUB | Größe: 0 IPs |
| `didierpolo77-crypto/IKAR-Cloudflare-Worker-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryn31/Relish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshknnd1982/visionclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arjun-collab-bit/realtime-transitanalytics-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NasivaTR/PlayerFrisk.OpenMod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `conejito-vipe/CLAUDIOS---Website-Checks-SEO-Diagnostics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manojkhanwalkar/claude-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serge-mesh/b34f5e993d80` | GITHUB | Größe: 0 IPs |
| `mostafaelshorbagyofficial/mohamed-elhagan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shipkeepdev/shipkeep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Egressio/evidence-inspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbirks/home-k8s` | GITHUB | Größe: 0 IPs |
| `nigelhorne/CGI-Info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KriszW/eatwise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manderson240/cortensor-subnet-validator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NasivaTR/PlayerFrisk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Allumnium/krangblade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siriusthemaster/7702-receive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ychaparala/dex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ja963mes/Crimson` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e-alderson49/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PythonLive7104/borderless` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tamil-Kumar/bifrost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabiqa118/sabiqa118` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityamandre25/BuildForME` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zordhalo/gatehouse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Princeahrwar/Study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arathy-pranav/engagement-invite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teknoloji-Filozoflari/Nova-Store` | GITHUB | Größe: 0 IPs |
| `geekgarage/dualmesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelvieiras/unraid-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HAMADMU/ah_tech_website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slidercad/slidercad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captain-malik10/omninotary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OuYangMinOa/ouyang_web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merimenjason/dora-enzo-arcade` | GITHUB | Größe: 0 IPs |
| `shylohnshylz/interior-design-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riki1200/hardware-specs-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Practice019/magpie-raccoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amit-varde/env` | GITHUB | Größe: 0 IPs |
| `ferroxdev/ferrox-2` | GITHUB | Größe: 0 IPs |
| `cheesyserg/furbrowse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stoatworks-labs/nipkow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krajcara/InfraLoom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamed243683/PrivacyShield` | GITHUB | Größe: 0 IPs |
| `yashikag0910/yubi-challenge-yashikagupta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmoneyUK/three-kingdoms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackdiamondhub/bdh-app-stays` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drsamonline/Samhati` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raspbeguy/wol-manager` | GITHUB | IP-Datei 37d alt |
| `kubehenge/kubehenge` | GITHUB | IP-Datei 45d alt |
| `soms36-DefSec/InsiEDR_agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevTop-dev/dj-marky-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vraj26shah/yubi_challange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zinkazame/TCS_HACKQUEST_S11_WRITEUPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bazilinskyy/coupled-carla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yannicschuller/flowplan-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AeroBeat-Workouts/aerobeat-bsgen-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VivaanFWD/LinkVault_Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Isaac-make/scannerspanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skyphusion-labs/common-thread` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eldar2013/Prosto-Tok-iPhone-port` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `borabaysal/Agent_Supply_Chain_Auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GendByteMaster/Delegrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shauernowak-sys/pc-tidy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eminsultanov7777/login-security-review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kapil4457/DocIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murat-akpinar/wazuh-siem` | GITHUB | Größe: 0 IPs |
| `itemizedapp/itemized` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Liana64/home-infra` | GITHUB | IP-Datei 42d alt |
| `turbansa/Aion_i60` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `123caiji/ai-world` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahdiMiex/terayber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ingesoc/ingesocc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uttamvardam/Virtual-Internship-1-Project-2-Customer-Behavior-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Miss-G54/gguf-supply-chain-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grahamgusella-hash/hacking-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leitheon/Age-of-War` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamzaanaveeedd-byte/blogging` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `developthemike/SpectraCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hollisorg/iv-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxbfnohom/oxbfnohom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreeyegroup/corei-os-mini` | GITHUB | Größe: 0 IPs |
| `kavitha507/Tata-Play-Retention-Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cognirail/gitgator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbiederman18-ops/TKSim` | GITHUB | Größe: 0 IPs |
| `rabol/cosmic-ext-nas-folder-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikolavladimirmilicevic/ttny` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Remix-Media/Ether-Remix` | GITHUB | IP-Datei 26d alt |
| `ewlusky/fingerpaint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guymov217/Voxel_arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AJ277/enterprise-cybersecurity-operations-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShxmlyBro/n-one-creations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marica7731/daily-song-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foxoman/retroui` | GITHUB | Größe: 0 IPs |
| `Doanduy09/Duydoan-IPQ-MTK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `torelldan/news-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Olinari/identityhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JefeDavis/k8s-HomeOps` | GITHUB | Größe: 0 IPs |
| `RahulBane08/FlashSquad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KaterinaTzioumari1/MarginNotesAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pentecton/radiotype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giedriuslt/fnb58-firmware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Psantoss26/the-show-verse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amaad-michael/public` | GITHUB | IP-Datei 49d alt |
| `6ze4/Acode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abawer/auto-gw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafael-labs-dev/terminal-elite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasLamirault/sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anshik011/uptoware-restaurant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ta-vroom/rooster` | GITHUB | Größe: 0 IPs |
| `sifen-Tech/GBV-Hackathon-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiluxfnh/zero-day-ids-open-set-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abraham-ukachi/omacontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lydite/lydite` | GITHUB | IP-Datei 76d alt |
| `ankitsagwekar/linux-talkman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CLorat/Tarol-Atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akshay-B15/it-helpdesk-ticketing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shariatissh/Kiosk-MAV` | GITHUB | Größe: 0 IPs |
| `saschagrunert/skydemon-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `petikvx/crackme-writeups` | GITHUB | IP-Datei 106d alt |
| `z354prance/watchpost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akash1677-git/DSEL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ryun1/auto-research-challenge-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anshug/pqc-migration-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `speakerdamage/ljwk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsyasirkhandev/ossclip-ffmpeg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farisalhi/interlude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zombiecowboyOG/Mega-Arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rebelchain/gerbangg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chrisvinsonk/JUST_GET_ME_A_JOB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greywolf42069/CNetAI.solvernet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZolotovTU/engineering-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ganyanentsiyeni-rgb/RYANAI-Automous-Reasioning-Plat-main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LouaySaidani/aws-cicd-security-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rroverab-debug/DEEPTEK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willanthony-wq/pf-autosheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glvno/matryoshka` | GITHUB | Größe: 0 IPs |
| `Christbowel/OSDC` | GITHUB | IP-Datei 49d alt |
| `ThatGuySam/doesitquantum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonwindley/election-booth-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bs-zhao/mod-rot-4` | GITHUB | Größe: 0 IPs |
| `Michvista/TeamApex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forgelinehq/forgeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abyyworld/ros2-grasp-latency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pete-builds/mcp-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ooxxbaby/brain-fabric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericscalibur/Vouch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indocanadian416/CyberDetect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drakestapleton/yang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SergioPacheco/distributed-systems-architect-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheJoniBadCool/PAX-NON-CERTA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t0fox/r2o` | GITHUB | Größe: 0 IPs |
| `stjmelliott/fmcsa-2026-us-carrier-census` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fichin/Ai-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsai2406/ai-soc` | GITHUB | Größe: 0 IPs |
| `amoghnellutla/VinVerdict` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mainman94/multi-k8s-infra` | GITHUB | IP-Datei 28d alt |
| `SunqdXX/dishus` | GITHUB | Größe: 0 IPs |
| `gseker08/modulix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edudocck/typststudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitgithan/clipestry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erotemic/shufflemath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frederico-kluser/som-webcore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `totalknowledge/sulfur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murilobellatini/oncall-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bilawalsidhu/gods-eye-view` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pondsi/FWArmy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nirobsmh/huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gokulkrishnan99/HealTriage-QA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pppang0043/llm-deck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sahilparekh/reya-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adminweighty/rightproperty365backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warrenboswell/laravel-ai-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowfox-rubait/lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seeARMS/keystone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dcmk1mr2/fhtdma-lora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OlenaYazykova/ai-engineering-course` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tanguille/cluster` | GITHUB | Größe: 0 IPs |
| `triageagent-dev/spot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sragvi08/sentinel-eval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Malwa-re/HashHackV2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hccfk980062/Project_LLMAttackDefense` | GITHUB | IP-Datei 41d alt |
| `stamparm/trails` | GITHUB | Overlap zu gering: 0.5% |
| `Slyer25/VanillaSmartLoot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SumedhDawadi/Splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pursae/pursae` | GITHUB | IP-Datei 39d alt |
| `BGLMarketing/tippingpointlearn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pipo-cybersecurity/wazuh-windows-security-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siyathsathnidu99/siyathsathnidu99` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumadigitalacademy-hub/ruma-news-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JesseBrown1980/yang-mills-4-dimensional-continum-proof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elsfa7-110/sefoXhunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcldr/tadoru` | GITHUB | Größe: 0 IPs |
| `quincytrader12/Orderflow-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ba0f3/wafguard` | GITHUB | Größe: 0 IPs |
| `buddhsen-tripathi/nudge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Poojithasony/Tata-Play-Customer-Analytics-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bradlinder/RTVS3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stumbras/ea-exam-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crdffrance/KyberVault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jebrandao/cybermap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pauras16/Wazuh-SIEM-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Exikle/home-infra` | GITHUB | Größe: 0 IPs |
| `sonariumapp/sonarium` | GITHUB | Größe: 0 IPs |
| `dinankarparmar1/dropout-algo-starter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MontarxDev/wingman-download` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MontarxDev/wingman` | GITHUB | IP-Datei 28d alt |
| `GeneralizedAbstractNonsense/Claife` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarckan/daily-ai-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `invertedworld/coast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khzaw/rangoonpulse` | GITHUB | IP-Datei 79d alt |
| `nergisRahimzade/Echooo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `therealkiranda/hostpanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stolid58605spring/Neo-Junk-City-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamzaanaveeedd-byte/Billu-Bhayankar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soin8293/linux-kernel-patches` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myriamcharfeddine/aireadi-clinical-profiles-cgm` | GITHUB | IP-Datei 46d alt |
| `chili1444tonsils/Pastebin-Scraper-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S0290/MHA-Story-Router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Savi-Swar/exchange-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZAFRI-UX/Lab-5-Week-6-Room-404-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CuddleBear92/StashDDL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-hyperscale-agent-meta-harness` | GITHUB | IP-Datei 22d alt |
| `ZAFRI-UX/VA-Project-Bluemoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aurora-Viewer/Aurora-Viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShadowWolf-49/ESP32-RemoteKeyfob` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiccardoRomano9/fantasquama-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `druid123/quasar` | GITHUB | Größe: 0 IPs |
| `EDSA-Mateus/EDSB26_06` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikoloz-museliani/GFM-AI-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NextTechCareer/verified-tech-scholarships-and-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `martinmaricak/plaud-automatic-recording-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nftkingiii/parallax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Muhammedfadish/Car-rental` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Romr35/ile-de-depart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xX-its-amit-Xx/functionfollowsform` | GITHUB | Größe: 0 IPs |
| `abdulazeem-m0uneer/senior-developer-arsenal` | GITHUB | Größe: 0 IPs |
| `jaugustodev/rastrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ASCEL6251/AscelStackApi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hmepas/obi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ibrahims168/masia-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberZirkus/CyberZirkus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lubobill1990/longarm` | GITHUB | IP-Datei 32d alt |
| `stuartpringle/loreport-statamic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ervivekumrao/Agentic-inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yaenoch/computer-engineers-zombie-apocalypse-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amini8/9ns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Entrext-main/Thirdline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mobinabinshun-beep/mobinabinshun-beep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coronahernandezs931-cloud/TesorerIA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaredvv/gnmi-telemetry-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nexthop-ai/openpsirt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DEEP639936/AttendX-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cauamd/land-verde` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjdunlap/neo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bin45042-lgtm/solana-new-pool-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Habibakhan77/University-of-swat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jorg3L3on/plania` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reidugxd/TrueSignal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himnay/learning-mtls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MCVSAID/mcvsaid-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LancasterAgentic/devops-security-mcp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thawkins/codemason` | GITHUB | Größe: 0 IPs |
| `yishengsss/luci-app-liushu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abcbis1234-creator/Ai-Agent-Metropolis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amaraciuri/vaglio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshpandeyz/SentinelOps-AI` | GITHUB | Größe: 0 IPs |
| `destroyer100-coder/geeta-university-discussion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcello-pichini/ai-science-tracker` | GITHUB | Größe: 0 IPs |
| `rohitkf/rim-church-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Newcastletek/ghostvault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaxSidePj/CrptRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nftkingiii/lookout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhungTNT/viphish-m1-tracker` | GITHUB | Größe: 1 IPs |
| `metacog-osint/cordon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbourdeau/cyphersolver` | GITHUB | Größe: 0 IPs |
| `QDHShamiro/Wisply` | GITHUB | Größe: 0 IPs |
| `SWFTstudios/learn-french` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MidknightLN/BDO-Solare-Overlay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadalisaim/portfolio-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `involvex/kiln` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `impsik/linux-central-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xpoudy/free-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai2humanize-blip/resource-hub-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anish2804/tripwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getdovy/dovy-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tushar-Bhowal/dossier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhnovice/AnuvachAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alirezalfgpt7/parspolad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheAlsaadi/SoireeHost` | GITHUB | Größe: 0 IPs |
| `keo-sudo/ShadowAudit.API` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nesap/synthdata-python-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChakyDev00/vrtic_panoramica` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Graf3x/unifi-mcp` | GITHUB | Größe: 0 IPs |
| `NaMax66/jungle-chess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaskaintel/alaskaintel-json` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/agentmesh` | GITHUB | IP-Datei 57d alt |
| `quakfoolee-dotcom/chmltech-website` | GITHUB | Größe: 0 IPs |
| `alpaslan-exe/Software_engineering_1_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mutiesolomwi-stack/Eduquench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdelrady10/GoodThingsDelivered` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `birkschmithuesen/cothinker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sancilo/thunai-landingpage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tobilinz/podman-starter` | GITHUB | Größe: 0 IPs |
| `agenticai-fde/Guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `delimits84698tingling/Skyclimbers-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mming-liu/nexus-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Van1841/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stoppedwumm/WII-UU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bullemer/score67-de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `melwinguzman33-sys/COM30_Parcial2_Guzman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiaobaifly7/dsh-codex-conductor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lex1142/Marlia-Disk-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heatwaveqc/Tyr-Economy` | GITHUB | Größe: 0 IPs |
| `gcpino/c-esp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NekonicoNeko/webarchived_tweet_downloader_repair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SunilGhargaonkar/investment-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `souravmalviya/bilty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `receh0910/dd-lens-solana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UncleJS/tool_wireshark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ACDevkit/Kerosene` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tanmay-Mhatre/rawjobs-directory` | GITHUB | IP-Datei 51d alt |
| `smartprogrammer93/reemco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valusoft2026/valu-shield-data` | GITHUB | Größe: 0 IPs |
| `particledots/Zeitlogik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drscrewdriver/dsh-perm-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cameron359606/logscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dudushi/phd-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `princejain756/payproof-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vmitenev12-eng/CityRegions-RealEstate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyanRanye/Egg-Instant-Messaging` | GITHUB | Größe: 0 IPs |
| `yschimke/okhttp-testbed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Senka07/templeos-session` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anna-SAP/TubeMuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MingshanHe/Kero-app` | GITHUB | Größe: 0 IPs |
| `Creskendoll/notefy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vdribeiro/AppBuilder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arunbhatt2010/truthloop-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctrlpi/homebridge-ctrlpi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctrlpi/ctrlpi-matter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carverauto/serviceradar` | GITHUB | IP-Datei 116d alt |
| `davidedg/guida-fedora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blandest-liner22392/Curious-Sorceress-Grimoire-Of-Sex-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `creamlike1024/openwrt-balanstech-b78` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lxe/ferrite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qfiber/q-pbx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AMOzm/creative-preset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muji29-coder/Own` | GITHUB | Größe: 0 IPs |
| `rishikaray20/TriageBridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kassoulet/lintlint` | GITHUB | Größe: 0 IPs |
| `SiddhamShah972/Quant-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudiptacmd/homedroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAKSHI141105/yubi-challenge-argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usmanmughal96/analog-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayushxt25/AegisQA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pwyhack/gaia-dr4-3529448096281322368` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p2pool-starter-stack/rigforge` | GITHUB | Größe: 0 IPs |
| `Aarception/Mo-information-security-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frieshimself-cpu/snipetech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mido509/dino-survival` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AS76/SiteAssistant` | GITHUB | Größe: 0 IPs |
| `deepmittal0/cloud-monitoring-and-incident-response-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arngory/niko-resolvers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabersmash1412/singapore-internship-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XuyueZhang2001/InspirationSeeds-ext` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actions-fyi/tunsel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coe90210/Revali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brunnels/home-ops` | GITHUB | IP-Datei 146d alt |
| `dhilanclaude/vibeboard` | GITHUB | IP-Datei 1076d alt |
| `openprx/sylvode` | GITHUB | Größe: 0 IPs |
| `rustfs/auto-testing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onedr0p/home-ops` | GITHUB | Größe: 0 IPs |
| `erwanbr/Carnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farena-ai/noetrel` | GITHUB | IP-Datei 38d alt |
| `chrischall/warapp-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alainszerdahelyi/tdai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acesso/fh1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amex-32/noctule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beepboop2025/narcoscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `espolo/cyber-info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vile-sudo/deep-microcap-screener` | GITHUB | IP-Datei 70d alt |
| `ojolebankole-cloud/Connectly-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UShouldRun/ebpf-netsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mclbautista/t6-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumieregiurare-ops/newsites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eyeoverthink/fraymus-logic-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffctl/zeroday` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clanker25/ChatTTS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `invizen/pulsemon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CraftCamp1/coingecko-longtail-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justusjz/weft` | GITHUB | Größe: 0 IPs |
| `chid617209-diviner/Away-From-Home-VN-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `machinarii/ValetKey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaizensx/form-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielmely/KashSniper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yoyoblair333-wq/verdict` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opentidehq/presentations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadhamoud/zyenos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `derHofib/DRK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foamrider/foamy-lock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mak777uh/marfagenez` | GITHUB | Größe: 0 IPs |
| `SiteQ8/Raed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17yyamada-tech/dealwire_dailyupdate` | GITHUB | Größe: 0 IPs |
| `legroomshieing40687/Midnight-Channel-Revival` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abut93390-jaundice/Online-404-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Team-Visored/Team-Visored` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minibike522wilds/EXODUS-Leaked-Dev-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `volguzov/intellectual_data_analysis_team2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fullstackgtm/canon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hbauzan/lenovo-ubuntu-server-bootstrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/telemavix-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Panmoni/preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xwtk/hmg_nemesis` | GITHUB | Größe: 0 IPs |
| `AndroidEnthusiast/Wishlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GauranshMathur/Homelab` | GITHUB | IP-Datei 62d alt |
| `RyHolos/learning-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARN-004/security-ai-journey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chpc-tech-eval/purple-teama-scc26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bbawj/tt-voltage-profile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minhhung19872002/BlueMail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gvitolocs/startim1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ymorningstar/CodePulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaihanPratama-cyber/sentra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avasol/aedelgard-memory-gauntlet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tobias-weiss-ai-xr/quantum-computing-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syther069/hashfront` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabbir420haha/link3-iptv-auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `db9979/wibosim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tulshisiddhi-boop/vecnest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootlyhq/terraform-provider-rootly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taneeshpatel/YUBI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `General-Catalyst-Team-11/hackathon-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbelQ11/project-2501` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nasenov/homelab` | GITHUB | Größe: 0 IPs |
| `mago-foundation/mago-ski` | GITHUB | Größe: 0 IPs |
| `Robs99L/RBAuctionTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PauseAI/pfp-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pental-io/report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prthm-G/operator-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teazel-lab/custos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clementvidon/git-resilience` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SMVie/WinManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GHLists/new-cves` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamiemills/koala-jump` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rknightion/graph2otel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rastraub/goodnews-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FardanHadafi/Authentication-Authorization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `borestad/static-binaries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhanuskarthi/Hydramind` | GITHUB | Größe: 0 IPs |
| `phytometrics/phenopaper-colab-notebooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tstefan-ws/deaddrop-hunter` | GITHUB | Overlap zu gering: 0.0% |
| `beafn28/binoracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divyanshchourey/SentinelIOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForAllCodeSouls/hotspot-panel-magisk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `triwahyu45/SCRIBE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fleetdm/fleet` | GITHUB | IP-Datei 136d alt |
| `Sadrasa833/RoadLine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sehoual55-lab/iptv-turkey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonararadhya/KaliToolkit` | GITHUB | IP-Datei 217d alt |
| `konjir/kolab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thpiron/ai-context-share` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelLHuber/dszig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduardo-lopezf/urlkitplatform` | GITHUB | IP-Datei 25d alt |
| `jonahgcarpenter/oswald-homelab` | GITHUB | IP-Datei 169d alt |
| `bntly-hckpck/bntly-hckpck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotcomscripts/k8s-gitops` | GITHUB | IP-Datei 200d alt |
| `NexSideloading/certificates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankaboot-source/boucle.dev` | GITHUB | IP-Datei 100d alt |
| `Blackleets/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viaumarketing/hockeyweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karthik3540/ADVERSAX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rk110038/compbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paullorb/lacordobesa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anisayari/voisin-partage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/GitHub-Trending` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryankhanna1409/A.E.T.H.E.R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Absurd28/Phagos_Antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nitishk1-hub/CP-Panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iilmchat/ai-chess-annotator` | GITHUB | IP-Datei 33d alt |
| `tobias-weiss-ai-xr/eyetracking-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitwithmasum/Aurora-Planet-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reheight/Umbra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deepikam-21/mailshield-email-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowskeleton/snowdoku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abrartam7869-hub/Customer-Churn-Analysis-Exploration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr4iser90/design-prompt-collection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freeosintmaper/osint-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yangziran/r8500-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rayyanz/CS5005_G14_E4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yluo5820/DRL-dppo-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sat217/Automated-Alert-Enrichment-Triage-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stnolting/neorv32` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webstockid/webstockid.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashin-06/Ashin-06` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyushR64/netguard-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alex193a/Root-My-Pixel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darsaliq00/doorman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seraphine-lore/seraphine-lore.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deedee-ops/home-ops` | GITHUB | IP-Datei 35d alt |
| `Pawdroid/Free-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waynehamadi/gtm-api-benchmarks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiahaoc040-ai/veriflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arpia97/AMQToursGatcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sniffdog-dev/SniffDog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mchestr/home-cluster` | GITHUB | IP-Datei 51d alt |
| `Ranta2025/mipyme-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AxiomsAwake/web` | GITHUB | IP-Datei 54d alt |
| `nertwork/nertwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arjunkahar02111-alt/api-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sundries-634galling/INTERNS-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warmada-jobs/san-francisco-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hostelry-50-bristled/Abyss-Hunter-Lust-Awakening-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DSIC-Research/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmpsec/osctrl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peej11/homelab` | GITHUB | IP-Datei 147d alt |
| `szinn/k8s-homelab` | GITHUB | Größe: 0 IPs |
| `LIKITHSJ/evasight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bobo2005/PulseTrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sherifabdlnaby/elastdocker` | GITHUB | Größe: 0 IPs |
| `sanjxi/ids-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NelsonPython/publications` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lerjtl/Testfree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warmada-jobs/software-engineering-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clarknova99/pi-talos` | GITHUB | IP-Datei 347d alt |
| `aadesh-2006/MockAPILab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericericsw/eric-s-SmartSearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pforret/glennr-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axeII/home-ops` | GITHUB | IP-Datei 27d alt |
| `iamvivekkaushik/WrtPulse` | GITHUB | IP-Datei 31d alt |
| `ImBiagio/languorino` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZaidX88/sluice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warmada-jobs/remote-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomJoly/mini-soc-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olonok69/graimatter_ML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xaviercallens/HiveMind` | GITHUB | IP-Datei 34d alt |
| `faiisalaziz/ModernCloset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BajanBob/BlackSwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kerollosmm/church-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cipher387/osint_stuff_tool_collection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alphal00p/rustred` | GITHUB | Größe: 0 IPs |
| `dtsunami/baffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikitjoshi05-cmd/Adversarial-Market-Making-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5563-jp/lanewright` | GITHUB | Größe: 0 IPs |
| `jessuppi/thai-visa-centre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhupi820970/pro-edit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MauriceIsrael/archinex` | GITHUB | Größe: 0 IPs |
| `Kokonut-dev/Vault-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saunters7prune/Sex-Idler-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jordigilh/kubernaut` | GITHUB | IP-Datei 450d alt |
| `writeCasually/deepseek-harness-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johndesanya/threatlens` | GITHUB | Klon-Verdacht: 99.0% |
| `namandhakad712/Subterra-SAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aboda/viditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrielcosi/home-ops` | GITHUB | Größe: 0 IPs |
| `Mqhnish/arbpercept` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ImoutoHeaven/pi-leviathan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vulnogram/Vulnogram.github.io` | GITHUB | Größe: 0 IPs |
| `JimDoodling/RustRig` | GITHUB | Größe: 0 IPs |
| `alexandreparente/emi-pwa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ridd1kulusC0d3r/LLmInjection` | GITHUB | IP-Datei 59d alt |
| `Feruz-Nasriddinov/veelcode-back` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/blackout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruzickap/container-image-scans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wimpysworld/deb-get` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OnixResearch/inference-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hutchx86/diy-port` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mumuhaha487/gemini-to-gemini` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akamai/cli-eaa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olegzhr/altprobe` | GITHUB | IP-Datei 38d alt |
| `demisto/content` | GITHUB | IP-Datei 275d alt |
| `gregordinary/device-ref` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberCTF/cicd-goat-dodo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FrizzleM/SideInstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hutchx86/diy-key` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ttabakagroup/kodiak-cleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JinnZ2/study-aperture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhruvil2311/tmt-demand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `junpayment/blindforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sundries-634galling/Mirage-Rebellion-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vichhaiyserey/secdiagram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aiwithrakshi-dev/reel-engine` | GITHUB | Größe: 0 IPs |
| `jmanaloo/CybersecurityHomeLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tholinka/home-ops` | GITHUB | Größe: 0 IPs |
| `juliocataldo/cybersecurity-expert-roadmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HansGlorias/camoufox-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RicardoNightVide/talking-head-video-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viniciusvasconceloss/sessao-a-dois` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infoohangwacommunity-ctrl/WAXPREP-VERSION-UNKNOWN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thegamersvibe/relax-coach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xXLoneWolf589Xx/snoop-recon-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tjmustard/Eta-TSOpt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `requiredtruth/igneos.systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zzzteph/low-hanging-vulns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `preetii-pr/TRINETRA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `renat0z3r0/github-cyber-trends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nadun2009/Roblox-Cinematic-Orbit-Camera-Studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iishwar/sih_2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `che246/ddy2panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MOHDBILA/minecraft-autowindowsize-mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QYG-EC/2026_UL_Infantry_Gimbal_zbzbz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endend2003-cmd/Tactical-Matrix-Console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nateships/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/vis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tscibilia/home-ops` | GITHUB | Größe: 0 IPs |
| `johnweldon/unifi-scheduler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dewasurya16/GUARDIAN-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apache/magpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ITACHI1061/Cinebench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oscaromeu/home-ops` | GITHUB | IP-Datei 88d alt |
| `Shaksperio/3xplore-MCR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osty-dev/supply-chain-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pokter-xyz/pokter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VuqaraMustafayeva/Code-Academy-Cybersecurity-Final-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrPcGamerYT/Antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FluorineOS/apt-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alexsaphir/Talos-Flux` | GITHUB | IP-Datei 626d alt |
| `jfroy/flatops` | GITHUB | IP-Datei 203d alt |
| `AnouarVision/riscv-assembly-exercises` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ariefrisn/xun-drivers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AppThreat/vulnerability-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CAshad0w/SecurityOnion_with_Cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ihrtkaii/test-1` | GITHUB | IP-Datei 158d alt |
| `kozhev/sherlog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xlionjuan/ntpd-rs-repos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dpusta/telstra-5g-modem-2` | GITHUB | Größe: 0 IPs |
| `TimStewartJ/lululemon-mirror-repurpose` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devbhargav10/Cisco-Secure-Access` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WZer0/BiliNostalgicPlayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `melon1971/tcl-and-other-files` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,838 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 1,600 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 1,618 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 462 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 281 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 198 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 16,934 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,330 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,719 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 6,978 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,351 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,230 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 209 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 511 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 52,471 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,099 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,508 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,387 | 0.2% | 36 | 2026-07-05 |
| `xploits3c_vortex` | GITHUB | 348 | 68.1% | 21 | 2026-12-05 |
| `cbuijs_accomplist` | GITHUB | 110,730 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,066 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 499,127 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,375 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 79,265 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 330,520 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 247,349 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,406 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 581 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,019 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,617 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,294 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,769 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,153 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 471 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,933 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `solproxy_sol_free_proxy_list` | GITHUB | 725 | 90.5% | 11 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,964 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 23,568 | 0.9% | 9 | 2026-12-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,238 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,892 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 4 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 103 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 98 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 139 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 61,371 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 146,388 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,537 | 48.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 182,154 | 64.5% | 0 | 2026-05-30 |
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
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,469 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 9,229 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,709 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,125 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 48,252 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,296 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,072 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,148 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 199 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,804 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,248 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,124 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,326 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,005 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 390 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,698 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 344 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `olizimmermann_decoyra_threatfeed_nginx_deny` | GITHUB | 1,062 | 66.7% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |

---
*Generiert: 2026-12-05 19:56 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 0.8 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 3.2 min |
| Kandidaten bewerten | 7.7 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,346 |
| 3-Vorfilter | 5,991 |
| 4-Pruefplatz | 2,919 |
| 5-Bewertung | 1,267 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 330 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 200 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 169 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 110 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 81 |
| 1-Suche | Ausschluss-Stichwort 'country' | 65 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,044 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,544 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 814 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 225 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 148 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 133 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,919 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 1,049 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 108 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 95 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 6 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 3 |
| 5-Bewertung | ANGENOMMEN | 2 |