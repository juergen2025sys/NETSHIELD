# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 22:05 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 9 |
| Kandidaten gesamt | **13427** |
| davon GitHub (Topics+Code) | **13257** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2219** |
| Tools/Libraries vor Eval gefiltert | **620** |
| davon Hard-Reject (awesome-Liste etc.) | **226** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6982** |
| Vorfilter: DI-/IoC-Bibliotheken | **61** |
| EVAL-Kandidaten (nach Stratifizierung) | **231** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **231** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **229** |
| Neu angenommene Feed-Dateien | **4** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **213** |
| Abgelehnte Repositories (dieser Run) | **229** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **217** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **174561** |
| SQLite-Refresh-Cache-Hits | **206/214** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **135** |
| Repo zu alt (>30d) | **42** |
| IP-Datei veraltet (>21d, Proxy >5d) | **38** |
| Falsche Größe (<30 / >2,000,000 IPs) | **12** |
| Sonstige | **2** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `maximewewer_heimdallblocklists_prod_data_shield_ipv4_blocklist_aa` | [MaximeWewer/HeimdallBlocklists](https://github.com/MaximeWewer/HeimdallBlocklists) | GITHUB | 108,822 | 82.1% | 0.0% | 4 | 🆕 NEU |
| `aptwatcher_aptwatch` | [aptwatcher/aptwatch](https://github.com/aptwatcher/aptwatch) | GITHUB | 593,064 | 4.5% | 0.0% | 5 | 🆕 NEU |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | [aptwatcher/aptwatch](https://github.com/aptwatcher/aptwatch) | GITHUB | 13,514 | 1.1% | 0.0% | 5 | 🆕 NEU |
| `aptwatcher_aptwatch_aptw_apt_ips_medium` | [aptwatcher/aptwatch](https://github.com/aptwatcher/aptwatch) | GITHUB | 9,847 | 1.1% | 0.0% | 5 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NethServer/nethsecurity` | GITHUB | IP-Datei 74d alt |
| `wolffcatskyy/crowdsec-unifi-parser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SHAdd0WTAka/Zen-Ai-Pentest` | GITHUB | IP-Datei 267d alt |
| `xzcrpw/blackwall` | GITHUB | Zu alt: 226d |
| `P3t3rp4rk3r/Threat_Intelligence` | GITHUB | Zu alt: 905d |
| `ressl/mcp-firewall` | GITHUB | Zu alt: 81d |
| `cloudfieldcz/shieldoo-gate` | GITHUB | IP-Datei 240d alt |
| `winter0x11/Cyber-Threat-Intelligence` | GITHUB | Zu alt: 201d |
| `jbrahy/nexguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UmarFarooqueJi/SafeSignal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReuxM13/prefixopt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SwagataGhosh7/TrustGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulveillard/cybersecurity-threat-intelligence` | GITHUB | Zu alt: 153d |
| `komalgavade504-bot/CloudSentinel-AI` | GITHUB | Zu alt: 57d |
| `mthamil107/prompt-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shri47vidya/Development-of-Interactive-Cyber-Threat-Visualization-Dashboard-` | GITHUB | Zu alt: 272d |
| `2pidata/openclaw-security-guard` | GITHUB | Zu alt: 226d |
| `RonitPG19/AI-phishing-detection` | GITHUB | Zu alt: 188d |
| `PrakhidhaChawdhury/threat-radar` | GITHUB | Zu alt: 98d |
| `abdulrahim-ramadan/oranovix-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veddegre/signaltrace` | GITHUB | Zu alt: 168d |
| `akshithnallaginnela/shield-insight-labs` | GITHUB | Zu alt: 96d |
| `HuffmanMainNode/OIF-Cyber-Intelligence` | GITHUB | Größe: 0 IPs |
| `matchylabs/matchy-wireshark-plugin` | GITHUB | Zu alt: 140d |
| `tusharr-mishra/malintent-llm-firewall` | GITHUB | Zu alt: 127d |
| `westackai/glassworm-scanner` | GITHUB | Zu alt: 100d |
| `EFI-Demo/Endpoint-Forecasting-and-Interpreting` | GITHUB | Zu alt: 1201d |
| `eyalmazuz/ThreatIntelligenceCorpus` | GITHUB | Zu alt: 2800d |
| `camillobruni/pygirl` | GITHUB | Zu alt: 5169d |
| `cwbae10-purdue/CTI-EACL24` | GITHUB | Zu alt: 957d |
| `mukeshdani/Dev` | GITHUB | IP-Datei 65d alt |
| `thepian/pypy` | GITHUB | Zu alt: 5969d |
| `i2p/i2p.website` | GITHUB | IP-Datei 34d alt |
| `woodrow/pyoac` | GITHUB | Zu alt: 3912d |
| `mushfiqur47/test` | GITHUB | Zu alt: 2747d |
| `paskma/pypy-sc` | GITHUB | Zu alt: 5185d |
| `sdesalas/community-rules-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sameerwalikar/cybersheild-ai` | GITHUB | Zu alt: 126d |
| `johnzilla/cipherpost` | GITHUB | Zu alt: 108d |
| `johestephan/CTI-Toolbox` | GITHUB | Zu alt: 103d |
| `SamNet-dev/MTProxyMax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techenthusiast167/D4rk_Intel-OSINT-Investigative-Toolkit` | GITHUB | Zu alt: 97d |
| `ColDog5044/UniFi-Threat-Intelligence-IOCs` | GITHUB | Zu alt: 269d |
| `paulveillard/cybersecurity-malware-analysis` | GITHUB | Zu alt: 1366d |
| `carbon-evolution/osiris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexgreensh/repo-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `martidu4/honey-ai` | GITHUB | IP-Datei 163d alt |
| `garethcheyne/ghostwire-proxy` | GITHUB | IP-Datei 31d alt |
| `Prashant9998/AI-Gardian-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shaikh-Aman-github/Threat-Intelligence-Aggregator-Non-AI-` | GITHUB | Zu alt: 153d |
| `x-o-r-r-o/Pi-Hole-Block-Lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damianfraszczak/phishing-web-collector` | GITHUB | Zu alt: 350d |
| `tatsuikeda/pfsense-audit-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahdiHedhli/vedetta` | GITHUB | IP-Datei 143d alt |
| `pduggusa/dugganusa-edge-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arn-c0de/GDEF-L1NK` | GITHUB | Zu alt: 181d |
| `charlestephen/dns-ip-list-chunker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infowolfe/exabgp-edgerouter` | GITHUB | Zu alt: 3962d |
| `masaleem-oss/Fengard` | GITHUB | IP-Datei 51d alt |
| `jeffmcfadden/distractions-firewall` | GITHUB | Zu alt: 3433d |
| `rom/tarpit-honeypot` | GITHUB | IP-Datei 23d alt |
| `Darknode-Official/darknode-web` | GITHUB | Klon-Verdacht: 100.0% |
| `TeamStarWolf/TeamStarWolf` | GITHUB | Größe: 0 IPs |
| `DetectionFlow/analysing-attack-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juergen2025sys/NETSHIELD` | GITHUB | Feed-Datei zu gross |
| `Entware/entware-packages` | GITHUB | IP-Datei 872d alt |
| `curbengh/botnet-filter` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `Monster-Spawned-Studios/SentinelSpawn` | GITHUB | Zu alt: 166d |
| `hlfixer/PLY-Home` | GITHUB | Zu alt: 636d |
| `Wok3b/openwrt-secure-gateway` | GITHUB | Zu alt: 55d |
| `rsyuzyov/rdpkeeper` | GITHUB | Zu alt: 101d |
| `sfeakes/ipfire-scripts` | GITHUB | Zu alt: 1761d |
| `plabayo/rama` | GITHUB | IP-Datei 52d alt |
| `julioliraup/Antiphishing` | GITHUB | Größe: 0 IPs |
| `firehol/update-ipsets` | GITHUB | Zu alt: 49d |
| `timfprogs/ipfblocklist` | GITHUB | Zu alt: 2035d |
| `christophe0/nft-block` | GITHUB | Zu alt: 37d |
| `EliasMarine/NetTap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zarguell/tia-n-list` | GITHUB | Größe: 0 IPs |
| `midwayjs/midway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsedio/tsed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reactiveui/splat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevTeam/Pure.DI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farseer-go/fs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bingcool/swoolefy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelfgx/DotNetCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwemuorg/mwemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zazoomauro/node-dependency-injection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eggjs/tegg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modern-python/that-depends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dry-rb/dry-auto_inject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `today-tech/today-infrastructure` | GITHUB | IP-Datei 323d alt |
| `MotherSphere/NIKKE-Launcher-Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vercube/vercube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scanurag/FoodFrenzy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `assafkip/investigators-copilot` | GITHUB | IP-Datei 228d alt |
| `iorate/ublacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruddernation-Designs/Adobe-URL-Block-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipverse/as-ip-blocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirrormode/mirror-softcnkiller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gardenfence/blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samber/the-great-gpt-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reginald-Gillespie/Spotify-AI-Band-Blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sun-lite/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VibeTensor/attestix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rainbowdashlabs/reputation-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strongtz/edl-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prometheus-community/fortigate_exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheTaylorLee/AdminToolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fortinet/fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dr4gon123/flasi` | GITHUB | IP-Datei 210d alt |
| `40net-cloud/fortinet-azure-solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bl4ko/netbox-ssot` | GITHUB | Größe: 0 IPs |
| `AsBuiltReport/AsBuiltReport.Fortinet.FortiGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshaymane920/pyFortimanagerAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Reverse-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayoubfaouzi/al-khaser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CalebFenton/simplify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch0pin/medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cecio/USBvalve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strazzere/anti-emulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasThelen/Anti-Debugging` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sadpainy/Stuxnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/blint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0n1cOn3/FluxER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricksonAtHome/blackeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phishingclub/phishingclub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t4d/PhishingKit-Yara-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OspreyProject/Osprey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rivetternregard/acid-test-osint-scam-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beelzebub-labs/beelzebub` | GITHUB | IP-Datei 86d alt |
| `markets/invisible_captcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shmakov/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiskyMH/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulnix0x4/a-better-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DorianChn/shanchuanzhi-agent-canary` | GITHUB | IP-Datei 50d alt |
| `dynatrace-oss/koney` | GITHUB | IP-Datei 335d alt |
| `diamondrubinny/Norea` | GITHUB | Größe: 0 IPs |
| `hedgerow-dev/coldframe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tracebit-com/turingpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adanalvarez/HoneyTrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f6-dfir/Ransomware` | GITHUB | IP-Datei 6d alt |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x00ctrl/CyberSec-Books` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrGoofyDev/ZX-DDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomi-sec/PoC-in-GitHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SIA-IOTechnology/Kittysploit-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FDlucifer/Proxy-Attackchain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xsscx/fuzz` | GITHUB | IP-Datei 3912d alt |
| `spatie/laravel-honeypot` | GITHUB | IP-Datei 79d alt |
| `rickyfazaa/MySPAMBot-OTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Charcoal-SE/SmokeDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `katlogic/solana-arbitrage-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | IP-Datei 23d alt |
| `CristianHilerio25/spam-mail-detector-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codedByCan/Fast_Sms_Bomber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dra-Ganzz/Premium-Call` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickurt/laravel-akismet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/php-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arabhacking/mo-tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonPointer/uBlacklist-Subscription` | GITHUB | Größe: 1 IPs |
| `Ashif4354/StreamStorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Probesys/agentj` | GITHUB | IP-Datei 446d alt |
| `nextcloud/suspicious_login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `future-architect/vuls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lintsinghua/DeepAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awarexone/Agentic-Bug-Hunter` | GITHUB | IP-Datei 37d alt |
| `commixproject/commix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zan8in/afrog` | GITHUB | IP-Datei 336d alt |
| `vulnersCom/nmap-vulners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Armur-Ai/Pentest-Swarm-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kritt-ai/open-kritt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xSteph/pentest-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sec-labs/0security` | GITHUB | Größe: 0 IPs |
| `attify/firmware-analysis-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xalgorix/xalgorix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artifact-keeper/artifact-keeper` | GITHUB | IP-Datei 6d alt |
| `ASCIT31/Dark-Moon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vigolium/vigolium` | GITHUB | Größe: 0 IPs |
| `erkamyaman/safe-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nealbridges/VulnHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hevnsnt/CVEngine` | GITHUB | Größe: 0 IPs |
| `scottsturrock/open-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eraser-dev/eraser` | GITHUB | IP-Datei 1402d alt |
| `nmatt0/moria` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agentgg-dev/agentgg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmatt0/mithril` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sresarehumantoo/ARTEX-CC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanviet12/vbsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sec-labs/foxguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sspsec/Scan-Spring-GO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `403errors/repomind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Corgea/Sighthound` | GITHUB | IP-Datei 36d alt |
| `Amal-David/keyleak-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Secrover/Secrover` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awarexone/public-skills-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akha-security/akca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Agent-Field/sec-af` | GITHUB | IP-Datei 101d alt |
| `mkbhardwas12/pwned-deps` | GITHUB | IP-Datei 208d alt |
| `Fazmin/cve-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootdr-backup/Reconner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lambdasec/frame` | GITHUB | IP-Datei 30d alt |
| `vinceAmstoutz/symfony-security-auditor` | GITHUB | IP-Datei 31d alt |
| `frendysanusi/agent-pentest-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `N45HT/XSSRush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juliensimon/cache-commander` | GITHUB | Größe: 0 IPs |
| `xiabai2008/ruoyi-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaivyy/perseus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `limbowatch/limbowatch` | GITHUB | IP-Datei 24d alt |
| `Ernest-Kosmatko/Netrecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KKloudTarus/synapse-ce` | GITHUB | IP-Datei 65d alt |
| `solanabr/auditor-skill` | GITHUB | IP-Datei 35d alt |
| `halilkirazkaya/pentester-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duriantaco/ravage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awarexone/AXguard` | GITHUB | IP-Datei 74d alt |
| `sfr-development/WonderSuite-Ai-Bug-Bounty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bex-co/bex-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x7AK7/RedVector` | GITHUB | Größe: 0 IPs |
| `tc4dy/CVE-2026-98432-PoC-Exploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xk11z/plutoxAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aryma-f4/gulpsuite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaurakunal/isitsecure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyx-sec/nyx` | GITHUB | IP-Datei 218d alt |
| `votal-ai-hq/ai-red-teaming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anchore/harbor-scanner-adapter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kubewarden/sbomscanner` | GITHUB | IP-Datei 186d alt |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,487 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | GITHUB | 4,172 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,824 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,447 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,873 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_http_anonymous` | GITHUB | 603 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,399 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 826 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_elite` | GITHUB | 610 | 8.5% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl_elite` | GITHUB | 537 | 9.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 292 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,322 | 1.4% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_http` | GITHUB | 6,616 | 1.9% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks4` | GITHUB | 5,194 | 2.0% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks5` | GITHUB | 7,464 | 2.9% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,379 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,501 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,586 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,636 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,207 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 509 | 78.4% | 407 | 2026-11-29 |
| `mrmarble_proxy_list` | GITHUB | 1,224 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 421 | 12.8% | 109 | 2026-11-29 |
| `mohammedcha_proxripper` | GITHUB | 54,201 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,455 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,572 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,249 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,718 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,093 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 138,921 | 0.6% | 20 | 2026-05-28 |
| `bilsectr_sgb_api_bridge` | GITHUB | 16,974 | 5.7% | 9 | 2026-08-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 93,337 | 36.7% | 8 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_emerging_threats` | GITHUB | 577 | 36.7% | 8 | 2026-07-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist_full` | GITHUB | 95,263 | 53.9% | 8 | 2026-11-29 |
| `ankaboot_source_email_open_data` | GITHUB | 499,139 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 102,695 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,416 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 155,949 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 81,248 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 94,716 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 326,479 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 67,127 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 241,613 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 26,350 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 16,023 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 13,640 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,157 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_forums` | GITHUB | 14,470 | 5.5% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,789 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 639 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,318 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,242 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 14,999 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,371 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_attacks_bots` | GITHUB | 1,514 | 29.5% | 10 | 2026-07-06 |
| `configserverapps_service_blocklists_attacks_ssh` | GITHUB | 3,903 | 86.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_abusers_1d` | GITHUB | 5,719 | 4.1% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,073 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 485 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_attacks_imap` | GITHUB | 5,053 | 40.8% | 10 | 2026-07-09 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 2,554 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 9,044 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,225 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 151,665 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_attacks_bruteforce` | GITHUB | 788 | 47.1% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,294 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 5,252 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,799 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 6,302 | 64.3% | 10 | 2026-10-11 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,899 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,734 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blacklist_15d` | GITHUB | 43,203 | 54.2% | 10 | 2026-11-29 |
| `configserverapps_service_blocklists_threat_intelligence` | GITHUB | 29,161 | 37.3% | 10 | 2026-11-29 |
| `configserverapps_service_blocklists_ssh_1d` | GITHUB | 5,059 | 77.1% | 10 | 2026-11-29 |
| `ian_lusule_proxies` | GITHUB | 2,858 | 2.4% | 9 | 2026-07-05 |
| `ian_lusule_proxies_socks5` | GITHUB | 1,554 | 3.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 356,172 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 230,459 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_cidr_agg` | GITHUB | 239,313 | 9.4% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_stale_ip_over_90days` | GITHUB | 206,988 | 4.0% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 747 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 593,064 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,514 | 1.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_medium` | GITHUB | 9,847 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,351 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 112 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,988 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,418 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 102 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 107,830 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,967 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,721 | 69.0% | 4 | 2026-06-28 |
| `maximewewer_heimdallblocklists_prod_data_shield_ipv4_blocklist_aa` | GITHUB | 108,822 | 82.1% | 4 | 2026-11-29 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,119 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 192,864 | 22.4% | 3 | 2026-11-29 |
| `toxyl_ossh_swarm_wordlists` | GITHUB | 32,074 | 68.4% | 1 | 2026-07-14 |
| `infosecuniversity_block_list` | GITHUB | 1,439 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 147,068 | 51.5% | 1 | 2026-10-11 |
| `klonet_it_ip_threat_lists_blocklist_apache` | GITHUB | 9,499 | 9.7% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 42,105 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `aozora_kenzu_threats_collections` | GITHUB | 144,993 | 64.7% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 51,860 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 77,831 | 13.1% | 0 | 2026-05-24 |
| `kraloveckey_ipsets_blocklist_dm_tor` | GITHUB | 7,077 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 144,995 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,169 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 142,311 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_blocklist_net_ua` | GITHUB | 237,582 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_2` | GITHUB | 39,019 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 494 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 16,889 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_3` | GITHUB | 17,537 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_4` | GITHUB | 8,224 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 7,303 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_yoyo_adservers` | GITHUB | 6,614 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_30d` | GITHUB | 3,750 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_30d` | GITHUB | 3,583 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,117 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_5` | GITHUB | 2,966 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,438 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_bds_atif` | GITHUB | 460 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_c2intel_unverified` | GITHUB | 10,461 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_gpf_comics` | GITHUB | 1,003 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_tor_exits` | GITHUB | 1,255 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 994 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 899 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 1,001 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 742 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 956 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_7d` | GITHUB | 1,336 | 40.9% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_iblocklist_onion_router` | GITHUB | 595 | 41.2% | 0 | 2026-07-05 |
| `kraloveckey_ipsets_blocklist_cleantalk_7d` | GITHUB | 1,975 | 4.9% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,459 | 46.7% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_7d` | GITHUB | 978 | 8.1% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 13,018 | 44.4% | 0 | 2026-08-08 |
| `feezony_feezony_ip_inbound_blocklist_split` | GITHUB | 91,704 | 1.3% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | GITHUB | 90,271 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | GITHUB | 91,964 | 2.5% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | GITHUB | 93,305 | 1.4% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | GITHUB | 88,188 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | GITHUB | 93,528 | 1.4% | 0 | 2026-08-09 |
| `taylored_itmail_blacklists` | GITHUB | 111,145 | 5.9% | 0 | 2026-08-09 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,667 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 38,663 | 49.2% | 0 | 2026-08-09 |
| `hezhidong_scanguard` | GITHUB | 323 | 91.3% | 0 | 2026-08-10 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,753 | 2.7% | 0 | 2026-08-10 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_7d` | GITHUB | 1,000 | 5.7% | 0 | 2026-08-11 |
| `theseuss_usom_siber_edl` | GITHUB | 16,420 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,790 | 23.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_all_feed` | GITHUB | 17,208 | 53.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_honeypot_feed` | GITHUB | 10,851 | 46.6% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_nginx_feed` | GITHUB | 3,011 | 71.1% | 0 | 2026-08-12 |
| `zgzyh_malicious_website_detection` | GITHUB | 33,747 | 3.1% | 0 | 2026-08-15 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,032 | 9.3% | 0 | 2026-09-13 |
| `brandontroidl_blocklist` | GITHUB | 2,846 | 67.4% | 0 | 2026-09-24 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 96,560 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 94,926 | 1.9% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | GITHUB | 92,620 | 2.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | GITHUB | 97,124 | 2.1% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 44,658 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc` | GITHUB | 6,798 | 84.6% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 6,730 | 84.4% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_ai_infra` | GITHUB | 2,374 | 76.9% | 0 | 2026-09-25 |
| `brandontroidl_blocklist_all_90d` | GITHUB | 6,083 | 61.9% | 0 | 2026-10-11 |
| `helio4k_bad_ip` | GITHUB | 1,213 | 43.3% | 0 | 2026-10-25 |
| `verkombr_block_list_firewalls` | GITHUB | 958 | 46.9% | 0 | 2026-10-25 |
| `blawoblowa_blackened` | GITHUB | 1,766 | 56.0% | 0 | 2026-11-01 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,097 | 13.1% | 0 | 2026-11-08 |
| `kraloveckey_ipsets_blocklist_secops_tor_exits` | GITHUB | 1,217 | 69.7% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | GITHUB | 156,052 | 1.6% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | GITHUB | 14,642 | 19.8% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 583 | 32.4% | 0 | 2026-11-22 |
| `1birdo_lyrebird_intel` | GITHUB | 6,924 | 67.1% | 0 | 2026-11-29 |
| `nawabs11_terrarium` | GITHUB | 19,176 | 66.3% | 0 | 2026-11-29 |
| `nawabs11_terrarium_ssh_bruteforce` | GITHUB | 8,609 | 80.7% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip_full` | GITHUB | 198,010 | 2.0% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | GITHUB | 144,545 | 0.1% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip` | GITHUB | 1,099 | 57.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,572 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,091 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 137 | 93.4% | 0 | 2026-11-29 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 6,063 | 47.6% | 0 | 2026-11-29 |
| `brandontroidl_blocklist_all_60d` | GITHUB | 2,724 | 56.2% | 0 | 2026-11-29 |
| `blawoblowa_blackened_ip_list` | GITHUB | 1,779 | 40.3% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,737 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,648 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist` | GITHUB | 12,124 | 62.7% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 7,447 | 56.6% | 0 | 2026-11-29 |
| `jotaqc_fail2ban_ip_observations` | GITHUB | 1,568 | 83.0% | 0 | 2026-11-29 |
| `trontech_inc_cyberspf_blocklists` | GITHUB | 544 | 89.0% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,295 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,570 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 5,094 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 12,981 | 74.1% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs_blocklist_high` | GITHUB | 5,178 | 83.8% | 0 | 2026-11-29 |
| `tn3w_opendata` | GITHUB | 1,695 | 77.5% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 22:05 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| Discovery-Graph | 14.2 min |
| GitHub Fresh Discovery | 7.0 min |
| GitLab Discovery | 2.3 min |
| Bestehende Feeds refreshen | 3.9 min |
| Kandidaten bewerten | 1.6 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,657 |
| 3-Vorfilter | 9,882 |
| 4-Pruefplatz | 3,293 |
| 5-Bewertung | 232 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 342 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 322 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 196 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 150 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 142 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 102 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,970 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,634 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 394 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 238 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 224 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 220 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 3,293 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 135 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 42 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 38 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 12 |
| 5-Bewertung | ANGENOMMEN | 2 |
| 5-Bewertung | abgelehnt: Feed-Datei zu gross | 1 |