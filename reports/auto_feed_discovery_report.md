# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 14:01 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 12 |
| Kandidaten gesamt | **11732** |
| davon GitHub (Topics+Code) | **11534** |
| davon GitLab | **198** |
| davon Awesome-Lists | **2444** |
| Tools/Libraries vor Eval gefiltert | **626** |
| davon Hard-Reject (awesome-Liste etc.) | **166** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6130** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **1237** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1224** |
| davon angenommene Repositories | **12** |
| davon abgelehnte Repositories | **1212** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **123** |
| Abgelehnte Repositories (dieser Run) | **1212** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **125** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182401** |
| SQLite-Refresh-Cache-Hits | **97/124** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **977** |
| IP-Datei veraltet (>21d, Proxy >5d) | **110** |
| Falsche Größe (<30 / >2,000,000 IPs) | **100** |
| Sonstige | **18** |
| Repo zu alt (>30d) | **16** |
| Overlap mit HQ-Feeds zu gering (<20%) | **6** |
| Klon-Verdacht (Overlap >95%) | **1** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |
| Download fehlgeschlagen | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `secarchferraroby00_kimengine_threat_feeds` | 854 | 55 % | 0.0 % | 0 T | 118 | 12/14 | 🏅 **HQ-Kandidat** |
| `itorizinsumit01_spec_malicious_ip` | 130 | 41 % | 0.77 % | 0 T | 11 | – | ❌ Overlap 41 % < 55 %; wirkt wie Kopie (kaum eigene IPs); FP 0.77 %; nur 130 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `itorizinsumit01_spec_malicious_ip` | [itorizinsumit01-spec/malicious_ip](https://github.com/itorizinsumit01-spec/malicious_ip) | GITHUB | 130 | 40.8% | 0.77% | 0 | 🆕 NEU |
| `secarchferraroby00_kimengine_threat_feeds` | [SecArchFerraRoby00/kimengine_threat_feeds](https://github.com/SecArchFerraRoby00/kimengine_threat_feeds) | GITHUB | 854 | 55.0% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zarguell/tia-n-list` | GITHUB | Größe: 0 IPs |
| `tinect/general-ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `tinect/general-ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `tinect/general-ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `ding113/surge-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pengelana/blocklist` | GITHUB | Größe: 0 IPs |
| `Aetherinox/csf-firewall` | GITHUB | IP-Datei 429d alt |
| `curbengh/botnet-filter` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `x-o-r-r-o/Pi-Hole-Block-Lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julioliraup/Antiphishing` | GITHUB | Größe: 0 IPs |
| `OrderofChaos33/SINCOR2` | GITHUB | IP-Datei 55d alt |
| `pipelab-org/pipelock` | GITHUB | IP-Datei 140d alt |
| `Vu1nT0tal/yarb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siosios/RPZ-Blocklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Darknode-Official/darknode-web` | GITHUB | Klon-Verdacht: 100.0% |
| `plabayo/rama` | GITHUB | IP-Datei 59d alt |
| `klonet-it/ip-threat-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `klonet-it/ip-threat-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `a-oneil/IntelFeed` | GITHUB | IP-Datei 66d alt |
| `redhat-best-practices-for-k8s/telco-bot` | GITHUB | IP-Datei 324d alt |
| `jp1337/easywall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisco-ai-defense/mcp-scanner` | GITHUB | IP-Datei 316d alt |
| `unheaded/unheaded` | GITHUB | Größe: 0 IPs |
| `meddle-connect/jev-fault-diagnosis-poc` | GITHUB | IP-Datei 72d alt |
| `ctkqiang/warden` | GITHUB | Größe: 3 IPs |
| `shizukutanaka/Muten` | GITHUB | IP-Datei 148d alt |
| `altunelyusuf/SEN0401` | GITHUB | IP-Datei 52d alt |
| `PaloAltoNetworks/Unit42-timely-threat-intel` | GITHUB | IP-Datei 122d alt |
| `martidu4/honey-ai` | GITHUB | IP-Datei 170d alt |
| `mukeshdani/Dev` | GITHUB | IP-Datei 72d alt |
| `TeamStarWolf/TeamStarWolf` | GITHUB | IP-Datei 25d alt |
| `OISF/suricata-intel-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahdiHedhli/vedetta` | GITHUB | IP-Datei 150d alt |
| `iam-py-test/my_filters_001` | GITHUB | IP-Datei 718d alt |
| `cladkins/SIEMBOX` | GITHUB | IP-Datei 131d alt |
| `carbon-evolution/osiris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i2p/i2p.website` | GITHUB | IP-Datei 41d alt |
| `EliasMarine/NetTap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alex8791-cyber/cognithor` | GITHUB | IP-Datei 219d alt |
| `tomkabel/tomabel.ee` | GITHUB | IP-Datei 60d alt |
| `tomkabel/google-botguard-security-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masaleem-oss/Fengard` | GITHUB | IP-Datei 58d alt |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `panguard-ai/panguard-ai` | GITHUB | IP-Datei 176d alt |
| `sdesalas/community-rules-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garethcheyne/ghostwire-proxy` | GITHUB | IP-Datei 38d alt |
| `charlestephen/dns-ip-list-chunker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doker367/Deception-Dystopia` | GITHUB | IP-Datei 37d alt |
| `Prashant9998/AI-Gardian-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolffcatskyy/crowdsec-unifi-parser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `breachnode/log-triage-tool` | GITHUB | IP-Datei 25d alt |
| `Reston2024/local-ai-soc` | GITHUB | IP-Datei 265d alt |
| `TheImortalimp/GEM-OS-MALWARE-DECOMPILE-REVERSE-ENGENEER-HARDENING` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Magisk-Modules-Alt-Repo/StevenBlock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikropsoft/StevenBlock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rom/tarpit-honeypot` | GITHUB | IP-Datei 30d alt |
| `arelove/goliath-siem` | GITHUB | IP-Datei 70d alt |
| `TXT0Law/OrbiCheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamNet-dev/MTProxyMax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiroeorz/kunato` | GITHUB | Größe: 0 IPs |
| `Rani-Maman/Adora` | GITHUB | Zu alt: 91d |
| `Zeeeepa/EmbedXPL-Forge` | GITHUB | Zu alt: 208d |
| `mariot/doc-to-stix` | GITHUB | Zu alt: 50d |
| `mia-nguyen0411/Design03_MalwareDetectionThurTeam02` | GITHUB | Zu alt: 549d |
| `krishlodha12/cyber-intel-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhotonBounce/libaix3` | GITHUB | Zu alt: 153d |
| `masx200/network-speed-dashboard-Cloudflare-preferred-IP-address` | GITHUB | Zu alt: 156d |
| `UnionAkwilogbe/Threat-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexica00/claude-code-ultimate-guide` | GITHUB | Zu alt: 185d |
| `TurtleMcTurtle/claude-code-ultimate-guide` | GITHUB | Zu alt: 148d |
| `oshezaf/sentinelninja` | GITHUB | Zu alt: 33d |
| `pranshxc/KB_BB` | GITHUB | Zu alt: 161d |
| `bdmorin/custom-n8n-rackspace` | GITHUB | Zu alt: 460d |
| `hevnsnt/CVEngine` | GITHUB | IP-Datei 12d alt |
| `dlamb0/f5-llm-visibility` | GITHUB | Zu alt: 83d |
| `opnsense/lang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravishkarathnayaka/Automated-Threat-Intelligence-Aggregator-Feed-Scoring-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarohasapkota/threat-hunt-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreyNoise-Intelligence/gn-research-supplemental-data` | GITHUB | IP-Datei 422d alt |
| `nishu2402/HEAVEN-Autonomous-Penetration-Testing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javierDAW/detection-diary` | GITHUB | IP-Datei 101d alt |
| `fr3dux/dark-threat-radar` | GITHUB | Zu alt: 51d |
| `cannies936/Zaltro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `janetcat1212/my-cf-ip` | GITHUB | Overlap zu gering: 0.0% |
| `grantuall/AI-Blocklist-for-Freetube` | GITHUB | Größe: 0 IPs |
| `OozoraAhiru/ipmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyos0109/bad-bad-ips` | GITHUB | Sammel-Kopie: nur 1.6% eigene IPs (min. 2%) |
| `arbiabani/ros-blocklist` | GITHUB | Größe: 0 IPs |
| `yashashav-dk/fmhy-blocklist` | GITHUB | Größe: 0 IPs |
| `GOD-PL/Mikrotik-Adlist` | GITHUB | Größe: 0 IPs |
| `vovchykbratyk/dns_blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisfelipess/ad-filter-list` | GITHUB | Größe: 0 IPs |
| `mietzen/oisd-blocklist-mirror` | GITHUB | IP-Datei 167d alt |
| `OrgoCreative/Live_Cyber_Attack_Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Intertel-be/mikrotik-blacklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Daniel3752/shmiras-blocklists` | GITHUB | IP-Datei 150d alt |
| `supreme-selva/Elide-threat-intelligence` | GITHUB | Größe: 0 IPs |
| `caiovicentino/jev-risk-check-provider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Managed-Solution-LLC/IP-Security` | GITHUB | IP-Datei 318d alt |
| `dewdmadbro/ip-blocklist-dewd` | GITHUB | Größe: 2073645 IPs |
| `t11z/pan-edl` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `NavonLi/EDL` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `zachlagden/Pi-hole-Optimized-Blocklists` | GITHUB | Größe: 0 IPs |
| `tastydoorian/amazonbot-edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxim-yource/AzureConnectors.IpRange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeanChengN/ip-blacklist` | GITHUB | IP-Datei 601d alt |
| `veilleio/ip-reputation-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kawintan/panos-edl-stevenblack` | GITHUB | Größe: 0 IPs |
| `acquiredsecurity/shodan-c2intel-feed` | GITHUB | Overlap zu gering: 0.3% |
| `chvp-miac/blacklists` | GITHUB | Overlap zu gering: 2.7% |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `OpenFilters/internet-scanners` | GITHUB | IP-Datei 177d alt |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashif4354/StreamStorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2macapp/v2mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokyoxpa3/5G-Proxy-Pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divinelabio/Aegis` | GITHUB | IP-Datei 68d alt |
| `wokhan/WFN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8damon/Blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opnsense/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/cti-transmute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSStingg/SSSing-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edgenative/mikrotik-irrupdater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zilleali/mikrotik-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SynlenceLab/SynlenceRule` | GITHUB | Größe: 0 IPs |
| `yaencn/safeline-helmchart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenairforces/NGL-SPAMMER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `insomnimus/seo-garbage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgzones/apt-cacher-rs` | GITHUB | Größe: 0 IPs |
| `rhamenator/ai-scraping-defense` | GITHUB | IP-Datei 494d alt |
| `openprx/prx-sd` | GITHUB | IP-Datei 259d alt |
| `peterhanily/maccrab` | GITHUB | IP-Datei 204d alt |
| `pokemon-unbound-de/glyphwerk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rosa-Luxemburgstiftung-Berlin/ansible-opnsense-facts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `castle/disposable-phone-numbers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AuxXxilium/ignis-hv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-core-busy/jarvis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrpash89/rulescope-fortigate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wmimo/Wmimo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectNu11/Eric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iankulani/rebellion_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iziedking/Karwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lopes/lantana` | GITHUB | IP-Datei 34d alt |
| `ShinjukuStaition/shinjuku-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ethibox/ansible-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `staack/the-other-dude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solproxy/sol-free-proxy-list` | GITHUB | IP-Datei 6d alt |
| `IGELHARINE/CDPM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainobvious-sec/wazuh-field-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robbin/wanda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prox0959/OmniTriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hal-c2/hal-c2` | GITHUB | IP-Datei 27d alt |
| `mani-moh/pattn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Semazz/SYB-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awei-robot/SwiftBan-Community` | GITHUB | IP-Datei 15d alt |
| `s4wbvnny/burrowed-bofs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yagizakkaya01/uav-cuas-datasets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opena2a-org/a2a-security-examples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doctena-org/octorules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `affinity-ops/OS-Cicada` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikuteto-dev/xgomi` | GITHUB | IP-Datei 105d alt |
| `vile/ofac-sdn-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Data-Unix/MCP-MALTEGO` | GITHUB | IP-Datei 35d alt |
| `Buffetbarko/Universal-Proxy-Config-Parser-` | GITHUB | Größe: 0 IPs |
| `alpha-bet-404/BLINDWIRE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahmanoff6/cyber-resilience-authority` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Synapsecom/aggregated-blacklist-netset` | GITHUB | IP-Datei 24d alt |
| `twsh0305/wxs-go-redirect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MFSGA/Chimera_Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomka700/Minimal-path` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gen0sec/example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIops-tools/Firewall-AIops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tim-ip-check/iphone-socks5-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohithbaggu56-dot/CrowdStrike-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuelba/hotaru` | GITHUB | Größe: 0 IPs |
| `holtmanlakesis-creator/miniature-umbrella` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JeanBaptisteDurand/Agentic_Market_2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xd88dx/afree-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UwUiSky/iYokai-DS-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magda-uk/mitre-attack-mapping` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaiBowie/bowies-assistant` | GITHUB | IP-Datei 26d alt |
| `nexus421/Kovexy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcolusvarghi1997/catalogatore-yu-gi-oh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zubin1398/BrutForce-Minecraft-accounts-mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YCR17/Ayana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmos486/magcubic-hy300-pro-h726-debloat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexraio/XSenseMonAI` | GITHUB | Größe: 0 IPs |
| `nzrmohammad/Remnabot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vishalkhare123/bot-or-not` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cameronpsutcliff/magpie` | GITHUB | Größe: 0 IPs |
| `3vsms/inobi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ingrid-Francis-dfcs/security-investigation-log-analyser` | GITHUB | IP-Datei 24d alt |
| `Dreamdancer100/GLX-Mail-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siriron/palimpsest` | GITHUB | Größe: 0 IPs |
| `ConfortiAngelo/log-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extreme-russian-dsh-fandom/dsh-ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/slogx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chri-hoff/homelab-showcase` | GITHUB | IP-Datei 37d alt |
| `ShinyColorsWiki/mediawiki-extensions-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty4444/crowdsec-dsm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/OPNware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waelGM/wazuh-soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatamiarash7/ipset-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Univers42/invisibility-cloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpplabs/threat-actor-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ar4bnet-MK/interworx-secureworx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doral-Ciberseguridad/Analisis-de-malware-Phishing-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `micahp2/NetworkScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emadol/NetProbe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AUPLA-Labs/loupe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soumik34343434434/kql-detection-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelLarsson/kql-custom-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataKnifeAI/unifi-network-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewtryder/unifi-netwatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fareedfauzi/offensive-ai-intel` | GITHUB | Größe: 0 IPs |
| `bunkerity/bunkerweb-zabbix-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lysari/bluehat-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashbhosale2403/SOC-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MFahadFaisal/AntiGravity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paradigm-threat/relay-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nawabs11/terrarium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GitTimeraider/Looking-Glass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omesh37/honeypot-attacker-fingerprinting` | GITHUB | Größe: 0 IPs |
| `Guarddog-top/mcp-server-guarddog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nagarajant37/Nagarajant37` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vadim3377/Cross_arbitrage_bot` | GITHUB | Größe: 0 IPs |
| `ALEXASUKU/Playerok-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeviOrg/Devi-Discord-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedoc/ip-blocklist` | GITHUB | Format: 29.2% |
| `FrankFBi/projectsAccesProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaskes/llama.cpp_telegram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SuhasJadhavSJ/safeline-waf-attack-mitigation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scarfacemarka/cveprofessor-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shohan1166/ShadowTrace-Shohan-Part` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecH0us3/veripii` | GITHUB | Größe: 0 IPs |
| `shashankedu02/asli-link` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `revaworkspk-dot/ai-reels-bot` | GITHUB | IP-Datei 9d alt |
| `ARMANA06FR/EDL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krystianjwpp/palo-edl-ip` | GITHUB | Sammel-Kopie: nur 0.8% eigene IPs (min. 2%) |
| `juliecarnis-web/edl-cm2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frank-Igbokwe/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlphaCoreICT/Fractal-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedelzeaky85/ja-videos-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dududuK/IP-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexamiryan/res_proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gjayanth634-tech/LinkLens-Ai-phishing-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javiyt/autopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chetan251088/polymarketbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shalevyakobov10-dev/polymarket_paper_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FaresAyadi055/trading_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcaigrp/cipher-toolbox` | GITHUB | IP-Datei 7d alt |
| `mohamedsalama100eg-hash/misp-mitre-attack-tip` | GITHUB | Größe: 0 IPs |
| `reindrops86/Daily-Cyber-Threat-Intelligence-Briefing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leojm7jm9-jpg/polymarket-btc-5m-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stack-shield/scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kumail786/pqcheckup` | GITHUB | Größe: 0 IPs |
| `normahubcc/mcpsheriff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qshiftlabs/qshift` | GITHUB | Größe: 0 IPs |
| `Coinetic-AI-Security/scoop-bucket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yurisilvacontato1392-cmd/auditoria-bruteforce-medusa-kali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aentrepreneur/pentesting-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David9551/soc-splunk-cti-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhendeharsh2-code/login-attempt-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raazdarapp/raazdar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nisanbudhathoki21/soc-noc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `byteByShivam/codealpha-network-intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vimtor/everyrss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshu-xyz-1/trigo-discord-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mathbreder/mailsift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freefiregarcia0211-pixel/vt-scan-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ojaswini-pixie/Phish-Lens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r3dg0d/epoch-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `srisaisohan29/scenario-aware-insider-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyz0816/clearcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneLiteFeatherNET/Lanius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `digfoot22222/splunk-sysmon-endpoint-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alienpentest5963/AlienRACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6r33z3/ros-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ao3575911/botproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alantgoff/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RocX-Network/rocx-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taygos818/fortigate-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephen-barron-cloud/FortiTLDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umairhaider-dev/hookline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1243353366/sentryvane` | GITHUB | IP-Datei 36d alt |
| `JustAundre/shellcam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codingseeker/ravelin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deivermperniah/cyberguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TYFSADIK/netc2-isac-testbed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhamalalaxman/spam-email-detection-nlp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Timikana/rootwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenOzgu/asterisk-gcp-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saizul/wp-login-limit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomvps/vps-first-steps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itefix/ulaknode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csy-11/N.E.K.O.-Auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s3lfcod3r/selfthreatmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ewertonbsilva/Sentinela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dongkeyKong/PurplePi` | GITHUB | Größe: 0 IPs |
| `ishaantaneja/soc-correlation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcybershield/soc-homelab-wazuh-suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vishakha77/Injection-resilient-ai-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freddy-zapata/home-soc-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vladdraghici383/suricata-pfsense.lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-filetypes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuaib778/mikrotik-config-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Th3ABombs/mikr.app-homeassistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngoviet/routeros_ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodePagol/ISP-Billing-inventory-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zortald/netwrench-desktop-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M0NsTeRRR/octodns-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lennysh/lennysh.ip_inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awensiscc/OPNsense-Firewall-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adenjc22/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NewGenSecurity/HomeSecurityLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmk82591/small-office-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushfiq11235/nessus-dmz-security-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loudjeina-Rabahi/opnsense-firewall-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GUAR-NIX/ANDES-HOMELAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Roxas178/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SysriX/access_monitor_ha_integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-configaudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daimik/pfSense-Telegraf-TLS-CA-Fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nfsmw15/dns-mgr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackcharger/home-infrastructure-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gamezaa007/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/caddy-dns-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Croionxx/macos-pfsense-autologin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saintmicha3l/NetView` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wgourley/vps-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsIS-02/zaslon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EDZNET/allclear-whm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adarshmohan29/Gatekeeper` | GITHUB | Größe: 0 IPs |
| `J0hnA/infra-ops-runbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivanorzu/panel-zabbix-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rserag/padval-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/rotating-proxies-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SenseiPrincipalLabel/SenseiPrincipalLabel.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hproxy-com/n8n-nodes-hproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5-routing-lab/iproyal-coupon-code-pricing-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/csharphttp3viaSOCKS5UDP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Biswajit1999/lattice-radiation-twin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prox0959/ShadowTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seccontrol/seccontrol-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadaun-leo/veriguard-wazuh-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coldkernel/openedr-architecture-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberreseller/soc-home-lab-limacharlie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sorcerermedic/nobetci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lipikasree/adaptive-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevji1337/Agentrouter-unified-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skand203/CyberSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ralphare/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmirAlpKocak/LoginRateLimit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LOIC-only-one/gonc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nchant8ylowapple/php-abuse-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erickcano-cpu/log-scanner-abuse-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lihulkoso23/abuse-tracker-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanketpund4046/threat-lens-ioc-correlator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a10-networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackbear/DB-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alvinxsonny/the.binge.library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhed-IT/Cybersecurity-Threat-Intelligence-Analysis-Level-3-Certification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelmoreiraal/-tcc-cti-misp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riyadh1734/ShieldPress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProAdmin007/Poland-Energy-Attack-Visualizer-2025-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzarem01/soc-home-lab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dheeraj880/sentinel-detection-as-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MikeRiveira/unifi-network-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohammad-Mirasadollahi/Attack-Explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `binaryninja/Malware-Knowledge-Graph` | GITHUB | Zu alt: 1096d |
| `alextitonis/fly.ai` | GITHUB | IP-Datei 84d alt |
| `yyoossk/kaihen-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jin66god/workbuddy2api-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misakano7545/workbuddy2api-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HuskerMinion/techo5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Koimsurai/Arke` | GITHUB | Größe: 0 IPs |
| `mitaku/andon` | GITHUB | Größe: 0 IPs |
| `novaspivack/eos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Carter54git/Greates-Games-Decompilations-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fish-under-sea/magpie-purge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonpetriz730-byte/avira-antivirus-pro-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigiAi74/tiktok-accounts-creator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prop11/PZO-Launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaklang/OpenXDR` | GITHUB | IP-Datei 47d alt |
| `Absyar01/hornet-nest-rat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pabelkamalq8/windows-office-activation-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nageshbhaskar2941-boop/shadow-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DahanItamar/DockNest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sorsama/wabcut` | GITHUB | IP-Datei 52d alt |
| `reloop-labs/reloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `budimanjojo/home-cluster` | GITHUB | IP-Datei 303d alt |
| `anthr76/infra` | GITHUB | IP-Datei 371d alt |
| `banodoco/VibeComfy` | GITHUB | IP-Datei 90d alt |
| `openshift/lightspeed-rag-content` | GITHUB | IP-Datei 209d alt |
| `KatrielMoses/voidaccess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `certtools/intelmq` | GITHUB | IP-Datei 3676d alt |
| `GeiserX/Telegram-Archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `l4rm4nd/LinkedInDumper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielmiessler/SecLists` | GITHUB | IP-Datei 2769d alt |
| `cga-harvard/Data_Science_Big_Data_Projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vericle/intellyweave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NPCmillionaire/capitol-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiektoja/steam_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atiilla/gitrecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eth0izzle/the-endorser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snooppr/snoop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sqren/fb-sleep-stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ElevenPaths/FOCA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `six2dez/reconftw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obitouka/InstagramPrivSniffer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taranis-ai/taranis-ai` | GITHUB | Größe: 0 IPs |
| `s0md3v/Orbit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `megadose/holehe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataSploit/datasploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drego85/tosint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smicallef/spiderfoot` | GITHUB | IP-Datei 1706d alt |
| `owasp-amass/amass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeiserX/Wayback-Archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3nock/sub3suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreyNoise-Intelligence/pygreynoise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiektoja/lastfm_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lissy93/personal-security-checklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akamhy/waybackpy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fauvidoTechnologies/PyBrowserAutomation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vognik/maltego-telegram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elmasy-com/columbus` | GITHUB | IP-Datei 1158d alt |
| `FlowingMedia/TimeFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atiilla/OsintEye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amosgansweet/worker-sub` | GITHUB | IP-Datei 496d alt |
| `hiroppy/mf-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gnosia93/tamed-ai-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `70176834-mubeenmurtaza/AI101-ML-Assignment-70176834` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myonathanlinkedin/polyglot-systems-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stoffbergie/site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NipunDhawan2009/Cyber-Trident` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sayandeep0212/Media-Island` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balakodavati123-ops/Website-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daglar-dragomirov/glitchmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdullah-Kamran24/Abdullah-Kamran24` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MansaMusaMogule86/the-privilege-office` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredland/rahlwes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aussierulesdynasties/Afl-auto-battler` | GITHUB | Größe: 0 IPs |
| `Mahesh-kri/BP-Calculator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roughkyo/home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Huckcity/cuerunner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RivoCP/rivocp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bayanilla/CyberTerrainPrioritization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yandrox/antigem-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BierDav/prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pralovesaini/safe_circle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NehemiahK/podcast-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `failuresoul/Educore-LMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hongming351/advance_war_reinforence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icemberg/kavach` | GITHUB | Größe: 0 IPs |
| `Peteranthony1st/PZD-Daisy-Pod-Groovebox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dog-monitor/dog-monitor.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aymeris/nebula-os` | GITHUB | Größe: 0 IPs |
| `gb369rtl/cited-answers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drakestapleton/omega-principia` | GITHUB | Größe: 0 IPs |
| `saurabhgulati1983/ev-charger-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rhodawk-AI/rhodawk-bounty-hunter` | GITHUB | Größe: 0 IPs |
| `MontrealAI/CRYPTOGENESIS` | GITHUB | Größe: 0 IPs |
| `tabish022/tabish022` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manavbardiya281/Ouruboros-Dragon-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamerthSeth/amr-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechanophile/Cyberstorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AsuNnah/NovaDM` | GITHUB | IP-Datei 56d alt |
| `abihaarshadali244-Abisan/LuxuryStay-Hotel-Management-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcsilearn-websites/lms-dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usmanmughal96/analog-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AshenKeep/Glossbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LocalReel/localreel-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlazeXstedbry/Real-Time_Fraud-Detection-Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aspekt19/autoflip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fusing14/RemoteControler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudycelekli/rudycelekli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KrypticKode007/a1b2c3` | GITHUB | Größe: 0 IPs |
| `youseffawzyy27/zero-trust-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JacobGoodchild/rlChess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makkalot/caretz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nosleepman1/andando` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomJamesBW/PiNetMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikhil25803/watchforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syedhassan13/leadpilot-dealcloser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foosint/road-alerts-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tharun-Kumaran/RogueEye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lewei-data/concentric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nitish622003/CheckFirst` | GITHUB | Größe: 0 IPs |
| `fatumon-token/fatumon-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheAlsaadi/SoireeHost` | GITHUB | Größe: 0 IPs |
| `indieweb/wiki` | GITHUB | IP-Datei 25d alt |
| `NickCKH/maia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kiff/cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaqxen/meat-eor-blaster-remastered` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shimoza/tcp-awb` | GITHUB | IP-Datei 55d alt |
| `biswakosh/Workshop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adiunfazed/anvil1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geisera/map-maker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fleurdeur/Schnitt` | GITHUB | IP-Datei 23d alt |
| `yuowoo/session-note` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wekterian1/Greepless` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dlroqa/Super` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nido007-cmyk/Nido` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onerentop/agy-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thawkins/codemason` | GITHUB | Größe: 0 IPs |
| `tinnox-au/tinnox-cms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zcclient/Proxygg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaghavMaheshwari-tech/RaghavMaheshwari-tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `najeebmosab/BankManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seraphine-lore/seraphine-lore.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s0undy/home-ops` | GITHUB | IP-Datei 98d alt |
| `Pxar/resiliencesynch-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serge-mesh/b34f5e993d80` | GITHUB | Größe: 0 IPs |
| `MarkusKeller8200/EduKSX-Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zephyrmeng/AgentMonitor` | GITHUB | Größe: 0 IPs |
| `Khyretos/3dco-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ByGh00st/ByGh00st` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tayane225/ScanVision` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielkrvideo-stack/Delta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kankiturk8770/testWarp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sempitern0/wordpress-foundry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `holovin777/vitia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SynthReaper/Kenri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kinuthzz/mama-njeri.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeaShaman-cyber/theseus-materials-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SanHsien/ai-inbox` | GITHUB | Größe: 0 IPs |
| `iilmchat/ai-chess-annotator` | GITHUB | IP-Datei 34d alt |
| `UIBC/uibc-core` | GITHUB | Größe: 0 IPs |
| `MehrWizard/toloo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tangcy666/STM32ZIT6_Bootloader_IAP_1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jurgenvorbach/1.curriculum.vitae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xcl991/Sitemap-Url-Scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nekonic/fsl-project-mvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepcodecreate/lumenrepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telic-framework/telic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamadhajabbasi-dev/unified-platform-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PninaKlein/cato-ai-support-engineer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17yyamada-tech/dealwire_dailyupdate` | GITHUB | Größe: 0 IPs |
| `dereksparks1982/dkmediawindow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EKuszynski04/ad-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmediatech/argus-tv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muzamildev123/Muzmesh-Creative` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svltanovv/avkzclaude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jumi-ai/jumi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fuvito/termbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emandrr/OSCPv1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sthunaivi-ai/thunaivi-voice-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szymonrychu/agents-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vicfei/dsh-plugin-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WsprOM/TDXHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moselim200/saudi-alz-github-vwan-nva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Corycc3/Delve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moselim200/saudi-alz-github-hub-spoke-nva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dborgards/Mdf4Net` | GITHUB | IP-Datei 47d alt |
| `aymira-g/myliberty-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMartynov/mcp-vulnerabilities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShriyaP1966/tripwire-scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NEWSLabNTU/autoware_isaac_bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doz1324/paper-deep-read-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akash001uts/orderbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidLloydDevelopments/DEC26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ObNitram/excellium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bodrumundenizi-beep/free-ai-video-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guozichaolh/arxiv-2007-06066-linear-arboricity` | GITHUB | Größe: 0 IPs |
| `SangkaAnut/F-CUDA_corr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buspilot-org/rider-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `premsairock0/version-3.5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshu9330/cyberAttack_agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abihf/labhf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LibArea/blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BROCKUGANDA/Terrafield-Atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobmentalconstruct/_MySCREEPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulfayres-dev/EMToolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `md-shafiq-cloud-architect/md-shafiq-cloud-architect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JUN-95/iam-analyze-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Roland4444/sbis-cl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m-ridha/indonesian-linguist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GK-sugar/qiannengtansu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackhorse676767-ai/Email-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foenix2018/pink-war` | GITHUB | IP-Datei 24d alt |
| `kactus528/dragon-emperor-iv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0Cluster/AI-incident-anomly-detection-and-remedation-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gasharaujo/gash_super_pylons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbakrey453-creator/mbakrey453-creator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nguilimy/african-language-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberspace1116/penetration-testing-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtthsrtl/espusage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `galofilip/phoneIntegrity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mallo321123/Selftube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `junxi-coder/aegis-avionics-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pavi160607/University-Event-Management-and-Registration-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Koushik-Biswas/Zephra.Ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `douglaz/farseed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agent-memory-atlas-archive/lobu-ai--lobu` | GITHUB | IP-Datei 32d alt |
| `STUNNED9933/afterwish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angga2103/scanbug` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psewdon1m-exocortex/volt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InfinitiWarrior/FlySOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmmarBasha2011/apl-django_ninja_jwt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kojira/getupcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `norvexlabs/stowage` | GITHUB | Größe: 0 IPs |
| `psewdon1m-exocortex/laboratory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmadArifff/agentic-ai-skill` | GITHUB | Größe: 0 IPs |
| `devops-monk/mrsentry` | GITHUB | Größe: 0 IPs |
| `Jyotirmoy-006/s.promptwar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmmarBasha2011/apl-pymoo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igorski89/sgnl-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sergiparpal/mutation-study` | GITHUB | Größe: 0 IPs |
| `fichin/Ai-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshit-nimje/printloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DOKOS-TAYOS/docrefactor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igbaskin/cmf-qsar` | GITHUB | IP-Datei 22d alt |
| `Zerovant-Labs/ZekCap` | GITHUB | Größe: 0 IPs |
| `mghabin/greenroom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KUNDURUHIMANEESHREDDY/CodeMend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vidiko/ffmpeg-patches` | GITHUB | IP-Datei 49d alt |
| `Marica7731/daily-song-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyceugene90-del/cyceugene90-del` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theyappie/yappie-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduardogott/kinklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunxu/discavium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Specifxx/tcgcompare` | GITHUB | Größe: 0 IPs |
| `ZolotovTU/engineering-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shashankedu02/CloudDoctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2urn/works` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManishAdithya/Sentra` | GITHUB | Größe: 0 IPs |
| `Taqsir/simba` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pinogame1945-dotcom/PANTHEON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toolsaoffical-ssss/mrsaqib242` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MemberTechnologies/Yes-Father` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jianmin2026/lifespacestroke` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx` | GITHUB | IP-Datei 6d alt |
| `dbaio/gopaste` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maninwild/SecureVault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KALAISELVISENTHILKUMAR/CodeAlpha_NetworkIntrusionDetectionSystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaMaker1291/Non-profit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JianHengHin0831/enterprise-rag-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Taibur-Rahaman/Tickabo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `junyou1998/inktray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `10954065/cantonemtn-Youth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HORYEZON/horyezon.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityadhanshetti/CampusConnect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oameye/omakeybr` | GITHUB | Größe: 0 IPs |
| `gamedevayush/NainiTA---The-Sukoon` | GITHUB | Größe: 0 IPs |
| `osty-dev/backport-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justusjz/weft` | GITHUB | Größe: 0 IPs |
| `debojyoti10CC/polpal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sothis/fenestal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youthmy11-ai/youthmy11-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Semakuba/videalithe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nakib64/Huurbaken-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daring-falcon-58/news-image-20261205-v11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomato991/cairn-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavanshenoy21/FlyPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bazilinskyy/coupled-carla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `udbhavnc7/THETA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Matthewoho/meru-mind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RadoslawStawiszynski/sonda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a0m6hbm9/test3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `askiya/GOOGLE-APPSCRIPT-SKILLS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ILLANGASINGHE-AMB/Windows_v2Ray_client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lzh745200/MRRS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Print-lab/PrintSearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashtayade3105/OSIVault_Plaform_Backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheFrenchMiller/alf-ai-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bintangwp99/starai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbrvsk-git/creatio-geo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaoBao-creator/my-blox-fruit-script-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheDarkLightX/LitePulse` | GITHUB | Größe: 0 IPs |
| `Adhithii/DMT_PROJECT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotrf/suns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhitesecOne/agenticpentest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blawesom/awsom-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrMindy/Kore` | GITHUB | Größe: 0 IPs |
| `chananagarv95-netizen/optitrack-sih26169-complete` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eersakiraht/smart-gym-form-correction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hostwall/hostwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Citizenheldrecord/register` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DylanMerigaud/trimwrit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ulps459/modbridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sampaio12/Sampaio12` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nkorent/player-codex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bardakciisil/ai-instagram-reels-autopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiral-kandari/Backend-capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BravoDeltaThr33/skydrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khamirdesai/Gauntlet-SEC` | GITHUB | Größe: 0 IPs |
| `hzerther-hub/ipalwayright2muse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ignaciojimenez/infrastructure-automation` | GITHUB | IP-Datei 386d alt |
| `davdxpx/ExponetDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyscaler/HyScribe-Extensions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SplashZ/ai-wire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtbsam150817-coder/omnisight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuminaryHype/Luminary-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redracer024/video-studio-desktop-wrangler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wbx1217/SnapFind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Inshal-Rabbani/ultron-ai-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmad-dev2989/meridian-campus-sockets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MelewaMathan/finance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chandukadali/Skandavel` | GITHUB | Größe: 0 IPs |
| `opencleave-dev/localflow-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imtiredwhenitalk/Elyra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pineaxolotl/MonTac-Cards` | GITHUB | Größe: 0 IPs |
| `ekata40/personal-portfolio-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredoboy/geekmarket-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yigido213/StatScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndrienkoMS/terrakot_in_ua` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `revolverXD/u880-mainline` | GITHUB | IP-Datei 49d alt |
| `PhilippOesch/pi-mp-my-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `martingit22/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexC0906/Fortify-Polihack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shakaratmakshaktimusic-droid/Krishna-Smaranam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chiranjibsahoo/ecreation-website-erp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skonph/thai-ai-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krazyj83/DCS-Danica-Dynamic-Campaign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmedSobhy28/dynamic-qr-gen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ir-dev/ark-repo-tracer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/chasebuilds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hefaistos2026/seal-wallet-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osadjeremalcolm-ops/Elyndra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hefaistos2026/seally-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SANJAY-JOSHI-DEV/Aspiron-Test-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OngsooLabs/agentic-development` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LinuxProativo/Klass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willows123443-crypto/ragdoll-front` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataMaster-gr/menscode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `perfidy-joke8633/Goon-Bar-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thecreativeunitinfo-cmd/TCU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AffaanAsif/hbas-hostguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MAKAKAIglitch/Bird-Game-3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tanmay-Mhatre/rawjobs-directory` | GITHUB | IP-Datei 52d alt |
| `karanfillabs/karanfillabs-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oleg2v/nevehairus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fihan-labs/fihan-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colonels7juncoes/Gundam-Rogue-Orbit-Prototype-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdityaKrishnamurthy/DSA-MiniProject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akisinauriaki-ux/feepass-ultra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hans226/email-header-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rhyru9/Waffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opensaas88/tunnel-xcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiddhamShah972/Quant-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalan2k4/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idanhaitner/redsweep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SYNETRATECH/RekaKarbon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tylperry1/Zenvio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tivrin/india-fresher-off-campus-jobs-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KazuhaHub/rackbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarvesh-79/Nexshield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Scytar/boardiators` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IanWesterGitHub/airframes-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syndicatec2k5-design/gossip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naimulnashid/ti64-slm-multifidelity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slopkit/preach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cktang88/epic-battle-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AION-Analytics-India/aion-lithuanian-market-calendar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4986543/super-duper-octo-waddle` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `seleron/vitabrowser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lager-538408indicted/Clockwork-Revolution-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lokesh701449/ThreatLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rsobel31-sudo/MMA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Igboke/stow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MacMillGaming/valorant-ai-coach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nattapat23/Soc7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kauand3v/installpass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai2humanize-blip/resource-hub-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slvrch/customer-churn-risk-prediction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coding-hermes/boardctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lawrencemulsenjr-max/github.com-lawrencejelikawas-lawrence-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kanaiya-rgb/Dhvani-Music` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cr3pt/satel_tuya_bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitterly440340lexicon/CONVRGENCE-PC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdverserialAI/cyberseek-transparency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ATHARVASAIL/Vulnex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaouicheabdelhadi/CRYPTO_PKI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ghostmetal-AI/ghostmetal-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turler/Mi-12s-pro-ksu-lineageos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rehman8207/datanest-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `se4filod2121-pixel/nexus-ai-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btgaskin/self-assembling-games` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kemperfekt/klarflux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VHarshedh/Recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samore141025/SHUGO-v0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `requiredtruth/igneos.systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siarheisinelnikau/ez-6-apk-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blocknbull/agenx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nullifye/warga-games` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aneek22112007-tech/mcp-a2a-secure` | GITHUB | IP-Datei 62d alt |
| `AbdullahHashmi663/sentinel-iot-complete` | GITHUB | Größe: 0 IPs |
| `kuettai/offline-games` | GITHUB | Größe: 0 IPs |
| `hillel-k/jellyfin-release-picker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrmahbubur/MRS-IPTV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mindrunner/ansible-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PranayViswaraj/SDEW-manuf-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `COPPERANDBLUENEWS/copperandbluenews-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tiredgg0102-sudo/free-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeneralizedAbstractNonsense/Claife` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuel-1-avson/CipherVault` | GITHUB | Größe: 0 IPs |
| `gowthamnachu/customer-churn-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kittykatwu/targetingcancer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesbas/foundry-m365-method6b-apim-chargeback` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saunters7prune/Hard-Days-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CXGSRJKL/DispatchX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MingshanHe/Kero-app` | GITHUB | Größe: 0 IPs |
| `bony0-madrasa/KVLT-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `weouiweinvndfvkjn-collab/tgbot` | GITHUB | Größe: 0 IPs |
| `Baraa-hijazi/ClipPanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiloszPiekarski/crypto_inteligence_app` | GITHUB | Größe: 0 IPs |
| `yaaaamo/Observabilite_logicielle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RikoDEV/unoMail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `godstale/Agent-Toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flumos1/Word-economic-model-` | GITHUB | Größe: 0 IPs |
| `mehmet-oner/iptvs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zikosalmen/chatMessage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Onasachi/Bitdrum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liberals-alga-164610/DDoD-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `definite-gazpacho66/Gears-of-War-E-Day-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blastbeng/litellm-custom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `topmember-build/preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `volmir/personal_finance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-api-keys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omarhus01/distributed-vector-search` | GITHUB | Größe: 0 IPs |
| `guaidao2/NullByte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcsventures/magento2-payflow-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takumi-mr/AegisCMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arasfon/Uni.Sem9.NetworkAdministration` | GITHUB | Größe: 0 IPs |
| `eltonaguiar/antigravity_review_Nov192026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vipatpolk/SGSK-Wealth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nazmi25689/long-tail-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YixiaJack/hardware-hackathon-works` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BurningFlamesss/meantime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr4kt0s/mirrorhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhattbhavesh91/triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `randomdrth/email-campaign-lift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `el-j/encoderCraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaizen105/SafaiKavach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lijiabao1998/DefendTaipei-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RacineDeA/isomesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/sylvode` | GITHUB | Größe: 0 IPs |
| `afi3/i3-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranav-V-20/Port-folio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RishavK1811/rishav-cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elvis-Mentor-Digital/Elvis-Mentor-Digital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pavelya/dots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShlokRathi29/Silver_public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranavjitt/splunk-project-SOC-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dexter-us/rustel-vst3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pmlnkpk272-code/PML-KQK-Website-v17` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HebbarNaveen/whatsapp-greeting-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vongsi/Hmong-Laos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devsuniteofficial/tech-internships` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mainparadox/cloudflare-manager-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romilgrande266-source/2d-strike-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-nerve/NerveProject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AriaKianzad/ariakianzad.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qingqing2-cyber/wishloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AsifFoisal/Doctor-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kllakm/silent-power-remote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grivaustria/codeatlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kaa75/eks-cicd-takehome` | GITHUB | Größe: 0 IPs |
| `ladrost/princesspink` | GITHUB | Größe: 0 IPs |
| `ahmedahmed1223/CinegyTelegramBridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsyasirkhandev/ossclip-ffmpeg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glswspr/vid-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuuchilyann/qubo-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OgarkovAnton/blog-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anh-Tammm/bike-availability-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arvin8786/ProEase-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antgash/BeaconHome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanghui315/fable5-game-all` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rezzrlnmy/bountix-reports-2026-11-29` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgvallve/ChemML-EduTools-Interactive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chetanyagulia05-ops/Packet_analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liveweird/astrolabe` | GITHUB | IP-Datei 30d alt |
| `riyan069/my-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `menj/murtadd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RishitKapoorIT/DataShadow-Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isengisengdevcok/GENDEV-MAGISK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SITorch/Warden` | GITHUB | Größe: 0 IPs |
| `arjun-unx/birthday` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `half-freeze/atlas` | GITHUB | Größe: 0 IPs |
| `chenliren9527/karat-interview-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr3d0r1c/sixQuiPrend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KAZIRASEL2024/DoctorMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nissifield/meebook-m6-clean-jailbreak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raniabatrisyia/LAB-5---TryHackMe---Vulnversity-Walkthrough` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unrealprorok-pixel/UltimateAISkill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrdineshpathro-dot/a2sv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nvdigitalsolutions/mcp-ai-wpoos` | GITHUB | IP-Datei 346d alt |
| `lya-profesional/rootme-thm-walkthrough` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EnergizedProtection/block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tugiang540-hash/loopledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RogerBergling/HIBP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webdev-shyam/voucht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A1mL3ssNoob/kadian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schl410-hub/dk-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FanBroWell/Crypto-Top-Papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jebedaia-a/ProjetoDIO` | GITHUB | Größe: 0 IPs |
| `aarnavpandey26/ScamSaathi-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbhishekKantharia/Hack2Skill_PromptWars_Spoorthy_Hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jussray/juss-protect-me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmadArifff/clip-content-rewards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abbycantcode/Markveil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gvitolocs/startim1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stravag/younix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsiaut/claude_code_test2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riddhika001-bit/cybershield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaishpish/free_server_v2ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdhityaSreenivas/Feedback_engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NadineNJ/JemaaNadine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solariun/TUIRadio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omidkh68/security-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elsangithub/mt7668-driver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `falco81/ZIGMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIimagined/Yellowpages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhx19941219-eng/danmu_api-317be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `surajkumarpatil9731-debug/surajkumarpatil9731-debug` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markmini1234/ARTEX-Ultra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sasha52653/algopipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jikrilar/hoaxlin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imizgun/mscboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gytisdubauskas94-ux/ScamShield-UK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rgrmlbn/POS-Inventory-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amithkrishna29z/Amithkrishna29z` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vanaheimr/SMTPServerCLI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maximiliano-olmos-developer/maximiliano-olmos-developer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guymov217/Voxel_arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sukrut07/nirbhaya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gustavo-HVF/LNUX-APPs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FerretMedia/linker-edit` | GITHUB | Größe: 0 IPs |
| `savi0706/Smart-Microwave-Oven-Simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohyat/avelof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dolisyyurni/n-queen_P1_16` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KartikValhe/rag-application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Isaac-make/scannerspanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoyadong1/mobile-ros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VECKRO-SOFTWARES/Veckro-color-studio-1.0.0-Spectrum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wonbi/security-intelligence-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jodyson24/ge2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arnold-RG/Arnold-RG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EGRNEGR/EGRNEGR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raghavkhandal72-coder/raghavkhandal72-coder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatihozkir/IPReportFullStackApp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Seafoam-Labs/devario-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaka456/redmi_pad_se_xun_linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heshanthar-boop/sri-lanka-grid-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nezgova/Nezgova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazirovzafarjon/hr-resume-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nortaq-PlayNexus/Nortaq-PlayNexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mperez90/Arx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sethfrnz33-droid/E38-RusEFI-Port` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naveenub/REDWing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shiva-HDC/tataplay-retention-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nava-07/nava-07` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsoehner/skills-backup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AvPa1212/live-tech-internships` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudefan/armadaos-cerro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drtahir/Hikmah` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beeb1e/recruiting-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asicoltd/AnchorIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ranjansinghds/Retail-Sales-Forecasting-and-Performance-Analytics-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VIPIERUS/russian-white-bolt_fix` | GITHUB | Größe: 0 IPs |
| `tarwaredarshan2-a11y/00_ERI_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhananjayyy09/AutoSOC` | GITHUB | Größe: 0 IPs |
| `AlviAdor/alvi-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashwanthsuresh321/ADAPT-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jairjacom/filt3r` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balajisai137/UPI_Without_Internet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasperGodson/jaspers-sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asuswrt-Merlin/asuswrt-merlin.ng-3006.gnuton` | GITHUB | IP-Datei 1645d alt |
| `Teazel-lab/custos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrantWass/i80things` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ABHISHEK1139/AgentPay-Autonomous-Agent-Commerce-Control-Plane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frankenstein489/PhishingDetection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aneasystone/github-trending` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piyushonsol/appyi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WrightL67uk/TLGB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ziruiya/suzumail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getgroupmy/get.ride` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SOUNDHARRAJV/Online-Certifications-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pui89/AI-Home-Safety-Robot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohan-c0de/indian-sansad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pondsi/FWArmy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BuiTrongThuc/DACN` | GITHUB | IP-Datei 38d alt |
| `federal216/lambospec-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hardik0670/IoT_IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedantideshmukh27/QR-Rakshak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elqiser00/1002` | GITHUB | Overlap zu gering: 0.0% |
| `tsuyoshi-otake/m5stack-tab5-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiaogui917/solana-token-diligence-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pui89/PUI89-AI-Global-SUV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EngEleLuiz/Gridsense-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NiuninMatei/Semaforizare_Piata_Romana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jayden-Lind/LINDS-Ansible` | GITHUB | Größe: 0 IPs |
| `RusiMa12/Phishguard-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lnsdeep/MrOffscreenMVP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juliecarnis-web/orthographe-cm2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cryptomaltese/deriverse-nt-community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SachinBudania781/two-assay-kinase-study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amansaxna/bytebreeze` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kljm0102-del/ethanhar-games` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eric-2812/cortiva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lcs2024016-arch/intern-work` | GITHUB | IP-Datei 130d alt |
| `wongakim-99/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fastsnowy/marin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaibcc/free-ai-tools-directory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BINOKUB-GAME/RAPTOR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidHuang0430/whaletrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microfiche/distrowatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dennis-Otto/paperless-sync` | GITHUB | IP-Datei 13d alt |
| `techn0man1ac/AURA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FmjjTool/FMJJRecordedBroadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gray-maker/Gray-maker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliBegov/imamat-divan-khana-` | GITHUB | Größe: 0 IPs |
| `zaragholami/AI-Splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulbasit-ogunrinu/Bank-Customer-Churn-Prediction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StrawHat-Luffyyy/AgentFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apubhopal15/https-github.com-browser-use-video-use` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rossaddison/invoice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myynkk/siem-benchmark-testbed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dormeto/router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kommi1704-boop/smartlingo-miniapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dcc-mcp/dcc-mcp-capcut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ali-1a/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ioget/llm-red-Team-lab` | GITHUB | Größe: 0 IPs |
| `dylancg25/Purple-Team-Playground` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliveiratc/Grid402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikinet/sm8250-extmodem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hemantbhoyar45/Ransomware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hutcbugo-cmd/Yoav` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nashingofteeth/nile` | GITHUB | IP-Datei 22d alt |
| `zzigo/syno-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Whiitewizzard/certification-architecte-ia-rncp-41993` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oniicyan/BT_BAN` | GITHUB | Größe: 20 IPs |
| `DonDavis123/LMS_BACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanandscore/arcade-points` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seudoe/IPD-All` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gunjankolhe/impactaiops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zufarrizal/portofolio-pertahanan-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `P1gBagPt-Homelab/home-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgjr-73/mgjr-73` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wkangg/link-shortener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulkadirRangrej/Abdulkadir_Rangrej_Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `debi-xz/ml-nids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `overcatbe/slynx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karpfish2/ct07` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanako-exe963/adapt-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AminWork/bazistudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thameemhub/thameemhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamranzafar/patch-panic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saimanga-11/Lost-and-found-qr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilyreed1638/pics-2020` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baddestpiggy/endpointDetectionSim` | GITHUB | Größe: 0 IPs |
| `Lucky-1608/Lucky-1608` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jdavid77/home-cluster` | GITHUB | Größe: 0 IPs |
| `Zierax/NP-vs-coNP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Radiokot/aoc-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deebfiras2-hue/Newsdaily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GUOJUNGROUP/GUOGROUP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atlantiztechnology/yaazhinfluence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaddySun/wink-wp-gatekeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhartmann1979/FlipperZeroESP32Port` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eikarna/AdZeroList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GTNO87/fairer` | GITHUB | Größe: 0 IPs |
| `ruohong2018/ruohong2018.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohittxd/ai-powered-email` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oktamatija/oktamagenerator` | GITHUB | Größe: 0 IPs |
| `imy7/system` | GITHUB | IP-Datei 466d alt |
| `shahulhameed-csecore/AegisTriage` | GITHUB | Overlap zu gering: 0.0% |
| `BruceFeIix/picker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e-mulenga/aws-enterprise-landing-zone-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaalikolom-ux/succuri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dazai-Twelve/Shell-Scripting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kosha1/SuffixArrayConstruction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WeixinChen98/LLM4Rec-Papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vincentmli/loongfire` | GITHUB | Größe: 0 IPs |
| `22ihilton/soc-mssp-simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mimi399/Skills4RedTeam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nullpointerx0/AnchorGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliviareed6959/home-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BajanBob/BlackSwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wekingchen/Actions-SFT1200` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gofastgermany/gofastgermany` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kure1919/drift2alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wanleung/hklug-sitegen` | GITHUB | IP-Datei 58d alt |
| `Lenyu2020/Actions-OpenWrt-x86` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecurityTapestry-Queen/nvd-cve-api-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harvester57/Security-ADMX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rev4nchist/Continuous-Claude-v3` | GITHUB | IP-Datei 130d alt |
| `caycehouse/home-ops` | GITHUB | Größe: 0 IPs |
| `MahoCommerce/maho-l10n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moshetapara/gentech-bolcklist` | GITHUB | Größe: 0 IPs |
| `alexwaibel/home-ops` | GITHUB | IP-Datei 207d alt |
| `TuxOfValhalla/debian-update` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itbelikethatbruh/MKCinema` | GITHUB | Größe: 0 IPs |
| `ChiefGyk3D/siem-docker-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sam-caldwell/samcaldwell-info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DArtagan/vulcanus-proxmox` | GITHUB | IP-Datei 1261d alt |
| `solarflows/AutoWorkFlows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Afeej303/focus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loucmane/gas-city-operations` | GITHUB | IP-Datei 212d alt |
| `janpuc/home-ops` | GITHUB | Größe: 0 IPs |
| `shellbear/hackerbuys` | GITHUB | IP-Datei 30d alt |
| `jkroepke/release-pkg-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btkostner/infrastructure` | GITHUB | IP-Datei 46d alt |
| `jbrodriguez/jbrio.net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jeffery186/newifi3-d2-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jomaries777/ai-native-sdlc-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hamster-Prime/Bird_Global_List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `craigmccaskill/posthorn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Euvaz/gitops-home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BSoDium/WhatsApp-content-moderation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buildsyatharth/influzworld` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `L337-org/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MicrosoftDocs/windows-ai-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apimgr/timezones` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WaSQL/php` | GITHUB | IP-Datei 1581d alt |
| `VuJohn123/LuckyPatcher-PC` | GITHUB | Größe: 0 IPs |
| `selfhostr/dumbmonit` | GITHUB | Größe: 0 IPs |
| `bonk-dev/semestr5-cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Santos-008/INTERVALO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rodolfoconcepcion/unifi-udm-pro-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tshivaneshk/Moglog-Releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bashrc2/epicyon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kleinbem/openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rosarioconsolas2014-sys/Filedesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ytchan852/ipabuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `williandotdev/verax-control` | GITHUB | IP-Datei 32d alt |
| `wouterbouvy/home-ops-old` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drego85/HackInBo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tuanductran/nextdns-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SylphxAI/talos-images` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hecter94/EndlessSky-PluginArchive` | GITHUB | IP-Datei 35d alt |
| `floreabogdan/sentinatul` | GITHUB | Download-Fehler |
| `archivounix/homelab-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kkstone/Actions-OpenWrt-RAX3000Q` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MolotovCherry/stegcloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ymfsing/Cudy_TR3000` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Terra-Online/Atlos-Blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ezo-mas/Watcht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksn38/freelance-tag-trends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `picatz/doh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtxadmin/ublock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vpsranklab/jfcloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crewforth/crewforth` | GITHUB | Größe: 0 IPs |
| `VultureProject/vulture-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HCDestroyer/horus-flow` | GITHUB | IP-Datei 59d alt |
| `aiden0rchad/oonfeeWRT` | GITHUB | IP-Datei 87d alt |
| `apache/apisix-ingress-controller` | GITHUB | IP-Datei 517d alt |
| `s-b-repo/rustsploit` | GITHUB | IP-Datei 23d alt |
| `Canyon-Lake-Labs/software` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wzwerch/security-now` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samboy/MaraDNS` | GITHUB | IP-Datei 2317d alt |
| `BadgerOps/terraform-provider-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vmvarela/apt-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArtemioPanzini/stopscroll` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Protocol-Nok/stellar-tripwire-corpus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/sylvode-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pillow8/interest-watchlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michis0806/ha_ulte_sms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Glyndor/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roldychn/nightjar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pittzhang20260507/vps-qga-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austin2153/atlas-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashleyirispuppy143/ashleyirispuppy143.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fredax07/filmtracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vwinck-dev/WIP-edgelink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `street100/chirality` | GITHUB | IP-Datei 35d alt |
| `LyricsGod/luci-app-tingshu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Canada/dmarc-spf-guardian-ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vrajm12/PrivIoT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GaryOAO/meshroam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `j99tang/XAI` | GITHUB | IP-Datei 105d alt |
| `unmango/pulumi-talos-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casperbiering/ha-unifi-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paniy-little/SWrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FH-CrOSSD/crossd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `punitmishra/punitmishra.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/voice_talk_realtime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siakhooi/fileutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManiAm/linux-package-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatt3r/OpenXDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericmilton711/claude-skills` | GITHUB | IP-Datei 258d alt |
| `fboiero/artex-caso-de-estudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bittu5134/NetShip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `T-REX-XP/openwrt-packages` | GITHUB | IP-Datei 90d alt |
| `x7780/immortalwrt-Actios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikopbx/ModulePT1CCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sleepinstead/CineTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwisp/ansible-openwisp2-iptables` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ex3lite/DisplayPolish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logihertz-Systems-OPC-Pvt-Ltd/lh-logimail-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `think-now-ideas/HomeLines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eivs/jdcloud_re-cp-03-immortalwrt-24.10` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Crosstalk-Solutions/unifi-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uchkunr/unifi-best-practices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WeekAhrin/traceql` | GITHUB | Größe: 0 IPs |
| `pJijesh/incident-response-and-dr-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/NezhaEDRAndroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghost-in-the-droid/android-agent` | GITHUB | IP-Datei 148d alt |
| `Shbu/shield-cm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `23hp/immutable-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gcp-lopo/hacker-news-ai-pages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bydundar/Ulak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zbalkan/rulevis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomHaoZi/TomTrader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdfadhih/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxinebotturi/R5C11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PlayDay-iOS/repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbkuehn/talos-proxmox-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rootless-Ghost/ClusterIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poaspergillus/soroban-events` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santenauta/iliad-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `achandy3/mini-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DuGengXin/Soft-Router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dweekly/lawn-lapse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeoSlayer/pilot-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaronphifer/triagewall` | GITHUB | IP-Datei 197d alt |
| `zzzz0317/immortalwrt-xgp-auto-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `breakings/OpenWrt` | GITHUB | Zu alt: 715d |
| `demetrioboeira/TCC` | GITHUB | Zu alt: 1312d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,848 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,270 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 755 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,349 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,669 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,042 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,384 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,170 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 237 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 860 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `telekom_security_listbot` | GITHUB | 543 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper` | GITHUB | 53,218 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,085 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,871 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,463 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,731 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,174 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,783 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 174,306 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 78,243 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 331,252 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 248,510 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,485 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,223 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,687 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,592 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 33,191 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,139 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 804 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 158,121 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,944 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,660 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 314,522 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 762 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 594,641 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 7 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 74 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 74 | 28.1% | 2 | 2026-08-02 |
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
| `cercatrova21_blocklist` | GITHUB | 9,542 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,651 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,075 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,380 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,094 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 828 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 208 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,806 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 990 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,116 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 471 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,744 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,329 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,361 | 37.4% | 0 | 2026-12-06 |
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
| `jmobastos_bug_free_broccoli` | GITHUB | 14,417 | 2.4% | 0 | 2026-12-06 |
| `soc_easi_cti_ipblocklist` | GITHUB | 117,871 | 57.2% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 177,968 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 130 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 854 | 55.0% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 14:01 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.6 min |
| Bestehende Feeds refreshen | 3.9 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 9.8 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,361 |
| 3-Vorfilter | 8,709 |
| 4-Pruefplatz | 1,771 |
| 5-Bewertung | 1,237 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 275 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 271 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 130 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 126 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 111 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 94 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,121 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,571 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 460 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 190 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 164 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 92 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,771 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 977 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 110 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 100 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 16 |
| 5-Bewertung | abgelehnt: Sammel-Kopie: nur N.N% eigene IPs (min. N%) | 9 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 7 |