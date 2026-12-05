# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 18:24 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 11 |
| Kandidaten gesamt | **11032** |
| davon GitHub (Topics+Code) | **10854** |
| davon GitLab | **178** |
| davon Awesome-Lists | **2446** |
| Tools/Libraries vor Eval gefiltert | **588** |
| davon Hard-Reject (awesome-Liste etc.) | **145** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **5851** |
| Vorfilter: DI-/IoC-Bibliotheken | **6** |
| EVAL-Kandidaten (nach Stratifizierung) | **751** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **751** |
| davon angenommene Repositories | **3** |
| davon abgelehnte Repositories | **748** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **110** |
| Abgelehnte Repositories (dieser Run) | **748** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **111** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **183078** |
| SQLite-Refresh-Cache-Hits | **112/114** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **639** |
| IP-Datei veraltet (>21d, Proxy >5d) | **55** |
| Falsche Größe (<30 / >2,000,000 IPs) | **49** |
| Sonstige | **10** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `naravid19_php2shell_ioc` | 294 | 31 % | 0.0 % | 14 T | 58 | – | ❌ Overlap 31 % < 55 %; wirkt wie Kopie (kaum eigene IPs); nur 294 IPs; Datei 14 Tage alt |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `naravid19_php2shell_ioc` | [naravid19/php2shell-ioc](https://github.com/naravid19/php2shell-ioc) | GITHUB | 294 | 30.6% | 0.0% | 3 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `steponeerror/ip-radar` | GITHUB | IP-Datei 96d alt |
| `pengelana/blocklist` | GITHUB | Größe: 0 IPs |
| `NotaInutilis/Super-SEO-Spam-Suppressor` | GITHUB | Größe: 0 IPs |
| `tominarievo/sitechecker` | GITHUB | Größe: 0 IPs |
| `NDY-A/malware-egress-blocklist` | GITHUB | Größe: 0 IPs |
| `MobSF/Mobile-Security-Framework-MobSF` | GITHUB | IP-Datei 4105d alt |
| `nickspaargaren/no-google` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoeSz/Exopite-Anti-Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ganesh030106/LIL_FIREWALL` | GITHUB | IP-Datei 42d alt |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `issaking4629-droid/rising-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SadBoy237/emsisoft-commandline-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickurt/laravel-akismet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JameZUK/os-kea-unbound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokyoxpa3/5G-Proxy-Pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divinelabio/Aegis` | GITHUB | IP-Datei 67d alt |
| `wokhan/WFN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8damon/Blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CatEacc/vps-xray-runbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opnsense/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momenbasel/purefence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/cti-transmute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSStingg/SSSing-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-fsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QurtiDev/Xan-RAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edgenative/mikrotik-irrupdater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zilleali/mikrotik-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaencn/safeline-helmchart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenairforces/NGL-SPAMMER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhamenator/ai-scraping-defense` | GITHUB | IP-Datei 493d alt |
| `peterhanily/maccrab` | GITHUB | IP-Datei 203d alt |
| `Rosa-Luxemburgstiftung-Berlin/ansible-opnsense-facts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `castle/disposable-phone-numbers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrpash89/rulescope-fortigate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectNu11/Eric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iankulani/rebellion_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iziedking/Karwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lopes/lantana` | GITHUB | IP-Datei 33d alt |
| `ethibox/ansible-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `staack/the-other-dude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintario/osintario.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensboston/OmniScan.NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/Tiny-Tor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juju35/ha-router-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TensuuAI/TensuuManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khaja-syed-786/soc-range` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dslsdzc/PhoneToolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainobvious-sec/wazuh-field-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gateshift/gateshift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tyabus/banned_ips` | GITHUB | Größe: 0 IPs |
| `prox0959/OmniTriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mianhassam96/MianTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gbiagomba/Terminus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awei-robot/SwiftBan-Community` | GITHUB | IP-Datei 14d alt |
| `BenjaminIheukumere/Sophos-XGS-Live-Log-Viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kucing-Dev/Dexscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p0jst/OpenCDC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opena2a-org/a2a-security-examples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Semazz/SYB-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doctena-org/octorules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxxwwim/AetherSAST-150-CWE-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joelhagvall/shodan-cert-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CrazyXi/ngx-ipblock-fastlite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/PwnCamera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/is-discord-invite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `compscidr/kanonproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalSoltysikSOC/Cybersecurity-content-videos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drau6/keydra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gagankarthik/farrier` | GITHUB | IP-Datei 22d alt |
| `Data-Unix/MCP-MALTEGO` | GITHUB | IP-Datei 34d alt |
| `naravid19/php2shell-ioc` | GITHUB | Identischer Inhalt wie naravid19_php2shell_ioc |
| `vijaykumargowdakk/ReSecArc` | GITHUB | IP-Datei 35d alt |
| `azmolhaque/secretnode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikuteto-dev/xgomi` | GITHUB | IP-Datei 104d alt |
| `vile/ofac-sdn-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FiLORUX/atem-iso-edl-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jelmervdm/sophos-firewall-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linjz3376/opencode-qqbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firewallvitals/firewallvitals-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FMainz/HA-IPFire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bedhev-spec/whowho-addon-official` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MFSGA/Chimera_Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomka700/Minimal-path` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshhearne/cloudflare-waf-gitops` | GITHUB | Größe: 0 IPs |
| `NicoMSH-plugins/keyhelp-kernel-ipset-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIops-tools/Firewall-AIops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lord1Egypt/proxy-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tim-ip-check/iphone-socks5-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devairfernandes/dns.sentineldns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudra00434/Multi-Layer-Cyber-Threat-Malware-Attack-Defense-Lab` | GITHUB | IP-Datei 249d alt |
| `antiyoon1234-dot/Aegis-L7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evangress/wazuh-unifi-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaddogWarner/defender-xdr-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2TimesMeta/koolcenter_iptvproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-cloudwan-geo-segments-nfg-service-insertion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `twsh0305/wxs-go-redirect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M45-Science/FactBanSync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shangdi178/xiaomi-9008-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `Denisyoya/Proxy-List-Gamt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludocius/creep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohithbaggu56-dot/CrowdStrike-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmitryflynn/minersentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iam-yshnav/Sentinel-ilahia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-zabbix-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `littfed/server-setup` | GITHUB | IP-Datei 31d alt |
| `Reallysec/RST-AI-Copilot-for-Elastic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xupy6/scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arefgh72/FLLT-Self-Updating-Free-Proxy` | GITHUB | Größe: 0 IPs |
| `alariclin/A-Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BravoDeltaThr33/netzilla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xd88dx/afree-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JanuszPelc/my-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohitxhkr/content-creator-multiagent-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gumko/agentward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afeezshaik03/phishguard-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RifatNSU701/AI_Driven_SDN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CosminMilica/ariguard` | GITHUB | IP-Datei 35d alt |
| `harperaa/ai-cyber-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logihertz-Systems-OPC-Pvt-Ltd/lh-abuse-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConfortiAngelo/log-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdanil-main/wazuh-ti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extreme-russian-dsh-fandom/dsh-ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chri-hoff/homelab-showcase` | GITHUB | IP-Datei 36d alt |
| `ShinyColorsWiki/mediawiki-extensions-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty4444/crowdsec-dsm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/OPNware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waelGM/wazuh-soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsIS-02/zaslon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatamiarash7/ipset-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maravento/uhm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akorshun/aws-game-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Univers42/invisibility-cloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangshuang1992-cloud/gemini-antigravity-macos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abtektas/mac-miner-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JPFerraZzz/ZeroBirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaeil-park/minerhunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sr00t3d/encfind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PorterContact/Hotspot-Shield-Premium-Free` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpplabs/threat-actor-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VandyckLN/mandacaru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poq79/zedr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/Gnyida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ar4bnet-MK/interworx-secureworx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `real21c/cloudflare-admin-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doral-Ciberseguridad/Analisis-de-malware-Phishing-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `micahp2/NetworkScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emadol/NetProbe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vibebhavv/PyClipJacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tn3w/asn-abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaafiEsaf/wazuh-snort-integrated-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plaloce/cf-ip-merger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taggedzi/netset2p2p` | GITHUB | IP-Datei 250d alt |
| `phpbbmodders/sfscompanion` | GITHUB | IP-Datei 59d alt |
| `cipherandcounsel/ioc-enrichment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lupaxa-sre-toolbox/dns-blacklist-checker` | GITHUB | IP-Datei 74d alt |
| `sr00t3d/mcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karlnorling/optimizely-hack-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Medenor/secret-preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErTapanJatakia/ORVIKA` | GITHUB | IP-Datei 19d alt |
| `GikaBites/Ardea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atharva-acharya/AD-SOC-Detection-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soumik34343434434/kql-detection-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelLarsson/kql-custom-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZeroSOC/zerosoc-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataKnifeAI/unifi-network-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewtryder/unifi-netwatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f5edgenet/BIG-IP-Edge-Client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rmuk655/Computer-Networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsregza/aws-waf-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CloudVeteran/AWS-Zero-Trust-Terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjiivsingh/azure-enterprise-landing-zone-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SniffCatDB/Cloudflare-WAF-To-SniffCat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ingrid-Francis-dfcs/security-investigation-log-analyser` | GITHUB | IP-Datei 23d alt |
| `Siriron/palimpsest` | GITHUB | Größe: 0 IPs |
| `North-web-dev/ja4-threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kongzong/shanling-m3x-root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlackFeather-git/aether-link` | GITHUB | IP-Datei 24d alt |
| `Shang-en-yee/documentary-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LonLsme/AuroraApp` | GITHUB | Größe: 0 IPs |
| `matheuslab-bit/microsoft-infra-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lordraiden/sophos-firewall-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaroortiz22/Sophos-Home-Premium-AI-Powered-Defense-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdallah526/sophos-firewall-hetzner-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaronpatel370/Sophos-Home-Premium-AI-Powered-Defense-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-trafficpriority` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-accelerating-aws-network-firewall-troubleshooting-with-aws-devops-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/firewallintentconverter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaysinko/jayblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hove-io/m365-edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pj3018815-rgb/ti-blocklist-de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenDB-Project/ru-blocklist-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdrianBegg/feeder-bandcamp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShadowwwGod/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `mohammademon10/CSE324-CrossGuard-OS-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jwkarr/shelfgap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xheiy/ZAEXA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bulasmam/phish-xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helio4k/Bad-IP` | GITHUB | Bekannter Mirror-/Klon-Feed |
| `pepbritisnasetiawan/case-xloader-invoice-campaign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `missly55/mydfir-email-investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nithin07v/SOC-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shafa-SHF/cyber-ai-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaikhashoaib/SOC-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidJKTofan/cf-honeypot-html-identifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zion-support/zion-ai-threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DelayCoderz/sophos-ti-public` | GITHUB | Klon-Verdacht: 95.9% |
| `AngeloElenga/edl-work` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitvijayan/kql-threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arc-depth/arc-depth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qshiftlabs/qshift` | GITHUB | Größe: 0 IPs |
| `amareswer/whatsexposed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usr-wwelsh/homelab` | GITHUB | Größe: 0 IPs |
| `Ravindhu/Algo-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pbump/ct-news-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxelvagen/scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yilmaz8596/Home-SOC-Wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mervebayezit/BruteForce_Proje_Siber_Guvenlik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickw-c03/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yash-jawoor1/Cybersecurity-Attack-and-Defense-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anirban1221/GraphVision_security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tasneemalhussain/iot-botnet-detection-nbaiot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishna-kt-thakkar/iot-botnet-eval-cic-ynuo-mal2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberpascal1101/linux-malware-research` | GITHUB | Größe: 1 IPs |
| `Samhi1881/adaptive-bot-rl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riefer02/railgate` | GITHUB | IP-Datei 23d alt |
| `mathbreder/mailsift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gesadt/live-alert-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpiritEXEWasTaken/discord-bot` | GITHUB | Größe: 0 IPs |
| `bermudd95/phishing-risk-data-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/provider-safe-ip` | GITHUB | Overlap zu gering: 0.1% |
| `bitwire-it/Github-IP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddrimus/bookmark-separator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/Suricata-To-AbuseIPDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/is-discord-invitation-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/cleverbot-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustAundre/shellcam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codingseeker/ravelin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deivermperniah/cyberguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Northglass-Labs/Slink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-ruby` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-node-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-next-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-react` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-go-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-ruby-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `advprobe/advanced-ip-scanner-download` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hymzh945-hash/inboxready` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heechan2003/flowcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laflame0p/ThreatFox-Malicious-IP-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxy302/proxy-dnsbl-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emirvatandaslar/ddos-monitoring-toolkit` | GITHUB | IP-Datei 24d alt |
| `Timikana/rootwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenOzgu/asterisk-gcp-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saizul/wp-login-limit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomvps/vps-first-steps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/slogx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itefix/ulaknode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Unskilled0ne/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bippsoft/othrys.nix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ewertonbsilva/Sentinela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csy-11/N.E.K.O.-Auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s3lfcod3r/selfthreatmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dongkeyKong/PurplePi` | GITHUB | Größe: 0 IPs |
| `ishaantaneja/soc-correlation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcybershield/soc-homelab-wazuh-suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threat-hunter-eu/suriharvest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Navaneeth1220/ot-modbus-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nattapongsindhu/TryHackMe-IT-Cybersecurity-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuaib778/mikrotik-config-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Th3ABombs/mikr.app-homeassistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngoviet/routeros_ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodePagol/ISP-Billing-inventory-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zortald/netwrench-desktop-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M0NsTeRRR/octodns-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lennysh/lennysh.ip_inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awensiscc/OPNsense-Firewall-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fuad00/dodopizza-abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekultek/zeus-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bfuzzy/auditd-attack` | GITHUB | IP-Datei 2930d alt |
| `sophoslabs/IoCs` | GITHUB | IP-Datei 1768d alt |
| `atc-project/atomic-threat-coverage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patrickwire/attack-defense-CTF-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaloAltoNetworks/minemeld` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STIXProject/stix-viz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InQuest/ThreatIngestor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAXIIProject/libtaxii` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ciscocsirt/gosint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STIXProject/openioc-to-stix` | GITHUB | IP-Datei 4784d alt |
| `Ptr32Void/OSTrICa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-workbench` | GITHUB | IP-Datei 46d alt |
| `yahoo/PyIOCe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spacepatcher/softrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HurricaneLabs/machinae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yara-Rules/rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brianwarehime/threatnote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/n6` | GITHUB | IP-Datei 445d alt |
| `fhightower/onemillion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulpc/nyx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `facebook/ThreatExchange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1aN0rmus/TekDefense-Automater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johestephan/ibmxforceex.checker.py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sroberts/cacador` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `byt3smith/Forager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exp0se/harbinger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheHive-Project/Hippocampe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberMonitor/APT_CyberCriminal_Campagin_Collections` | GITHUB | IP-Datei 1683d alt |
| `jpsenior/threataggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csirtgadgets/massive-octo-spice` | GITHUB | IP-Datei 4149d alt |
| `InQuest/omnibus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cert-se/megatron-java` | GITHUB | IP-Datei 4898d alt |
| `EclecticIQ/cabby` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgeide/poortego` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecurityRiskAdvisors/sra-taxii2-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michael-yip/ThreatTracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KasperskyLab/klara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CrowdStrike/CrowdFMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idleadmin/ThreatFeed` | GITHUB | Sammel-Kopie: nur 0.1% eigene IPs (min. 2%) |
| `bde-labs/agent-feedback-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndreiStolojan/Barb` | GITHUB | IP-Datei 127d alt |
| `6r33z3/ros-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/rustpanosmcp` | GITHUB | Größe: 0 IPs |
| `PlantDefence/plant-defence-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibrafall-tech/osquery-endpoint-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victornife/jul` | GITHUB | IP-Datei 41d alt |
| `amatsaruroot-crypto/pixguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ao3575911/botproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `copyleftdev/kilo-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanhpt1708/firmware-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zionaube512-sudo/live-vps-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devairfernandes/unbound-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amigatronic/abuse-reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marciosaraujo/azure-app-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BitJacker/Shiftwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SenseiPrincipalLabel/SenseiPrincipalLabel.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tn3w/opendata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gcampbell-O/cloud-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agamalx0/agamalx0.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelitesystem/rate-limiting-and-abuse-reference` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-configaudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `googlesky/CVE-2026-121971` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `egberts/mensa-nftables` | GITHUB | Größe: 0 IPs |
| `zentinelproxy/zentinel-agent-denylist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/csharphttp3viaSOCKS5UDP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lesnak1/crypto-ai-search-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ravishankerchaturvedi/artifact-claim-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mataleon/unified-secops-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abemin/editor-rs` | GITHUB | Größe: 0 IPs |
| `NewGenSecurity/HomeSecurityLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getlarkwright/netops-field-notes-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coldkernel/openedr-architecture-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vighriday/hive-agent-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chengxiaoyu1119/Yucedu-Vlunhub-Scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maksym-Ototiuk/ansible-role-ufw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/fmc-ftd-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5ip/proxy-ip-qa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GUAR-NIX/ANDES-HOMELAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rserag/padval-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5ip/proxy-ip-pricing-cn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5ip/proxy-ip-pricing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dheeraj880/sentinel-detection-as-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielguillaumont/blink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `optimesh-ai/rulehawk-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ygpanonimus12/QoderZeroDay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadmudasir-gif/ip-reputation-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `killingisfun/proxy-egress-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sovereigninfralab/headgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glitchr-omnisense/omnishield-stopforumspam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dekobon/tree-sitter-irules` | GITHUB | IP-Datei 195d alt |
| `luballe/flint2-openwrt-att-fiber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OlavoNicolas/Wazuh-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taygos818/fortigate-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DERALKERAL/matepad11-hos42-cn-root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinceneil666/fortigate-exemptions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loudjeina-Rabahi/opnsense-firewall-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jturazzi/edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnshumanAtrey/gitleaks-github-secret-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnshumanAtrey/betterleaks-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MikeRiveira/unifi-network-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmadjehad2000/deceptionfield` | GITHUB | Größe: 0 IPs |
| `Riyadh1734/ShieldPress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregale-dev/edge-waf-rate-limit-starter` | GITHUB | Größe: 0 IPs |
| `kevji1337/Agentrouter-unified-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Merlin-Studio/AWS-PCI-EUCS-Bank-Example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saintmicha3l/NetView` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kim-rookie/fw-policy-cleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gamezaa007/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rizwancyberlock-svg/sentinel-kql-detections` | GITHUB | Größe: 0 IPs |
| `alvinxsonny/the.binge.library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kjm0719/AegisSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datf/app-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProAdmin007/Poland-Energy-Attack-Visualizer-2025-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-New-Zealand/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Australia/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Canada/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-USA/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-UK/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-France/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Italia/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Mexico/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Espana/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Portugal/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Brasil/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sovereigninfralab/regulated-edge-reference-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BO-RU-TA/ipset-dynamic-iptables` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `googlesky/CVE-2023-23397` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seyifalode-cmd/wiz-paloalto-cloud-ir-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngojclee/matepad11-hos42-google` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Valentin-Auger-Laboratoire/generateur-config-reseau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sujeetkumar122/corp-azure-secure-hubspoke-landingzone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a10-networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alienpentest5963/AlienRACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samir-0-4/Phantom-Trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tayyabmasood911/aws-wafv2-bot-control-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rbpal/azure-firewall-change-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-WASM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lpizziniacofortinet/fortigate-ai-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R6swarm/wc3-banlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivanorzu/panel-zabbix-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/sentinel-detections-au` | GITHUB | Größe: 1 IPs |
| `silexi/ioclookup-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pereiraaa-Lucas/aws-network-firewall-malware-protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alessandrovezzoso/sfoslint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adarshmohan29/Gatekeeper` | GITHUB | Größe: 0 IPs |
| `Skand203/CyberSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fakehec/plex2shell-to-root` | GITHUB | Größe: 9 IPs |
| `daimik/pfSense-Telegraf-TLS-CA-Fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aparnaa19/Secure-SafeAPI-Web-Application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AZ7cy/IDPS` | GITHUB | Größe: 0 IPs |
| `stephen-barron-cloud/FortiTLDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omkarcloud/wildberries-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hauptem/Big-IP-Reach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Roxas178/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Biswajit1999/lattice-radiation-twin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhavya2-4/Threat-hunting-Reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhavya2-4/Detection-rules-SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ER723/soc-investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munifaomisi/AI-Assisted-SOC-Investigation-Case-Study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usausa/raccoon-dns-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deilis/optimjack-iocs` | GITHUB | Größe: 1 IPs |
| `mushfiq11235/nessus-dmz-security-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kamil-Czarniecki/SOC-Investigation-KQL-Queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glowwan/markplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brendaar13/incident-response-linux-cloudflare-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manojm2004/palo-alto-panos-api-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadaun-leo/veriguard-wazuh-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logihertz-Systems-OPC-Pvt-Ltd/lh-perimeter-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logihertz-Systems-OPC-Pvt-Ltd/lh-net-posture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umairhaider-dev/hookline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mufticyberpro/microsoft-soc-xdr-sentinel-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `islanderman/aimesh-snmp-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jclee941/blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CSOAI-ORG/mitre-attack-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhio0/webforensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elxeoo/azure-enterprise-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Croionxx/macos-pfsense-autologin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonstokes1/PHP2Shell-The-Hartwell-Breach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adenjc22/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatriciaStephanie5/SOC-lateral-movement-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisrdiaz1594/azure-hub-spoke-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zzzz9527-pro/intel-nexus-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JPK-praveen/email-age-oracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lihulkoso23/abuse-tracker-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erickcano-cpu/log-scanner-abuse-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `addpokpola-ship-it/abuse-shield-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nchant8ylowapple/php-abuse-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SysriX/access_monitor_ha_integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/proxy-anonymity-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/rotating-proxies-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LOIC-only-one/gonc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RocX-Network/rocx-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackbear/DB-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmk82591/small-office-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guymolnar/spider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aimarpl/KQL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `technoporada/Email-Security-Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mechres/general-mobile-gm8-alpine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafail-valiyev/jump-server-pnetlab-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsIS-02/TrafficLens` | GITHUB | IP-Datei 31d alt |
| `mrraylau321/cve-2026-65400-mac-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rxnitkthyal01/Scripy_Code-analyzation_tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pipeworx-io/mcp-urlhaus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pipeworx-io/mcp-greynoise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pipeworx-io/mcp-feodotracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdul-wahid022/malware-analysis-reverse-engineering-lab-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MoserMartinChristian/fgaudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lipikasree/adaptive-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5-routing-lab/iproyal-coupon-code-pricing-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhed-IT/Cybersecurity-Threat-Intelligence-Analysis-Level-3-Certification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/caddy-dns-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelmoreiraal/-tcc-cti-misp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wgourley/vps-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nfsmw15/dns-mgr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomastriatleta27-pixel/fdi-ah-rpl-hybrid-attack-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EDZNET/allclear-whm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prox0959/ShadowTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LLIECT/dns-filter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzarem01/soc-home-lab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seccontrol/seccontrol-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackcharger/home-infrastructure-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alantgoff/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ralphare/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tareknahas85-star/block-number-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bpmorris22/SrumECmd-Wrapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/Behavedr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlab-sh/mlab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deangoldhill/RadiusStack-Identity-Sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awmiriiw/torsen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamdoubz/nginx-log-crowdsec-blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lore-Hex/quill-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenstory-ai/zenstory` | GITHUB | Größe: 0 IPs |
| `RobbsLuo/Coding2API` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s0undy/home-ops` | GITHUB | IP-Datei 97d alt |
| `pwyde/home-ops` | GITHUB | Größe: 0 IPs |
| `foosint/road-alerts-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kartikvyas1604/Darwin-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RidTheWann/RGblox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jannesahrensba-sudo/WebseiteLars` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AegeanWorks/Voidfarer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newmassrael/watching-zenoh` | GITHUB | Größe: 0 IPs |
| `Swastik-Mazumdar/LinkResurrector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Velqore/CyberRepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmanldn/smoothcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jabed-Iqbal-Joy/jabediqbaljoy-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shehroz381/Find-Hope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nojetlag7/EURATECH-HACKATHON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9knj4nv28r-stack/Empire-Assistant-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Estcool9/flipsky-esc-protocol-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dark-Net-Hacker/Dnh-Hacking-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdithyanandanArun/ImmuneNet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heatwaveqc/Tyr-Progression` | GITHUB | Größe: 0 IPs |
| `aixisstudio/aixisstudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcbelton/proofkin` | GITHUB | Größe: 0 IPs |
| `zapplyjobs/New-Grad-IT-Jobs-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gustavobergercangiani/gustavobergercangiani` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christopherwc/netplanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zapplyjobs/Visa-Sponsored-Jobs-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WuLinLee/MusicMeta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeevakumarr48/Beacon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pneuma-io/sylvia-gm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lukstafi/ludics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niranjanc14-creator/Freemium-APIs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-artifacts-ai/open-artifacts-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Astyrix/kalshi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmadarsh/bitfrost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-vikas-soni/android-interview-mastry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hevjaza/lejon-krypto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momoshub/J.A.R.V.I.S.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iprime2/vibe-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aga-yoon111/bibliographic-reference-verifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muammeryldrm42/Talons-Compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fizzl13/presign-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afterburn25/Adult_Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `livingparadox006/project-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01shane89-jpg/AXIOM-APSAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mihalera/first` | GITHUB | Größe: 0 IPs |
| `ZohraBEN-CHAOUACHA/ZohraBEN-CHAOUACHA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodexusTechnologies/POS-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bm611/wayfare` | GITHUB | IP-Datei 84d alt |
| `zevo-community-teams/zevo-community-teams` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kvvvvvvvvv/Yubi-Challenge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Knoir-0/toolbox` | GITHUB | IP-Datei 24d alt |
| `Coastrnaut/VisualCore` | GITHUB | IP-Datei 22d alt |
| `drashyavegda/DevForge-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickjay998/RavionixAIGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crazyizzy/jihaz-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heyaryansingh/exec-job-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcoinresearchkit/stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sachamm/foundry4spycraft2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lantongxue/php-rust` | GITHUB | Größe: 0 IPs |
| `elkhabibullaev05-alt/ai-kids-video-agent` | GITHUB | IP-Datei 47d alt |
| `itzebe/blackheart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e-denny/coppice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dark-OBELIX/Personnal-AI-HomeLAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poyrazK/faas` | GITHUB | Größe: 0 IPs |
| `sharanyasharma8/MARKETING-MIX-MODELLING-BUDGET-ALLOCATION` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sxjalxo/Aetia` | GITHUB | Größe: 1 IPs |
| `Bariscanates404/decisionbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishna3163/best-root-apps-for-android` | GITHUB | IP-Datei 43d alt |
| `sametonembani/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhisheksaxena15/yubi-challenge-voice-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidNiessen/termwire` | GITHUB | Größe: 0 IPs |
| `TejaswiniGuddeti999/mcp-security-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Taibur-Rahaman/Tickabo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JeanBaptisteDurand/Agentic_Market_2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leelakrishnasaisriprasadu08-afk/every_thing_here` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HenMahen/deliveriq-risk-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeywoodGeblomi/p-equals-bqp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeeGeeGames/heavy-rig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Askl31/Colonie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StealthCat/MrPatchy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keibuii/ferroping` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nvdriver/nvdriver` | GITHUB | Größe: 0 IPs |
| `sagnik26/macdoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nullpointerx0/AnchorGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lehajamb/sorx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sky-is-green/vectorzone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indyshares/vocabloom-mobile-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sladow324/Ferb-s-Signal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafael-adcp/mr-jones` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdslave/hdslaveOS-SP16` | GITHUB | Größe: 0 IPs |
| `Levango7/NexusSky` | GITHUB | IP-Datei 74d alt |
| `FilBanfi/Discadia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mykolatsivka/sonyakh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarba04/wisushi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parthkharat20/PMH-023-MetroPulse-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiloszPiekarski/crypto_inteligence_app` | GITHUB | Größe: 0 IPs |
| `AustTP/ai-think-tank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StateofIntent/epistemic-happ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theyappie/yappie-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cleanerzkp/assay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EugenSleptsov/prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickdotname/ugc-factory` | GITHUB | Größe: 0 IPs |
| `surendra2304/FRIDAY-Universe` | GITHUB | IP-Datei 23d alt |
| `OrfeasDelis/afoideli-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gjyoung1974/GTTY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scallbe1/wotlkbuddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monishwar-reddy/IncidentIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itwastheo/CC633-Module7-AWS-IaC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PeepSick/usbplus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XidT01/Solana-Trading-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zahraa-salloum/slideshift-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `142003rupeshkaushik-glitch/gurgaon-realtors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xander-tech023/CBSUA-SUPPLY-OFFICE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bmaeofu/Avior-Mediamanagement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jlabianca/gridiron-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ziffr/ziffr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peteranthony1st/PZD-Daisy-Pod-Groovebox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VOLPAROSSA/volparossa` | GITHUB | IP-Datei 65d alt |
| `A-common-Chinese/WarThunder-8111-HUD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unxmaal/SoHoT` | GITHUB | IP-Datei 59d alt |
| `Kunal9608/Kunal9608` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lynxcode-id/elyrine-baileys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sheng554/EnerPathAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keremozdemirra/news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ortisun/hodor` | GITHUB | Größe: 0 IPs |
| `rony53/ronbd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sberex/DeFiMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `disciplex8403-art/COIN_MODEL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agamlatiff/merantalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `machamp0714/nod` | GITHUB | Größe: 0 IPs |
| `mrugendrakul/ai-sre-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prabhat-shw/networth-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SouhailBourhim/Agentic_AI_For_RIC_in_O_RAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuel-1-avson/CipherVault` | GITHUB | Größe: 0 IPs |
| `ryandherb/UTPlace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gesugao-san/scoop-bucket` | GITHUB | Größe: 0 IPs |
| `abdullahalahsan777-hub/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ggb52-wq/edla-judge-tracker` | GITHUB | IP-Datei 24d alt |
| `munisp/openhealthOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmilioLarocca/zenobot_lpmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pelakom/ci-cd-health-run` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulsaboor85/abdulsaboor85` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BizzBookz2000/crate-xl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khushismile665/Voxguard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Almamu/gtasa-pc-matching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SergiiChr/chop_chop_meow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devops-monk/mrsentry` | GITHUB | Größe: 0 IPs |
| `Brunowdgaster/toolbelt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `finug/ADFR-IoTFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duongnq2798/maat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanzmizuki/JejakAnomali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mainkiy1991/Messages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimonJayed/Event-Registration-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jrubioh1/Arcamitte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romadrugov/tafl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GV-Server-Mods/PhysicsOptimizations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ellmos-ai/open-ocean` | GITHUB | IP-Datei 53d alt |
| `sayedsaad96/Sayed-Saad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohan2pt0/ai-cloud-cyber-range` | GITHUB | IP-Datei 53d alt |
| `genready/genready` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomasgal/local-frontier-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evolutionstorm/krineon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LightHKStudio/lighthk_email` | GITHUB | IP-Datei 101d alt |
| `keerthikad2008/Password-Strength-Analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rizzo98/stellaris-dominion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajitbubu/privacy-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cryptonoise/ratburrow` | GITHUB | Größe: 0 IPs |
| `Couchworks/Sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rizbartg13/solsleuth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dodofarm/titanic-mcp-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sawervatoryy/MirageDungeons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erickolb/DangerRoom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kiff/cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baldanb228-maker/test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arifbillahcse/personal-portfolio-website-for-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dimondb1/cardthing` | GITHUB | IP-Datei 44d alt |
| `Daavipf/Bento` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DIYgod/pinky` | GITHUB | IP-Datei 26d alt |
| `lauremhsn/detectforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `susindiran43/SmartBus-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raihanmd/imphnen-anti-judol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emkay-voice/emkay-home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NagaNisant/orbiter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Milanche7/learning-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `storytold/photocraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dewerwork/guild_game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dorhawk-software/practices` | GITHUB | IP-Datei 24d alt |
| `vantaflow/claude-sessions-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredland/rahlwes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icamagulakwantu/EkoyinAlcDelivery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farena-ai/Backstage-Forever` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zeynepkaya28/sql-preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gettic/AddonManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brogrizzly/archon-llm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitaku/andon` | GITHUB | Größe: 0 IPs |
| `joshlf/pnp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SulLightAnony/alin-tugas-besar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RICKxxROLLING/keyring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rubix-labs-hq/arya` | GITHUB | IP-Datei 25d alt |
| `sandbox-quantum/switch` | GITHUB | Größe: 0 IPs |
| `wlvUmar/6CS031-CTI-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmh-saber/Muktadir-Tech-Laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arunimshukla/ai-security-job-alert-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EthanC100/em-macro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danisco/aiattacknews` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kblauer/poke-tcg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `destinal/scribbler` | GITHUB | Größe: 0 IPs |
| `RahardianAnanta01/deteksi-gambar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiredNoobs/iac-k8s` | GITHUB | Größe: 0 IPs |
| `dimassaa/durak-information-value` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hsieh-HC/english-worksheet-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baaghinitesh/GuideMyPrep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yousifaldousari/CODED-Capstone-Huddle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FirazOztrk/kandil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kactus528/dragon-emperor-iv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romnn/agentmux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szymonrychu/agents-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cashorcardsir/fictional-waddle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yemugua/agent-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infinityharness8/stone-craft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devilcg/goggles2-android-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WOOWTECH/smartlife-matter-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MKultra6969/desktopeffects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IbdaaSolutions/rubban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roquaelshiekh-droid/CyberSafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaeif/MaTools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dannyp-dev/internship-job-watcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Giles-de-Streel/it-news-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masterflai/pmca-re-reloaded` | GITHUB | IP-Datei 50d alt |
| `DefriSaputra23/Keep-Out-Intruders-Raw-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeyamoorthi/AREE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dog-monitor/dog-monitor.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jivinstev/mc-mod-version-upgrade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saurabhgulati1983/ev-charger-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishmittal2305/VoxGaurd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amex-32/sonar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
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

---
*Generiert: 2026-12-05 18:24 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| Discovery-Graph | 0.7 min |
| GitHub Fresh Discovery | 2.1 min |
| GitLab Discovery | 2.1 min |
| Bestehende Feeds refreshen | 4.3 min |
| Kandidaten bewerten | 4.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,273 |
| 3-Vorfilter | 7,336 |
| 4-Pruefplatz | 2,930 |
| 5-Bewertung | 751 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 262 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 220 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 146 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 133 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 83 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 76 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 5,842 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 687 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 443 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 143 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 103 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 52 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 2,930 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 639 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 55 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 49 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 2 |
| 5-Bewertung | abgelehnt: Sammel-Kopie: nur N.N% eigene IPs (min. N%) | 2 |
| 5-Bewertung | abgelehnt: Proxy-Spiegel: N.N% schon bekannt (max. N%) | 1 |