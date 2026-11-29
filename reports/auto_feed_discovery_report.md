# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 21:07 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 9 |
| Kandidaten gesamt | **12793** |
| davon GitHub (Topics+Code) | **12623** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2303** |
| Tools/Libraries vor Eval gefiltert | **652** |
| davon Hard-Reject (awesome-Liste etc.) | **192** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6803** |
| Vorfilter: DI-/IoC-Bibliotheken | **1** |
| EVAL-Kandidaten (nach Stratifizierung) | **401** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **401** |
| davon angenommene Repositories | **5** |
| davon abgelehnte Repositories | **396** |
| Neu angenommene Feed-Dateien | **6** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **208** |
| Abgelehnte Repositories (dieser Run) | **396** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **214** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **174561** |
| SQLite-Refresh-Cache-Hits | **204/208** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **306** |
| IP-Datei veraltet (>21d, Proxy >5d) | **64** |
| Falsche Größe (<30 / >2,000,000 IPs) | **20** |
| Overlap mit HQ-Feeds zu gering (<20%) | **3** |
| Klon-Verdacht (Overlap >95%) | **2** |
| Sonstige | **2** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `fontaine_cloud_threat_intel` | [Fontaine-Cloud/threat-intel](https://github.com/Fontaine-Cloud/threat-intel) | GITHUB | 8,397 | 57.9% | 0.0% | 0 | 🔄 Update |
| `feezony_feezony_ip_outbound_blocklist_split` | [feezony/feezony-ip-Outbound-blocklist-split](https://github.com/feezony/feezony-ip-Outbound-blocklist-split) | GITHUB | 95,570 | 17.7% | 0.0% | 0 | 🆕 NEU |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | [feezony/feezony-ip-Outbound-blocklist-split](https://github.com/feezony/feezony-ip-Outbound-blocklist-split) | GITHUB | 5,094 | 3.9% | 0.0% | 0 | 🆕 NEU |
| `emth361h_honeypot_iocs` | [emth361h/honeypot-iocs](https://github.com/emth361h/honeypot-iocs) | GITHUB | 12,981 | 74.1% | 0.0% | 0 | 🆕 NEU |
| `emth361h_honeypot_iocs_blocklist_high` | [emth361h/honeypot-iocs](https://github.com/emth361h/honeypot-iocs) | GITHUB | 5,178 | 83.8% | 0.0% | 0 | 🆕 NEU |
| `tn3w_opendata` | [tn3w/opendata](https://github.com/tn3w/opendata) | GITHUB | 1,695 | 77.5% | 0.0% | 0 | 🆕 NEU |
| `aozora_kenzu_threats_collections` | [aozora-kenzu/Threats-Collections](https://github.com/aozora-kenzu/Threats-Collections) | GITHUB | 144,993 | 64.7% | 0.0% | 1 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/obstracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintbrazuca/osint-brazuca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogsec/Hacking-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrwadams/attackgen` | GITHUB | IP-Datei 138d alt |
| `chadi0x/TheBigBrother` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoblerWorks-HQ/IRONSIGHT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rf-peixoto/phishing_pot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gendigitalinc/ioc` | GITHUB | IP-Datei 1641d alt |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 216d alt |
| `backbay-labs/clawdstrike` | GITHUB | IP-Datei 97d alt |
| `decoderloop/rust-malware-gallery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Securonix/AutonomousThreatSweeper` | GITHUB | IP-Datei 1276d alt |
| `yorkeccak/globalhackmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djkurlander/knock-knock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vmkspv/lenspect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tcotl/AgentCapture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisbgreen/hunting-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninedter/pcap-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NexvisionLab/Darkweb-search-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7WaySecurity/cloud_osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintph/threatintel-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deeztek/Hermes-Secure-Email-Gateway` | GITHUB | IP-Datei 162d alt |
| `maurosoria/dirsearch` | GITHUB | IP-Datei 766d alt |
| `shadow1ng/fscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justcallmekoko/ESP32Marauder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogeshojha/rengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5rahim/seanime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RetireJS/retire.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramonvermeulen/whosthere` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MegaManSec/SSH-Snake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZupIT/horusec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marven11/Fenjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vdjagilev/nmap-formatter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chuot/rdio-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jflex-de/jflex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakobwilm/slstudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Symph0nia/CyberEdge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohitcoder/hawk-eye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roccomuso/netcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `random-robbie/bruteforce-lists` | GITHUB | IP-Datei 2350d alt |
| `blackorbird/APT_REPORT` | GITHUB | IP-Datei 1800d alt |
| `0x783kb/Threat-Analysis-Handbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chainguard-dev/osquery-defense-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doble-2/osint-d2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f-bader/DefenderAndSentinelQueries` | GITHUB | IP-Datei 297d alt |
| `okanyildiz/WindowsSecurityAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dandye/adk_runbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AtlasFO/Atlas-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bannedbook/fanqiang` | GITHUB | IP-Datei 2403d alt |
| `v2rayA/v2rayA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qr243vbi/nekobox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyPanel/ProxyPanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sower-proxy/sower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abao130/xingjiabijichang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhostTroops/scan4all` | GITHUB | IP-Datei 1170d alt |
| `wobqqq/oc-fortify-smart-ip-blocker-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eworm-de/routeros-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilFreelancer/docker-routeros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilFreelancer/routeros-api-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifritnoises/sara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vadims06/topolograph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `napalm-automation-community/napalm-ros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kzeedev/MTWireGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vasilevkirill/pupirka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/kubernetes-pfsense-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firewalld/firewalld` | GITHUB | IP-Datei 5198d alt |
| `jaymzh/iptstate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drsound/polywan` | GITHUB | IP-Datei 57d alt |
| `mintyYuki/antiddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pwnzer0tt1/firegex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metal-stack/firewall-controller` | GITHUB | IP-Datei 2411d alt |
| `alexhaydock/pinewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwrt/firewall4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salarcode/SmartProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxies` | GITHUB | IP-Datei 23d alt |
| `por-cli/por-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maximilianfeix/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhatsApp-Proxy/whatsapp-proxies-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chenjia404/go-p2ptunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yinqiwen/rsnova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahialjaber/SOC-Log-Analysis-Datasets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xAnalyst/Sysmon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elsechord/CyberGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M507/AI-SOC-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karim852/Kage-DFIR-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stanislav-web/OpenDoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s41r4j/phomber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hackerest/pwneye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d-Rickyy-b/certstream-server-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `therealdreg/okhi` | GITHUB | IP-Datei 112d alt |
| `owasp-modsecurity/ModSecurity` | GITHUB | IP-Datei 757d alt |
| `corazawaf/coraza` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ADD-SP/ngx_waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza-caddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TinyActive/nginx-love` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theonemule/docker-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buybitart/cloudflare-security-art` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza-spoa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreruleset/go-ftw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uwaserver/uwas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel` | GITHUB | IP-Datei 285d alt |
| `shuaiZend/PingWAF` | GITHUB | Größe: 1 IPs |
| `microlinkhq/is-antibot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdwils/envoy-proxy-crowdsec-bouncer` | GITHUB | IP-Datei 242d alt |
| `corvus-gateway/corvus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JayHoltslander/jays-wp-htaccess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rwx-G/Lorica` | GITHUB | IP-Datei 46d alt |
| `GuardianWAF/GuardianWAF` | GITHUB | IP-Datei 114d alt |
| `gojue/ecapture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loxilb-io/loxilb` | GITHUB | IP-Datei 858d alt |
| `emanuele-em/proxelar` | GITHUB | IP-Datei 11d alt |
| `bx33661/Wireshark-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jas-/libnmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biandratti/huginn-net` | GITHUB | IP-Datei 70d alt |
| `Aabyss-Team/Threat-Broadcast-Plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexRosbach/LanLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kookiejarz/Auto_XDP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aleff-github/onion-routing-anatomy` | GITHUB | Größe: 0 IPs |
| `greyhat-academy/lists.d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `letox4/netpwn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mennylevinski/net_scanner_core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donislawdev/BeanNetworkTester` | GITHUB | IP-Datei 8d alt |
| `thornlegendforce/Avast-One-Ultimate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kizubenda/NjRAT-ShadowEdge-Controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipinfo/sample-database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NetworkCats/OpenProxyDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pyToshka/docker-wazuh-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirkirby/unifi-network-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LandDuck/merlin-box` | GITHUB | IP-Datei 100d alt |
| `r3bo0tbx1/tor-guard-relay` | GITHUB | IP-Datei 51d alt |
| `kaifcodec/user-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Te-k/harpoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Patrowl/PatrowlManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenCTI-Platform/connectors` | GITHUB | IP-Datei 373d alt |
| `Patrowl/PatrowlEngines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D00Movenok/goMalleable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tencent/AI-Infra-Guard` | GITHUB | IP-Datei 349d alt |
| `aquasecurity/trivy-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awslabs/automated-security-helper` | GITHUB | IP-Datei 33d alt |
| `benscha/KQLAdvancedHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `depalmar/ai-dfir-toolkit` | GITHUB | Overlap zu gering: 7.2% |
| `lanjelot/patator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praetorian-inc/brutus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-amass/resolve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricDriussi/host-your-own` | GITHUB | IP-Datei 661d alt |
| `mirceanton/external-dns-provider-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drduh/config` | GITHUB | IP-Datei 622d alt |
| `oxylabs/Rotating-Proxies-With-Python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soxoj/telegram-bot-dumper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagga40/LogsTotal` | GITHUB | IP-Datei 63d alt |
| `praetorian-inc/julius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/secure-proxy-manager` | GITHUB | IP-Datei 119d alt |
| `divinelabio/Aegis` | GITHUB | IP-Datei 61d alt |
| `fabriziosalmi/caddy-mib` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stratosphereips/StratosphereLinuxIPS` | GITHUB | IP-Datei 1397d alt |
| `momenbasel/purefence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/pphack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shgew/cs-firewall-bouncer-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Briella009/Triagebloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnuragAnalog/hackerrank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherShed/CipherShed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Synacktiv/kernelcache-laundering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `outflanknl/Presentations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kpcyrd/rshijack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WazeHell/vulnerable-AD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nccgroup/autorepeater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `docker/docker-bench-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ANSSI-FR/ADTimeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brad-duncan/April-2021-forensic-quiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `federicodotta/ghidra2frida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ethicalhack3r/DVWA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `williballenthin/python-dotnet-binaryformat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plackyhacker/Shellcode-Injection-Techniques` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coruus/safeclib` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thalium/icebox` | GITHUB | IP-Datei 2747d alt |
| `ewhitehats/InvisiblePersistence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ernw/Windows-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nbrito/source` | GITHUB | IP-Datei 874d alt |
| `LanHikari22/GBA-IDA-Pseudo-Terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/capa-rules` | GITHUB | IP-Datei 737d alt |
| `1337list/ephemera-miscellany` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NASA-SW-VnV/ikos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RootUp/BFuzz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shellster/DCSYNCMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sysdevploit/put2win` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xAlexei/INFILTRATE2019` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `empireproject/empyre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpiderLabs/social_mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1ndianl33t/Gf-Patterns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PortSwigger/http-request-smuggler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ionescu007/r0ak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SoloKeysSec/solo` | GITHUB | IP-Datei 2555d alt |
| `coreos/fero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trailofbits/protofuzz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/O-Saft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TsudaKageyu/minhook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maestron/hacking-tutorials` | GITHUB | IP-Datei 3010d alt |
| `cloudflare/ebpf_exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrew-d/static-binaries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acciento89-bot/onemorefloor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asayed36/trading-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChainK9/bsc-honeypot-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepdave22/meme_alert_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orloxgr/clamshield-for-hestia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartytime4life/MEGALODON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zayynabz/nbaiot-hgb-botnet-detector-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prophecy1345/termchat` | GITHUB | Größe: 0 IPs |
| `Blockchains/aggressive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.Blog` | GITHUB | IP-Datei 22d alt |
| `mar-eid/ha-unifi-cs-tuner-integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mani-moh/pattn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lrs-5/Phishing_URL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alphastorm/omp-strata` | GITHUB | IP-Datei 52d alt |
| `vssehdave/Almanac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `T2PeNBiX99wcoxKv3A4g/AntiBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vishal88736/clam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.News` | GITHUB | IP-Datei 22d alt |
| `neconeven-max/owluv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piotrszwajkowski/honeypot-ops-bridge-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BTsecurityLLC/ai-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `treyonturkey10-prog/steal-a-galaxyrot-bot1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PREDATTORRGGDR/KK_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orieg/expanse` | GITHUB | IP-Datei 85d alt |
| `MrEshrati/German-Skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PDFour4/apache-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PixelIndieDev/Feedscrubber-extension` | GITHUB | Größe: 0 IPs |
| `thanhpt1708/firmware-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohitkap12-a11y/MACPeek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Buffetbarko/Universal-Proxy-Config-Parser-` | GITHUB | Größe: 0 IPs |
| `mechubsec/rustpanosmcp` | GITHUB | Größe: 0 IPs |
| `Belovida/blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scottfk/autofs-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/kotivahdit.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waynestate/helmet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `didilor/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `760hdz-creator/Project-Blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rashadphotography3-bot/edlow-redesign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgrofsky/winnie-the-agent` | GITHUB | Größe: 0 IPs |
| `nilaydeotale/adversary-intel-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tvarkom/pirkoo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bes-js/public-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gexnys/gexnys.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crashpoum/grepodiscord` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `furorignis/HomeLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ql4b/terraform-aws-x402-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AB4pf/pi-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrhmandeab/PostgreSQL-Dictionary-Attack-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oredsecurity/aegiscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caretak3r/attack-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unfantasmaenelsistema/ThreatWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProfeLionel/cyberwatch-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhriz-requiem/alice-shimada-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mynameisoat/threatfeeds-blacklist-ip` | GITHUB | Klon-Verdacht: 98.2% |
| `mdoh80/threat-intel-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ridvan-bot/recept` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludsonlutze/recaptcha-php-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanna23/honeypot-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nimeshbuilds/invarune` | GITHUB | IP-Datei 71d alt |
| `DimiDr0l/telegram-proxy-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishu69/PhishGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ian-Lusule/Proxies-GUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shitoxq/SOC-Threat-feeds-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonathanhsong/AOF_IOCs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pipelab-org/agent-egress-bench` | GITHUB | IP-Datei 168d alt |
| `chsturm/spamfilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tassoneroberto/botnet-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsxsentry/vsxsentry.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dubblebyte/free-mtproto-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HandyDoctor/uban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jessegonzalez/small-box-blocklist` | GITHUB | Größe: 28 IPs |
| `Jam0k/Ransomware-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svengo/docker-tor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shablin/mtproto-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NghiaBT71/asn-shield-policy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Choffolo/spikes402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nopoz/pfsense-dnscrypt-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-scanner-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surfboardv2ray/TGProto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/provider-safe-ip` | GITHUB | Overlap zu gering: 0.0% |
| `sockrockets/sockrocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tien-bap/url-safety-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobdjwilson/securityincident` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heindall92/megalodon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgcosenza/fail2ban-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipanalytics/ASN-Karma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rasulsh/bot-managment-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seanpor/JA4proxy` | GITHUB | IP-Datei 229d alt |
| `neilweitzel/xfeeds` | GITHUB | Klon-Verdacht: 96.2% |
| `H3KTOR/VANGUARD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kochurin/telegram-mtproto-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `handeveloper1/DailyProxy---Auto-Update-List` | GITHUB | IP-Datei 423d alt |
| `lidless-labs/soc-stack` | GITHUB | IP-Datei 112d alt |
| `CraftedSignal/threat-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crypt0rr/EdgeWatch` | GITHUB | IP-Datei 44d alt |
| `enhansome/enhansome-honeypots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Tor-Directory-Authorities-Health` | GITHUB | Größe: 0 IPs |
| `naigaxb-svg/virustotal-sql-sleuth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinceneil666/fortigate-exemptions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webamon-org/Daily-Threat-Brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yadavrkpacheriya/network-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itcmsgr/nftban` | GITHUB | Größe: 0 IPs |
| `visiongaiatechnology/gedefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MADEVAL/free-proxy-list` | GITHUB | Proxy-Rohscan: 10.8% Cloudflare-IPs (max. 3%) |
| `emth361h/honeypot-iocs` | GITHUB | Identischer Inhalt wie emth361h_honeypot_iocs |
| `ipanalytics/AI-Crawler-Blocklist` | GITHUB | Größe: 0 IPs |
| `AnshumanAtrey/gitleaks-github-secret-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnshumanAtrey/betterleaks-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmitryflynn/minersentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `senbascans-cloud/Guardian-Security-Suite-Threat-Scanner-IP-Dataset` | GITHUB | Overlap zu gering: 7.1% |
| `taggedzi/netset2p2p` | GITHUB | IP-Datei 244d alt |
| `rahadbhuiya/cnsl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/daily-threat-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stamparm/ipnoise` | GITHUB | IP-Datei 32d alt |
| `ClaudiusDecimius/IOCs` | GITHUB | IP-Datei 361d alt |
| `looomix/Node-Configs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timbru31/spigot-anti-piracy-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w-index-m/cisco_bugsearch_analyzer` | GITHUB | Größe: 0 IPs |
| `copyleftdev/kilo-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6r33z3/ros-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbuijs/ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parastejpal987-cmyk/opticparse-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zzmzm/tiyi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cl3m4x1l/IPbandit` | GITHUB | IP-Datei 152d alt |
| `heiher/hev-fsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ju571nK/lodeline` | GITHUB | IP-Datei 25d alt |
| `offseq/mirage-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h0me5k1n/dvr-iptv-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbotrtx/intrusion-detection-auto-blocking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allsmog/llm-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbuijs/airelle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbuijs/hblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `32u-nd/Spamhaus-DROP` | GITHUB | IP-Datei 262d alt |
| `steponeerror/ip-radar-blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8884361/CHNRoute-for-FortiOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rezzonance/tuxwall` | GITHUB | Größe: 0 IPs |
| `krevetkqqq/iot-botnet-anatomy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrLuigi938/hivornet` | GITHUB | Größe: 0 IPs |
| `lidless-labs/maltego-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishna-kt-thakkar/iot-botnet-eval-cic-ynuo-mal2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MADEVAL/BotBlocker-Add-on-Developer-Kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mr-addams/arxsentinel` | GITHUB | IP-Datei 157d alt |
| `Ben-Zaion/The-Cybersecurity-Threat-Landscape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pouriyajamshidi/nginwho` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/hash-cracker` | GITHUB | IP-Datei 52d alt |
| `sovereigninfralab/headgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregale-dev/edge-waf-rate-limit-starter` | GITHUB | Größe: 0 IPs |
| `Coinetic-AI-Security/Coinetic-AI-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PumbaLP/CrowdSec-Smart-AbuseIPDB-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r0si/sovereign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crimsonvector/BPH_Research` | GITHUB | IP-Datei 30d alt |
| `infOpen/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Merlin-Studio/AWS-PCI-EUCS-Bank-Example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Netdoodle/HomeXDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foxwaf/foxwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshhearne/cloudflare-waf-gitops` | GITHUB | Größe: 0 IPs |
| `DXC-0/malicious-robots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ScriptTiger/scripttiger.github.io` | GITHUB | Größe: 0 IPs |
| `realsandeep1271-ui/ThreatPulse-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gogowwww/frp-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackalex1/proxmox_Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AuvaLabs/threatwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eiler2005/ghostroute` | GITHUB | IP-Datei 70d alt |
| `yiheng8023/home-edge-bootstrap-public` | GITHUB | IP-Datei 137d alt |
| `brandupai/honeylock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/mwdb-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-archive-extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddrimus/bookmark-separator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-security-radar` | GITHUB | IP-Datei 30d alt |
| `cipherandcounsel/ioc-enrichment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Segurium/segurium-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Melidovskiy/are-you-russian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jp1337/easywall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/PyMISP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jihebube/openwrt-isp-split` | GITHUB | Größe: 0 IPs |
| `qmadev/CrabLoader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xmp3/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyvorai/zyvor-kavach` | GITHUB | Größe: 0 IPs |
| `kim-rookie/fw-policy-cleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webishdev/fail2ban-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EForce11/WatchTower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/ultraguard` | GITHUB | Größe: 0 IPs |
| `CERT-Polska/karton-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `al4n4n/achilles-heel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/selenium-proxy-integration-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/proxy-chrome-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/curl-with-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hett-patell/ShardLure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juju35/ha-router-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `link-society/krouter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heechan2003/flowcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahhmedmostafaa/SOC-SIEM-SOAR-HomeLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datf/app-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `realizelol_torblocklist` | GITHUB | 1,351 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 112 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,988 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,418 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 102 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 107,830 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,967 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,721 | 69.0% | 4 | 2026-06-28 |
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
| `fontaine_cloud_threat_intel` | GITHUB | 8,397 | 57.9% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,570 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 5,094 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 12,981 | 74.1% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs_blocklist_high` | GITHUB | 5,178 | 83.8% | 0 | 2026-11-29 |
| `tn3w_opendata` | GITHUB | 1,695 | 77.5% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 21:07 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 14.5 min |
| GitHub Fresh Discovery | 4.9 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 1.6 min |
| Kandidaten bewerten | 3.0 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,640 |
| 3-Vorfilter | 9,667 |
| 4-Pruefplatz | 2,705 |
| 5-Bewertung | 401 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 356 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 312 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 208 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 104 |
| 1-Suche | Ausschluss-Stichwort 'country' | 95 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 94 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,792 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,633 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 460 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 237 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 219 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 190 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,705 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 306 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 64 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 20 |
| 5-Bewertung | ANGENOMMEN | 5 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 3 |
| 5-Bewertung | abgelehnt: Klon-Verdacht: N.N% | 2 |