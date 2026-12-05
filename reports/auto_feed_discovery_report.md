# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 17:18 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 10 |
| Kandidaten gesamt | **10157** |
| davon GitHub (Topics+Code) | **9979** |
| davon GitLab | **178** |
| davon Awesome-Lists | **2426** |
| Tools/Libraries vor Eval gefiltert | **939** |
| davon Hard-Reject (awesome-Liste etc.) | **153** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3027** |
| Vorfilter: DI-/IoC-Bibliotheken | **1** |
| EVAL-Kandidaten (nach Stratifizierung) | **761** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **761** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **760** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **113** |
| Abgelehnte Repositories (dieser Run) | **760** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **114** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182987** |
| SQLite-Refresh-Cache-Hits | **112/113** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **572** |
| IP-Datei veraltet (>21d, Proxy >5d) | **109** |
| Falsche Größe (<30 / >2,000,000 IPs) | **62** |
| Sonstige | **10** |
| Overlap mit HQ-Feeds zu gering (<20%) | **5** |
| Klon-Verdacht (Overlap >95%) | **3** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | 4,486 | 78 % | 0.0 % | 0 T | 0 | – | ❌ wirkt wie Kopie (kaum eigene IPs) |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | [alsyundawy/mikrotik-blacklist](https://github.com/alsyundawy/mikrotik-blacklist) | GITHUB | 4,486 | 78.1% | 0.0% | 49 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbuijs/hagezi` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `loophalt/loophalt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `testcompupa-sketch/avast-premium-security-fadalan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PBH-BTN/BTN-Collected-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strongtz/edl-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bl4ko/netbox-ssot` | GITHUB | IP-Datei 6d alt |
| `fortinet/fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheTaylorLee/AdminToolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seifreed/r2morph` | GITHUB | Größe: 0 IPs |
| `Cvar1984/sussyfinder` | GITHUB | IP-Datei 38d alt |
| `mytechnotalent/Reverse-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/blint` | GITHUB | Größe: 0 IPs |
| `mpast/mobileAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirillskultan-art/Zemana-Threat-Defense-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bee-san/pyWhat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aw-junaid/Kali-Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/obstracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vigil-SOC/vigil` | GITHUB | Größe: 0 IPs |
| `elastic/detection-rules` | GITHUB | IP-Datei 77d alt |
| `sublime-security/sublime-rules` | GITHUB | Größe: 0 IPs |
| `JMousqueton/CTI-MSTeams-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatLabz/ransomware_notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RansomLook/RansomLook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `regantemudo/dfir-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiSiang/PoW-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epsylon/ufonet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Safe3/uusec-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepfield/public-research` | GITHUB | IP-Datei 129d alt |
| `F0ran9/forang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nukeratframework/nukerat` | GITHUB | IP-Datei 29d alt |
| `The-Z-Labs/bof-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dn9uy3n/Modern-Red-Team-Infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BishopFox/sliver` | GITHUB | IP-Datei 310d alt |
| `not-sekiun/Consortium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoasASantos/RTLC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fankh/vulnerability-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Patrowl/PatrowlHearsData` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xMarcio/pocindex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomi-sec/PoC-in-GitHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joyboy3d2y/Blaze-Signal-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Razikatefo/Roobet-Crash-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubblegum247/Blaze-Spectra-Automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureWithUmer/Exploit-Index` | GITHUB | IP-Datei 150d alt |
| `Charcoal-SE/SmokeDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CristianHilerio25/spam-mail-detector-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | IP-Datei 29d alt |
| `Probesys/agentj` | GITHUB | IP-Datei 452d alt |
| `airbnb/artificial-adversary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spamscanner/spamscanner` | GITHUB | IP-Datei 58d alt |
| `xmwengxing/CFPilot` | GITHUB | Größe: 0 IPs |
| `samuelhbne/proxy-xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hookprobe/hookprobe` | GITHUB | Größe: 0 IPs |
| `macgaver/zfsnas-chezmoi` | GITHUB | Größe: 0 IPs |
| `nextcloud/suspicious_login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PowerDNS/weakforced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sresarehumantoo/ARTEX-CC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyx-sec/nyx` | GITHUB | IP-Datei 224d alt |
| `artifact-keeper/artifact-keeper` | GITHUB | IP-Datei 6d alt |
| `xiabai2008/ruoyi-scan` | GITHUB | Größe: 0 IPs |
| `vigolium/vigolium` | GITHUB | Größe: 0 IPs |
| `Ozark-Connect/NetworkOptimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shukiv/jabali-panel` | GITHUB | IP-Datei 105d alt |
| `kdwils/envoy-proxy-crowdsec-bouncer` | GITHUB | IP-Datei 248d alt |
| `TheDuffman85/crowdsec-web-ui` | GITHUB | IP-Datei 137d alt |
| `mrixs/ru_asn_prefixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bestbow35/rackward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AthenaNetworks/mymate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifritnoises/sara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davie3/mikrotik-cloudflare-iplist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `O-X-L/ansible-opnsense` | GITHUB | IP-Datei 433d alt |
| `AthennaMind/opnsense-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/hass-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olivierb46/PyFRC2G` | GITHUB | Größe: 0 IPs |
| `alokdhir/os-loupe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `levi-xy/vantage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfrest/pfSense-pkg-RESTAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lenny-ts/caddy-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hknutzen/Netspoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firewalld/firewalld` | GITHUB | IP-Datei 5204d alt |
| `Adamm00/IPSet_ASUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nadoo/glider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maravento/blackip` | GITHUB | IP-Datei 522d alt |
| `mirceanton/mikrotik-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliKarami/MikroMCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-7/MikroDash` | GITHUB | IP-Datei 53d alt |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Czartriumph/lailai-rpocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloatTech/ZeroBot-Plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YunYouJun/el-bot` | GITHUB | IP-Datei 23d alt |
| `xmrig/xmrig-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jm33-m0/emp3r0r` | GITHUB | IP-Datei 62d alt |
| `1276486/ZERO-X-Bypass-Jailbreak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcocesarato/PHP-Antimalware-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carloslack/KoviD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ldpreload/Medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasserbdj96/hiphp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dpangestuw/Free-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iplocate/free-proxy-list` | GITHUB | Proxy-Spiegel: 99.6% schon bekannt (max. 95%) |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mauricegift/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yourworstnightmare1/proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vakhov/fresh-proxy-list` | GITHUB | IP-Datei 301d alt |
| `rix4uni/fresh-proxy-list` | GITHUB | Proxy-Rohscan: 7.9% Cloudflare-IPs (max. 3%) |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3proxy/3proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/proxify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TechnitiumSoftware/TechnitiumLibrary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoneKingCode/free-proxy-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `777genius/social-monitor` | GITHUB | IP-Datei 126d alt |
| `OpenCTI-Platform/opencti` | GITHUB | IP-Datei 388d alt |
| `EndlessFractal/Threat-Intel-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagga40/LogsTotal` | GITHUB | IP-Datei 69d alt |
| `devops-ia/helm-opencti` | GITHUB | IP-Datei 453d alt |
| `zsazsa-project/zsazsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenCTI-Platform/connectors` | GITHUB | IP-Datei 379d alt |
| `orion-belt-dev/orion-belt` | GITHUB | IP-Datei 147d alt |
| `beenuar/AiSOC` | GITHUB | IP-Datei 32d alt |
| `SEKOIA-IO/documentation` | GITHUB | Größe: 0 IPs |
| `HydraDragonAntivirus/HydraDragonAntivirus` | GITHUB | IP-Datei 23d alt |
| `ShadowStrike-Labs/ShadowStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aixisstudio/Wiretap` | GITHUB | IP-Datei 27d alt |
| `Karib0u/rustinel` | GITHUB | Größe: 0 IPs |
| `AynOps/AynOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/medium-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/cvemapping` | GITHUB | IP-Datei 573d alt |
| `freelabz/secator` | GITHUB | Größe: 0 IPs |
| `therealdreg/okhi` | GITHUB | IP-Datei 118d alt |
| `zentinelproxy/zentinel` | GITHUB | IP-Datei 291d alt |
| `corvus-gateway/corvus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb` | GITHUB | IP-Datei 40d alt |
| `Marven11/Fenjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `topscoder/nuclei-wordfence-cve` | GITHUB | IP-Datei 232d alt |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 222d alt |
| `Bert-JanP/Hunting-Queries-Detection-Rules` | GITHUB | IP-Datei 1237d alt |
| `gameworkerkim/CYBER-THREAT-INTELLIGENCE-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilusyon/f-secure-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badhope/workbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NYBaywatch/AgrusScanner` | GITHUB | IP-Datei 78d alt |
| `BornToBeRoot/NETworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SinaXhpm/Echoes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/pphack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `votal-ai-hq/ai-red-teaming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yeti-platform/yeti` | GITHUB | IP-Datei 758d alt |
| `CybercentreCanada/assemblyline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdg9412/artex-ko-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utopia-php/abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuaiZend/PingWAF` | GITHUB | IP-Datei 63d alt |
| `EnableSecurity/wafw00f` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza-spoa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openappsec/openappsec` | GITHUB | IP-Datei 1158d alt |
| `GuardianWAF/GuardianWAF` | GITHUB | IP-Datei 120d alt |
| `ADD-SP/ngx_waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolasrodetr-cmyk/py-firewall-network-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deminimis/minimalfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/wirefilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vette1123/movies-streaming-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaPanel/aaWAF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Hacking-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/txt2stix` | GITHUB | IP-Datei 769d alt |
| `TheHive-Project/Cortex-Analyzers` | GITHUB | IP-Datei 185d alt |
| `mthcht/ThreatIntel-Reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s4ntrx/Cybersecurity-Threats-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H3llKa1ser/SOC-Assistant-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secutils-dev/secutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasunise/argus` | GITHUB | IP-Datei 33d alt |
| `chainguard-dev/osquery-defense-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Community-VyProjects/VyManager` | GITHUB | IP-Datei 53d alt |
| `ibehren1/fw-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azure/aks-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THORCollective/HEARTH` | GITHUB | IP-Datei 132d alt |
| `today-tech/today-infrastructure` | GITHUB | IP-Datei 329d alt |
| `mwemuorg/mwemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IOCoin/DIONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chu0119/Pojun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spellshift/realm` | GITHUB | IP-Datei 1013d alt |
| `maxDcb/C2Implant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fabi019/hid-barcode-scanner` | GITHUB | IP-Datei 624d alt |
| `horsicq/Detect-It-Easy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `87owo/PYAS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossappscollective/OSS-DocumentScanner` | GITHUB | IP-Datei 12d alt |
| `margelo/react-native-vision-camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdventDevInc/kudu` | GITHUB | IP-Datei 91d alt |
| `cloudchristoph/az-firewall-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-DoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-tproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RegadPoleCN/PlumBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxies` | GITHUB | Proxy-Rohscan: 9.3% Cloudflare-IPs (max. 3%) |
| `heiher/hev-socks5-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/patterns` | GITHUB | Größe: 0 IPs |
| `KnudsenMorten/SecurityInsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benscha/KQLAdvancedHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `offseq/threat-finder` | GITHUB | IP-Datei 30d alt |
| `OWASP/cve-lite-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t3chnaztea/unifi-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yinwu01/claude-zhibi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mazzy-Stars/lain_c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-galaxy` | GITHUB | Größe: 0 IPs |
| `MISP/misp-taxonomies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skoveit/skovenet` | GITHUB | Größe: 0 IPs |
| `CERT-Polska/Artemis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/mwdb-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_asteroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikrotik-mcp/mikrotik-mcp` | GITHUB | Größe: 0 IPs |
| `BenediktSchackenberg/octofleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielkutik/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linuxfabrik/firewallfabrik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flashnuke/mod-rootkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qmadev/CrabLoader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbelsis/Segmentra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0s4ik/thinksmart-view-debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loky-rt/NaxDarks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/wordpress-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/resolvers` | GITHUB | Overlap zu gering: 0.1% |
| `ossianericson/netsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draugr-dev/draugr` | GITHUB | IP-Datei 15d alt |
| `sicuranext/karna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chsturm/spamfilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmrplens/cs-routeros-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karib0u/rustinel-rules` | GITHUB | Größe: 0 IPs |
| `altcha-org/altcha-wordpress-next` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `finos-labs/open-eago` | GITHUB | IP-Datei 262d alt |
| `priors-agents/priors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afu-it/wa-zip-cleaner` | GITHUB | Größe: 11 IPs |
| `alexlinos/threat-feed-me` | GITHUB | Größe: 0 IPs |
| `MADEVAL/BotBlocker-Add-on-Developer-Kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaneGittins/bifract` | GITHUB | IP-Datei 123d alt |
| `pipelab-org/agent-egress-bench` | GITHUB | IP-Datei 174d alt |
| `ScorpionC2/ScorpionC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cystack/stealer-fingerprints` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Abhishek1/XCLOAK-SECURITY-SUITE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msalihberk/ShadowLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/zion` | GITHUB | Größe: 0 IPs |
| `osintph/falconeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niuhuan/runbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheRealNightmare/nightloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasPoppelgaard/netscaler-ctx697096-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/limits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprotest/protest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Argh94/ProxyProwler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surfboardv2ray/TGProto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramit-mitra/blocklist-ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alien69Flow/AiTor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenjiTrapp/TrashPandaPaws` | GITHUB | Größe: 0 IPs |
| `KrazePlanet/KrazePlanetLabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wjc2821296948/XMRig-Proxy-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wikid82/Charon` | GITHUB | IP-Datei 49d alt |
| `AbdelmonemAwad/os-xgs-npu` | GITHUB | Größe: 0 IPs |
| `Dynamsoft/mrz-scanner-javascript` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nopoz/pfsense-dnscrypt-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a11mut3d/FullMute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trio666/proxy-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AuvaLabs/threatwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sockrockets/sockrocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jp1337/easywall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gligli/VinylScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliya-bashrc/SubZer0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/free-proxy-list` | GITHUB | Proxy-Rohscan: 9.5% Cloudflare-IPs (max. 3%) |
| `jkreileder/cf-ips-to-hcloud-fw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasirhamza/AndroDR` | GITHUB | IP-Datei 50d alt |
| `XTM-One-Platform/xtm-one` | GITHUB | Größe: 0 IPs |
| `grisuno/beacon` | GITHUB | IP-Datei 25d alt |
| `fortinet/ibm-fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NycolazSec/tcpcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nox-HQ/nox` | GITHUB | IP-Datei 296d alt |
| `PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector` | GITHUB | Größe: 1 IPs |
| `Loky-rt/linux-bof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguelangel-nubla/ipv6ddns` | GITHUB | Größe: 0 IPs |
| `CIDRAM/Docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidonzo/Threat-Intel` | GITHUB | IP-Datei 778d alt |
| `eset/malware-ioc` | GITHUB | IP-Datei 3497d alt |
| `google/tsunami-security-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `advanced-threat-research/Yara-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `citizenlab/malware-indicators` | GITHUB | IP-Datei 2370d alt |
| `volexity/threat-intel` | GITHUB | IP-Datei 1151d alt |
| `hvs-consulting/ioc_signatures` | GITHUB | IP-Datei 1699d alt |
| `Cisco-Talos/IOCs` | GITHUB | IP-Datei 1290d alt |
| `PaloAltoNetworks/Unit42-Threat-Intelligence-Article-Information` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lovasoa/bad_json_parsers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usnistgov/mobile-threat-catalogue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sapphirex00/Threat-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `curated-intel/Initial-Access-Broker-Landscape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noperator/panos-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ckane/CS7038-Malware-Analysis` | GITHUB | IP-Datei 1810d alt |
| `urbanadventurer/Android-PIN-Bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k-vitali/Malware-Misc-RE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fouroctets/Android-Malware-Samples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swam-htet-a/Admin-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre/attack-navigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opnsense/core` | GITHUB | IP-Datei 132d alt |
| `nachiketrathod/HTTP.Request.Smuggling.Desync.Attack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberSecurityUP/Mitre-Attack-Matrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmatuz/cve-scanner-exploiting-pocs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `advanced-threat-research/IOCs` | GITHUB | IP-Datei 2761d alt |
| `mitre-attack/attack-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasherezade/malware_training_vol1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pan-unit42/iocs` | GITHUB | IP-Datei 1881d alt |
| `infosecn1nja/AD-Attack-Defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3gstudent/Smbtouch-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `federicodotta/Java-Deserialization-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nshalabi/ATTACK-Tools` | GITHUB | IP-Datei 950d alt |
| `pentestgeek/phishing-frenzy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DNSCrypt/dnscrypt-proxy` | GITHUB | IP-Datei 33d alt |
| `mosesrenegade/cyber-threat-response-clinic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberThreatIntelligenceENTEL/malware-IoC` | GITHUB | IP-Datei 1678d alt |
| `GrrrDog/weird_proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edermi/go-tomcat-mgmt-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcusbotacin/Linux.Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoSecure/malware-ioc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/dfir-threat-intel-platform` | GITHUB | Overlap zu gering: 0.7% |
| `PROONGIT/CodeAlpha_Phishing-Awareness-and-IDS-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmahmud/proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loupe-tools/Loupe` | GITHUB | IP-Datei 232d alt |
| `Dantdmnl/ProxyPermit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grootcyber/eregion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArizNodesOP/ArizNodes-Vps-Deployer-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EduardoAquinta/waf-abuse-windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shah2017/snareline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lng-ux/context-tomb-stone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S0Ho0/cloudflare-turnstile-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrimeExtremo/JenerScouts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nawfaldev19/graphql-sse-live-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrBham/Mikrotik-RouterOS-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `playme213-dotcom/v14-apex-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abolfazl-bagheri/Lbank_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ice0306-arch/turnstile-breeze-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrRod2819/SIEM-WAZUH-HONEYPOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kayitsang1/mail-blacklist` | GITHUB | IP-Datei 59d alt |
| `tg12/phantomcreds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `destinedai/DESTINEDFX-ANALYZER5` | GITHUB | Größe: 0 IPs |
| `CYBERMED1C/Daily-Bad-Known-Hashes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedatvaksry53/mtproto-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oznurakaro04/telegram-proxy-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flynn-os/reality-relay-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferhatacer90/mtproxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `archetech/archon` | GITHUB | Größe: 0 IPs |
| `TechnicompLabs/benchtop-settings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naveen-rajesh/cybermind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinesoft/watchdog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VulnDreamer/ai-phish-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgmtproxy/mtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robhunter-labs/local-model-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsamap/CSE499-DoggoDex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suryadev-sm/free-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK-Cyber-Defence/wazuh` | GITHUB | Größe: 0 IPs |
| `0-BlackSpectrum-0/channel-blacklist-patch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webrium/xzeroprotect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StillOSdev/kev-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NikolaiRadke/Funkpetze` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pie-with-jam/PulseProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tiemtore-dev/bt-url` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grep999/ramshield` | GITHUB | Größe: 0 IPs |
| `SAMADHAN66/SOC-Threat-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mostafa452/Phishing-Email-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandeepmothukuri/sandeepmothukuri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wenyonghan/openwrt-netops-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andriyze/shakerscan` | GITHUB | Größe: 0 IPs |
| `SaiKaligotla/Cyberpulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nachtschatt3n/cberg-home-nextgen` | GITHUB | IP-Datei 74d alt |
| `DrXOps/pentool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HammerTime19/intel60` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliam664/Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StokerRouter/Start-Me-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaiHarshithK/Malicious-URL-Detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecH0us3/veripii` | GITHUB | Größe: 0 IPs |
| `mister124/EDL-Team6-Advanced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/threatcluster-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MR-N1CK/Odin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JUWEL-CHAT-BOT/BD-BOT-TEAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolas-brunel/homelab-lab-local` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HarchCorp/harch-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HexZoNetwork/Danex` | GITHUB | IP-Datei 240d alt |
| `Jam0k/Ransomware-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RioMMO/ProxyFree` | GITHUB | Proxy-Rohscan: 12.7% Cloudflare-IPs (max. 3%) |
| `eleco/feed-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rupertgermann/cvesearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `washburn766/dispatch-account-takeover-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mina297/SentinelNet-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/caddy-feeds` | GITHUB | IP-Datei 673d alt |
| `Martyn0324/DeFacer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jitvanChadha/wireshark-malware-traffic-analysis` | GITHUB | Größe: 3 IPs |
| `oenrico/mikrotik-blacklist` | GITHUB | Größe: 13 IPs |
| `3ndl3ssSkys/Minecraft_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vathsalya30/Network-Attack-Forecasting-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morawskidotmy/youtube-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baebasaur/tail-fin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cdutsov/vulnpocalypse-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codingalpha368/finland-phishing-intel-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Steowbrth/Cobalt-Strike-csload-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santhoshamdevika-source/SOC-Phishing-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guyna/IOC-Phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dankezo/zeront` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rdrouche/ngx-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mazzenmohamedd/Phishing-Email-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miroslavbaudys/leatos` | GITHUB | Größe: 0 IPs |
| `northnarrow/northnarrow-new` | GITHUB | IP-Datei 29d alt |
| `Jam0k/Cyber-Threat-Intelligence-API` | GITHUB | Größe: 0 IPs |
| `koffecito/Kneta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jogit/gatewyn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonathan1010/CVE-2026-105134` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `contivenv/Vault_tecnologias_guilherme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyprai/vyql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angeline-infosec/SOC-Analyst-Lab-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamaraw01/scammer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swastika02-git/phantom-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sachindore1/SpAIware_Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clivoa/S33R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhyAlllOfThemTaken/NLGEP-Wisp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `musman550/musfira-ai-repo-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisnzx/windows-ai-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `32u-nd/Spamhaus-DROP` | GITHUB | IP-Datei 268d alt |
| `SpencerFrangou/ColonyCounter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `officialputuid/KangProxy` | GITHUB | Proxy-Spiegel: 99.9% schon bekannt (max. 95%) |
| `dotgibson/dotfiles-Defense` | GITHUB | IP-Datei 108d alt |
| `Dev9269/Dev9269` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TweetFeed/TweetFeed.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cludes/botnet-live-maps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustBeanie/tonewatch` | GITHUB | IP-Datei 44d alt |
| `spydisec/spydisec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duranruizsantiago-lang/cybersecurity-daily-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcummings14/TrunkDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sl4de0day/wide-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claix-dev/claix-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `88kbleirad/GoShiSen-Enforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vecnode/vn-ranger` | GITHUB | IP-Datei 48d alt |
| `gary23w/garrettstimpson.ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atg06/security-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tien-bap/url-safety-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fanqi89/dsh-safe-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasuncsb/Live-Malware-DB` | GITHUB | Größe: 0 IPs |
| `casdr/thinksmart-view-kiosk` | GITHUB | Größe: 0 IPs |
| `navyask911/VibeSync-SafeMobile-Antivirus` | GITHUB | IP-Datei 24d alt |
| `teststuffstash/homelab` | GITHUB | Größe: 0 IPs |
| `aditya091120/AI-Phishing-Detection-Extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salihdinckann/kanca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Balistid/balistid-blue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `26zl/netsec-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Limozacloud/nvd-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krahlos/matrix-webhook-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugobatista/kuma-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leonce12/M23-NewsTracked` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wongkelvin1995-star/v2rayjichang.blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InledGroup/appinstall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trivurus/sane-plustek-opticslim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsoehner/nvd-cache` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1276486/ZERO-X-PoJia-Evasion-Shellcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonrovi-web/nereo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kafkiano/nft-geoblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-plex-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ariamis/opnsense-themes` | GITHUB | Größe: 0 IPs |
| `sattyamjjain/agent-audit-kit` | GITHUB | Größe: 0 IPs |
| `GForceIndustries/mikrotik-cloudflare-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-zscaler-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sneh-p/vuln-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `machismo0311/netframe-security-assessment-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilweitzel/xfeeds` | GITHUB | Klon-Verdacht: 96.6% |
| `Jam0k/threatcluster-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Celerium/Celerium.Inky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chadmark/IoC-Feeds` | GITHUB | IP-Datei 36d alt |
| `pashadolf/Eternal-Sub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/ultrasec` | GITHUB | IP-Datei 172d alt |
| `opandey1/AI-SOC-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kci-lnk/Go-Reauth-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zarguell/phishmonger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mopanc/depguard` | GITHUB | IP-Datei 264d alt |
| `twpZero/pycrawl-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Infinitum-IT/IOAs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipanalytics/ASN-Karma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkosegi/routeros2rest-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STongeren/ai-duel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wendyarie/wdd230-abuse-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNKNOWN0410/portscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersparks/Threat-Intel-Feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shizukutanaka/HLSE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seanpor/JA4proxy` | GITHUB | IP-Datei 235d alt |
| `Shenlooook/Vigilant-Sentinel-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iobroker-community-adapters/ioBroker.mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thushan066/Home-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huzaifa-sigkill/exposuremap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meSingh/polinrider-scanner` | GITHUB | IP-Datei 55d alt |
| `yadavnikhil17102004/CVE-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgofferj/sipblocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michidk/CodeTend` | GITHUB | IP-Datei 84d alt |
| `PDasilva22/aisentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `john-fotis/IaC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luzifer/named-blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkbugx/REDEYE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-security-lake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eiler2005/ghostroute` | GITHUB | Größe: 0 IPs |
| `photontrooperrise/Webroot-Wifi-Security-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-network-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aedart/athenaeum-container` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-firewall-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SoraaaID/proxy-scraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `ZeroXSHDW/NIST_NVD_CVE_2.0_Convertor_JSON_To_XSLX` | GITHUB | Größe: 0 IPs |
| `beezcheyenna/Proxy-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enak223/project-tripwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opensophy-projects/NginxionS` | GITHUB | Größe: 0 IPs |
| `csigelo/sigelo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azin799/abuse-response-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/agari-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/agari` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/afmr-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `21e8-miner/idiot-flow-bourse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isabella18pgdc/wireshark-port-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unofficialanci/phishing-cl` | GITHUB | Größe: 22 IPs |
| `suseheule-boop/file-typology-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harungecit/rust-email-validator` | GITHUB | Größe: 0 IPs |
| `coo-quack/vigilant-heron` | GITHUB | IP-Datei 41d alt |
| `api-evangelist/aegisai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gogowwww/frp-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/KWTCyberWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kid/home-ops` | GITHUB | Größe: 0 IPs |
| `isabella18pgdc/homelab-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsxsentry/vsxsentry.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DejavuMoe/warpsocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thingzio/devradar` | GITHUB | IP-Datei 153d alt |
| `joeavanzato/recent_c2_infrastructure` | GITHUB | Overlap zu gering: 0.2% |
| `RopeMailmanPincers/Pirate-token-finder-scaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/acalvio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caiquepedroza3-alt/asn-prefix-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sylvanaswindrunner-proxy/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `api-evangelist/abnormal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hopeglereclaim/dll-hijack-scanner-windows-panel-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dstroke410/mikrotik-routeros-stable-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `readme-SVG/Banned-words` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vulnesis/advisory-database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a2a402-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamegunnerremain/Suricata-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Criseda/NetScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Friedinger/localhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneForAllHub/daily-cve-security-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ebpfsentinel/ebpfsentinel` | GITHUB | Größe: 0 IPs |
| `PrajwalSaggurthi/hubspot-legacy-api-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahiali0/airdrop-sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9-Security/MyIRTeam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfriloux/nixos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xnothings/tools-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaimealnassim/wpwafmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slapopotamus/HuntPack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mar0ls/bladedr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d6falcon/breach-wire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbologna/image-cve-alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klaus-kramer/Vigil-Fluminis` | GITHUB | IP-Datei 170d alt |
| `Eddie-dk1/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcomet-post-bar/BTN-IP-LIST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secwexen/security-playbooks` | GITHUB | IP-Datei 152d alt |
| `markusle84/DuplexScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freesdn/freesdn` | GITHUB | IP-Datei 187d alt |
| `laurigates/terraform-provider-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secrypta/drain-scan` | GITHUB | Größe: 0 IPs |
| `infinri/A.S.E` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DoubtfulTurnip/kql-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanvmorais/paginas-vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chico10117/usdt-trc20-blacklist-stats` | GITHUB | Größe: 0 IPs |
| `mycodedoesnotcompile2/web3isgoinggreat-csv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohitkap12-a11y/MACPeek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuange-hu/civet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/eml-trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuange-hu/firelint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sinnoken/routeros-rsc` | GITHUB | Größe: 0 IPs |
| `G-grbz/G-Hotspot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maythayus/TrustLink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gopy-art/zspure` | GITHUB | IP-Datei 152d alt |
| `somedevreally/pfsense-doh-blocklist` | GITHUB | Overlap zu gering: 0.1% |
| `Huluti/ossatrisk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yontanbe/skillguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brian-otieno592/SIEM-Simulations-Log-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuanshi233/Linux-Printer-SCX-4521F` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksannedhi/Technical-Sales` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emkay-voice/ovos-PHAL-plugin-netpolicy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alivirgo/SentryLoom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lamissd/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NetIRC/netirc-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4nyroot/Ric0` | GITHUB | Größe: 0 IPs |
| `abdullah-ergul/CIC_IDS2017-Cyber_Attack_Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohankanna/india-threat-tracker` | GITHUB | IP-Datei 31d alt |
| `vivekchakraverty/sitewarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elon00/cybersecurity-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludsonlutze/recaptcha-php-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JasperYubo/Fanqiang-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christiandimasvidillah/soc-automation-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nuanu-ai/immunity-core` | GITHUB | IP-Datei 23d alt |
| `apoorvdarshan/coincide` | GITHUB | Größe: 0 IPs |
| `adudley78/credenzo` | GITHUB | Größe: 0 IPs |
| `Rushilpatel50/Rushilpatel50` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StillOSdev/mcp-security-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WellKnitTech/ThreatActor.info` | GITHUB | IP-Datei 223d alt |
| `DGxg9420/portscan-fyne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_whatweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/drover` | GITHUB | Größe: 0 IPs |
| `Emil-02/leakboy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emil-02/netboy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alecki-coder/cve-lookup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prerakshah10/PortStat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReyesHouse/Hearthwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TurboLabIt/zzfirewall` | GITHUB | Klon-Verdacht: 96.5% |
| `AbdelmonemAwad/opnsense-arabic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Stocks` | GITHUB | Größe: 0 IPs |
| `daggerok/ProShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Invesco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/First-Trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeryZannou/Ansible_home_lab` | GITHUB | Größe: 0 IPs |
| `CharacterCockatoo/fw-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kingarthuria/laphish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KamiKaramazov/portscreen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Capital-Group` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/WisdomTree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Franklin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/JPMorgan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cvdoancyber/zt-trust-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/VanEck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Amplify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trehwmm/Email-Bomber-SMTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Themes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/SPDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Goldman-Sachs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Parametric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seinz100754-eng/vt-warden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/AAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iihao/devcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Sprott` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Tema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/VictoryShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Xtrackers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/iShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nguyenduytan/NDT-Proxy-Scraper` | GITHUB | Proxy-Spiegel: 97.2% schon bekannt (max. 95%) |
| `daggerok/Neos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4ryanMishra/main-hoon-na-fraud-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Fidelity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/aberdeen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhilAnderson1/MilterGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voegelas/Mail-Exim-ACL-Attachments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KODE1047/zero-trust-docker-vlan-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roundly-consulting/reports-for-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch4120N/Ch4120N-Proxy-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iodesk/VibesWAF` | GITHUB | IP-Datei 176d alt |
| `hreskiv/koala-emu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siriandrino/vulnscope-local-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakshithayalla10/Phishing-Email-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Schwab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KODE1047/zero-trust-dmz-pfsense-esxi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alonsoir/argus` | GITHUB | IP-Datei 192d alt |
| `eduolihez/eduolihez.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FullJaguar/sekoia-siem-knowledge-base` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ETFs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenbcollins-2025/splunk-detections-mitre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkfwlgns/sideeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/Pranith-Jain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turtle2a/xgs-octeon-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nima-salamat/tor-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huyrick/phish-guardian-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apt-gh/pantheon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julioliraup/AT` | GITHUB | Größe: 0 IPs |
| `djylb/sourcereturn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Robotking007/Explainable-Multi-Class-Malicious-URL-Detection-Using-Hybrid-Features-and-Ensemble-Machine-Learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securenza/SecurityFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `puperkarl9-rgb/asn-ombudsman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PurePootato/SOC-Incident-Reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krischun1992/reputation-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sixbloq/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmaguiar/socksd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mixaoc/VadMull` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/mecfeedmcp` | GITHUB | Größe: 0 IPs |
| `Omooii/Bond-Your-Agent-Promise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdul302/dblstm-cnn-botnet-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devsoftx/local-firewall-agent` | GITHUB | Größe: 0 IPs |
| `6r33z3/ros-spamhaus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lanrat/portquiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mindful-AI-Research/3-ai-robotics-intel-agents_cloud-android-rpa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirelves/bedrock-ddos-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lastwarrant/trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/tt-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w-index-m/cisco_bugsearch_analyzer` | GITHUB | Größe: 0 IPs |
| `InCaseOfFireBreakGlass/breakglass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logappradeep-M/Logappradeep-M` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pixelash459/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Pacer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cplieger/docker-caddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/ks-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meghana13-beep/TRIPWIRE-Network-Based-Intrusion-Detection-and-Detection-Engineering-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Decipline/SOC-Blue-Team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parastejpal987-cmyk/opticparse-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Global-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/xhs-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SmileyTom/mail-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiyanoShihoo/camty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usausa/raccoon-rdp-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atimofeev/homelab` | GITHUB | IP-Datei 88d alt |
| `jusso-dev/hermes-cyber-au` | GITHUB | IP-Datei 49d alt |
| `guaikei/dy-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/network-protocol-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cybersolutions-svg/wazuh-custom-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishaantaneja/wazuh-vuln-ir-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Association-CyberZerk/zerk_mailshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliottkennedy52-ux/email-auth-phish-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frand-kod/gobill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realsandeep1271-ui/ThreatPulse-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tj-nova-labs/roughcut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c0de-ch/mikrotik-nms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jesof/mikrotik-exporter` | GITHUB | IP-Datei 77d alt |
| `rumaiiis/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/sentinel-defender-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myguard-labs/nginx-error-abuse-module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/firewall-lint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01rabbit/Azazel-Knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Proyecto-Laboratorios-Publicos/ATOMUM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `b-draoui/Flagman-ML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kcayboen/zero-trust-lab-ztna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevMokh/Link_Scanner_V6_1_21_25_49_Security_Hardened_Source` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dayvid-10/cybersecurity-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikoci/quickchr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/ipsum-clean` | GITHUB | Klon-Verdacht: 97.2% |
| `Lumpiasty/mikrotik-tailscale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkerai1/DMARC-WallOfShame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7queue/opnsense-disasterrecovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LegoTypes/opnsense-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tiamaz-Md/zero-trust-private-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohamad123456789101112/CTI-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brigghouse/soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/rustsdcmcp` | GITHUB | Größe: 0 IPs |
| `skyvanguard/mcp-vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Endika/banlist` | GITHUB | IP-Datei 691d alt |
| `jsik22/anti-artex` | GITHUB | Overlap zu gering: 5.6% |
| `fontenotjeremy71-hub/jeremyfontenot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ox1d3x3/unisense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3vhex/Sentora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YourIdentityPrism/identity-prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rohit16204/hyperpath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agentnameservice/agent-trust-discovery` | GITHUB | IP-Datei 145d alt |
| `manuelveronesi/netblur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BloodMoney605/netspy-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17-of-12/fleet-filter` | GITHUB | IP-Datei 10d alt |
| `fernvenue/github-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goul4rt/caddy-proxy-base` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddiazcr/corporate-soc-simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedorigawa001/PersonalDeviceScanner-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8884361/CHNRoute-for-FortiOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thmgpl/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enak223/project-sparring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amakata/sekimore-gw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kojio145/palaterm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitranox/ipscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `26zl/zeek-peek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctiforecast/integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `privatebyte-com/infrastructure-datasets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | GITHUB | 4,486 | 78.1% | 49 | 2026-12-05 |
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
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,235 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,933 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,849 | 79.4% | 10 | 2026-09-24 |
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
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,314 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 98 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 139 | 71.2% | 3 | 2026-12-05 |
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
*Generiert: 2026-12-05 17:18 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 0.5 min |
| GitHub Fresh Discovery | 2.3 min |
| GitLab Discovery | 2.1 min |
| Bestehende Feeds refreshen | 3.9 min |
| Kandidaten bewerten | 4.8 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,331 |
| 3-Vorfilter | 5,101 |
| 4-Pruefplatz | 4,284 |
| 5-Bewertung | 762 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 283 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 271 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 138 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 97 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 70 |
| 1-Suche | Ausschluss-Stichwort 'country' | 56 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,023 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 913 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 786 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 151 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 100 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 63 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 4,284 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 572 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 109 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 62 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 5 |
| 5-Bewertung | abgelehnt: Proxy-Spiegel: N.N% schon bekannt (max. N%) | 5 |
| 5-Bewertung | abgelehnt: Proxy-Rohscan: N.N% Cloudflare-IPs (max. N%) | 4 |