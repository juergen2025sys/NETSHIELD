# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-01 21:51 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 6 |
| Kandidaten gesamt | **12954** |
| davon GitHub (Topics+Code) | **12783** |
| davon GitLab | **171** |
| davon Awesome-Lists | **2403** |
| Tools/Libraries vor Eval gefiltert | **1307** |
| davon Hard-Reject (awesome-Liste etc.) | **184** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **4429** |
| Vorfilter: DI-/IoC-Bibliotheken | **26** |
| EVAL-Kandidaten (nach Stratifizierung) | **178** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **178** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **177** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **165** |
| Abgelehnte Repositories (dieser Run) | **177** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **166** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **178327** |
| SQLite-Refresh-Cache-Hits | **210/211** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **139** |
| IP-Datei veraltet (>21d, Proxy >5d) | **25** |
| Falsche Größe (<30 / >2,000,000 IPs) | **10** |
| Sonstige | **3** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `criticalpathsecurity_zeek_intelligence_feeds` | 463 | 73 % | 0.0 % | ? | 0 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 463 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `criticalpathsecurity_zeek_intelligence_feeds` | [CriticalPathSecurity/Zeek-Intelligence-Feeds](https://github.com/CriticalPathSecurity/Zeek-Intelligence-Feeds) | GITHUB | 463 | 73.4% | 0.0% | 408 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JasonLovesDoggo/caddy-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vercube/vercube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwemuorg/mwemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eset/malware-ioc` | GITHUB | IP-Datei 3493d alt |
| `today-tech/today-infrastructure` | GITHUB | IP-Datei 325d alt |
| `IOCoin/DIONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reactiveui/splat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modern-python/that-depends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bingcool/swoolefy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevTeam/Pure.DI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eggjs/tegg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsedio/tsed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `midwayjs/midway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gendigitalinc/ioc` | GITHUB | IP-Datei 1643d alt |
| `vuldb/cyber_threat_intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zazoomauro/node-dependency-injection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stanfrbd/cyberbro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dry-rb/dry-auto_inject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greyhat-academy/lists.d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iorate/ublacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipverse/as-ip-blocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VibeTensor/attestix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rainbowdashlabs/reputation-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xXDaYtOoNaMeNXx/samsung-android-mtp-tft-unlock-tool-2026-ranoven` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bl4ko/netbox-ssot` | GITHUB | Größe: 0 IPs |
| `fortinet/fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `40net-cloud/fortinet-azure-solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheTaylorLee/AdminToolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prometheus-community/fortigate_exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dr4gon123/flasi` | GITHUB | IP-Datei 212d alt |
| `AsBuiltReport/AsBuiltReport.Fortinet.FortiGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toborrm9/malicious_extension_sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `certsocietegenerale/fame_modules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AeonDave/malskill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Reverse-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `argus-code-scanning/argus-codescan-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malwaredb/malwaredb-rs` | GITHUB | IP-Datei 125d alt |
| `phylum-dev/cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdvDebug/Brovan` | GITHUB | Größe: 0 IPs |
| `delvinru/apk-info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevoreilly/CAPEv2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirrormode/mirror-softcnkiller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NPMscan/npmscan-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cocomelonc/meow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/blint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seifreed/r2morph` | GITHUB | Größe: 1 IPs |
| `CybercentreCanada/assemblyline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/safebrowsing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch0pin/medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apiiro/malicious-code-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defended-net/malwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pankoza2-pl/Malware2.0Database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phishingclub/phishingclub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kawaiipantsu/spamassassin-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eschultze/phishstats-api-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t4d/PhishingKit-Yara-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GregaVrbancic/phishing-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMousqueton/CTI-MSTeams-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f6-dfir/Ransomware` | GITHUB | IP-Datei 8d alt |
| `RansomLook/RansomLook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Safe3/uusec-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiSiang/PoW-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavel-odintsov/fastnetmon` | GITHUB | IP-Datei 1131d alt |
| `tempesta-tech/tempesta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrGoofyDev/ZX-DDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x00ctrl/CyberSec-Books` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaPanel/aaWAF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S3N4T0R-0X0/BEAR-C2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Patrowl/PatrowlHearsData` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomi-sec/PoC-in-GitHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubblegum247/Blaze-Spectra-Automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `synacktiv/octoscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joyboy3d2y/Blaze-Signal-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xMarcio/pocindex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fankh/vulnerability-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugsy/gef` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SIA-IOTechnology/Kittysploit-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aluminum-Depot/Tinf0il` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sspsec/Scan-Spring-GO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FDlucifer/Proxy-Attackchain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scmanjarrez/CVEScannerV2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikow/java4shell-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | IP-Datei 25d alt |
| `Charcoal-SE/SmokeDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Probesys/agentj` | GITHUB | IP-Datei 448d alt |
| `CristianHilerio25/spam-mail-detector-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RandalCarr478/anti-spam-smtp-proxy-server-portable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonPointer/uBlacklist-Subscription` | GITHUB | Größe: 1 IPs |
| `arabhacking/mo-tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashif4354/StreamStorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `katlogic/solana-arbitrage-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codedByCan/Fast_Sms_Bomber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dra-Ganzz/Premium-Call` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rickyfazaa/MySPAMBot-OTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickurt/laravel-akismet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PowerDNS/weakforced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ultrasecurity/webkiller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shukiv/jabali-panel` | GITHUB | IP-Datei 101d alt |
| `TheDuffman85/crowdsec-web-ui` | GITHUB | IP-Datei 133d alt |
| `maxlerebourg/crowdsec-bouncer-traefik-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hslatman/caddy-crowdsec-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdwils/envoy-proxy-crowdsec-bouncer` | GITHUB | IP-Datei 244d alt |
| `hhftechnology/crowdsec_manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opnsense/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AthennaMind/opnsense-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilBit-Labs/opnDossier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `O-X-L/ansible-opnsense` | GITHUB | IP-Datei 429d alt |
| `nadoo/glider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dredozubov/hazmat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansible-collections/community.routeros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliKarami/MikroMCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eworm-de/routeros-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kzeedev/MTWireGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `napalm-automation-community/napalm-ros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilFreelancer/routeros-api-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilFreelancer/docker-routeros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CallMeR/routeros_configuration_notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloatTech/ZeroBot-Plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YunYouJun/el-bot` | GITHUB | IP-Datei 19d alt |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhrifandi/nexusswitch-auto-profit-switcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmrig/xmrig-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfpcom/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliottophellia/proxylist` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `dpangestuw/Free-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zloi-user/hideip.me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iplocate/free-proxy-list` | GITHUB | Proxy-Spiegel: 99.2% schon bekannt (max. 95%) |
| `vakhov/fresh-proxy-list` | GITHUB | IP-Datei 297d alt |
| `oxylabs/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maximilianfeix/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zaeem20/FREE_PROXIES_LIST` | GITHUB | IP-Datei 17d alt |
| `freelabz/secator` | GITHUB | IP-Datei 29d alt |
| `NoblerWorks-HQ/IRONSIGHT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mvanhorn/last30days-skill` | GITHUB | IP-Datei 7d alt |
| `lord-alfred/ipranges` | GITHUB | Proxy-Overlap zu gering: 0.6% / 124 IPs (min. 10% oder 100 IPs bei mind. 5%) |
| `blitzcrieg1/agentmetry` | GITHUB | Größe: 0 IPs |
| `SEKOIA-IO/documentation` | GITHUB | Größe: 0 IPs |
| `aixisstudio/Wiretap` | GITHUB | IP-Datei 23d alt |
| `nano-rs/nano` | GITHUB | Größe: 0 IPs |
| `Karib0u/rustinel` | GITHUB | Größe: 0 IPs |
| `HydraDragonAntivirus/HydraDragonAntivirus` | GITHUB | Größe: 0 IPs |
| `8damon/Blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShadowStrike-Labs/ShadowStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `backbay-labs/clawdstrike` | GITHUB | IP-Datei 99d alt |
| `Ap3x/Panoptes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisbgreen/hunting-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `macadmins/sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Galeax/CVE2CAPEC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EXP-Tools/threat-broadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/dep-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `l3montree-dev/devguard-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aboutcode-org/vulnerablecode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XtrComSu/xt-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidonzo/Threat-Intel` | GITHUB | IP-Datei 774d alt |
| `fhightower/ioc-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spmedia/Threat-Actor-Usernames-Scrape` | GITHUB | Größe: 0 IPs |
| `nxgn-kd01/react2shell-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tijme/angularjs-csti-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uptimejp/sql_firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxgn-kd01/shai-hulud-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x0rz/phishing_catcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikeperry-tor/vanguards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/tsunami-security-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `citizenlab/malware-indicators` | GITHUB | IP-Datei 2366d alt |
| `volexity/threat-intel` | GITHUB | IP-Datei 1147d alt |
| `hvs-consulting/ioc_signatures` | GITHUB | IP-Datei 1695d alt |
| `advanced-threat-research/Yara-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaloAltoNetworks/Unit42-Threat-Intelligence-Article-Information` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cisco-Talos/IOCs` | GITHUB | IP-Datei 1286d alt |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 23,474 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,799 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,883 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,540 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,236 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 675 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 291 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,745 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,614 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,701 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,111 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,644 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,260 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,238 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 511 | 12.8% | 109 | 2026-11-29 |
| `cbuijs_hagezi` | GITHUB | 28,876 | 36.4% | 133 | 2026-12-01 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 463 | 73.4% | 408 | 2026-12-01 |
| `mohammedcha_proxripper` | GITHUB | 54,634 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,811 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,100 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,071 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,721 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,319 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 137,979 | 0.6% | 20 | 2026-05-28 |
| `bilsectr_sgb_api_bridge` | GITHUB | 16,974 | 5.7% | 9 | 2026-08-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,620 | 36.7% | 8 | 2026-05-28 |
| `ankaboot_source_email_open_data` | GITHUB | 499,767 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 102,164 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,038 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,476 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,919 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 116,569 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 327,777 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 68,474 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 242,967 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,616 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 13,589 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 12,671 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,215 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_forums` | GITHUB | 15,774 | 5.5% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,511 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 1,857 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,535 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,348 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,055 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,820 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_abusers_1d` | GITHUB | 3,090 | 4.1% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,108 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 893 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 3,918 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,929 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 2,963 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 152,996 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,161 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 4,892 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,857 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,456 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,332 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,835 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,805 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 386,252 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 230,915 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 754 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 591,597 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,514 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,358 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 73 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,898 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,425 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 94 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,762 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,721 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,210 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 193,832 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,445 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 183,569 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 50,300 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 2 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,281 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 50,865 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 67,619 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 179,756 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 178,905 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_blocklist_net_ua` | GITHUB | 194,520 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,238 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 16,420 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,341 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,120 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,153 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_c2intel_unverified` | GITHUB | 10,518 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 738 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 655 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 733 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 554 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 791 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,464 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 12,337 | 44.4% | 0 | 2026-08-08 |
| `feezony_feezony_ip_inbound_blocklist_split` | GITHUB | 94,117 | 1.3% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | GITHUB | 93,232 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | GITHUB | 92,887 | 2.5% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | GITHUB | 95,743 | 1.4% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | GITHUB | 89,786 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | GITHUB | 93,894 | 1.4% | 0 | 2026-08-09 |
| `taylored_itmail_blacklists` | GITHUB | 111,324 | 5.9% | 0 | 2026-08-09 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 10,461 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 39,308 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,735 | 2.7% | 0 | 2026-08-10 |
| `theseuss_usom_siber_edl` | GITHUB | 16,380 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,947 | 23.4% | 0 | 2026-08-12 |
| `zgzyh_malicious_website_detection` | GITHUB | 33,747 | 3.1% | 0 | 2026-08-15 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,063 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 90,678 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 96,247 | 1.9% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | GITHUB | 93,215 | 2.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | GITHUB | 94,528 | 2.1% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 45,771 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 6,999 | 84.4% | 0 | 2026-09-25 |
| `helio4k_bad_ip` | GITHUB | 1,301 | 43.3% | 0 | 2026-10-25 |
| `verkombr_block_list_firewalls` | GITHUB | 3,021 | 46.9% | 0 | 2026-10-25 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,306 | 13.1% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | GITHUB | 157,193 | 1.6% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | GITHUB | 15,417 | 19.8% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 579 | 32.4% | 0 | 2026-11-22 |
| `kraloveckey_ipsets_blocklist_myip_full` | GITHUB | 198,010 | 2.0% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | GITHUB | 144,543 | 0.1% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,491 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,114 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 170 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,769 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,646 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 8,249 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,616 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,794 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 6,782 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,484 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 553 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,753 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 15,017 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 5,791 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 1,975 | 37.2% | 0 | 2026-12-01 |

---
*Generiert: 2026-12-01 21:51 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| Discovery-Graph | 16.6 min |
| GitHub Fresh Discovery | 5.3 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 4.7 min |
| Kandidaten bewerten | 1.6 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,703 |
| 3-Vorfilter | 6,620 |
| 4-Pruefplatz | 6,147 |
| 5-Bewertung | 178 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 317 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 311 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 205 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 189 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 162 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 105 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 4,426 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 1,123 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 644 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 182 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 93 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 67 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 6,147 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 139 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 25 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 10 |
| 5-Bewertung | abgelehnt: Proxy-Spiegel: N.N% schon bekannt (max. N%) | 2 |
| 5-Bewertung | ANGENOMMEN | 1 |
| 5-Bewertung | abgelehnt: Proxy-Overlap zu gering: N.N% / N IPs (min. N% oder N IPs bei mind. N%) | 1 |