# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-30 17:22 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 9 |
| Kandidaten gesamt | **12964** |
| davon GitHub (Topics+Code) | **12794** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2407** |
| Tools/Libraries vor Eval gefiltert | **1325** |
| davon Hard-Reject (awesome-Liste etc.) | **189** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **4360** |
| Vorfilter: DI-/IoC-Bibliotheken | **26** |
| EVAL-Kandidaten (nach Stratifizierung) | **139** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **139** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **139** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **213** |
| Abgelehnte Repositories (dieser Run) | **139** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **215** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **175426** |
| SQLite-Refresh-Cache-Hits | **59/220** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **111** |
| IP-Datei veraltet (>21d, Proxy >5d) | **21** |
| Falsche Größe (<30 / >2,000,000 IPs) | **7** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `configserverapps_service_blocklists_blocklist_v3` | [ConfigServerApps/service-blocklists](https://github.com/ConfigServerApps/service-blocklists) | GITHUB | 1,835 | 85.0% | 0.0% | 10 | 🆕 NEU |
| `gazpitchy92_ip_blocklist_blacklist` | [gazpitchy92/ip-blocklist](https://github.com/gazpitchy92/ip-blocklist) | GITHUB | 356,172 | 19.6% | 0.0% | 6 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IOCoin/DIONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xXDaYtOoNaMeNXx/samsung-android-mtp-tft-unlock-tool-2026-ranoven` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `argus-code-scanning/argus-codescan-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toborrm9/malicious_extension_sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malwaredb/malwaredb-rs` | GITHUB | IP-Datei 124d alt |
| `NPMscan/npmscan-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cocomelonc/meow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seifreed/r2morph` | GITHUB | Größe: 1 IPs |
| `Am0rphous/Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defended-net/malwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pankoza2-pl/Malware2.0Database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AeonDave/malskill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajilach/clamav-rest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phylum-dev/cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zidhuxdev/WhaleRAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kawaiipantsu/spamassassin-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GregaVrbancic/phishing-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangjiayang6835-cyber/ai-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fankh/vulnerability-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Razikatefo/Roobet-Crash-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubblegum247/Blaze-Spectra-Automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joyboy3d2y/Blaze-Signal-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureWithUmer/Exploit-Index` | GITHUB | IP-Datei 145d alt |
| `Aluminum-Depot/Tinf0il` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scmanjarrez/CVEScannerV2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikow/java4shell-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shukiv/jabali-panel` | GITHUB | IP-Datei 100d alt |
| `TheDuffman85/crowdsec-web-ui` | GITHUB | IP-Datei 132d alt |
| `hhftechnology/crowdsec_manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilBit-Labs/opnDossier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AthennaMind/opnsense-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `O-X-L/ansible-opnsense` | GITHUB | IP-Datei 428d alt |
| `nadoo/glider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dredozubov/hazmat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansible-collections/community.routeros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CallMeR/routeros_configuration_notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloatTech/ZeroBot-Plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YunYouJun/el-bot` | GITHUB | IP-Datei 18d alt |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhrifandi/nexusswitch-auto-profit-switcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmrig/xmrig-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zaeem20/FREE_PROXIES_LIST` | GITHUB | IP-Datei 16d alt |
| `SEKOIA-IO/documentation` | GITHUB | Größe: 0 IPs |
| `blitzcrieg1/agentmetry` | GITHUB | Größe: 0 IPs |
| `nano-rs/nano` | GITHUB | Größe: 0 IPs |
| `Karib0u/rustinel` | GITHUB | Größe: 0 IPs |
| `ShadowStrike-Labs/ShadowStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ap3x/Panoptes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `macadmins/sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `l3montree-dev/devguard` | GITHUB | IP-Datei 139d alt |
| `Galeax/CVE2CAPEC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EXP-Tools/threat-broadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilusyon/f-secure-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BornToBeRoot/NETworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usamaiqb/network-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmap/nmap` | GITHUB | IP-Datei 978d alt |
| `t21dev/porter-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SinaXhpm/Echoes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badhope/workbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmap/zmap` | GITHUB | IP-Datei 2335d alt |
| `H3llKa1ser/SOC-Assistant-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `incidentbot/incidentbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utopia-php/abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deminimis/minimalfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wokhan/WFN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roflcoopter/viseron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teal33t/osint-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dirtyfilthy/freshonions-torscraper` | GITHUB | IP-Datei 3585d alt |
| `fernvenue/telegram-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernvenue/chn-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vette1123/movies-streaming-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamcalli/Pulsarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secutils-dev/secutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasunise/argus` | GITHUB | IP-Datei 28d alt |
| `s4ntrx/Cybersecurity-Threats-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZishanAdThandar/hackify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaravshah1311/Agent-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/nps-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skylink9119/DaeStudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timofey-maykov/be7000-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liudf0716/xfrpc` | GITHUB | IP-Datei 175d alt |
| `nikkinikki-org/OpenWrt-nikki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibehren1/fw-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Community-VyProjects/VyManager` | GITHUB | IP-Datei 48d alt |
| `mspnp/aks-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mir-ashiq/canvix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `testcompupa-sketch/avast-premium-security-fadalan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alokdhir/os-loupe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudchristoph/az-firewall-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youngmonkeys/ezyfox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyb3rmik3/Hunting-Lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdvDebug/Brovan` | GITHUB | Größe: 0 IPs |
| `apiiro/malicious-code-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getkenning/kenning` | GITHUB | IP-Datei 51d alt |
| `DataDog/KubeHound` | GITHUB | IP-Datei 790d alt |
| `opnsense/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/hass-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RegadPoleCN/PlumBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/dep-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/missing-cve-nuclei-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silverwind/tcpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Hacking-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/txt2stix` | GITHUB | IP-Datei 764d alt |
| `center-for-threat-informed-defense/top-attack-techniques` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `center-for-threat-informed-defense/attack-flow` | GITHUB | IP-Datei 1540d alt |
| `center-for-threat-informed-defense/attack-powered-suit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `center-for-threat-informed-defense/technique-inference-engine` | GITHUB | IP-Datei 25d alt |
| `center-for-threat-informed-defense/sightings_ecosystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/medium-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whykusanagi/nikke_malware` | GITHUB | IP-Datei 26d alt |
| `ancientswede/RavenTrap` | GITHUB | Größe: 0 IPs |
| `Patrowl/PatrowlHearsData` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trailofbits/it-depends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikoci/routeros-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VladPetrariu/Qullamaggie-breakout-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/wirefilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flswld/halo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/safebrowsing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coff0xc/catchclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiptideMC/HORIZON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/cve-lite-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devlab-group/mcp-scanner` | GITHUB | IP-Datei 65d alt |
| `danielkutik/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenediktSchackenberg/octofleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devone127/OTA-Multi-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commaai/qdl.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tc4dy/CVE-2026-54121-PoC-Exploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FCSC-FR/couic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swoga/mikrotik-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickshui/Win-Top` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dboudreau00/BruceEDR-Framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patoroco/doorkeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ugorur/os-zapret2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Syn2Much/Slayer-L7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,031 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | GITHUB | 4,236 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,804 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,922 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 5,098 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_http_anonymous` | GITHUB | 535 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,257 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 669 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_elite` | GITHUB | 582 | 8.5% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl_elite` | GITHUB | 490 | 9.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 281 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,322 | 1.4% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_http` | GITHUB | 6,616 | 1.9% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks4` | GITHUB | 5,194 | 2.0% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks5` | GITHUB | 7,464 | 2.9% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,500 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,831 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,263 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,639 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,240 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 929 | 78.4% | 407 | 2026-11-29 |
| `mrmarble_proxy_list` | GITHUB | 1,218 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 387 | 12.8% | 109 | 2026-11-29 |
| `mohammedcha_proxripper` | GITHUB | 52,549 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,019 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,203 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,214 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,720 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 7,949 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 137,836 | 0.6% | 20 | 2026-05-28 |
| `bilsectr_sgb_api_bridge` | GITHUB | 16,974 | 5.7% | 9 | 2026-08-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,042 | 36.7% | 8 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_emerging_threats` | GITHUB | 577 | 36.7% | 8 | 2026-07-03 |
| `ankaboot_source_email_open_data` | GITHUB | 499,091 | 2.0% | 13 | 2026-07-06 |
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
| `configserverapps_service_blocklists_forums` | GITHUB | 15,409 | 5.5% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,511 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 1,857 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,535 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,348 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,055 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,820 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_attacks_bots` | GITHUB | 1,343 | 29.5% | 10 | 2026-07-06 |
| `configserverapps_service_blocklists_attacks_ssh` | GITHUB | 3,992 | 86.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_abusers_1d` | GITHUB | 3,090 | 4.1% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,108 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 893 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_attacks_imap` | GITHUB | 4,753 | 40.8% | 10 | 2026-07-09 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 3,918 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,929 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 2,963 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 152,996 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_attacks_bruteforce` | GITHUB | 750 | 47.1% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,161 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 4,892 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,857 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 5,946 | 64.3% | 10 | 2026-10-11 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,456 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,332 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blacklist_15d` | GITHUB | 43,203 | 54.2% | 10 | 2026-11-29 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,835 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 3,125 | 2.4% | 9 | 2026-07-05 |
| `ian_lusule_proxies_socks5` | GITHUB | 1,786 | 3.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 372,291 | 22.0% | 6 | 2026-07-08 |
| `gazpitchy92_ip_blocklist_blacklist` | GITHUB | 356,172 | 19.6% | 6 | 2026-11-30 |
| `lula73_bot_detector` | GITHUB | 230,564 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_cidr_agg` | GITHUB | 239,313 | 9.4% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_stale_ip_over_90days` | GITHUB | 206,988 | 4.0% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 752 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 591,700 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,514 | 1.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_medium` | GITHUB | 9,847 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,351 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 122 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,335 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,424 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 94 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 106,918 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,814 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,720 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 71 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,162 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 193,832 | 22.4% | 3 | 2026-11-29 |
| `toxyl_ossh_swarm_wordlists` | GITHUB | 32,042 | 68.4% | 1 | 2026-07-14 |
| `infosecuniversity_block_list` | GITHUB | 1,444 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 182,196 | 51.5% | 1 | 2026-10-11 |
| `klonet_it_ip_threat_lists_blocklist_apache` | GITHUB | 9,350 | 9.7% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 47,254 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `aozora_kenzu_threats_collections` | GITHUB | 179,755 | 64.7% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 109,890 | 28.5% | 1 | 2026-11-29 |
| `armor_64_rosenritter_ipv4last30` | GITHUB | 94,919 | 53.4% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,381 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 49,844 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 77,831 | 13.1% | 0 | 2026-05-24 |
| `kraloveckey_ipsets_blocklist_dm_tor` | GITHUB | 7,077 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 179,757 | 64.5% | 0 | 2026-05-30 |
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
| `cercatrova21_blocklist` | GITHUB | 12,376 | 44.4% | 0 | 2026-08-08 |
| `feezony_feezony_ip_inbound_blocklist_split` | GITHUB | 92,749 | 1.3% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | GITHUB | 93,090 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | GITHUB | 92,367 | 2.5% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | GITHUB | 95,930 | 1.4% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | GITHUB | 89,126 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | GITHUB | 93,689 | 1.4% | 0 | 2026-08-09 |
| `taylored_itmail_blacklists` | GITHUB | 111,202 | 5.9% | 0 | 2026-08-09 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,335 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 38,853 | 49.2% | 0 | 2026-08-09 |
| `hezhidong_scanguard` | GITHUB | 323 | 91.3% | 0 | 2026-08-10 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,746 | 2.7% | 0 | 2026-08-10 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_7d` | GITHUB | 1,000 | 5.7% | 0 | 2026-08-11 |
| `theseuss_usom_siber_edl` | GITHUB | 16,380 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,698 | 23.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_all_feed` | GITHUB | 17,221 | 53.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_honeypot_feed` | GITHUB | 10,848 | 46.6% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_nginx_feed` | GITHUB | 3,034 | 71.1% | 0 | 2026-08-12 |
| `zgzyh_malicious_website_detection` | GITHUB | 33,747 | 3.1% | 0 | 2026-08-15 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,045 | 9.3% | 0 | 2026-09-13 |
| `brandontroidl_blocklist` | GITHUB | 2,627 | 67.4% | 0 | 2026-09-24 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 90,712 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 95,858 | 1.9% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | GITHUB | 93,272 | 2.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | GITHUB | 94,598 | 2.1% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 45,154 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc` | GITHUB | 6,970 | 84.6% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 6,902 | 84.4% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_ai_infra` | GITHUB | 2,453 | 76.9% | 0 | 2026-09-25 |
| `brandontroidl_blocklist_all_90d` | GITHUB | 5,939 | 61.9% | 0 | 2026-10-11 |
| `helio4k_bad_ip` | GITHUB | 1,195 | 43.3% | 0 | 2026-10-25 |
| `verkombr_block_list_firewalls` | GITHUB | 3,021 | 46.9% | 0 | 2026-10-25 |
| `blawoblowa_blackened` | GITHUB | 1,855 | 56.0% | 0 | 2026-11-01 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,097 | 13.1% | 0 | 2026-11-08 |
| `kraloveckey_ipsets_blocklist_secops_tor_exits` | GITHUB | 1,217 | 69.7% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | GITHUB | 156,790 | 1.6% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | GITHUB | 13,809 | 19.8% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 586 | 32.4% | 0 | 2026-11-22 |
| `1birdo_lyrebird_intel` | GITHUB | 6,750 | 67.1% | 0 | 2026-11-29 |
| `nawabs11_terrarium` | GITHUB | 19,523 | 66.3% | 0 | 2026-11-29 |
| `nawabs11_terrarium_ssh_bruteforce` | GITHUB | 8,704 | 80.7% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip_full` | GITHUB | 198,010 | 2.0% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | GITHUB | 144,545 | 0.1% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip` | GITHUB | 1,099 | 57.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,755 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,121 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 157 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,765 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,650 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist` | GITHUB | 12,674 | 62.7% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 7,835 | 56.6% | 0 | 2026-11-29 |
| `jotaqc_fail2ban_ip_observations` | GITHUB | 1,606 | 83.0% | 0 | 2026-11-29 |
| `trontech_inc_cyberspf_blocklists` | GITHUB | 645 | 89.0% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,351 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,813 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 6,351 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,328 | 74.1% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs_blocklist_high` | GITHUB | 5,418 | 83.8% | 0 | 2026-11-29 |
| `tn3w_opendata` | GITHUB | 1,695 | 77.5% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-30 17:22 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 18.0 min |
| GitHub Fresh Discovery | 5.3 min |
| GitLab Discovery | 2.4 min |
| Bestehende Feeds refreshen | 4.1 min |
| Kandidaten bewerten | 1.1 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,688 |
| 3-Vorfilter | 7,847 |
| 4-Pruefplatz | 4,963 |
| 5-Bewertung | 141 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 355 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 271 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 252 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 215 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 117 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 87 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 4,356 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,658 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 1,135 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 220 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 187 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 128 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 4,963 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 111 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 21 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 7 |
| 5-Bewertung | ANGENOMMEN | 2 |