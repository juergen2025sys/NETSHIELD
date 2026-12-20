# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-20 11:23 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 4 |
| Kandidaten gesamt | **11041** |
| davon GitHub (Topics+Code) | **10832** |
| davon GitLab | **209** |
| davon Awesome-Lists | **2363** |
| Tools/Libraries vor Eval gefiltert | **986** |
| davon Hard-Reject (awesome-Liste etc.) | **157** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3206** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **964** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **953** |
| davon angenommene Repositories | **9** |
| davon abgelehnte Repositories | **944** |
| Neu angenommene Feed-Dateien | **9** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **172** |
| Abgelehnte Repositories (dieser Run) | **944** |
| davon GitLab abgelehnt | **14** |
| Feeds gesamt (aktiv) | **181** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **479585** |
| SQLite-Refresh-Cache-Hits | **62/172** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **799** |
| Falsche Größe (<30 / >2,000,000 IPs) | **67** |
| IP-Datei veraltet (>21d, Proxy >5d) | **61** |
| Sonstige | **7** |
| Overlap mit HQ-Feeds zu gering (<20%) | **4** |
| Repo zu alt (>30d) | **4** |
| Klon-Verdacht (Overlap >95%) | **4** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | 78,641 | 37 % | 0.0 % | 1 T | 0 | – | ❌ Overlap 37 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `safe_decision_blocked_ips` | 48,462 | 21 % | 0.0 % | 0 T | 24,042 | – | ❌ Overlap 21 % < 55 % |
| `darzanebor_mikroblack` | 44,211 | 51 % | 0.0 % | 1 T | 2,727 | – | ❌ Overlap 51 % < 55 % |
| `sykt_org_threat_ip_list` | 30,521 | 3 % | 0.0 % | 0 T | 25,874 | – | ❌ Overlap 3 % < 55 % |
| `heinsen_it_blocklist` | 10,464 | 84 % | 0.0 % | 0 T | 1,051 | 1/14 | ❌ nur an 1 von 14 Tagen geaendert |
| `csms750_debug_fortigate_ip_blacklist` | 4,090 | 7 % | 0.0 % | 0 T | 2,689 | – | ❌ Overlap 7 % < 55 % |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | 2,759 | 18 % | 0.0 % | 1 T | 0 | – | ❌ Overlap 18 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `bobcom2_hestia_trap_catches` | 1,788 | 77 % | 0.0 % | 0 T | 232 | 1/14 | ❌ nur an 1 von 14 Tagen geaendert |
| `7r3y_hup_abusers_ip_blocklist` | 347 | 65 % | 0.0 % | 0 T | 46 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 347 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | [kraloveckey/ipsets-blocklist](https://github.com/kraloveckey/ipsets-blocklist) | GITHUB | 78,641 | 37.1% | 0.0% | 0 | 🆕 NEU |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | [ClaudiusDecimius/ioc-ipsets](https://github.com/ClaudiusDecimius/ioc-ipsets) | GITHUB | 2,759 | 18.0% | 0.0% | 0 | 🆕 NEU |
| `csms750_debug_fortigate_ip_blacklist` | [csms750-debug/fortigate-ip-blacklist](https://github.com/csms750-debug/fortigate-ip-blacklist) | GITHUB | 4,090 | 6.8% | 0.0% | 0 | 🆕 NEU |
| `safe_decision_blocked_ips` | [safe-decision/blocked_ips](https://github.com/safe-decision/blocked_ips) | GITHUB | 48,462 | 20.7% | 0.0% | 0 | 🆕 NEU |
| `darzanebor_mikroblack` | [darzanebor/mikroblack](https://github.com/darzanebor/mikroblack) | GITHUB | 44,211 | 50.9% | 0.0% | 13 | 🆕 NEU |
| `sykt_org_threat_ip_list` | [sykt-org/threat-ip-list](https://github.com/sykt-org/threat-ip-list) | GITHUB | 30,521 | 2.6% | 0.0% | 2 | 🆕 NEU |
| `7r3y_hup_abusers_ip_blocklist` | [7r3y/hup-abusers-ip-blocklist](https://github.com/7r3y/hup-abusers-ip-blocklist) | GITHUB | 347 | 65.1% | 0.0% | 1 | 🆕 NEU |
| `heinsen_it_blocklist` | [heinsen-it/blocklist](https://github.com/heinsen-it/blocklist) | GITHUB | 10,464 | 83.6% | 0.0% | 0 | 🆕 NEU |
| `bobcom2_hestia_trap_catches` | [bobcom2/hestia-trap-catches](https://github.com/bobcom2/hestia-trap-catches) | GITHUB | 1,788 | 76.6% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Janiish/BeaconDNS` | GITHUB | Größe: 0 IPs |
| `baktistr/kidstube-llm-tm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fracital/abstract` | GITHUB | Größe: 0 IPs |
| `cersat/Problet` | GITHUB | Größe: 0 IPs |
| `spmedia/PhishingSecLists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fortinet/4D-Demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankur794/threatpulse` | GITHUB | Overlap zu gering: 0.4% |
| `vk0108/CTI---AGENTIC-AI` | GITHUB | Zu alt: 60d |
| `collinco2/sentinelforge` | GITHUB | Zu alt: 558d |
| `HawkEyeTheRapper/reincarnated-store-nextjs` | GITHUB | Zu alt: 235d |
| `muddasarsabir/bbc_news_rss_feed_pipeline` | GITHUB | Zu alt: 593d |
| `Serp07/dude_blacklist_ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tempest-Solutions-Company/threat-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aabyss-Team/Threat-Broadcast-Plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shanchuanyongcun/Threat-Broadcast-Plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danger2danger333/Lac-arab-welcome-bot-mr-cat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danhhuy4624/Thesis-Project-Client-side-AI-Malware-Mitigation-in-Web-architectures` | GITHUB | Größe: 0 IPs |
| `ibtissemsellaoui1980-tech/IBABW-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbuijs/hagezi` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `cbuijs/oisd` | GITHUB | Größe: 0 IPs |
| `cbuijs/ipasn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manifold-security/chicane` | GITHUB | Größe: 0 IPs |
| `Azzurriii/egron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4cuck/teapawt` | GITHUB | IP-Datei 155d alt |
| `devmithscools/preventon-security-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doble-2/osint-d2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alokemajumder/Wazuh-Autopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alokemajumder/Wazuh-MCP-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amd989/unifi-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fantastic-packages/packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevTeam/Pure.DI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iorate/ublacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saferwall/pe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OspreyProject/Osprey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cowrie/cowrie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavel-odintsov/fastnetmon` | GITHUB | IP-Datei 1150d alt |
| `S3N4T0R-0X0/BEAR-C2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lambdasec/frame` | GITHUB | IP-Datei 51d alt |
| `loophalt/loophalt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commixproject/commix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fazmin/cve-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lss233/kirara-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zloi-user/hideip.me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliottophellia/proxylist` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `NSM-Barii/Vader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SinaXhpm/Echoes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ancientswede/RavenTrap` | GITHUB | Größe: 0 IPs |
| `0xkaka/homeport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duggytuxy/syswarden` | GITHUB | Größe: 0 IPs |
| `center-for-threat-informed-defense/insider-threat-ttp-kb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tc4dy/CVE-2026-98432-PoC-Exploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenCTI-Platform/opencti` | GITHUB | IP-Datei 403d alt |
| `aixisstudio/Wiretap` | GITHUB | IP-Datei 42d alt |
| `njuj/unwrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernvenue/chn-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernvenue/telegram-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheHive-Project/Cortex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flswld/halo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/LinkedInIPLists` | GITHUB | Größe: 0 IPs |
| `SecOps-Institute/Digitalocean-ASN-and-IPs-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RanaKhan77/Exposure-Check-OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/Cloudflare-WAF-Expressions` | GITHUB | IP-Datei 64d alt |
| `Coff0xc/catchclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-rfc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-book` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-training` | GITHUB | IP-Datei 52d alt |
| `crowdsecurity/crowdsec` | GITHUB | IP-Datei 172d alt |
| `kraloveckey/threat-intelligence-feeds` | GITHUB | Klon-Verdacht: 100.0% |
| `njuj/evtx-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raginx/gophish-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `njuj/panoptes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sa-akhavani/waffled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxmint/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `laitoxx/Laitoxx-Multi-Tool` | GITHUB | IP-Datei 122d alt |
| `swiftpilotmap/Team-Fortress-2-Cheats-TF2-Aimbot-ESP-Chams-Glow-Radar-Uber-Spy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcoin-noc/network-entities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telekom-security/ewsposter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toreamun/opnsense-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FreePBX/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seedon198/Farsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkarnadin/alarh-camera-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cystack/stealer-fingerprints` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StyxWorks/charon` | GITHUB | IP-Datei 64d alt |
| `CERT-Polska/karton-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djuntgen/firewalla-home-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyo16/unifi_api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Perufitlife/supabase-security-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `computablefacts/cywise` | GITHUB | IP-Datei 136d alt |
| `handeveloper1/DailyProxy---Auto-Update-List` | GITHUB | IP-Datei 444d alt |
| `cbuijs/hblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elhenro/ssh-tarpit-reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalyes/ransom-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ha-unifi-friends/ha-ip-manager-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `watt-mind/pii-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wadecalvin9/ByteCode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/smf-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ubernostrum/akismet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/T-Pot-To-AbuseIPDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xrisbarney/Wazuh-alert-manager` | GITHUB | IP-Datei 41d alt |
| `svengo/docker-tor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akmalovaa/mikrotik-containers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acidvegas/ptrstream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbuijs/ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LianXia233/luci-app-fm350` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-config-extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wafio/wafio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notdodo/tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cw-l/message-corpus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cankhut/deadlock-server-picker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rokibulroni/professor-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keift/stress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qanvass/root-justice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_nuclei` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KazekageSqueeze7/cve-2026-31431-vulnerability-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrXOps/pentool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-defender/open-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucidbit/argus-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SilentMesh-Systems/Lure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S1L3NT3XPL01T/IP-TOOLS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skycrafter-dev/ForeverTAS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SakshamInABox/aof-ua-tracker` | GITHUB | Größe: 0 IPs |
| `johnnyliat/vpsdazi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ox1d3x3/unisense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r0si/zshell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gateshift/gateshift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bozhouDev/ipqc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hopbox/charcoal-helper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parhamfa/chr-install` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crimsonvector/BPH_Research` | GITHUB | IP-Datei 51d alt |
| `vizeat/censorify-it` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxxwwim/AetherSAST-150-CWE-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loky-rt/elf-bof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yellowspider14/Malvox-offenso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kitsunetrail/kestrelynx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cperezabo/mikrotik-updater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhilGabriel/mailcow_crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deanthecoder/Disabuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stamparm/ipnoise` | GITHUB | IP-Datei 53d alt |
| `webamon-org/Daily-Threat-Brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `readme-SVG/Banned-words` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DilshanHarshajith/GhostAP` | GITHUB | Größe: 0 IPs |
| `Airat71/monitoring-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArshiaRahnama/Unique_Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misecx/mazetrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strangelookingnerd/fail2ban-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `digino/pikro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kadian-arch/checkam` | GITHUB | IP-Datei 55d alt |
| `nissohq/nisso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asamaayako/zip_cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p0jst/OpenCDC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `offseq/mirage-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romainmarcoux/misc-ip-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Short-Arm-Ape/dsh-sensitive-replace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai3inc/redme-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maulanawirawan/secai` | GITHUB | Overlap zu gering: 0.0% |
| `2TimesMeta/koolcenter_iptvproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `steponeerror/ip-radar-blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-linkhealth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WebDecoy/node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psy0rz/hostbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `penguino7/realtime-ransomware-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/is-discord-invite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gurvinny/spectre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unforgound/AegisX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iAm-182/cracksentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secu-tools/unifi-network-list-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jclay/comet-q-hevc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georgi-i/bg-leaks-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wapiti08/SSCMDataset` | GITHUB | IP-Datei 375d alt |
| `DogukanK/baitwire` | GITHUB | Größe: 0 IPs |
| `zyrexdz/Zyre-Anti-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marsh-github/POWProtect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dincertekin/passdict` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p32929/PaGeHe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notfaj/ester` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `J-Messina-OSINT/osint-python-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J-Messina-OSINT/osint-start-here` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MoonFire711/TRP-ScannerPro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avulman/enterprise-phishing-soar-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scanify-to/scanify-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatixntsoa/tryhackme` | GITHUB | IP-Datei 438d alt |
| `dhabaleshwar/cve-poc-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirijin/frs` | GITHUB | Größe: 0 IPs |
| `dedsec-terminal/greyfield` | GITHUB | IP-Datei 110d alt |
| `GikaBites/Ardea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SH1FT-W/unifi-dreamrouter7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cl3m4x1l/IPbandit` | GITHUB | IP-Datei 173d alt |
| `Admin12121/venom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Consterna/streamcollab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D1se0/hackstory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshhearne/cloudflare-waf-gitops` | GITHUB | IP-Datei 22d alt |
| `MahdiAkrami01/temper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hostragons/termix-docker-auto-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matthart1983/netoxide` | GITHUB | IP-Datei 35d alt |
| `Kochurin/telegram-mtproto-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RipLiquid/AuthWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snapp-incubator/snappcloud-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkycz1/honeypot-shelf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmitryflynn/minersentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hankthebldr/cortex-pov-engine` | GITHUB | IP-Datei 36d alt |
| `Tagoletta/Fed0gaT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baztian/scanexpress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0jz/passportsol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malaika-azhar/Cybersecurity-Lab-Projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qzh200/ipscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p32929/PaGeHa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kadvora/locksonar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brightcolor/spng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brianpelow/mcp-incident-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliceGrey/c2magnet-feed` | GITHUB | Format: 18.7% |
| `screem500/oilalpha-guardzoo-tracking` | GITHUB | Overlap zu gering: 0.0% |
| `7r3y/hup-abusers-ip-blocklist` | GITHUB | Identischer Inhalt wie 7r3y_hup_abusers_ip_blocklist |
| `parkyucheol-del/alphapipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KJGX66F/IPGo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kcl34479/colocrossing-20tb-plans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sc0Vu/trade-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ekaansh-Jain/trifectaguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rezzonance/tuxwall` | GITHUB | Größe: 0 IPs |
| `harshalmeshram200-cell/-Fake-Website-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1Birdo/lyrebird-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IHackPy/CyberFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vetter-sh/vetter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karlnorling/optimizely-hack-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wormy638/michaelbozman-cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Meeroooo-git/soc-analyst-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `junaidcyber/Home-SOC-Detection-Investigation-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amal-antony-alex/Autonomous-SOC-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maravento/uhm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f5edgenet/BIG-IP-Edge-Client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BossSHooTeR/aws-waf-full-reverse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SniffCatDB/Cloudflare-WAF-To-SniffCat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akshay7273/skill-advisories` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nel-droid/phantom-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnonimusShamshiAlex/Instagram-youtube-downloadlink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acidvegas/jupiter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrVempiree/tlsgrade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trivurus/sane-plustek-opticslim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teakowa/blockhole` | GITHUB | IP-Datei 152d alt |
| `thesithunyein/gild` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lordraiden/sophos-firewall-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dimaskiddo/lmd-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psaintelligence/gophish-ducknweave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AR13X3/lookalikelog` | GITHUB | Größe: 0 IPs |
| `LucasPeloi/medusa-kali-linux-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghostlagado/TBGScript` | GITHUB | IP-Datei 34d alt |
| `GlorifiedVibes/midwicket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sthenos-security/reach-testbed-github-marketplace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HossaynElallaoui/secweather` | GITHUB | Größe: 0 IPs |
| `rafaelsoje/linux-sysadmin-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgtsilver/loxprox` | GITHUB | IP-Datei 60d alt |
| `mohamedabdelghany0123-bit/CyberShieldX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MRFrazer25/Auto-Defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lamzawakoualid/CYBER-SECURITY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-watchdog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-portguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KDN-Cloud/b.aklein.me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akorshun/aws-game-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tai1win10c/GhostBox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saaae1337/SA-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jstarstech/router-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DecodeSRC/php-malware-ioc-patterns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ali0x2f/sitelore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pablo-972/EverythINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnderHost/csf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaltonMcauliffe/Wireshark-Data-Exfiltration-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tn3w/asn-abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TSK2/HoneyGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CMD126/roost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahul-kumar-362/Botnet-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajeevnetworksolutions-lgtm/intelligent-campus-security-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rickkendall/ha-login-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirlordalbatten/fp-cafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azharimranbjut/crosspeer` | GITHUB | Größe: 0 IPs |
| `Whittford-inc/argos-sentinel` | GITHUB | Größe: 0 IPs |
| `ahamudul-hasan/AuthShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clone-ddos/wallwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omakasekim/Sard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trontech-Inc/cyberspf-blocklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `accuard-team/accuard-threat-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenzofebriano/ciphervault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaksimGalatin/blinkshield` | GITHUB | Größe: 0 IPs |
| `zacky-dzacky/pocket-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uthef/v2ray-lists` | GITHUB | Overlap zu gering: 0.0% |
| `ShadowwwGod/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `geekMus/subgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H3NRYBAIT/FeedGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `audrq/GoodbyeDPI-Turkey-Discord-Roblox` | GITHUB | Größe: 0 IPs |
| `wang2/451-anthropic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charanmrv/GHOSTNET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keithligh/KeyKeyMac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamanuel37/url-threat-classification-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suro-art/threat-intel-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `accuard-team/accuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/bindii` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `triwahyu45/SIGNAL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Premchand-007/HoneyPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `montazer-dev/async-honeypot-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohitchandnani07/breachess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpaceNDragon/autosoc-threat-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erick4725/SOC-Analyst-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maximal1337/phishing-detector` | GITHUB | Größe: 0 IPs |
| `aniketatgithub/txguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mini-zoro/mindbet-prediction-market-vyper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hariprasaath-bot/brain-kuruma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Code-lab123/ChessForAll` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justalmostgreat/amicooked` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mathgl67/plenka` | GITHUB | Größe: 0 IPs |
| `WahyuLillah69/wazuh-mysql-bruteforce-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Agustin-Molina/minisiem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `herminiogp/medusa-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rodrigopereiradevelopment/medusa-bruteforce-kali-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leuthanhtung/SOC-Threat-Hunting-Lab` | GITHUB | Größe: 0 IPs |
| `CauaSoft/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Danielcarv1988/desafio-bruteforce-kali-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `verkstaddev/loghound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alistair-lamb/strayflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pepbritisnasetiawan/clickfix-framextv-legionloader-case-study` | GITHUB | Größe: 1 IPs |
| `martijas/matcha-remover` | GITHUB | Größe: 2 IPs |
| `xitizbasnet/Top-15-Cybersecurity-Threats-Real-World-Examples-Attack-Methods-Prevention` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vcongggggg/iot-botnet-detection-ml` | GITHUB | IP-Datei 13d alt |
| `Huuffy/KarnGrid` | GITHUB | Größe: 0 IPs |
| `olohmann/copilot-model-bridge` | GITHUB | Größe: 0 IPs |
| `AAH20/Apex_ISR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AYush-pixel75/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MikaylaMullen/Threat-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsw-teams/edgeaegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xitizbasnet/IP-Reputation-Check-11-Practical-Cybersecurity-Tools-for-SOC-Analysts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xitizbasnet/Cybersecurity-URL-Reputation-Check-Cybersecurity-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tribunl/tribunl-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhu27/Multimodal_Phishing_XAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HxSageterrius/phishing-website-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lavaychoudhary/intelligent-phishing-url-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmdutra/markov-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RydynaAi/mini-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenvix/FrpX` | GITHUB | IP-Datei 57d alt |
| `eba2311/SMART-COURSE-MATERIAL-LIBRARY-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radmike78/scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Atulkrp/EASM-External-Attack-Surface-Management-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhairya233/security-lab-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manavmalavia18/scoutgrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/ipsum-clean` | GITHUB | Klon-Verdacht: 100.0% |
| `bitwire-it/Github-IP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f3csystems/TOR_IP` | GITHUB | Klon-Verdacht: 98.9% |
| `scriptzteam/Tor-Relay-Offline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gchigoo/ip-quality-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KlysSG13/ipv4-audit-telegram-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sr00t3d/mcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxy302/proxy-dnsbl-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefaweb/xymon-rblckeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enceladus-py/uav-swarm-sinkhole-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amatsaruroot-crypto/pixguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielguillaumont/blink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StasonJatham/cyber-advent-calendar` | GITHUB | Größe: 0 IPs |
| `brandontroidl/Propolis` | GITHUB | IP-Datei 83d alt |
| `biswal-prem-5677/threatcite-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schiller-engineer/mta-sts.schiller.engineer-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tashfeen-786/AI-Powered-Cybersecurity-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NSOC-SK/NSOC-Radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudysanjuan-ops/phishguard-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amalkaraoud/onyx-cti` | GITHUB | Größe: 0 IPs |
| `falsifyer/Falsifyer.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `falsifyer/Falsifyer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xcom-dev-agi/xcom-cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/Behavedr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/sentinelone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eknathbhore/purdue-ot-ics-idps-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kimdong20020619-ctrl/mini-soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `udayalakshmi067/wazuh-soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dlpz-SEC/adte-detection-triage-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeldaim/wazuh-slack-alertbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayyadi266/cloud-threat-detection-aws` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poovaraga-mukesh/soc-lab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jr6793108/Cybersecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keri0s/network-detection-engineering-lab` | GITHUB | Größe: 0 IPs |
| `beladevduarte/sentinel-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fahid-A/home-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanmaikrishna/wazuh-soc-monitoring-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OlavoNicolas/Wazuh-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agamalx0/agamalx0.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ER723/soc-log-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibrafall-tech/osquery-endpoint-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samcyber247/SOC-Homelab-Detection-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ainventor-dev/defender-hunts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EthicSyber/cindertrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aabdelwahed/microsoft-defender-xdr-zero-trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mataleon/unified-secops-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jpe-cribl/cc-stream-ubiquiti-firewall-io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mengxianbo/mengxianbo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Valentin-Auger-Laboratoire/generateur-config-reseau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dohwanyeo/MerlinV2Ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexjwills/secure-networking-azure-aws` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aabdelwahed/azure-enterprise-network-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marciosaraujo/azure-app-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rbpal/azure-firewall-change-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-New-Zealand/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Australia/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-USA/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Espana/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ioc-fang/ioc_fanger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `armbues/ioc_parser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhinavbom/Threat-Intelligence-Hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spacepatcher/FireHOL-IP-Aggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qeeqbox/honeypots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdp/honeypot.go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/Python-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cymmetria/weblogic_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csirtgadgets/csirtg-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christophe77/node-ftp-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amv42/sshd-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freak3dot/smart-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helospark/tomcat-manager-honeypot` | GITHUB | IP-Datei 3416d alt |
| `Mojachieee/go-HoneyPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cymmetria/micros_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shbhmsingh72/Honeypot-Research-Papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `knalli/honeypot-for-tcp-32764` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CHH/stack-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `droberson/ssh-honeypot` | GITHUB | IP-Datei 3639d alt |
| `dmpayton/django-admin-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jadb/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freak3dot/wp-smart-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phype/telnet-iot-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zeerg/helix-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexbredo/honeypot-camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfoss/phpmyadmin_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexbredo/honeypot-ftp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honeynet/ghost-usb-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewmichaelsmith/honeypot-setup-script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzweilin/ipv6-attack-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inguardians/toms_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lanjelot/twisted-honeypots` | GITHUB | IP-Datei 3196d alt |
| `msurguy/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joda32/owa-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cymmetria/ciscoasa_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christophe77/express-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spmedia/Crypto-Scam-and-Crypto-Phishing-Threat-Intel-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spmedia/Threat-Actor-Usernames-Scrape` | GITHUB | IP-Datei 27d alt |
| `gitlab:evlaV/srcpkg2git` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:fwijnholds/unifi-sonos` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:black-fox-pl/blackfox_blocklist` | GITLAB | IP-Datei 134d alt |
| `gitlab:rachlabxyz/rachlab-iac/opentofu/mikrotik_management` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:alexs77/honeypot` | GITLAB | IP-Datei 29d alt |
| `gitlab:darkradarcom/malware-intelligence` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/integrations` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/executive-protection` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/darkradarcom` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/infostealer-detection` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:BigFunnyGiant/ipsum-blocklist-deletion_scheduled-69951574` | GITLAB | Größe: 0 IPs |
| `gitlab:cipfp-ausias-march-group/rsp-ap` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:DaveyD347/threat-intel-aggregator` | GITLAB | IP-Datei 25d alt |
| `gitlab:Scada04/openwrt-for-sft1200-kjansik` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EPODONIOSz/SAVIMU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silentkernel604/ssh-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xcr4cx/soc-cases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blakebill/fletch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SugarCommerce/disposable-emails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FiveElements/opnsense-mcp` | GITHUB | Größe: 0 IPs |
| `verkstaddev/portscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xJ-Babyx/llm-alert-triage-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/sourcereturn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dvinge/kiks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `narey83/headgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManoelVictorD/pacote-envenenado` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyperi-io/dfe-engine` | GITHUB | IP-Datei 46d alt |
| `njuj/provenance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koffecito/Kneta_v0.1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krnlbash/skyshield-defence-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sharatchandrasai999-sketch/patch-budget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myaiagenticos-stack/grim-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n0ts0cial/intel-news-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alesanfe/gminst4ll-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `N3mes1s/breachidents-open-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tyorek/mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlungisi707/zone-based-firewall-dmz-guest-isolation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nesarf/AikawaMei` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KyojurosBestFan/risk-net-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruby570bocadito/Ruby570bocadito` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nuttakulsv/vascope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flytimopheev-sketch/scanner-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Orideum-Inc/VULDEC202026SCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reallysec/RST-AI-Copilot-for-QRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddpalmer/homelab-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ohallord/heimdall` | GITHUB | IP-Datei 42d alt |
| `agammann/rust-cve-sniffer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safenow-ai/flytrap-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safenow-ai/trapbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ariazonaa/lectoscan` | GITHUB | Größe: 0 IPs |
| `trevonakesh/phishTell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YWA0987/SOC-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djohnson55609/pershunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deelade/vulntriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jissjames322/Cisco-30Day-Challenge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cygnus25/the-codex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khw315/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6r33z3/ros-spamhaus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mountarkv/malware-defense-course` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikoci/app-t3code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cplieger/docker-caddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `feedphantom/APTHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stizie/dio-brute-force-medusa-kali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `feedphantom/WatchHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krlplm/falcon-cql-hunts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/rustsdcmcp` | GITHUB | Größe: 0 IPs |
| `mechubsec/rustpanosmcp` | GITHUB | IP-Datei 29d alt |
| `AOF-Tracker/aof-honeypot-js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AOF-Tracker/aof-honeypot-cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AOF-Tracker/aof-honeypot-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShotCards/ai-forum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deelade/mailprobe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arimaML/Defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayluerrecart-maker/simulacao-malware-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gxx20/enterprise-firewall-network-segmentation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fhariyaz0802-dev/Microsoft-Sentinel-SOC-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PEDROj34/phishing-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JasonMKY/umbracheck-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `droscuro/redactor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `david7194/Suricata-DNS-Bypass-and-OEM-Telemetry-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gill-Bates/crowdsec-toolbox` | GITHUB | IP-Datei 30d alt |
| `sovereigninfralab/headgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `b1scu1td3stroy3r/crumbtrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomas-feldmann/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deelade/portscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YuriMoura33/panpanzero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daiki9801/dev-supplychain-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kassim20056/security-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bigwalkdoe/spectre-docker` | GITHUB | IP-Datei 39d alt |
| `bigwalkdoe/spectre-k8s` | GITHUB | IP-Datei 39d alt |
| `ZweeTy23/log-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZweeTy23/portscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osama-fth/PortScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kangu8/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `b1scu1td3stroy3r/hobnobber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shiboshreeroydev/netsathi-isp-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benjaminchoe123/threat-intel-pipeline` | GITHUB | IP-Datei 115d alt |
| `32u-nd/Spamhaus-DROP` | GITHUB | IP-Datei 283d alt |
| `salman12c/threat-notifier-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcolega/hassio-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nel-droid/CVE-2026-71205-PoC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8884361/CHNRoute-for-FortiOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arnabhembrom/runtime-watchdog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n0hupsec/phishing_metadata_tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muraliwebworld/videxpulse-hosting-control-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-tlsinspect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrielffs2/Desafio-Medusa-Brute-Force` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DecodeSRC/wordpress-plugin-security-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamzaakr/snare` | GITHUB | Größe: 0 IPs |
| `OliwierOzgaIT/office-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eretek/firewall-rule-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eretek/firewall-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tubanurbirgul/nobetci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BarBie367/network-soc-lab-pfsense-snort-splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dcenterd/GateKeeperZ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Porotoo017/brutegen-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w-index-m/syslog-analyzer` | GITHUB | IP-Datei 156d alt |
| `Yoyanrv/spoofcheck-canarias` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f-link4/pppoe_toggle_ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raise-isayan/SocksServerExtension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ddeepak1/SMB-BruteForce-SOC-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anandbobba/blockpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `md-mahbubul-alam/login-app-protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rangelzin/dio-desafios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DhyaanNayak/bulkhead` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oussama1803/netguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `md-mahbubul-alam/cisco-brute-force-protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `md-mahbubul-alam/mikrotik-brute-force-protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhmdrfx/Masar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `havora-it/havora-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XpycTee/Tikra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jatzo/ssh-log-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OMail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blaxcqnes/network-infrastructure-assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jessegonzalez/small-box-blocklist` | GITHUB | Klon-Verdacht: 99.2% |
| `NeoChen1024/RouterDebian` | GITHUB | Größe: 0 IPs |
| `mcsventures/magento2-media-webshell-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3BS5030/Email-Header-Anlayzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Smswad/dhrubotara-zero-trust-pki-lab` | GITHUB | Größe: 0 IPs |
| `VectoDE/Linux-Server-Setup-Script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wayneworkman/emaillm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajidhussainraza/ransomware-encryption-behavior-detection-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShardlyPwned/threat-notes` | GITHUB | Größe: 6 IPs |
| `mirzaworld/network-security-assessments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yellowspider14/spiderport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fhariyaz0802-dev/Splunk-SOC-Brute-Force-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TiltTek/factions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alishadi26/cybersecurity-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fmatias-dev/python-malware-simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcshane523/Networking-Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarcoNasc/entre-bytes-e-estruturas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pdrkz/Simulando-um-Malware-de-Captura-de-Dados-Simples-em-Python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RunTimeAdmin/Countersig-Public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Afonso1-spec/kali-xfce-firewall-switcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PURPLE-S3RPENT/networking-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deckyard/deck-mactelnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hongphong5115/realmeNeo2-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akeeltaj/tikStat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrunoCorrea39/network-security-lab-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayluerrecart-maker/simulacao-brute-force-medusa-kali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marinzs/file-process-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rujinat/secure-nac-captive-portal-radius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ransomNews/RedACT-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dantdmnl/site-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AllisonGrativol/verificador-de-portas-abertas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MagbanuaKarl/InfluxDb-to-MySQL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iivqs/Burp-Intruder-BruteForce-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ingridfragati/dio-brute-force-medusa-kali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sharveshnagarajan/mini-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Goncalo-Dias-Rodrigues/MaxSat-Solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKoyo/SIEM-Simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asimcreative/wp-custom-login-page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sektronium/corus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmad-SDev/nginx-log-insights` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielguillaumont/daredevil` | GITHUB | Größe: 0 IPs |
| `alexalcivarm7/LibreNMS-Infrastructure-Monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S4udiHa4k3r/Argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VEXOREN/wazuh-siem-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zeredu/brute-force-com-kali-e-metasploitable2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berkantrl/HaniPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maria1656/desafio-DIO-ataque-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tareknahas85-star/block-number-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yazilimbaysoz-svg/baysoz-throttlegate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YusufA739/wordlesolver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajidhussainraza/lateral-movement-detection-coverage-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `just5ky/threatmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagnercampos5/medusa-kali-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amirhosseing/preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fredzx2/projeto-ciberseguranca-kali-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amirhosseing/preflight-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Matensy/bluerange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CorreiaAlexandre/Pentest-forca-bruta-medusa_DIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yablonsky-io/yablonsky-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erem-it/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GitTanish/inter-agent-sanitization-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artfudpro/webshell-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `estul-lachin/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `remolaan/velma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acseguin21/ai-data-exfil-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `z0sh22/reward-hacking-reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anikolaidis01/inbox-or-spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xCosmosly/spam-decoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajidhussainraza/credential-attack-defense-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sauronlord/multi-vendor-compliance-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `optimesh-ai/rulehawk-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siudrygaj/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ANNA-1215/php-legacy-security-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ezzosman320/fortigate-firewall-dmz-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snipsonic-studio/snipsonic-studio.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usausa/raccoon-rdp-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kieran-gannon/cowrie-ioc-feeds` | GITHUB | IP-Datei 21d alt |
| `laflame0p/ThreatFox-Malicious-IP-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdixser/SX-C2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AJTheTechDr/dshield-hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arunprakash2212/SSH-Honeypot-Attack-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelitesystem/rate-limiting-and-abuse-reference` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lohan-ribeiro/lab-force-brute-kali-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-agent-denylist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5ip/proxy-ip-pricing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ygpanonimus12/QoderZeroDay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glitchr-omnisense/omnishield-stopforumspam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DERALKERAL/matepad11-hos42-cn-root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinceneil666/fortigate-exemptions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/windows-hardening-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msbatal/PHP-Authentication-Class` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Portugal/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sovereigninfralab/regulated-edge-reference-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seyifalode-cmd/wiz-paloalto-cloud-ir-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Th3D4rkst4r/BasicBruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samir-0-4/Phantom-Trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R6swarm/wc3-banlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alessandrovezzoso/sfoslint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fakehec/plex2shell-to-root` | GITHUB | IP-Datei 29d alt |
| `bluantinoo/wp-login-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArdaDuba/scada-honeypot-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pattry/iptv-action` | GITHUB | Größe: 8 IPs |
| `hizzudin/BMI-STOORING-MANAGEMENT-SYSTEM-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timihcmut/timilabku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rzv1dk/cockpit-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pilotgit02/threatpulse-daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devantler-tech/platform` | GITHUB | IP-Datei 46d alt |
| `ravilushqa/homelab` | GITHUB | Größe: 0 IPs |
| `seraphine-lore/seraphine-lore.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2017fighting/home-ops` | GITHUB | Größe: 0 IPs |
| `hrabanazviking/RuneForgeAI-Samverk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gerardrecinto/devops-mcp` | GITHUB | IP-Datei 48d alt |
| `farshid78/Free-v2ray-Configs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aadiramaraju/Outing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arpanguria68-ui/swaparang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechy007/ForgeCut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daniladev13/meow-browser` | GITHUB | Größe: 0 IPs |
| `Hemant5harma/PeerNotes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haziel-ang/specola-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newmassrael/watching-zenoh` | GITHUB | IP-Datei 26d alt |
| `anxchywl/zcash-build-kz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quocdong1710/Chain_Guard_cicd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SziNo/helpdesk-cloud-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khaipham916/bonghongnho-live-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitvieworg/stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1992Ade/TrollBox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeadcountLabs/washington-dc-tech-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lykan89/zero-trust-agentic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itman318/talvio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p33333333333333l/realms-beyond` | GITHUB | Größe: 0 IPs |
| `anhxtanh91/tan-du-cua-binh-minh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MisakiMisaki1084/svp-challenge-161` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onewaytek/owt-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Varshith-Kali/klyro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rohan-1854/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaidrashi26-crypto/BITE-and-BLISS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drdryoutorg/miamiservices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `23wert234-cell/bosco-tech-fpv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spacelibres/LeoSOP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oudom77/scopelock-mcp` | GITHUB | Größe: 0 IPs |
| `erjosito/vwan-visual-topology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Knoski50/Video-player-with-Rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SurfacePHP/dev-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TaKii0806/realtime-anomaly-detection-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Open-Science-Learning/open-science-learning.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `navilesh-creat/SiteCampStudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olumbah1/service-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinit-thummar/peppol-interop-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KLHA829/scam-detection-jev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juacas/onvifproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m1taxx/autonomous-analytics-engineer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaychugstein/BEACON-Buddies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boowenchen/telegraph-s2p2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wpiotrw/MS_SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pertofolionmap/nmap-cybersecurity-portofolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omakasekim/omakasekim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rom618/nier-interface` | GITHUB | Größe: 0 IPs |
| `RafaelMasetto/Jogo_Rafael` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Osint-Toolbox/Email-Username-OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chhin168mc-dot/Ddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tjemke/cbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibra8y3-web/Apphoryn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Firstset/flop-registry` | GITHUB | Größe: 0 IPs |
| `lataris-network/lataris` | GITHUB | Größe: 0 IPs |
| `hutzi/patrician3-enhanced-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bradmairs/SirisAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Sunglasses/oneapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JerisHQ/jerislink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dborgards/Mdf4Net` | GITHUB | IP-Datei 61d alt |
| `smprather/ic-digital-long-transmission-delay` | GITHUB | Größe: 0 IPs |
| `Sbrvl/ai-systems-design` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ichbinstudent/DeepWork` | GITHUB | IP-Datei 32d alt |
| `hghasegawa718-pixel/agent-wholly-reach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PugarHuda/titian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsoumya-d/HEROS-RL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GotUrBack-Public/MForce-Enhanced-Framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chezhenkie/uuuuummmmm-web-container` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r0b0t1cc2393-tech/team-stallion-wild-escape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arabcian/centurion` | GITHUB | IP-Datei 40d alt |
| `DTInfinityAI/Niyamic-ai` | GITHUB | Größe: 0 IPs |
| `andrewruban/my-devops-agent-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sipxi/AK820-Driver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alamin-babu/Adda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SameerBharambe/aegis-trust` | GITHUB | Größe: 0 IPs |
| `UnknownDev2018/Kov-Sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsnexoria/CheatSMPCore` | GITHUB | Größe: 0 IPs |
| `kukuhputra08/final_project_GRAFKOM_shootBasketball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `conq-minator/detect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agarwalpurviii/threatX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `byBOOK10086/XECTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `engineergoraya/genai-legal-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thebabyhippo303/Beyblade-GC-Ember1.1-Template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `preecha-msu/CAPQ-Pareto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nomor-Technology-Nomor-LLC/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FEMZYKENTLTD/KERIFEM-DIGITAL-VENTURES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-sms/wconvert` | GITHUB | IP-Datei 57d alt |
| `McFlyPartages/McFlyConnect` | GITHUB | Größe: 0 IPs |
| `storytold/photocraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kemperfekt/klarflux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ggb52-wq/edla-judge-tracker` | GITHUB | IP-Datei 39d alt |
| `Notnek93/NY_SAD_PAY_CALC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keter-Lab/reality-kernel` | GITHUB | IP-Datei 58d alt |
| `0b-ivan/ostrich` | GITHUB | Größe: 0 IPs |
| `sp33dracerx/infrastructure-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asancheza/cloudtidy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwinter3/oss-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhyanramya58273-cmyk/EcoCity-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghosthugger/Elk-on-Bolms-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0-stange-kinos-source/NickPlugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shoker537/GoGo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chpusch/sa30-remote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hackrange/open-fairtprm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strmt7/ha-spectrum-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `md-shafiq-cloud-architect/md-shafiq-cloud-architect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kachurovskiy/paca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dilesh591/blueharness` | GITHUB | Größe: 0 IPs |
| `QuocHoa789/key-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hamza-Abili/opencode-integrity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulstaab/email-ingestor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `surajb2000/LiteJelly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yuvi-007/NeMo-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saferico/saferico-audit-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UTESnake/AWS_FinalTerm_UTE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anodorea/App_cv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivaylozhivkov88/thornvael` | GITHUB | Größe: 0 IPs |
| `ibuhs/NativeiOSPorts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silverbullet-liang/yanzhen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yukaneko520/RootMyZ9Turbo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adegoodyer/save-my-mornings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `namanharshwal/Poultry_Farm_Robot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venustar-ZL/StackDock` | GITHUB | Größe: 0 IPs |
| `HayreKhan750/mirror-oauthsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FFF3347/EAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VladNinjaEMP/VladNinjaEMP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CrumbleCode/aVIary-registry` | GITHUB | Größe: 1 IPs |
| `glenpagesr-dev/Talos-Linux-3-node-K8s-Cluster-fully-Automated` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hariaahil/targetbud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koziserek/POLOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fenglin-cloud-tech/fenglin-cloud-tech` | GITHUB | Größe: 0 IPs |
| `HayreBuilds/mirror-oauthsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xNicky333/cms-lab` | GITHUB | IP-Datei 31d alt |
| `z-fenix/mulix-coding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeadcountLabs/austin-tech-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cffbarkman-oss/BLOOM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vbenji23/hangar-51` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RyVolodya/container-backup-utilities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thornetech/local-ai-infrastructure` | GITHUB | Größe: 0 IPs |
| `JiangCong1990/EcoCat-iso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subheeksh5599/plasticity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vweb-dev/connect.vweb.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amamiyashi0n/unixnu-firefly-rk3588s` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shemayone/Dungeon-Blade-Reforged` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ILIV007/bve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bananamonster12345/AI-testing-range` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SharpTalons/OBS-Director` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radioactive4u/eo-gateway-status` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `knarayanareddy/knarayanareddy` | GITHUB | IP-Datei 46d alt |
| `resh1612/SENTINEL-AI-A-UNIFIED-ENTERPRISE-AI-GATEWAY-FOR-LLM-SECURITY-AND-MEMORY-AWARE-OPTIMIZATION` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RahimAbbas55/Vibe-Proof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JohannKern/KIFA-Landingpage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jamesjaq/RTOPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iqram09/Sky-Digtal-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mordilloSan/linux-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hocasi513-ui/W630T` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NouBouZou/COTWed-DECA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnjoeallen/cochall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SalimB-source/Let-s-Play` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devanshbaghel18/Aot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProredniEnder/NovaClient` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliferosadana/Pos-lo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotC0Re/household-contracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sivteck/meliscode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bebug/xdcc-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ndkxm/Refound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai-governance-curriculum/ai-privacy-engineer-learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sanjeeth-Prakash/agentleash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lfourneen/noctalia-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SJDSTO/threatlake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumit9354800/partner-cafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbga9pgf/Scull3D` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcofer555/infomanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misaka5202/droidspaces-lkm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LionelTrichet/xrpl-node-preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NineUPFLOW/skillmesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmalfonsi/AGENT-L` | GITHUB | IP-Datei 93d alt |
| `lushinshang/tw-secintel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiayaoqijia/leb128-rattle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adiee149/remote-eligibility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Goert9625/undercover` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shakeddadon6-ui/shakeddadon6-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Qurat-ul-ain4/PhishGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WCTD/hackathon-2026-team-04` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afjallive31/humanchat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `otectus/ImmersiveTanning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julkwel/arivo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muammeryldrm42/STEQ-WALLET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lokidum/PROXA.AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silentkernel604/xdpguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atharvashelkeatwork/nullroute` | GITHUB | Größe: 0 IPs |
| `coding-chameleon/webapp-testseite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S1RJAM3S/cilium-k8s-lab` | GITHUB | Größe: 0 IPs |
| `tam0w/AOE4-trainer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RazGovand/TicketGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `th3r-dev/th3-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giraygokirmak/yankivo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mkduncan/TAKX-Audio-Codec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidlin39/critter-world` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JLEKAPb/m308-tweaks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skstussy/ha-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opslet/opslet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mshnwq/NixBootc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Beonyst/DriftWheel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pinogame1945-dotcom/PANTHEON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugqq/Panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omkararmugam-glitch/Trustgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itzMarmota/taste_is_taste` | GITHUB | Größe: 0 IPs |
| `Gaurav-py-Ghosh/Arcon` | GITHUB | IP-Datei 39d alt |
| `vaibhavgit9210/sachin-protoyype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taleyon/ektupori` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yourwayai/nutcracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnityNodes/calpix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AEX0TIC/kavach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5H4K1L/Radxa-Cubie-A5E-OpenWrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeadcountLabs/bay-area-tech-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chrixxxortxxx/AJZ-SERVICES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esha81318-afk/mrsaqib242` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RemoteToHome-io/gl-fygc-helper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dodoflump/K2XPC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `storytold/craft-libs` | GITHUB | IP-Datei 39d alt |
| `windycold/o3-143204-pe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ctrl-Zack/Framework-Programming-Final-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mstarch-dk/tada` | GITHUB | Größe: 0 IPs |
| `casperthygesen/trivy-dashboard-wail3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KARAN-D05/RV64I-Pipelined-Processor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qais-altloa/Connect_Four_Game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gooby0414/beam-miner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `u20040519-glitch/CyberSleuth_AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TobbyClay/hardwipe-ruleset` | GITHUB | Größe: 0 IPs |
| `switin2006/CodeCopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudradubey1179-collab/agent-security-check-skil-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cookielb/telegram-two-way-chatbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahinpro24bd-coder/porokiya-social` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khacha329/Torjuman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kobbler-Media/kobvlc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefragovernance/agent-incidents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayborg43/orderqr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhananjay-Gurjar-18/Memory_AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HAMMOUDAmustaphaahmed/Fertil-innov` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `businessutil/file-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiral-talwar/AccessDenied` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divyabharathi2006/SentinelForge-Live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mukesh0141/Your-Own-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshitonmars/MIMORE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `halerose/qingli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LS937/doosri-baarat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mirrorisor/ringside` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elvin-li/unihome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AprilLemon/xiaoai-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kayd-06/kube-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minoodar/zarbang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daoli886/skyward-pjh110` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InkCommons/inkcommons.github.io` | GITHUB | Größe: 0 IPs |
| `jcmerg/urfd-repeater-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nayanrk261/vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aetherion-Substrata/gapt-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AntonGames/psn-backlog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DynaMilesTech/Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsrupeshkumar/road-safety-hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukrejaagirish/kukrejaagirish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sivaramanrajamanickam/AEGIS_Defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moehtetthar9900/mht-camera` | GITHUB | Größe: 0 IPs |
| `arer90/usulnyuk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youning86/whalelife-plugin-channels-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vishesh0x/visheshraghuvanshi.in` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,781 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,435 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,797 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,159 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,469 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 226,227 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,889 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 8,311 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 6,528 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,802 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,242 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 236 | 12.8% | 109 | 2026-11-29 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,800 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 564 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,215 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,006 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 115,550 | 0.2% | 36 | 2026-07-05 |
| `proofsoc_iocs` | GITHUB | 2,556 | 55.5% | 8 | 2026-12-08 |
| `cbuijs_accomplist` | GITHUB | 110,900 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,359 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `darzanebor_mikroblack` | GITHUB | 44,211 | 50.9% | 13 | 2026-12-20 |
| `ankaboot_source_email_open_data` | GITHUB | 496,046 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 170,120 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 73,780 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 363,723 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 259,845 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 278,647 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 33,995 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 18,844 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 17,140 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 37,248 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 2,715 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 178,285 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | GITHUB | 15,647 | 0.4% | 10 | 2026-12-08 |
| `pourih_pfs_servers_list` | GITHUB | 3,812 | 4.9% | 10 | 2026-12-06 |
| `ian_lusule_proxies` | GITHUB | 3,528 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 373,858 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 238,101 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 320,960 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 779 | 14.1% | 5 | 2026-11-29 |
| `bgrimm_github_cybersec_ioc` | GITHUB | 26,577 | 48.5% | 3 | 2026-12-08 |
| `blu_teams_bloqueos` | GITHUB | 9,258 | 24.9% | 1 | 2026-12-09 |
| `aptwatcher_aptwatch` | GITHUB | 597,807 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,936 | 1.1% | 5 | 2026-11-29 |
| `mehdi_hexing_http_proxy` | GITHUB | 12,744 | 94.6% | 3 | 2026-12-10 |
| `mehdi_hexing_http_proxy_raw_http_tls` | GITHUB | 8,413 | 23.8% | 3 | 2026-12-10 |
| `turntuptechnologies_iocs` | GITHUB | 22 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,479 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 123 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 75 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,139 | 34.4% | 1 | 2026-12-06 |
| `lokadns_tik` | GITHUB | 363,484 | 16.5% | 1 | 2026-12-09 |
| `risaro_checkrkn` | GITHUB | 499,244 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 454,572 | 14.0% | 2 | 2026-12-06 |
| `fauzan_ship_it_brengsek_ip` | GITHUB | 527 | 54.8% | 2 | 2026-12-14 |
| `sykt_org_threat_ip_list` | GITHUB | 30,521 | 2.6% | 2 | 2026-12-20 |
| `secopsovl_ioc` | GITHUB | 16,859 | 13.9% | 0 | 2026-12-09 |
| `infosecuniversity_block_list` | GITHUB | 1,473 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 100,719 | 1.4% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 198,715 | 28.5% | 1 | 2026-11-29 |
| `dhrinkino_honeysec` | GITHUB | 59,821 | 31.8% | 1 | 2026-12-08 |
| `teohumble1_teohumble` | GITHUB | 51 | 72.5% | 1 | 2026-12-13 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 9,025 | 34.0% | 1 | 2026-12-18 |
| `7r3y_hup_abusers_ip_blocklist` | GITHUB | 347 | 65.1% | 1 | 2026-12-20 |
| `openprx_prx_sd_signatures` | GITHUB | 154,125 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,167 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,238 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 5,357 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,123 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 406 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 346 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 408 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 312 | 13.1% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 11,003 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 4,144 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 19,490 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,412 | 9.3% | 0 | 2026-09-13 |
| `claudiusdecimius_threatfox` | GITHUB | 61,370 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 8,599 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 5,636 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 250 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,857 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 334 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 15,767 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 689 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 22,966 | 0.9% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 6,572 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 438 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 53,600 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 58,366 | 37.4% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,283 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 420,600 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,904 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 12,890 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 479 | 34.8% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,885 | 2.0% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 59 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,076 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 15,527 | 2.4% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 248 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 1,048 | 55.0% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 5,181 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,785 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,739 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 2,130 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 182 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 7,562 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 43,659 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 594 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 637 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,747 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 50,243 | 39.6% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 926 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 256 | 58.1% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,818 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,792 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 733 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 251 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 6,552 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 1,011,810 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 11,237 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 8,197 | 26.7% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,457 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,171 | 48.0% | 0 | 2026-12-08 |
| `redblue232_threat_feed_publisher` | GITHUB | 125 | 83.9% | 0 | 2026-12-08 |
| `malwareontap_malwareontap_iocs` | GITHUB | 3,160 | 63.6% | 0 | 2026-12-08 |
| `lffdll_mikrotik` | GITHUB | 343 | 77.3% | 0 | 2026-12-08 |
| `carebigon_threat_feeds_iocs` | GITHUB | 32 | 74.1% | 0 | 2026-12-08 |
| `goredhell_blacklisted_ips` | GITHUB | 4,323 | 72.5% | 0 | 2026-12-08 |
| `agp_inf_rst_public` | GITHUB | 23,086 | 49.8% | 0 | 2026-12-08 |
| `proshiba_research_bench` | GITHUB | 8,158 | 2.7% | 0 | 2026-12-09 |
| `si_infra_blocklist` | GITHUB | 8,812 | 4.5% | 0 | 2026-12-09 |
| `infra_infinetworks_badip` | GITHUB | 765 | 21.1% | 0 | 2026-12-09 |
| `monitorapp_aicc_feed_attacker_ip` | GITHUB | 200 | 36.0% | 0 | 2026-12-09 |
| `tkolaski_ans_blocked` | GITHUB | 1,389 | 41.7% | 0 | 2026-12-09 |
| `globus_intr_lists` | GITHUB | 4,590 | 5.1% | 0 | 2026-12-10 |
| `ozuedu_blacklist_txt` | GITHUB | 5,893 | 20.8% | 0 | 2026-12-10 |
| `bnlktm_ipblock` | GITHUB | 1 | 7.6% | 0 | 2026-12-10 |
| `enapor_fortigate_feeds` | GITHUB | 12,696 | 25.8% | 0 | 2026-12-11 |
| `redinheaven_ssh_tarpit_blocklist` | GITHUB | 11,567 | 49.3% | 0 | 2026-12-13 |
| `chezokid44_ip_block_list` | GITHUB | 183 | 93.5% | 0 | 2026-12-13 |
| `ps1985sw_blocklists` | GITHUB | 215 | 24.2% | 0 | 2026-12-13 |
| `lithographic_communications_pfsense_blocklist` | GITHUB | 5,977 | 24.1% | 0 | 2026-12-13 |
| `itsecops_groms_external_blocklist_feeds` | GITHUB | 5,062 | 4.2% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list` | GITHUB | 46,950 | 64.4% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list_argus_ips_threat` | GITHUB | 43,485 | 54.8% | 0 | 2026-12-13 |
| `kubehive_net_blocklists` | GITHUB | 492 | 85.3% | 0 | 2026-12-13 |
| `felixforsman_honeynet_threat_hunting` | GITHUB | 7,334 | 66.7% | 0 | 2026-12-13 |
| `cybersecuritymsip_threat_intelligence` | GITHUB | 9,767 | 2.4% | 0 | 2026-12-14 |
| `auss_knf_ioc_blocklist` | GITHUB | 11,840 | 1.7% | 0 | 2026-12-14 |
| `webcor_wb_ti_repo` | GITHUB | 3,116 | 19.3% | 0 | 2026-12-19 |
| `openprx_prx_sd_signatures_url_blocklist` | GITHUB | 476 | 28.7% | 0 | 2026-12-19 |
| `icdat30s_paloalto_edl` | GITHUB | 11,017 | 11.3% | 0 | 2026-12-19 |
| `demonrok_fail2ban_blacklist` | GITHUB | 127 | 55.2% | 0 | 2026-12-19 |
| `nethub_tech_10_nor_malicious_blockips` | GITHUB | 2,129 | 8.1% | 0 | 2026-12-19 |
| `s3nm_block_list` | GITHUB | 4,078 | 10.1% | 0 | 2026-12-19 |
| `error7_ip_lists` | GITHUB | 65,501 | 54.7% | 0 | 2026-12-19 |
| `shofu_ipfeeds_ipfeeds` | GITHUB | 912 | 24.5% | 0 | 2026-12-19 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 78,641 | 37.1% | 0 | 2026-12-20 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 2,759 | 18.0% | 0 | 2026-12-20 |
| `csms750_debug_fortigate_ip_blacklist` | GITHUB | 4,090 | 6.8% | 0 | 2026-12-20 |
| `safe_decision_blocked_ips` | GITHUB | 48,462 | 20.7% | 0 | 2026-12-20 |
| `heinsen_it_blocklist` | GITHUB | 10,464 | 83.6% | 0 | 2026-12-20 |
| `bobcom2_hestia_trap_catches` | GITHUB | 1,788 | 76.6% | 0 | 2026-12-20 |

---
*Generiert: 2026-12-20 11:23 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.6 min |
| Bestehende Feeds refreshen | 4.4 min |
| Code-/Commit-Suche | 1.4 min |
| Code-Treffer | 0.5 min |
| Kandidaten bewerten | 6.5 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,491 |
| 2-Kandidat | 58 |
| 3-Vorfilter | 7,778 |
| 4-Pruefplatz | 2,227 |
| 5-Bewertung | 980 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 355 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 219 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 161 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 125 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 93 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 79 |
| 2-Kandidat | - | 58 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,202 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,673 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 828 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 414 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 262 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 155 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,227 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 799 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 67 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 61 |
| 5-Bewertung | nicht bewertet (Zeit abgelaufen oder bekannt) | 14 |
| 5-Bewertung | ANGENOMMEN | 8 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 6 |