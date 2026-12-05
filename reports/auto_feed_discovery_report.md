# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 15:56 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 16 |
| Kandidaten gesamt | **10975** |
| davon GitHub (Topics+Code) | **10797** |
| davon GitLab | **178** |
| davon Awesome-Lists | **2444** |
| Tools/Libraries vor Eval gefiltert | **566** |
| davon Hard-Reject (awesome-Liste etc.) | **144** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **5871** |
| Vorfilter: DI-/IoC-Bibliotheken | **6** |
| EVAL-Kandidaten (nach Stratifizierung) | **393** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **393** |
| davon angenommene Repositories | **6** |
| davon abgelehnte Repositories | **387** |
| Neu angenommene Feed-Dateien | **9** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **146** |
| Abgelehnte Repositories (dieser Run) | **387** |
| davon GitLab abgelehnt | **27** |
| Feeds gesamt (aktiv) | **155** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182730** |
| SQLite-Refresh-Cache-Hits | **143/146** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **305** |
| IP-Datei veraltet (>21d, Proxy >5d) | **43** |
| Falsche Größe (<30 / >2,000,000 IPs) | **28** |
| Sonstige | **6** |
| Overlap mit HQ-Feeds zu gering (<20%) | **5** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `aozora_kenzu_threats_collections` | 182,153 | 52 % | 0.0 % | 0 T | 0 | – | ❌ Overlap 52 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `configserverapps_service_blocklists_blocklist_full` | 174,815 | 1 % | 0.0 % | 0 T | 0 | – | ❌ Overlap 1 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `configserverapps_service_blocklists_threat_intelligence` | 28,897 | 37 % | 0.0 % | 0 T | 0 | – | ❌ Overlap 37 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `nwiecz_c2intelfeedsfgt` | 23,568 | 1 % | 0.0 % | 0 T | 8,744 | – | ❌ Overlap 1 % < 55 % |
| `configserverapps_service_blocklists_attacks_mail` | 6,242 | 67 % | 0.0 % | 0 T | 0 | – | ❌ wirkt wie Kopie (kaum eigene IPs) |
| `solproxy_sol_free_proxy_list` | 725 | 90 % | 0.0 % | 5 T | 67 | – | ❌ wirkt wie Kopie (kaum eigene IPs); Datei 5 Tage alt; Proxy-/Bot-Feed |
| `xploits3c_vortex` | 348 | 68 % | 0.0 % | 5 T | 104 | – | ❌ nur 348 IPs; Datei 5 Tage alt; Proxy-/Bot-Feed |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 | 73 % | 0.0 % | 0 T | 0 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 73 IPs |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 | 100 % | 0.0 % | 0 T | 0 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 63 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `configserverapps_service_blocklists_blocklist_full` | [ConfigServerApps/service-blocklists](https://github.com/ConfigServerApps/service-blocklists) | GITHUB | 174,815 | 1.4% | 0.0% | 10 | 🆕 NEU |
| `configserverapps_service_blocklists_threat_intelligence` | [ConfigServerApps/service-blocklists](https://github.com/ConfigServerApps/service-blocklists) | GITHUB | 28,897 | 36.7% | 0.0% | 10 | 🆕 NEU |
| `configserverapps_service_blocklists_attacks_mail` | [ConfigServerApps/service-blocklists](https://github.com/ConfigServerApps/service-blocklists) | GITHUB | 6,242 | 67.3% | 0.0% | 10 | 🆕 NEU |
| `nwiecz_c2intelfeedsfgt` | [nwiecz/C2IntelFeedsFGT](https://github.com/nwiecz/C2IntelFeedsFGT) | GITHUB | 23,568 | 0.9% | 0.0% | 9 | 🆕 NEU |
| `xploits3c_vortex` | [xPloits3c/vortex](https://github.com/xPloits3c/vortex) | GITHUB | 348 | 68.1% | 0.0% | 21 | 🆕 NEU |
| `solproxy_sol_free_proxy_list` | [solproxy/sol-free-proxy-list](https://github.com/solproxy/sol-free-proxy-list) | GITHUB | 725 | 90.5% | 0.0% | 11 | 🆕 NEU |
| `codingwithitrik_itrik_ip_reputation_checking` | [codingwithitrik/ITRIK_IP_REPUTATION-CHECKING](https://github.com/codingwithitrik/ITRIK_IP_REPUTATION-CHECKING) | GITHUB | 73 | 72.6% | 0.0% | 0 | 🆕 NEU |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | [codingwithitrik/ITRIK_IP_REPUTATION-CHECKING](https://github.com/codingwithitrik/ITRIK_IP_REPUTATION-CHECKING) | GITHUB | 63 | 100.0% | 0.0% | 0 | 🆕 NEU |
| `aozora_kenzu_threats_collections` | [aozora-kenzu/Threats-Collections](https://github.com/aozora-kenzu/Threats-Collections) | GITHUB | 182,153 | 52.5% | 0.0% | 1 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stratosphereips/StratosphereLinuxIPS` | GITHUB | IP-Datei 1403d alt |
| `tomkabel/google-botguard-security-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `SecOps-Institute/SpamhausIPLists` | GITHUB | Größe: 0 IPs |
| `firehol/blocklist-ipsets` | GITHUB | Größe: 2811382 IPs |
| `all-contributors/allcontributors.org` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaloAltoNetworks/Unit42-timely-threat-intel` | GITHUB | IP-Datei 121d alt |
| `stamparm/maltrail` | GITHUB | IP-Datei 31d alt |
| `kraloveckey/venom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeek/zeek` | GITHUB | IP-Datei 129d alt |
| `cbuijs/hagezi` | GITHUB | Identischer Inhalt wie configserverapps_service_blocklists_blocklist |
| `cbuijs/oisd` | GITHUB | Größe: 0 IPs |
| `cbuijs/ipasn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romainmarcoux/malicious-hash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fareedfauzi/MANTIS` | GITHUB | IP-Datei 37d alt |
| `h4lo-void/bageo-call` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GustavoBaranda/chatflow-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/TwitterIPLists` | GITHUB | IP-Datei 33d alt |
| `SecOps-Institute/LinkedInIPLists` | GITHUB | Größe: 0 IPs |
| `SecOps-Institute/FacebookIPLists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/Digitalocean-ASN-and-IPs-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/Akamai-ASN-and-IPs-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duggytuxy/syswarden` | GITHUB | Größe: 0 IPs |
| `hslatman/caddy-crowdsec-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8damon/Blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LandDuck/merlin-box` | GITHUB | IP-Datei 106d alt |
| `wolffcatskyy/crowdsec-unifi-bouncer` | GITHUB | IP-Datei 71d alt |
| `trick77/nftables-blacklist` | GITHUB | IP-Datei 102d alt |
| `JasonLovesDoggo/caddy-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalx06/TornadoC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenFilters/internet-scanners` | GITHUB | IP-Datei 176d alt |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm-linux/qcom-ptool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xXDaYtOoNaMeNXx/samsung-android-mtp-tft-unlock-tool-2026-ranoven` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `40net-cloud/fortinet-azure-solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfBlockerNG/pfBlockerNG` | GITHUB | Größe: 0 IPs |
| `activecm/rita` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashif4354/StreamStorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2macapp/v2mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxlerebourg/crowdsec-bouncer-traefik-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JameZUK/os-kea-unbound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metal-stack/firewall-controller` | GITHUB | IP-Datei 2417d alt |
| `dredozubov/hazmat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruzickap/malware-cryptominer-container` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliottophellia/proxylist` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `gfpcom/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zloi-user/hideip.me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maximilianfeix/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zaeem20/FREE_PROXIES_LIST` | GITHUB | IP-Datei 21d alt |
| `oxylabs/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokyoxpa3/5G-Proxy-Pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/MISP` | GITHUB | IP-Datei 3774d alt |
| `NSM-Barii/Vader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-rfc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/PyMISP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-training` | GITHUB | IP-Datei 37d alt |
| `MISP/misp-book` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divinelabio/Aegis` | GITHUB | IP-Datei 67d alt |
| `ikow/java4shell-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `njuj/unmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kizubenda/NjRAT-ShadowEdge-Controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ernie55ernie/Anomaly-Firewall-Rule-Detection-And-Resolution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wokhan/WFN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernvenue/chn-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernvenue/telegram-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realchendahuang/feedsieve` | GITHUB | IP-Datei 26d alt |
| `rickyfazaa/MySPAMBot-OTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momenbasel/keyFinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r3bo0tbx1/tor-guard-relay` | GITHUB | IP-Datei 57d alt |
| `acidvegas/proxytools` | GITHUB | IP-Datei 862d alt |
| `borestad/firehol-mirror` | GITHUB | Größe: 2813273 IPs |
| `sefinek/Cloudflare-WAF-Expressions` | GITHUB | IP-Datei 49d alt |
| `sefinek/Cloudflare-WAF-To-AbuseIPDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/UFW-AbuseIPDB-Reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/cti-transmute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whykusanagi/nikke_malware` | GITHUB | IP-Datei 31d alt |
| `bayufedra/ipti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kraloveckey/threat-intelligence-feeds` | GITHUB | Klon-Verdacht: 100.0% |
| `RanaKhan77/Exposure-Check-OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CybersRMUTL/security-audit-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaximeWewer/os-sso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-fsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silverwind/dnsbl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sa-akhavani/waffled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSStingg/SSSing-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Tor-Bridges-Collector-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxmint/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `bitcoin-noc/network-entities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edgenative/mikrotik-irrupdater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zilleali/mikrotik-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vasmarfas/networkhelm` | GITHUB | Größe: 0 IPs |
| `phpbbmodders/stopforumspam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gnacho/netpulse-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parseword/nolovia` | GITHUB | IP-Datei 3129d alt |
| `alsyundawy/TrustPositif` | GITHUB | IP-Datei 38d alt |
| `yaencn/safeline-helmchart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dinoz0rg/proxy-list` | GITHUB | IP-Datei 19d alt |
| `kenairforces/NGL-SPAMMER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djuntgen/firewalla-home-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yamiru/LitebansU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ergane-Foundation/vajra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `computablefacts/cywise` | GITHUB | IP-Datei 121d alt |
| `handeveloper1/DailyProxy---Auto-Update-List` | GITHUB | Proxy-Rohscan: 9.2% Cloudflare-IPs (max. 3%) |
| `cbuijs/airelle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbuijs/hblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/smf-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiecang/node-quality` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `insomnimus/seo-garbage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhamenator/ai-scraping-defense` | GITHUB | IP-Datei 493d alt |
| `fabriziosalmi/nginx-waf-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HexagonMessengerFire/Nmap-GUI-Zenmap-Portable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-config-extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-sd` | GITHUB | IP-Datei 258d alt |
| `Netdoodle/HomeXDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svengo/docker-tor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmarzzz/shade-tree-node` | GITHUB | IP-Datei 24d alt |
| `Hormerty/SecDailyBrief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MADEVAL/free-proxy-list` | GITHUB | Proxy-Rohscan: 10.8% Cloudflare-IPs (max. 3%) |
| `cbuijs/ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peterhanily/maccrab` | GITHUB | IP-Datei 203d alt |
| `CERT-Polska/karton-yaramatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rosa-Luxemburgstiftung-Berlin/ansible-opnsense-facts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caiovicentino/jev-risk-check-provider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/alsyundawy-Custom-SpamAssassin-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ClaudiusDecimius/IOCs` | GITHUB | IP-Datei 367d alt |
| `nicokempe/secscore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `castle/disposable-phone-numbers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreguard-global/CoreGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/aws-ipranges-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AetherAi4/Predator` | GITHUB | Größe: 0 IPs |
| `sefinek/Blacklisted-Emails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrpash89/rulescope-fortigate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iankulani/rebellion_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectNu11/Eric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iziedking/Karwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crypt0rr/EdgeWatch` | GITHUB | IP-Datei 50d alt |
| `lopes/lantana` | GITHUB | IP-Datei 33d alt |
| `AbdelmonemAwad/xgs-image-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehnwebmaster/stuff` | GITHUB | IP-Datei 77d alt |
| `ShinjukuStaition/shinjuku-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leancoderkavy/avid-media-composer-mcp` | GITHUB | IP-Datei 133d alt |
| `ethibox/ansible-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `staack/the-other-dude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rokibulroni/professor-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jin-ting2520/proxy-pool-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-fanctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r0si/sovereign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dboudreau00/MaaSSpec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agit8or1/m0nitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-autoit-ripper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/modx-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the-furry-hubofeverything/vps-ranges` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-linkhealth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llm011/buddy-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spacepatcher/FireHOL-IP-Aggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhinavbom/Threat-Intelligence-Hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ioc-fang/ioc_fanger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fhightower/ioc-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `armbues/ioc_parser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mandiant/ioc_writer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yelp/threat_intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exp0se/bro-intel-generator` | GITHUB | IP-Datei 4016d alt |
| `vduddu/Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uppusaikiran/malware-organiser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karneades/malware-persistence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/iocs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RPISEC/Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HynekPetrak/javascript-malware-collection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxifly/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spmedia/Crypto-Scam-and-Crypto-Phishing-Threat-Intel-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaifcodec/user-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdaullahAG/Threat_Intel_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec` | GITHUB | IP-Datei 157d alt |
| `spmedia/Threat-Actor-Usernames-Scrape` | GITHUB | Größe: 0 IPs |
| `kaifcodec/user-scanner.git` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bad-antics/nullsec-logreaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bad-antics/nullsec-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbousseaden/EVTX-ATTACK-SAMPLES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defpoint/threat_note` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre-attack/bzar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/attack_range` | GITHUB | IP-Datei 577d alt |
| `center-for-threat-informed-defense/adversary_emulation_library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbousseaden/PCAP-ATTACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/attack_data` | GITHUB | Größe: 0 IPs |
| `mitre-attack/attack-navigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlueTeamLabs/sentinel-attack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxgn-kd01/shai-hulud-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uptimejp/sql_firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `padok-team/cognito-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KishanBagaria/padding-oracle-attacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxgn-kd01/react2shell-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tijme/angularjs-csti-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x0rz/phishing_catcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikeperry-tor/vanguards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:evlaV/srcpkg2git` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:black-fox-pl/blackfox_blocklist` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:fwijnholds/unifi-sonos` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/malware-intelligence` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/partner-program` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/integrations` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/threat-intelligence` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/executive-protection` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/darkradarcom` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/infostealer-detection` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:BigFunnyGiant/ipsum-blocklist-deletion_scheduled-69951574` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:phishdestroy/ScamIntelLogs` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:phishdestroy/phishdestroy` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:phishdestroy/DestroyScammers` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:cipfp-ausias-march-group/rsp-ap` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:DaveyD347/threat-intel-aggregator` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:Roxanne_Ardary/contextkernel` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:ochita/arcferrix-app-releases` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:rachlabxyz/rachlab-iac/opentofu/mikrotik_management` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:mkosednar/MikroTik-Scripting-Toolkit` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:tano-systems/meta-tanowrt` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:Scada04/openwrt-for-sft1200-kjansik` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:frankper/mudimodem` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:frankper/mudi7-battery-limit` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:smart-home-monitoring/traefik-unifi-dns` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:halczy/lede-docker-builder` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:wrtxtend/wrtxtend-packages` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maksimlevchenko329-creator/Aviv-Astra-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakyabdulmomin/isp-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotKisukeSano/T-Honeypot-Deployment-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manavmalavia18/scoutgrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GM4saken/BlueTeam-Home-SOC-Vulnerability-Management-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pagyew/pokemon-card-scanner-local` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `killerboyyy777/ASF-BulkMatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sxiidxb/PRISM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `islemfarhat1/SOC-Detection-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilaydameral/netsec-iot-botnet-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joelstephen97/scamshield-feed` | GITHUB | IP-Datei 97d alt |
| `MisakaTAT/QBridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kritika2063/Cyber-Threat-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hakams579/Mini-SOC-Security-Monitoring-and-Threat-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mengxinshashou/ip125` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Guptha0/Automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akarineren/herdr-autoyes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justleviackermann/ebpf-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qshiftlabs/qshift` | GITHUB | Größe: 0 IPs |
| `swjturay/cfnb-ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiddenLogic-Consulting/nexus-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vadim3377/Cross_arbitrage_bot` | GITHUB | Größe: 0 IPs |
| `jd0e1337/cs2-serverbrowser-ip-blocklist` | GITHUB | Overlap zu gering: 0.0% |
| `hajdajm99-droid/Dilekci-IPTV-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eshin087/gcdRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mygriefangels/grieffest-ota-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanikakavatalkar-oss/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtmasters3/nfl-news-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teylerboal-dev/bounty-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PixelIndieDev/Feedscrubber-extension` | GITHUB | Größe: 0 IPs |
| `CosminMilica/ariguard` | GITHUB | IP-Datei 35d alt |
| `security0ps/OSINT-Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Incident-Details/incident-details-data` | GITHUB | Größe: 0 IPs |
| `ryanhunt/scansnipswift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ELsadany134/Network-Traffic-Analysis-C2-Exfiltration-Detection-for-SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newtonpaul-hunting/Phish_Sight_IOCs` | GITHUB | Overlap zu gering: 0.0% |
| `fareedfauzi/offensive-ai-intel` | GITHUB | Größe: 0 IPs |
| `jtg007/rcbot2-empires` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NatLCyb/hybrydowy-honeypot-iot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aghdetngf/cybervault-cve-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moazbhatti911-boop/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tempest-Solutions-Company/threat-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Project-VALEN-MAC007/vm-defender` | GITHUB | IP-Datei 55d alt |
| `itskirbover/promptfence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bulasmam/phish-xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f3csystems/TOR_IP` | GITHUB | Overlap zu gering: 4.5% |
| `yepinggu66/crisis-rehearsal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `do1gmt/hesperos-dx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Codfish789/OpenGFW-for-OpenWrt` | GITHUB | Größe: 0 IPs |
| `baaltazar25/feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mattronix7200/MalwardVPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Csurlee/shild` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kartuznik/order-hunter-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedScarlet28/Boiling-Point-Coop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oddargen/discord-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aseyiseyi/phishing-triage-casebook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juliedavila/seamline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esraa-sh/ssh-log-attack-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryangyro/cyber-threat-intelligence-healthcare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harperaa/ai-cyber-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seenixh/ReadyNetworkWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x0SegFault/farero-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnnyskandar/multiagent-ttp-mapper` | GITHUB | Größe: 0 IPs |
| `Kochurin/telegram-mtproto-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.SDK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `720825103058/AI-Cyber-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipwhoisnet/ipwhois-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robbin/wanda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaym2026/phish-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wakhidpangestu/vantage-subnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomostream/regeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkysolutions10-pixel/agentsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NovixProxy/Free-Telegram-Proxy-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H3NRYBAIT/FeedGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usmanqasim1468-cloud/cyber-threat-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fouadbehtaher/llm-malware-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipwhoisnet/ipwhois-net-jetbrains` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projecthellhound/Spectre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tagoletta/Fed0gaT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Buffetbarko/Universal-Proxy-Config-Parser-` | GITHUB | Größe: 0 IPs |
| `kakanda007/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectRalyn/Exposure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Serp07/dude_blacklist_ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JotaQC/fail2ban-ip-observations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Susheel-55/ebpf-container-runtime-guard` | GITHUB | Größe: 0 IPs |
| `scriptzteam/Tor-Relay-Offline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dzaal/StingyScan-for-Plesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipwhoisnet/blacklist-check-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trchicuong/guardnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trackify-email/trackify-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anon2Tokyo/VPS-TEST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saturnych/opfs-video-cut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jyothi-Swaroop5/AI-Cyber-Threat-Intelligence-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leojm7jm9-jpg/polymarket-btc-5m-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PARTSI14/cyberstrikeai-isp-intrusion-detections` | GITHUB | Größe: 2 IPs |
| `krampus6339/blue-team-espionage-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/kubo-forms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherCortex/dprk-iocs` | GITHUB | Overlap zu gering: 0.7% |
| `misecx/mazetrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/nahnu-login-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kmanb44/trojanpony-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daniellitvinchuk7-design/nginx-404-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boscolam/SecurityNewWeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangglnuo-art/allswap-crypto-ioc-feed` | GITHUB | Größe: 0 IPs |
| `vishalkhare123/bot-or-not` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenrom221/Reverse-Engineering-Framwork-for-Malware-Analysis` | GITHUB | Größe: 0 IPs |
| `yousefrabiee0-oss/intel-nexus-enricher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Serp07/updater_list_for_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/BogonWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndreiStolojan/Barb` | GITHUB | IP-Datei 127d alt |
| `nawabs11/terrarium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threat-hunter-eu/suriharvest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dynamic2603/proxy-probe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Tor-Relay-Lists` | GITHUB | Größe: 0 IPs |
| `dittrmdhn/IOC-Checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Clevis22/cowrie-honeypot-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taiderapro/ipguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DakshVerma0001/zero-day-attack-detection-autoencoder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webamon-org/Daily-Threat-Brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lysari/bluehat-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aentrepreneur/pentesting-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashbhosale2403/SOC-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/ip_list_fetch` | GITHUB | IP-Datei 100d alt |
| `affissou-gbadamassi/Phishing-Investigation-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p0wny-cyber/fail2ban-discord` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexar76/warden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the-DeLuke/AI-Associated-Malware-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alkern-projects/Alkern-NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youssefamjad12-dotcom/Network-Traffic-Analysis-C2-Exfiltration-Detection-for-SOC` | GITHUB | Größe: 1 IPs |
| `MFahadFaisal/AntiGravity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipanalytics/AI-Crawler-Blocklist` | GITHUB | Größe: 0 IPs |
| `crimsonvector/BPH_Research` | GITHUB | IP-Datei 36d alt |
| `snipsonic-studio/snipsonic-studio.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naigaxb-svg/virustotal-sql-sleuth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unfantasmaenelsistema/ThreatWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fontaine-Cloud/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberGems/CyberWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prachipt08-10/ssh-bruteforce-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vishal-2478/malware-analysis-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishu69/PhishGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaden-mas1010/AI-Botnet-Malware-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Denisyoya/Proxy-List-Gamt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/TorRelayWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jblukach/feedwalla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `None9015/CyberSentinel_AI_` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Tor-Directory-Authorities-Health` | GITHUB | Größe: 0 IPs |
| `jh-infosec/Maltriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sosusethtornyelikwame-arch/threat-vault-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `developingchet/blocklist-abuseipdb-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shrihan25-spec/ioc-sysmon-enricher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-satan/laravel-risk-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/SP-Funds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teakowa/blockhole` | GITHUB | IP-Datei 137d alt |
| `hassannaeem453256-ctrl/csf-regex-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNKNOWN0410/finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `z3a4/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `scriptzteam/TorBridgeWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mimukit/flarealoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/daily-threat-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VauntlekV/vkit` | GITHUB | Größe: 0 IPs |
| `Sankrityayana/kaggle-one-attack-family` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,889 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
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
| `cbuijs_accomplist_adblock_ip` | GITHUB | 142,463 | 0.6% | 20 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,063 | 36.7% | 8 | 2026-05-28 |
| `ankaboot_source_email_open_data` | GITHUB | 499,127 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 101,773 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,375 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,298 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 79,265 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 119,253 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 330,520 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 68,427 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 247,349 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,718 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 14,957 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 13,813 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,406 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,482 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 581 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,019 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,617 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,294 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,769 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,153 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 471 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 3,257 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,790 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,235 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,933 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 28,772 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 4,803 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,849 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,454 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,140 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,706 | 85.0% | 10 | 2026-11-30 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_threat_intelligence` | GITHUB | 28,897 | 36.7% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 6,242 | 67.3% | 10 | 2026-12-05 |
| `solproxy_sol_free_proxy_list` | GITHUB | 725 | 90.5% | 11 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,964 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 23,568 | 0.9% | 9 | 2026-12-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,238 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,892 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,372 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 4 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,213 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 103 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,314 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 98 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 192,964 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 189,175 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 61,371 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 146,388 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,537 | 48.5% | 1 | 2026-11-29 |
| `aozora_kenzu_threats_collections` | GITHUB | 182,153 | 52.5% | 1 | 2026-12-05 |
| `idleadmin_threatfeed` | GITHUB | 51,897 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 182,154 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 184,367 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,104 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 15,869 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,332 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,116 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,155 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 576 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 653 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 500 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 798 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,469 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 9,229 | 44.4% | 0 | 2026-08-08 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,284 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 39,200 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
| `theseuss_usom_siber_edl` | GITHUB | 16,300 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,709 | 23.4% | 0 | 2026-08-12 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,633 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,125 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 89,760 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 97,012 | 1.9% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 48,252 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,296 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,072 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,095 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,148 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 199 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,804 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,248 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,124 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,326 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 96,028 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 5,745 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,005 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 390 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,698 | 37.2% | 0 | 2026-12-01 |
| `kyos0109_bad_bad_ips` | GITHUB | 54,684 | 58.3% | 0 | 2026-12-04 |
| `gennadii75_sml_network_v2` | GITHUB | 344 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |

---
*Generiert: 2026-12-05 15:56 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 1.0 min |
| GitHub Fresh Discovery | 2.3 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 3.9 min |
| Kandidaten bewerten | 3.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,268 |
| 3-Vorfilter | 6,886 |
| 4-Pruefplatz | 3,680 |
| 5-Bewertung | 421 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 228 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 220 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 138 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 138 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 94 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 78 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 5,862 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 422 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 349 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 142 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 43 |
| 3-Vorfilter | schon als Feed registriert | 34 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 3,680 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 305 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 43 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 28 |
| 5-Bewertung | nicht bewertet (Zeit abgelaufen oder bekannt) | 27 |
| 5-Bewertung | ANGENOMMEN | 6 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 5 |