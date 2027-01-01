# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-30 23:08 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 5 |
| Kandidaten gesamt | **10152** |
| davon GitHub (Topics+Code) | **9943** |
| davon GitLab | **209** |
| davon Awesome-Lists | **1157** |
| Tools/Libraries vor Eval gefiltert | **1060** |
| davon Hard-Reject (awesome-Liste etc.) | **166** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3191** |
| Vorfilter: DI-/IoC-Bibliotheken | **1** |
| EVAL-Kandidaten (nach Stratifizierung) | **902** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **883** |
| davon angenommene Repositories | **10** |
| davon abgelehnte Repositories | **873** |
| Neu angenommene Feed-Dateien | **6** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **178** |
| Abgelehnte Repositories (dieser Run) | **873** |
| davon GitLab abgelehnt | **3** |
| Feeds gesamt (aktiv) | **184** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **491115** |
| SQLite-Refresh-Cache-Hits | **74/178** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **637** |
| Falsche Größe (<30 / >2,000,000 IPs) | **81** |
| IP-Datei veraltet (>21d, Proxy >5d) | **75** |
| Repo zu alt (>30d) | **69** |
| Sonstige | **8** |
| Klon-Verdacht (Overlap >95%) | **4** |
| Overlap mit HQ-Feeds zu gering (<20%) | **4** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `dewdmadbro_ip_blocklist_dewd` | 1,964,171 | 17 % | 0.0 % | 0 T | 1,010,900 | – | ❌ Overlap 17 % < 55 % |
| `hydraraptor81_blocklistv4_ip_000` | 572,226 | 2 % | 0.0 % | 0 T | 491,085 | – | ❌ Overlap 2 % < 55 % |
| `hydraraptor81_blocklistv4` | 445,856 | 1 % | 0.0 % | 0 T | 402,409 | – | ❌ Overlap 1 % < 55 % |
| `fit_max_iplists` | 5,805 | 18 % | 0.0 % | 0 T | 1,421 | – | ❌ Overlap 18 % < 55 % |
| `kusa_it_ban_list` | 3,491 | 7 % | 0.0 % | 0 T | 2,367 | – | ❌ Overlap 7 % < 55 % |
| `battleace12_collab_free_proxy_list` | 96 | 59 % | 0.0 % | 0 T | 37 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 96 IPs; Proxy-/Bot-Feed |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `dewdmadbro_ip_blocklist_dewd` | [dewdmadbro/ip-blocklist-dewd](https://github.com/dewdmadbro/ip-blocklist-dewd) | GITHUB | 1,964,171 | 16.9% | 0.0% | 0 | 🆕 NEU |
| `hydraraptor81_blocklistv4` | [hydraraptor81/blocklistv4](https://github.com/hydraraptor81/blocklistv4) | GITHUB | 445,856 | 1.3% | 0.0% | 0 | 🆕 NEU |
| `hydraraptor81_blocklistv4_ip_000` | [hydraraptor81/blocklistv4](https://github.com/hydraraptor81/blocklistv4) | GITHUB | 572,226 | 1.7% | 0.0% | 0 | 🆕 NEU |
| `kusa_it_ban_list` | [KUSA-IT/Ban-List](https://github.com/KUSA-IT/Ban-List) | GITHUB | 3,491 | 7.1% | 0.0% | 0 | 🆕 NEU |
| `battleace12_collab_free_proxy_list` | [battleace12-collab/free-proxy-list](https://github.com/battleace12-collab/free-proxy-list) | GITHUB | 96 | 59.4% | 0.0% | 0 | 🆕 NEU |
| `fit_max_iplists` | [fit-max/iplists](https://github.com/fit-max/iplists) | GITHUB | 5,805 | 18.3% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arkime/arkime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnbr0phy/driving-test-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trailofbits/vsix-audit` | GITHUB | IP-Datei 326d alt |
| `kj299/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamStarWolf/TeamStarWolf` | GITHUB | IP-Datei 49d alt |
| `transit-community/transit` | GITHUB | Größe: 0 IPs |
| `InfoSecJay/ai-for-detection-engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `steponeerror/ip-radar` | GITHUB | Größe: 0 IPs |
| `A-poc/BlueTeam-Tools` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `A-poc/RedTeam-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vu1nT0tal/yarb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kboykov/Threatkill` | GITHUB | Klon-Verdacht: 99.8% |
| `overcuriousity/peephole` | GITHUB | IP-Datei 87d alt |
| `emberstack/threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phil-harmoniq/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umitaltinozzz/security-monitor` | GITHUB | IP-Datei 25d alt |
| `ETAAcademy/ETAAcademy-Audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravishkarathnayaka/Automated-Threat-Intelligence-Aggregator-Feed-Scoring-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miketigerblue/tiger2go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Patrick-Kelley/ARTEX-NSM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helsecert/blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkerai1/SoftwareCertificates` | GITHUB | IP-Datei 817d alt |
| `SuperCowPowers/zat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `initconf/misp_intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valkyrianlabs/forti-hole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valkyrianlabs/forti-api` | GITHUB | IP-Datei 77d alt |
| `MattBlack85/goscanner` | GITHUB | Zu alt: 3620d |
| `K0NGR3SS/Blackthorn` | GITHUB | Zu alt: 117d |
| `sivolko/Threat-intel-dashbaord` | GITHUB | Zu alt: 236d |
| `opencir/Opencir-Threat-Intelligence-IOCs` | GITHUB | IP-Datei 29d alt |
| `deveduar/deveduar.github.io` | GITHUB | Zu alt: 270d |
| `naanprofit/sigint-pi` | GITHUB | Zu alt: 264d |
| `insightglacier/Dictionary-Of-Pentesting` | GITHUB | Zu alt: 1258d |
| `nettitude/PoshC2_Old` | GITHUB | Zu alt: 2606d |
| `crowdsecurity/cs-blocklist-mirror` | GITHUB | Zu alt: 337d |
| `chrisintheshell/juniper-srx-session-analyzer` | GITHUB | Zu alt: 354d |
| `VahidTa/firewall_migration_tool` | GITHUB | Zu alt: 74d |
| `pfsense/FreeBSD-ports` | GITHUB | Zu alt: 274d |
| `cybrd0ne/suru-edu` | GITHUB | IP-Datei 24d alt |
| `alexlinos/threat-feed-me` | GITHUB | IP-Datei 40d alt |
| `millerbrian454/DataBrokers_2025-` | GITHUB | Zu alt: 449d |
| `VictorRobellini/pfSense-Dashboard` | GITHUB | Zu alt: 1365d |
| `firehol/update-ipsets` | GITHUB | IP-Datei 213d alt |
| `ysrael12/Detona` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nivashnivash868-star/Cybersheild-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goAuD/TrustMindLab` | GITHUB | Zu alt: 172d |
| `shiftsystems/shift-mon` | GITHUB | Zu alt: 279d |
| `b1tk1ll3r/caddy-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mintlify-atlas/docs-atlas-3f5c74d8` | GITHUB | Zu alt: 241d |
| `cybersante/Blacklist_tools` | GITHUB | Zu alt: 1545d |
| `vikas200267/DIstributed-Firewall-in-VDC` | GITHUB | Zu alt: 194d |
| `humpty-tony/c-b.io` | GITHUB | Zu alt: 269d |
| `pirsch-analytics/pirsch` | GITHUB | IP-Datei 78d alt |
| `9seconds/mtg` | GITHUB | IP-Datei 2116d alt |
| `matthewlordtech/malware-ip-ban` | GITHUB | Zu alt: 743d |
| `blaineventurine/home-automation-docker` | GITHUB | Zu alt: 2203d |
| `relaypro-open/dog` | GITHUB | Zu alt: 251d |
| `ikuradon/Pfortner` | GITHUB | Zu alt: 195d |
| `jaredfolkins/torhound` | GITHUB | Zu alt: 231d |
| `JdcastilloASF/paloalto-edl` | GITHUB | IP-Datei 132d alt |
| `gnarzilla/deadlight-proxy` | GITHUB | Zu alt: 60d |
| `Astik4/NetSentry` | GITHUB | Zu alt: 151d |
| `DsChauhan08/tunl` | GITHUB | Zu alt: 273d |
| `KoDevV2/caddy-anti-bot` | GITHUB | Zu alt: 233d |
| `Misfit-138/OpenBSD-FiOS-and-IPv6-Demystified` | GITHUB | Zu alt: 70d |
| `floreabogdan/nftably` | GITHUB | Zu alt: 67d |
| `Mafarricos/badbox-tv-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jefripunza/golang-proxy` | GITHUB | Zu alt: 197d |
| `mosw/agent-warden` | GITHUB | Zu alt: 278d |
| `perrins-p/EDL` | GITHUB | Zu alt: 96d |
| `dobrevit/forms-waf` | GITHUB | Zu alt: 144d |
| `IsaFG/demisto-mirror` | GITHUB | Zu alt: 1395d |
| `PaloAltoNetworks/pan-threat-vault-python` | GITHUB | Zu alt: 582d |
| `PaloAltoNetworks/SafeNetworking` | GITHUB | Zu alt: 1254d |
| `Erreinion/AttackFlow_from_news` | GITHUB | Zu alt: 335d |
| `tvna/command-ghostwriter` | GITHUB | IP-Datei 166d alt |
| `RekitRex21/Dino_Scan` | GITHUB | IP-Datei 317d alt |
| `Eswar19102005/Scam-Radar` | GITHUB | Zu alt: 262d |
| `GT-IoTEdu/Testbed-Virtual` | GITHUB | Zu alt: 264d |
| `duck5583479/dns-record` | GITHUB | IP-Datei 98d alt |
| `janetcat1212/my-cf-ip` | GITHUB | Overlap zu gering: 1.6% |
| `imatixofficel/Scanner-matix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oldfartguy/Blocklist_minimal_1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/oisd-blocklist-mirror` | GITHUB | IP-Datei 191d alt |
| `joncummings-OFL/uk-retail-threat-intel-` | GITHUB | Größe: 0 IPs |
| `m1lan-srb/flash-blacklist` | GITHUB | Größe: 2 IPs |
| `evdsecops/feeds` | GITHUB | Overlap zu gering: 1.9% |
| `bibicadotnet/blocklist_minimal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blockerlab/lists` | GITHUB | Größe: 0 IPs |
| `lucacanonica/unifi-blocklist-mirror` | GITHUB | Klon-Verdacht: 100.0% |
| `thytetgc/IPSet` | GITHUB | IP-Datei 1073d alt |
| `saidgit2026/fortigate-ioc` | GITHUB | Overlap zu gering: 2.9% |
| `Taylored-ITMail/Blacklists` | GITHUB | Bekannter Mirror-/Klon-Feed |
| `ankitwaghela09/cfw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `welchsec/Fetch_IOCs_Daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csdznwrk/ai-blocklist` | GITHUB | IP-Datei 152d alt |
| `Kenny306120/surge-c2-threat-intel` | GITHUB | IP-Datei 66d alt |
| `welchsec/Threat-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PipettingBeaver/us-spam-csv` | GITHUB | Größe: 0 IPs |
| `veilleio/ip-reputation-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sshivabhandarimandabya/nullroute-dns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Acal-Home-Center/blocklist` | GITHUB | Overlap zu gering: 17.5% |
| `kf0mlb/bramble` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybertek605/cybertek-threat-intel` | GITHUB | Klon-Verdacht: 99.0% |
| `RicardoForigua264/IoC-TIR-Securix` | GITHUB | IP-Datei 357d alt |
| `rob-lake/ip_block_list` | GITHUB | Größe: 2 IPs |
| `dingzy53/celeste-ai-chan-skins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeanChengN/ip-blacklist` | GITHUB | IP-Datei 625d alt |
| `harungecit/rust-email-validator` | GITHUB | Größe: 0 IPs |
| `owasp-amass/resolve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skjolber/3d-bin-container-packing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitalRuby/IPBan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ozark-Connect/NetworkOptimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alokdhir/os-loupe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QurtiDev/Xan-RAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibnaleem/gosearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HydraDragonAntivirus/HydraDragonAntivirus` | GITHUB | IP-Datei 48d alt |
| `macadmins/sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monteiro531/ferrous-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usamaiqb/network-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vdjagilev/nmap-formatter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BillMcneil7/PortSentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Safe3/uusec-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PowerDNS/weakforced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epsylon/ufonet` | GITHUB | IP-Datei 21d alt |
| `manuc66/node-hp-scan-to` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruddernation-Designs/Adobe-URL-Block-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevoreilly/CAPEv2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cocomelonc/meow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colombo-77/Trapman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A3sal0n/CyberThreatHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | Größe: 0 IPs |
| `cloudchristoph/az-firewall-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sec-labs/0security` | GITHUB | Größe: 0 IPs |
| `OpenCTI-Platform/connectors` | GITHUB | IP-Datei 404d alt |
| `BenediktSchackenberg/octofleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/fresh-proxy-list` | GITHUB | Proxy-Rohscan: 8.0% Cloudflare-IPs (max. 3%) |
| `Ostorlab/oxo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bader-Idris/nuxt4-fullstack-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sicuranext/karna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmadAnasweh/Hayabusa-GUI` | GITHUB | IP-Datei 31d alt |
| `The-Abhishek1/XCLOAK-SECURITY-SUITE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mingzun09/Honeypot-Detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SackOfHacks/pcapper` | GITHUB | Größe: 0 IPs |
| `miguelangel-nubla/ipv6ddns` | GITHUB | IP-Datei 28d alt |
| `gary23w/sentinels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Argh94/ProxyProwler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NycolazSec/tcpcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phishcan/phishcan-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KamalAboueidd/fetchly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wjc2821296948/XMRig-Proxy-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector` | GITHUB | IP-Datei 13d alt |
| `posocap/theVault-Darknet-Market` | GITHUB | IP-Datei 44d alt |
| `MojiWasp/WordgenMoji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DomeNinchen/ts6-orbit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Portlyn/Portlyn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jin-ting2520/proxy-pool-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oyesanyf/OshoosiClaw` | GITHUB | IP-Datei 232d alt |
| `CyberKiska/lxmf-vanity-address-generator` | GITHUB | IP-Datei 28d alt |
| `firefart/gosocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kci-lnk/Go-Reauth-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LasCC/DFIRHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joeavanzato/recent_c2_infrastructure` | GITHUB | Identischer Inhalt wie criticalpathsecurity_public_intelligence_feeds_avanzato_c2 |
| `lucas-albers-lz4/fwlive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfichtner/log4shell-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmaguiar/socksd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mb26-dev/ha-backplane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alonsoir/argus` | GITHUB | IP-Datei 217d alt |
| `wleonhardt/ha-escl-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elandig/d2-mom-souvenir-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xbitx/DEDSEC_PROC-HACKER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fosterchild1/Cryptographer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForexRobotics/kevward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magicx78/ha-openwrt-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loeschirodrigues/netforce-wardialer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickisanders/honeycade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrMarble/browser-arena` | GITHUB | Größe: 0 IPs |
| `arnstein99/tinypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-wordlist-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draarivpatel-ui/pyssrfcage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alessandromatera/lanowl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scanii/scanii-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eugmars825/anthropic-block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lumpiasty/mikrotik-tailscale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `relative23/garrison` | GITHUB | IP-Datei 48d alt |
| `driin0/acme-deployer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glance-labs/glance-scanner-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch4120N/Ch4120N-Proxy-List` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `gufranco/aws-global-blueprint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asayed36/trading-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tuxirun/temper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siddarthb07/corvex` | GITHUB | IP-Datei 55d alt |
| `coo-quack/vigilant-heron` | GITHUB | IP-Datei 66d alt |
| `franzramadhan/dvarapala` | GITHUB | IP-Datei 58d alt |
| `zeromttr/Antiwire` | GITHUB | Größe: 0 IPs |
| `j-dahl7/entra-device-code-phishing-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InledGroup/appinstall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trehwmm/Email-Bomber-SMTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Njvu/avito-iphone-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aghdetngf/cybervault-cve-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BLACK-ZER-0/INSTAGRAM-BRUTE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbfavre/mikrotik-fleet-autopilot` | GITHUB | IP-Datei 79d alt |
| `Emerald-dev0/polinrider-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DimiDr0l/telegram-proxy-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmiland-lab/pfsense-community-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KELLERBABG/Vantablack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anpa1200/anpa1200.github.io` | GITHUB | IP-Datei 160d alt |
| `suseheule-boop/file-typology-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eric-rolph/foley-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firefart/its-a-trap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ak10082247-max/rugshield-402` | GITHUB | IP-Datei 76d alt |
| `gary23w/garrettstimpson.ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfBlockerNG/feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glance-labs/glance-scanner-component` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkosegi/routeros2rest-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedin7/clotwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `51Degrees/specifications` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adekunle-sec/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Robotlee10/nft_telegram_scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `massan71/ezyopn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gatsbysdream25-max/SSAI-Deployment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joe-shenouda/cti-directory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phwrld/Phishing-Threat-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rfranca777/anti-artex` | GITHUB | Größe: 2 IPs |
| `MeKing777/phishing-spam-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FakeHichu/Honeypot` | GITHUB | IP-Datei 98d alt |
| `chri-hoff/homelab-showcase` | GITHUB | IP-Datei 61d alt |
| `xavfmp/lxc-portfwd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `terosec/artex-iocs` | GITHUB | Sammel-Kopie: nur 0.1% eigene IPs (min. 2%) |
| `Abdullahchoglay/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaadRahman01/clonegate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arpspecter/arpspecter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joytuner/dns-routing-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Criseda/NetScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raxmon0v/void-portscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ice0306-arch/turnstile-breeze-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erreur32/HA_mynetwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maelmeriguet4-glitch/MalyxScanner` | GITHUB | Größe: 0 IPs |
| `soifgo/AnyScan209` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_whatweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tekwiz17/SimplePrint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WunderWungiel/brother-j470-printer-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vpodk/sieve-spam-filter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SuperMarioYL/skvet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scanii/scanii-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshu-cybersec/HoneyWire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msoedov/slow_cooker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AJ-Jeffreys/Threat-Detection-Hunt-Pack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoaoLeonello/etherhiding-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/NanoAV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linuspolster-cloud/Ruse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afishnamedqwerty/IronGraph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamisaberi/net-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Root0ne/malware-pcap-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FahiimReza/Encyclopedia-of-Cyber-Attacks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajemasarah/Lumma-Stealer-Network-IOC-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adam-hunter-6703/Zeek-Suricata-DarkGate-Malware-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ditlang/DitShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anikanandish/Greedybear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suliaa01/blue-team-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PotR3288/xtminer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fmelo3477/cognita-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oenrico/mikrotik-blacklist` | GITHUB | Größe: 12 IPs |
| `shiranzby/Prismline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaric-visi/on-page-keyword-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajemasarah/Phishing-Email-Forensics-PT-2026-001` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hk-cybersecurity/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Taint-Tracking-Firewalls-for-Agents/AgentFirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hazptr/kei-kun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Danielle-Respes/Keystone-Financial-AI-Security-Capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PoojanaAmbepitiya/SSH-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduardoklein/http-honeypot-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreyfava000/cowrie-honeypot-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jaterli/ioc-triage-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beamzer/decoypress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YohanRen/threat-intelligence-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyb3rkan/ioc-enricher-agent` | GITHUB | IP-Datei 60d alt |
| `joaocunhaciberseguranca-glitch/aegis-open` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d-rouge/ferrobot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzubair-threathunter/threat-hunting-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrLundaa/LundaaDK-LANsCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `499apps/bloodtest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohamedAbuAl-Saud/soc-lab` | GITHUB | Größe: 0 IPs |
| `oapl/luna-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cosmic013/BruteForceDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nibha-b/Splunk-SMB-BruteForce-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AzamALi34/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaganRepo/ssh-bruteforce-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aymane-elmoumen/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piwi3910/NG-Firewall` | GITHUB | Größe: 0 IPs |
| `BROCKUGANDA/threadglass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lalaio1/zero-control-slinky-malware-analysis` | GITHUB | Größe: 2 IPs |
| `EityQ/beaconhunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laelandre/dio_cyber_malware_simples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lianaaliei/PitFall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Slayerp1/Container-Honeypot-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `founden-bot/Cybersecurity-Jobs-US-Europe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fmckie/atlas-intel` | GITHUB | IP-Datei 281d alt |
| `desdesyo/CSS-Bot-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexpr07/ironline-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/lm-308-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaulKoumedzro/Threat-Hunting-Guest-Account-Abuse-on-an-Azure-Windows-11-VM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `founden-bot/2027-Cybersecurity-Internships-New-Grad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliLuckyyy/discord-scam-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hassonlodhi203/Phishing-URL-Detector-main-1-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aditya0188/phishing-url-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vijay-odedra/-AI-Phishing-detection-Platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ftamanna789/ShadowTrap-Honeypot-Intelligence-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeanskongolo/soc-analyst-hands-on-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MacTruck3Code-Labs/avrae_discord_ai_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepdrogo/safedesk-business` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vardhan5300q/SAGIR-Cyber-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Paranoid-ConfusedTCP-CVE-2026-157840` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rube-heap-2/BruteForcePanels-Multi-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veryvea/splunk-log-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuteng8787-sudo/sentinelledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dkhilil/cve-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gi8lino/keycloak-warden` | GITHUB | IP-Datei 29d alt |
| `cfrench-sec/Home-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Almafuerte666/homelab-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zecm-via/crowdsec-bouncer-traefik-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doit4everyone/utmstack-lab` | GITHUB | IP-Datei 47d alt |
| `JulioVilasBoas/lab-purple-team` | GITHUB | Größe: 0 IPs |
| `veryvea/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Martinez-EvoX/HomeLab-Network-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguelproxx24/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lumpiasty/mikrotik-lb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK263/enterprise-network-homelab-ad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Soulrider750/home-network-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arthurkabelo/amk-enterprise-cybersecurity-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GitTimeraider/Looking-Glass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AddoRichmond-GH/BankDesk-Digital-Forensics-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vihaarman/linux-server-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vihaarman/small-company-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernandoirun/cybersecurity-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fils-kris/intech-siem-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TurboLabIt/zzfirewall` | GITHUB | Klon-Verdacht: 99.9% |
| `zmaxserver/zShield` | GITHUB | Größe: 0 IPs |
| `vikozs/linux-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joaocunhaciberseguranca-glitch/aegis-ioc-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-plex-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taka-duarr/mikrotik-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JBelliriGenty/Cairn-Net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klazzmaster/curium-malware-analysis` | GITHUB | Größe: 1 IPs |
| `Vladivostok1017/synaptics-impostor` | GITHUB | IP-Datei 31d alt |
| `SiteQ8/ShadowPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hikwin/AntigravityLauncher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/mobile-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdyrawan/w4f` | GITHUB | Größe: 1 IPs |
| `leonce12/M23-NewsTracked` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BitsOfBinary/ashlar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheCodingCompany/enida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jhondados/banking-cybersecurity-soc-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahmeer13/Ai-Soc-Analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `founden-bot/cybersecurity-salary-cert-roi-hiring-datasets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Atzin-x5/purple-team-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rashidahcarr/security_data_correlation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vvcybersec-04/incident-response-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `medhattfathy/soc-morning-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudfiona/FBI-WAF` | GITHUB | Größe: 0 IPs |
| `hitechcloudvn/hitechcloud-edge` | GITHUB | Größe: 0 IPs |
| `fabriziosalmi/tanstack-compromise-checker` | GITHUB | IP-Datei 226d alt |
| `leaknix/breach-check-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahia486/email-header-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mifnaufal/antiSE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GlitchClyde/AudiTech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dantdmnl/ProxyPermit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmichel2e-art/sauti-voice-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wkatherynee/proactive-breach-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertpakalns/tricko-assets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrLuigi938/hivornet` | GITHUB | Größe: 0 IPs |
| `MichiMunich/macos-pf-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Amplify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssadaan05/threat-intelligence-aggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veryvea/wazuh-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamrulx86/phoenix-ip-radar` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `Kazakio/Kazakio.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justice-ackah/cyber-attack-defense-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaultecki/openwrt-yggbox` | GITHUB | Größe: 0 IPs |
| `mar0ls/censys_go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JamberTechOfficial/umber-finch-android-forensics` | GITHUB | Größe: 0 IPs |
| `Akinmoldun/binary-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rippsec/netscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deckyard/deck-escl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-rust-scanner-guard-cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/afmr-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theriseandfallofitall/openstick-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `double-coyc/redmi9t-crdroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openvaultpro/openvault-security-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BackInSafe/cyber-news-and-guides` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BackInSafe/BackInSafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Afthab-IN/phish-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WebMarkeThink/incolla.it` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m4bwav/scamwright` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simaolanhas/smishing-analysis-portugal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monero-love/monerod-scanner-research-github` | GITHUB | IP-Datei 38d alt |
| `March7th0/agent-tarpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/decoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arif-js/honeyloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tayoatoki/tayoatoki.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seliyyah/recollect-dfir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t3jo/nemesiis-threat-hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduolihez/eduolihez` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meltedinhex/meltedinhex.github.io` | GITHUB | IP-Datei 191d alt |
| `shadykamal328-soc/conti-ransomware-incident-response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricomanifesto/ricomanifesto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hazleshine/WannaCry-Ransomware-Analysis-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peteronyeka/host-identification-and-icedid-investigation-using-wireshark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trapa-Eureka/cel-checknet` | GITHUB | Größe: 0 IPs |
| `gioxx/spam-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SafiyaNaguri/AI-Cloud-Intrusion-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Victor-Enginner/samuel-ai` | GITHUB | Zu alt: 88d |
| `hatching/vmcloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `referefref/canarytokendetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrschyte/dockerpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jpyorre/IntelligentHoneyNet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thinkst/opencanary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkarnium/kako` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `run41/honey_ports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnnykv/heralding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morian/blacknet` | GITHUB | IP-Datei 1199d alt |
| `0xBallpoint/trapster-community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahoernecke/ensnare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/honeybits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataSoft/Nova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjinks/mysql-honeypotd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r0hi7/HoneySMB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dradradre/honeytokens-as-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tnich/honssh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustinAzoff/ssh-auth-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ciscocsirt/dhp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefcom/honeyplc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hexgolems/pint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshrendek/hnypots-agent` | GITHUB | IP-Datei 3134d alt |
| `mamorune-com/sanadamaru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cymmetria/MTPot` | GITHUB | IP-Datei 3702d alt |
| `andrewmichaelsmith/bluepot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WebDecoy/wordpress-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tracebit-com/turingpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joss-Steward/honeypotDisplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securitygeneration/Honeyport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oumuamuawarden/warden-lab-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `referefref/howls-moving-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:jpcp0/asymmetric-tarpit` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:GiacomoFicarola/asu` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:GiacomoFicarola/gitops-wrt` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatheusCiocca/eng-ids` | GITHUB | Zu alt: 341d |
| `GT-IoTEdu/wticifes2026-iotedu` | GITHUB | Zu alt: 152d |
| `mashooquealiamur/blocked-ip-list` | GITHUB | Zu alt: 563d |
| `ipanalytics/DNS-Threat-Intelligence-dataset` | GITHUB | IP-Datei 194d alt |
| `breezesway/Rules_in_AI_IDEs` | GITHUB | Zu alt: 75d |
| `spurintel/spur-saas-log-enrichment` | GITHUB | Zu alt: 433d |
| `gfazzz/kernel-shadows` | GITHUB | IP-Datei 152d alt |
| `Bisheswar-94/Python-Login-Brute-Force-Detector` | GITHUB | Zu alt: 184d |
| `ketankshukla/log_analysis_system` | GITHUB | Zu alt: 114d |
| `Ida-sagne/Incident-Response-Simulator` | GITHUB | Zu alt: 262d |
| `kebodmk/Security-Log-Analyzer` | GITHUB | Zu alt: 251d |
| `naveen-verma18/URL_detector` | GITHUB | Zu alt: 445d |
| `PranavMishra28/log-analysis-security-task` | GITHUB | Zu alt: 516d |
| `Donte61/firewall` | GITHUB | Zu alt: 513d |
| `dattali18/advenced_computer_network_hw_bsc_course` | GITHUB | Zu alt: 683d |
| `maorsarusi/python_pycharm` | GITHUB | Zu alt: 1751d |
| `timoschick/form-context-model` | GITHUB | Zu alt: 2424d |
| `gsdu8g9/NTP_DDoS_Python` | GITHUB | Zu alt: 4174d |
| `EFI-Demo/Endpoint-Forecasting-and-Interpreting` | GITHUB | Zu alt: 1232d |
| `eyalmazuz/ThreatIntelligenceCorpus` | GITHUB | Zu alt: 2831d |
| `cwbae10-purdue/CTI-EACL24` | GITHUB | Zu alt: 988d |
| `f6-dfir/Ransomware` | GITHUB | IP-Datei 18d alt |
| `BoiledElectricity/cowrie-honey` | GITHUB | Zu alt: 310d |
| `ultrasaurus/flash-cve-analysis` | GITHUB | Zu alt: 2567d |
| `abhirup1707/FootballGame` | GITHUB | Zu alt: 134d |
| `mozartfish/search-engine` | GITHUB | Zu alt: 332d |
| `andre15silva/LMEIC-A` | GITHUB | Zu alt: 749d |
| `Simpag/Search-Engines-Course` | GITHUB | Zu alt: 1008d |
| `The-IT-Dept/honeypot` | GITHUB | Größe: 0 IPs |
| `HTTPS-GitHub-n/Creating-Crafting-Recipes-` | GITHUB | Zu alt: 903d |
| `HTTPS-GitHub-n/Communication-Protocol` | GITHUB | Zu alt: 903d |
| `HTTPS-GitHub-n/TRANSWIKI` | GITHUB | Zu alt: 903d |
| `spew1165/cf-yx` | GITHUB | IP-Datei 9d alt |
| `spew1165/yx-test` | GITHUB | IP-Datei 31d alt |
| `etoneya-mirrors-best/etoneya-mirrors-best.github.io` | GITHUB | Größe: 0 IPs |
| `Super-King-work/update-page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cynglchf/cynglchf.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whoahaow/rjsxrd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RonaldPhilipsen/home-ops` | GITHUB | Größe: 0 IPs |
| `higebu/vagrant-vyos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R-s0n/ars0n-framework-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osquery/osquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takenthatusernameis-collab/DESTRUCTION-VS.-CREATION` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `citizenspooner/SpoonerSystems-Beta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TalhaMRao/Prompt-Injection-Detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `starquake/voidmarch` | GITHUB | Größe: 0 IPs |
| `datapagan1/wifi-heatmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ace6Rings/QwenPool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwwhg/car-checkup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxfield-allison/pneumatube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MvAalten/MobileAppProject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HomeTeamHeroes/3k-guests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michuucrac-max/bixie-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joelhabila1000/sdg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tommydean84/serial-console-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moneytool/aegis-devops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fryderykfront/sysmon-log-anomaly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualixar/decision-layer` | GITHUB | Größe: 0 IPs |
| `gnievchenko/vibescade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fryderykfront/dns-tunneling-ml-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `se-uhd/code-slop-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BankingWithBilly/Banking-With-Billy-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chlt-m/taskpulse-with-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidkny22/hournull` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pablitxn/lang-lessons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PedroBaliz/escudo-dns-lista` | GITHUB | Größe: 0 IPs |
| `tdm26/assetloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yqh-core/dev-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gunaracorp/komprenusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edubrunaldi/hacking-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `everyday3d/BoxerUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tyrianplugins/Tyrian-Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mjstroud/hearts-online` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smalltee2/hotspot-smoke-watch` | GITHUB | Größe: 0 IPs |
| `CaioCLDias/fallinbrain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1tbps/alpendre-componentes` | GITHUB | Größe: 0 IPs |
| `lombello-tech/lombello.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramyehap607-cyber/ramy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bionic-Hacker/palisade-forged` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xk4rim-Wafi-React/wafi-react` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HausJW/nghls` | GITHUB | Größe: 0 IPs |
| `ksrini34-ctrl/throwback-TD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobDeGeorge/Perihelion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sesantanajr/jornada365-tenant-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anshin000/gatebykey-vds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t0uchgrass4102-pixel/nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keegandonley/hacker-news-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DayMan84/Citizen-Navigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsturgeon/cyberintelbriefs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BanmiCS/domveil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nissan/reddi-afterhours` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloHimself5/personal_claude_assistant` | GITHUB | Größe: 0 IPs |
| `GlediLami/kubetective` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bebbesi/oalgocraft` | GITHUB | Größe: 0 IPs |
| `andyfriday105/vivo-connect-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `falco81/ZIGMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syhgorath/agatha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trishulsinha/trishulsinha.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mujaca/Professor-Layton-Azran-Recompilation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eloum28/road-to-thies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webski101/Prighy` | GITHUB | Größe: 0 IPs |
| `peteraggi/introduction-to-drf-main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RoliSGM/Customer-Segmentation-Kmeans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osadjeremalcolm-ops/Elyndra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vilmerfrost/bcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eamo5/dishonored-bevy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sobarslap/bd-pii-shield` | GITHUB | Größe: 0 IPs |
| `mathiasesn/dot-agents` | GITHUB | IP-Datei 31d alt |
| `GooSecIR/Gooselock-Holmes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Th3BandA1d3/commander-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crich98/LeonidaUnscripted` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kwakyewatemingamoako1-ui/Mediroza-Penetration-Testing-Project-WK4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farmmer938-lgtm/autonomous-zero-baht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arel123591-ops/eraborn-wild-origins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kindlingai/tessera` | GITHUB | IP-Datei 24d alt |
| `Kerollosmm/church-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ironroofer/gev-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aidoruao/mc-modpack-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daveroz/BudgetWise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sailormetz/dam-beaver-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geekhaus314/local-outreach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OmiDaHomie/mochi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brando90/trustworthy-theorem-judges` | GITHUB | IP-Datei 48d alt |
| `knippers/eu.slvit.homey.bosch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mini-app-polis/infra` | GITHUB | Größe: 0 IPs |
| `obieda-hussien/InstinctDirectBridgeX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ms1963/Mercury-Agent-featuring-Jev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bkservicoss/bkservicoss.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `locywolki20/SSUP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fleetyards/fy-overlay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prithvipm412/proofpay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduualvesss/nvpanel-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `txkafe20/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkoslab/spark-auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `richardharris84/red-dragon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kefyusuf/portable-browser-core` | GITHUB | Größe: 0 IPs |
| `marcuz-apl/inkstead` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `twilighty-abhi/running-Dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ImadMashhood/Rushyard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tarikk786786/Ebook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vincitech0000/VTRON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mogreten/otomosolutions.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YouKaiGhost/Wild-lightweight-mini-game-creation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gloret29/lidar2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloorIsGround/marrow-ranged-pumps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vector-Plane/vp-squadron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kmpoltorak/ai-network-incident-investigator` | GITHUB | IP-Datei 98d alt |
| `Camarent/claude-safe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgilduarte/matflix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thomasmoresutopia/Blinkvideoediting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Odin-Yggdrasil/Gna` | GITHUB | IP-Datei 41d alt |
| `OpeyemiMoses/piku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A-Decent-Agency/a-decent-agency.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarontjoseph/listener-1379` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityamehta98/Job-Buddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Slime-Corp/Pluto` | GITHUB | Größe: 0 IPs |
| `stnolting/neorv32` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vbprojects/Pollux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nayxuspro-sketch/YelenNotes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WORLD-OF-METARANG/task-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aflorea4/senscloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kmpoltorak/ai-kubernetes-troubleshooter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drag0n141/home-ops` | GITHUB | IP-Datei 889d alt |
| `cacheplane/b4app` | GITHUB | Größe: 0 IPs |
| `shrincsbook/shrincsbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudlocki9020/MyAntivirus-Manticore-` | GITHUB | Sammel-Kopie: nur 0.2% eigene IPs (min. 2%) |
| `kamilio/hey-boss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youseetoo/uc2-flasher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astranero/agent-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinniboy021-blip/sentinela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanakat01/bridget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alex-matthews/home-ops` | GITHUB | Größe: 0 IPs |
| `abhishek027patel/Property-Intelligence` | GITHUB | Größe: 0 IPs |
| `Tanguille/cluster` | GITHUB | Größe: 0 IPs |
| `jamsheer8040/volley` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PizenLabs/ohgo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GTA-6-Windows-Setup-Manager/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreruleset/coreruleset` | GITHUB | Größe: 0 IPs |
| `faf-net/liberbench-ugreen-idx6011` | GITHUB | IP-Datei 44d alt |
| `Coreymillia/DaliCam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadanwarabbas2899-tech/anwar-abbas-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AxelWol/relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkshiftio/infrared-chart` | GITHUB | Größe: 0 IPs |
| `qoofy-cloud/MoveCoach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tideseal/contracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serverperimeter/serverperimeter` | GITHUB | Größe: 0 IPs |
| `cgdon03/leadtrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GTA-6-Windows-Setup-Manager/GTA-6-Windows-Install-Tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azayfman/eyebrows.` | GITHUB | Größe: 5 IPs |
| `Giles-de-Streel/it-news-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gerfru/Niles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boltex/crownfront` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoaoGabrielGomes14/playmaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ambayme-a11y/neolit-world-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notattle/notattle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `themohamedomar/themohamedomar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaredwines/home-infrastructure-support` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yetone/magpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Milanche7/learning-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dczamir10-a11y/jarvis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antonii-devfoxlabs/docqa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmadvahidi/toolbox` | GITHUB | Größe: 1 IPs |
| `monero-love/monero-peer-observations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yyert123/miragea-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Havokzz/ProfiteerServices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dutchki/etabli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tariq3408/CourseBase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudolphpienaar/musings` | GITHUB | Größe: 0 IPs |
| `ChiefGyk3D/scrum-around-and-find-out` | GITHUB | IP-Datei 33d alt |
| `cholmes/cng-map-spec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheFlyingHotDog/ml-poolops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justice-ackah/justice-ackah-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artanphn-dotcom/Cybersecurity-Intelligence-Operations-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anqqu/vps-ultimate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axololearn/erdos-research-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beyhano/rwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakesatcher/gurha-ratings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VarishVJ/Microphone-Utilities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hmahaffeyges/IAMCell` | GITHUB | Größe: 0 IPs |
| `doummas/doummas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nillikechatchat/T-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Soorya2201/longspur-scraper` | GITHUB | Größe: 0 IPs |
| `Mirazul-Islam/48taxi-Public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wavelens/gradjoeng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SchiavonNathan/vylt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecurityDo/ingext_skills` | GITHUB | IP-Datei 133d alt |
| `dynalm-project/dynalm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `renatoschust-dot/gama-verifiable-agent-assurance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `upmcplanetracker/firewalla-ssh-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mojealterego/Chat-` | GITHUB | Größe: 0 IPs |
| `munisp/concierge-engine` | GITHUB | Größe: 0 IPs |
| `gresag/subsea-cable-telemetry-lakehouse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeekingDEVIL/llm-eval-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JB130-sigma/contextbridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArchKnowledge/Architecture-Knowledge-Graph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quibbon/quibbon` | GITHUB | Größe: 0 IPs |
| `Lin8x/OpenDirectory` | GITHUB | IP-Datei 35d alt |
| `openpak/website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forgoneops/blood-craft-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a-namoura/a-namoura` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmitNakash95/agentdeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jordann6/gcp-landing-zone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lil-aditya/zyrelex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedjaurosevic/brainskill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dodyas29/tplink-wr840n-v6.20-openwrt-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirklandsig/halo2-decompiled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bernvaughn/lethal-company-good-for-business` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kladostack/kladograph` | GITHUB | Größe: 0 IPs |
| `Rabbit-Company/RabbitMail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `touffeta2009-sudo/registre-bourses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zapplyjobs/Visa-Sponsored-Jobs-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17yyamada-tech/dealwire_dailyupdate` | GITHUB | Größe: 0 IPs |
| `vyos/vyos-1x` | GITHUB | IP-Datei 550d alt |
| `Xquik-dev/x-twitter-advanced-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PratherConid/Boards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raye-Linux/package-files` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josephjones2602/DungeonGame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JuanTorres29/counted-too-early` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JiveOff/aaru` | GITHUB | Größe: 0 IPs |
| `Enceka/PonROS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Redstoneguru/JapanLang` | GITHUB | Größe: 0 IPs |
| `debagged68/laurenbagge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SkillzBench/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hemanthh29/hybrisdroid` | GITHUB | Größe: 0 IPs |
| `eleboucher/homelab` | GITHUB | Größe: 0 IPs |
| `emil-dumitrache/domoward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JuanenRac/EH3D-PHOENIX-LASER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obeidpeter/Imperium` | GITHUB | IP-Datei 50d alt |
| `pmiquelm/BaseballCam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Isaac-make/scannerspanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichaelRo/copypesto` | GITHUB | Größe: 0 IPs |
| `benjivee/Contrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crabbyfiles/typedcaps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arastella625/DAORework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frisoftltd/tangnest-robotics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samrudh2006/dastavej` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swedelandster/Hugin_Osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ylm0302/cfipp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JAlquezar/ScarlettServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Indenflation/termux-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamahasan441-png/FOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rongeb/doc-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahediIslamNadim/omni-ai-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biglinux/big-kernel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bibicadotnet/Serverless-Edge-DNS-Gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Afraz-Dev-Pro/KavachLens-CyberSecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baskrel/baskrel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geoffreyfortier/dnd-action-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abusayed0206/filmie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bishock/nachos-replay-for-guaca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InsaneToe/Liga-Thru-Ages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `discreet/cradle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myfieewifi/onecloud-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raanank10/Medical-C5-System-For-SAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ritvikindupuri/ClaimBridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ticoalmeidalee/holdfast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FOREQ/kz-osint-sources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coltonspears/WpfStudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adote2020/MowgliStudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamza-gouda1/asusius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahmoudps/xpanel` | GITHUB | Größe: 0 IPs |
| `alon-asma-tko/wildPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mathish06/seal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mergevet/app` | GITHUB | Größe: 0 IPs |
| `curantes/nix-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6mickswagger9/mtb-preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firstlineautomation/agentrelay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luizlfcm2017-hue/xaerodeck-map-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcbj/gnap-caep-risc-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alex-milla/cyber-siem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paudel01anurag/statue-capital-vulnerability-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mishin-iv/hlctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArnabHalder-CS/be-a-mastermind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hesami/hideploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrGLDavidson/Quill-Sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cycle1337/AntiRPE-ACE-U` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igorski89/sgnl-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jimmieJNS/zenx-sample-orders` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hhaider3/project-magellan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x-word-wide/openshop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bibicadotnet/ublock-filters` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sphizrep/intex-sentinel` | GITHUB | Größe: 0 IPs |
| `AutomatestHQ/chaos-cut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myrobosoft/cpuforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowjug/Hermes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vnzzgthb/lumapos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1243353366/nemesiis-artex-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openpak/battlenet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jasy002/photonic-entropy-assurance` | GITHUB | Größe: 0 IPs |
| `madera-county-it/SMTP-to-Graph-Relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlescaille/authz-agent-evals` | GITHUB | Größe: 0 IPs |
| `WyllieBlair/motorsport-data-science` | GITHUB | Größe: 0 IPs |
| `arafkt/dashboard-videos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apache/magpie` | GITHUB | Größe: 0 IPs |
| `KINGots7/exitfair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ducnt3/ducnt3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mateocebrian2-afk/erdos-850-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apapaefs/ParticleCrusher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cagatay-softgineer/NotchHUD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nidr0x/k8s-gitops` | GITHUB | Größe: 0 IPs |
| `wwwuff/v2x-probe` | GITHUB | Größe: 0 IPs |
| `JeffreyMaas/ci-workflows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmangos/cmv2` | GITHUB | Größe: 0 IPs |
| `Rajratnpranesh/dueora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masoudshafizadeh028-dev/persiaa-doctrine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youssefmmagdy/Cutroom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jedharveycambel18-arch/gecko-tcp-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jreynolds67/valid-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slimx-games/project-strike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DARKTOTEM2703/smartorch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rippsec/CVE-2025-49132-PHP-PEAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antonpictures/Blood-Live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aritra-mondal-ds/aritra-mondal-ds.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sapanz/nifty-trading-screener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trevlabev/AWEntities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sam0yl/gym1543-start` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksmarty/tasktick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Engor7/studiox` | GITHUB | IP-Datei 52d alt |
| `rippsec/CVE-2024-24590-ClearML-RCE-Exploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muyiwaomosa/crevant-prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmolpea/rsmaxshield-ci-temp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raye-Linux/packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jukkapalmu/openwrt-dual-cpu-dsa-dumb-ap-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pridkett/marco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwmuller/DFCompanion` | GITHUB | IP-Datei 37d alt |
| `xlollx/Trackhop` | GITHUB | Größe: 0 IPs |
| `ayan2424/creatsify.tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rippsec/CVE-2026-31431-Copy-Fail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mkny13/hockey-draft-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btobolaski/pi-shepard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wangarikamau/june-wangari-data-science-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2hotluigi/WrtControl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securityengineerd/jmarcum.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brian-Korir/bluessentials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k9fr4n/Sealrun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rippsec/CVE-2025-49113-Roundcube-RCE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H5N3RG/TensorNets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dosenthegit/patchplan-home` | GITHUB | Größe: 0 IPs |
| `tillerwork/gatehouse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohaib572010-cmd/flickline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alhibi/f3i` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josartr/soar-system` | GITHUB | Größe: 0 IPs |
| `anss2006/yt-longform-doc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lexifina/united-states-wyoming-law` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `postcryptum-research/tee-signer` | GITHUB | IP-Datei 57d alt |
| `rippsec/CVE-2025-24893-XWiki-SSTI-RCE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeZhang-dev/KeZhang-dev.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/cordon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benheise/hardened-litellm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlackBadHope/agentops-10d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadhurimaDeb/my-journal-2027-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reallysec/signaldesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `synnack/wavetail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rippsec/CVE-2025-27591-Meta-below-LPE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alanyoshida/aidb` | GITHUB | IP-Datei 38d alt |
| `raccoonery/commuter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openapprepo/oar-catalog` | GITHUB | Größe: 0 IPs |
| `ivanlei/cowl-mafia-summoner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logisite/walkcroc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juan3861/omni-executor` | GITHUB | IP-Datei 57d alt |
| `danrhue/library-lane-rag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yvmaco/gpu-switch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zkignal/zignal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedkhubaib47/ai-guardrails-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedkhubaib47/payment-gateway-security-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KarelBP/Proxmox_IMDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markovskisystems/scopr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m-pedro/RSI-Safety` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Laserpflanze/LichessIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darsaliq00/doorman` | GITHUB | IP-Datei 18d alt |
| `MohamedAyman110/secure-student-management-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bammyoly/sorosave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YassineM-Dev/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MauricioLeon54/aldaba` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momota1029/tojihimo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Creativecloud28/replan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aleex-le-dev/cineradar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Valdimar/Ailment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darrylcauldwell/vulnerable-log4shell-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `argentumseven/gigaputty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wazuh/wazuh-virtual-machines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rami3l/pacaptr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbcrump/psportal-qhen-windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,796 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,179 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,143 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 929 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 17,261 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 245,138 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 5,656 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 9,604 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,648 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 6,945 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,820 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,020 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 181 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 19,095 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 583 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper_socks4` | GITHUB | 2,889 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 6,137 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 2,429 | 0.2% | 36 | 2026-07-05 |
| `rix4uni_resolvers` | GITHUB | 73,967 | 0.2% | 25 | 2026-12-29 |
| `proofsoc_iocs` | GITHUB | 2,580 | 55.5% | 8 | 2026-12-08 |
| `cbuijs_accomplist` | GITHUB | 111,542 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,469 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 495,187 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 168,669 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 70,725 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 380,663 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 268,679 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 279,329 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 36,236 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 19,500 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 17,763 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 40,867 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 2,574 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 196,772 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | GITHUB | 15,647 | 0.3% | 10 | 2026-12-28 |
| `cmahmud_proxies` | GITHUB | 524 | 93.3% | 8 | 2026-12-29 |
| `pourih_pfs_servers_list` | GITHUB | 2,936 | 4.9% | 10 | 2026-12-06 |
| `ian_lusule_proxies` | GITHUB | 3,109 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 36,271 | 1.3% | 9 | 2026-12-27 |
| `gazpitchy92_ip_blocklist` | GITHUB | 404,648 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 254,110 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 325,561 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 793 | 14.1% | 5 | 2026-11-29 |
| `bgrimm_github_cybersec_ioc` | GITHUB | 27,386 | 48.5% | 3 | 2026-12-08 |
| `blu_teams_bloqueos` | GITHUB | 9,258 | 24.9% | 1 | 2026-12-09 |
| `aptwatcher_aptwatch` | GITHUB | 595,164 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,970 | 1.1% | 5 | 2026-11-29 |
| `mehdi_hexing_http_proxy` | GITHUB | 13,733 | 94.6% | 3 | 2026-12-10 |
| `mehdi_hexing_http_proxy_raw_http_tls` | GITHUB | 8,080 | 23.8% | 3 | 2026-12-10 |
| `turntuptechnologies_iocs` | GITHUB | 38 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,496 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 115 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 80 | 28.1% | 2 | 2026-08-02 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,140 | 34.4% | 1 | 2026-12-06 |
| `lokadns_tik` | GITHUB | 379,297 | 16.5% | 1 | 2026-12-09 |
| `risaro_checkrkn` | GITHUB | 601,108 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 538,805 | 14.0% | 2 | 2026-12-06 |
| `fauzan_ship_it_brengsek_ip` | GITHUB | 637 | 54.8% | 2 | 2026-12-14 |
| `sykt_org_threat_ip_list` | GITHUB | 27,924 | 2.6% | 2 | 2026-12-20 |
| `secopsovl_ioc` | GITHUB | 16,798 | 13.9% | 0 | 2026-12-09 |
| `infosecuniversity_block_list` | GITHUB | 1,482 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 118,888 | 1.4% | 1 | 2026-11-29 |
| `dhrinkino_honeysec` | GITHUB | 61,230 | 31.8% | 1 | 2026-12-08 |
| `teohumble1_teohumble` | GITHUB | 69 | 72.5% | 1 | 2026-12-13 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 9,025 | 34.0% | 1 | 2026-12-18 |
| `7r3y_hup_abusers_ip_blocklist` | GITHUB | 347 | 65.1% | 1 | 2026-12-20 |
| `openprx_prx_sd_signatures` | GITHUB | 155,676 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,169 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,104 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,239 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 5,269 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,117 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 342 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 298 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 352 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 283 | 13.1% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 12,305 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 5,661 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 19,790 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,588 | 9.3% | 0 | 2026-09-13 |
| `claudiusdecimius_threatfox` | GITHUB | 68,120 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 9,693 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 5,978 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 269 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,939 | 35.9% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 668 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 16,634 | 74.1% | 0 | 2026-11-29 |
| `yanivil_home_threat_feed` | GITHUB | 811 | 55.9% | 0 | 2026-11-30 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 27,777 | 0.9% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 7,613 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 543 | 62.0% | 0 | 2026-12-04 |
| `akedasbt_ioc` | GITHUB | 40,643 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 58,162 | 37.4% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,554 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 435,706 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 36,027 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 13,816 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 541 | 34.8% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,886 | 2.0% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 61 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,096 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 15,675 | 2.4% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 287 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 1,079 | 55.0% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 5,944 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,821 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 3,953 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 2,194 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 182 | 63.3% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 44,755 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 684 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 632 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,942 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 49,348 | 39.6% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 1,131 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 428 | 58.1% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,983 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,879 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 733 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 430 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 19,477 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 1,042,736 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 11,718 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 8,476 | 26.7% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,564 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,359 | 48.0% | 0 | 2026-12-08 |
| `redblue232_threat_feed_publisher` | GITHUB | 140 | 83.9% | 0 | 2026-12-08 |
| `lffdll_mikrotik` | GITHUB | 434 | 77.3% | 0 | 2026-12-08 |
| `carebigon_threat_feeds_iocs` | GITHUB | 67 | 74.1% | 0 | 2026-12-08 |
| `goredhell_blacklisted_ips` | GITHUB | 4,329 | 72.5% | 0 | 2026-12-08 |
| `agp_inf_rst_public` | GITHUB | 23,663 | 49.8% | 0 | 2026-12-08 |
| `proshiba_research_bench` | GITHUB | 8,204 | 2.7% | 0 | 2026-12-09 |
| `si_infra_blocklist` | GITHUB | 8,815 | 4.5% | 0 | 2026-12-09 |
| `infra_infinetworks_badip` | GITHUB | 821 | 21.1% | 0 | 2026-12-09 |
| `monitorapp_aicc_feed_attacker_ip` | GITHUB | 200 | 36.0% | 0 | 2026-12-09 |
| `tkolaski_ans_blocked` | GITHUB | 1,442 | 41.7% | 0 | 2026-12-09 |
| `ozuedu_blacklist_txt` | GITHUB | 5,957 | 20.8% | 0 | 2026-12-10 |
| `bnlktm_ipblock` | GITHUB | 1 | 7.6% | 0 | 2026-12-10 |
| `enapor_fortigate_feeds` | GITHUB | 12,758 | 25.8% | 0 | 2026-12-11 |
| `redinheaven_ssh_tarpit_blocklist` | GITHUB | 11,567 | 49.3% | 0 | 2026-12-13 |
| `chezokid44_ip_block_list` | GITHUB | 726 | 93.5% | 0 | 2026-12-13 |
| `ps1985sw_blocklists` | GITHUB | 215 | 24.2% | 0 | 2026-12-13 |
| `lithographic_communications_pfsense_blocklist` | GITHUB | 5,978 | 24.1% | 0 | 2026-12-13 |
| `itsecops_groms_external_blocklist_feeds` | GITHUB | 5,062 | 4.2% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list` | GITHUB | 46,950 | 64.4% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list_argus_ips_threat` | GITHUB | 43,485 | 54.8% | 0 | 2026-12-13 |
| `kubehive_net_blocklists` | GITHUB | 787 | 85.3% | 0 | 2026-12-13 |
| `felixforsman_honeynet_threat_hunting` | GITHUB | 7,334 | 66.7% | 0 | 2026-12-13 |
| `cybersecuritymsip_threat_intelligence` | GITHUB | 9,767 | 2.4% | 0 | 2026-12-14 |
| `auss_knf_ioc_blocklist` | GITHUB | 20,821 | 1.7% | 0 | 2026-12-14 |
| `webcor_wb_ti_repo` | GITHUB | 3,134 | 19.3% | 0 | 2026-12-19 |
| `openprx_prx_sd_signatures_url_blocklist` | GITHUB | 766 | 28.7% | 0 | 2026-12-19 |
| `icdat30s_paloalto_edl` | GITHUB | 10,217 | 11.3% | 0 | 2026-12-19 |
| `demonrok_fail2ban_blacklist` | GITHUB | 234 | 55.2% | 0 | 2026-12-19 |
| `nethub_tech_10_nor_malicious_blockips` | GITHUB | 2,129 | 8.1% | 0 | 2026-12-19 |
| `s3nm_block_list` | GITHUB | 4,078 | 10.1% | 0 | 2026-12-19 |
| `error7_ip_lists` | GITHUB | 72,950 | 54.7% | 0 | 2026-12-19 |
| `shofu_ipfeeds_ipfeeds` | GITHUB | 938 | 24.5% | 0 | 2026-12-19 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 80,816 | 37.1% | 0 | 2026-12-20 |
| `csms750_debug_fortigate_ip_blacklist` | GITHUB | 5,306 | 6.8% | 0 | 2026-12-20 |
| `safe_decision_blocked_ips` | GITHUB | 48,550 | 20.7% | 0 | 2026-12-20 |
| `heinsen_it_blocklist` | GITHUB | 12,239 | 83.6% | 0 | 2026-12-20 |
| `bobcom2_hestia_trap_catches` | GITHUB | 5,048 | 76.6% | 0 | 2026-12-20 |
| `0x1_so_honeypot_blocklist` | GITHUB | 6,637 | 83.4% | 0 | 2026-12-27 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 2,560 | 21.0% | 0 | 2026-12-28 |
| `oertle_ip_blocklist` | GITHUB | 22,033 | 6.5% | 0 | 2026-12-28 |
| `rix_it_fg_internal_blocklist` | GITHUB | 2,692 | 2.1% | 0 | 2026-12-29 |
| `sroel0fs_syn_ip_blocklist` | GITHUB | 3,794 | 34.4% | 0 | 2026-12-29 |
| `cntmd_networksecurity_blacklisted_ip` | GITHUB | 30,907 | 32.6% | 0 | 2026-12-30 |
| `craneit_banned_ip_list` | GITHUB | 9,563 | 7.7% | 0 | 2026-12-30 |
| `haydoso77_honeypot_project` | GITHUB | 516 | 57.6% | 0 | 2026-12-30 |
| `project_ut_intellicious` | GITHUB | 513 | 18.5% | 0 | 2026-12-30 |
| `dewdmadbro_ip_blocklist_dewd` | GITHUB | 1,964,171 | 16.9% | 0 | 2026-12-30 |
| `hydraraptor81_blocklistv4` | GITHUB | 445,856 | 1.3% | 0 | 2026-12-30 |
| `hydraraptor81_blocklistv4_ip_000` | GITHUB | 572,226 | 1.7% | 0 | 2026-12-30 |
| `kusa_it_ban_list` | GITHUB | 3,491 | 7.1% | 0 | 2026-12-30 |
| `battleace12_collab_free_proxy_list` | GITHUB | 96 | 59.4% | 0 | 2026-12-30 |
| `fit_max_iplists` | GITHUB | 5,805 | 18.3% | 0 | 2026-12-30 |

---
*Generiert: 2026-12-30 23:08 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.4 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.5 min |
| Code-/Commit-Suche | 1.8 min |
| Code-Treffer | 0.5 min |
| Kandidaten bewerten | 8.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,490 |
| 2-Kandidat | 90 |
| 3-Vorfilter | 7,260 |
| 4-Pruefplatz | 1,888 |
| 5-Bewertung | 905 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 348 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 255 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 207 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 103 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 94 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 72 |
| 2-Kandidat | - | 90 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,187 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,269 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 893 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 343 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 220 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 164 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,888 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 637 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 81 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 75 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 69 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 10 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 9 |