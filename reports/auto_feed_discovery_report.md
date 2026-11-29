# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 19:28 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 7 |
| Kandidaten gesamt | **13229** |
| davon GitHub (Topics+Code) | **13059** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2218** |
| Tools/Libraries vor Eval gefiltert | **612** |
| davon Hard-Reject (awesome-Liste etc.) | **217** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6929** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **371** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **371** |
| davon angenommene Repositories | **7** |
| davon abgelehnte Repositories | **364** |
| Neu angenommene Feed-Dateien | **13** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **192** |
| Abgelehnte Repositories (dieser Run) | **364** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **205** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **173996** |
| SQLite-Refresh-Cache-Hits | **186/192** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **264** |
| IP-Datei veraltet (>21d, Proxy >5d) | **47** |
| Falsche Größe (<30 / >2,000,000 IPs) | **31** |
| Repo zu alt (>30d) | **14** |
| Sonstige | **5** |
| Overlap mit HQ-Feeds zu gering (<20%) | **3** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `mutebefehl_honeypot_blocklist` | [MuteBefehl/honeypot-blocklist](https://github.com/MuteBefehl/honeypot-blocklist) | GITHUB | 8,966 | 31.6% | 0.0% | 1 | 🆕 NEU |
| `mutebefehl_honeypot_blocklist_medium` | [MuteBefehl/honeypot-blocklist](https://github.com/MuteBefehl/honeypot-blocklist) | GITHUB | 5,843 | 33.0% | 0.0% | 1 | 🆕 NEU |
| `sky_poppy_fwfeed` | [sky-poppy/fwfeed](https://github.com/sky-poppy/fwfeed) | GITHUB | 308,223 | 11.7% | 0.0% | 5 | 🆕 NEU |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_cidr_agg` | [sky-poppy/fwfeed](https://github.com/sky-poppy/fwfeed) | GITHUB | 239,313 | 9.4% | 0.0% | 5 | 🆕 NEU |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_stale_ip_over_90days` | [sky-poppy/fwfeed](https://github.com/sky-poppy/fwfeed) | GITHUB | 206,988 | 4.0% | 0.0% | 5 | 🆕 NEU |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | [sky-poppy/fwfeed](https://github.com/sky-poppy/fwfeed) | GITHUB | 747 | 14.1% | 0.0% | 5 | 🆕 NEU |
| `neo_wabow_security_blocklist` | [neo-wabow/security-blocklist](https://github.com/neo-wabow/security-blocklist) | GITHUB | 6,734 | 35.9% | 0.0% | 0 | 🆕 NEU |
| `neo_wabow_security_blocklist_waf_blocklist` | [neo-wabow/security-blocklist](https://github.com/neo-wabow/security-blocklist) | GITHUB | 3,645 | 30.8% | 0.0% | 0 | 🆕 NEU |
| `kotivahdit_blocklist` | [kotivahdit/blocklist](https://github.com/kotivahdit/blocklist) | GITHUB | 12,068 | 62.7% | 0.0% | 0 | 🆕 NEU |
| `kotivahdit_blocklist_ipv4_high_7d` | [kotivahdit/blocklist](https://github.com/kotivahdit/blocklist) | GITHUB | 7,414 | 56.6% | 0.0% | 0 | 🆕 NEU |
| `jotaqc_fail2ban_ip_observations` | [JotaQC/fail2ban-ip-observations](https://github.com/JotaQC/fail2ban-ip-observations) | GITHUB | 1,568 | 83.0% | 0.0% | 0 | 🆕 NEU |
| `trontech_inc_cyberspf_blocklists` | [Trontech-Inc/cyberspf-blocklists](https://github.com/Trontech-Inc/cyberspf-blocklists) | GITHUB | 543 | 89.0% | 0.0% | 0 | 🆕 NEU |
| `olizimmermann_decoyra_threatfeed` | [olizimmermann/decoyra-threatfeed](https://github.com/olizimmermann/decoyra-threatfeed) | GITHUB | 1,295 | 41.2% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ancientswede/Huginn` | GITHUB | Größe: 0 IPs |
| `mthcht/ThreatIntel-Reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spmedia/PhishingSecLists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bert-JanP/Hunting-Queries-Detection-Rules` | GITHUB | IP-Datei 1231d alt |
| `Ganesh030106/LIL_FIREWALL` | GITHUB | IP-Datei 36d alt |
| `0x00F6/eBPF-ip-reputation-firewall` | GITHUB | Zu alt: 71d |
| `MobSF/Mobile-Security-Framework-MobSF` | GITHUB | IP-Datei 4099d alt |
| `kwiecien-rafal/histamine-fighter` | GITHUB | Zu alt: 70d |
| `NDY-A/malware-egress-blocklist` | GITHUB | Größe: 0 IPs |
| `allenai/dolma` | GITHUB | Zu alt: 97d |
| `steponeerror/ip-radar` | GITHUB | IP-Datei 90d alt |
| `RealCrazyAnonymous/Filter-Lists` | GITHUB | IP-Datei 109d alt |
| `TamGamer97/spellbound` | GITHUB | Zu alt: 238d |
| `pengelana/blocklist` | GITHUB | Größe: 0 IPs |
| `Kilroy1337/ioc_lists` | GITHUB | Zu alt: 1182d |
| `tominarievo/sitechecker` | GITHUB | Größe: 0 IPs |
| `michredteam/RTbookNotes` | GITHUB | Zu alt: 882d |
| `NotaInutilis/Super-SEO-Spam-Suppressor` | GITHUB | Größe: 0 IPs |
| `curtislbyrd/CyberVault` | GITHUB | Zu alt: 261d |
| `JoeSz/Exopite-Anti-Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lxyeternal/IntelliRadar` | GITHUB | Zu alt: 284d |
| `jacobyoby/honeypot-blocklist` | GITHUB | Format: 20.4% |
| `xzcrpw/blackwall` | GITHUB | Zu alt: 226d |
| `JulioMarinhoCODATAPB/Coligacao-MISP-Brasil` | GITHUB | Zu alt: 408d |
| `martidu4/honey-ai` | GITHUB | IP-Datei 163d alt |
| `SamNet-dev/MTProxyMax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Whispergate/InfraGuard` | GITHUB | Zu alt: 38d |
| `Suresh-XII/SOC_HONEYPOT` | GITHUB | IP-Datei 84d alt |
| `CyberCap2500/honeypot-network` | GITHUB | Zu alt: 67d |
| `h4ux/honeystack` | GITHUB | IP-Datei 98d alt |
| `op7ic/Bad-Firewall` | GITHUB | Zu alt: 525d |
| `kyhomelab/azure-sentinel-honeypot` | GITHUB | Zu alt: 325d |
| `aiwaf-project/aiwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhamenator/ai-scraping-defense` | GITHUB | IP-Datei 487d alt |
| `ibnaleem/gosearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/missing-cve-nuclei-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orbien-org/orbien` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valnesfjord/tg-ws-proxy-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxhack/openwrt-node-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NethServer/nethsecurity` | GITHUB | IP-Datei 74d alt |
| `Community-VyProjects/VyManager` | GITHUB | IP-Datei 47d alt |
| `ibehren1/fw-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mspnp/aks-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mir-ashiq/canvix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samrasmail681-sys/solana-pump-fun-sniper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejadajudith03/Wallet-Risk-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SadBoy237/emsisoft-commandline-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `presidio-v/presidio-hardened-vuln-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alokdhir/os-loupe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudchristoph/az-firewall-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisagov/ioc-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolffcatskyy/crowdsec-blocklist-import` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momenbasel/purefence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samber/the-great-gpt-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cowrie/cowrie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `random-robbie/docker-ssh-honey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trailofbits/it-depends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opnsense/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilFreelancer/routeros-api-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikoci/restraml` | GITHUB | Größe: 1 IPs |
| `tikoci/rosetta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikoci/mikropkl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RegadPoleCN/PlumBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subzeroid/instagrapi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mthcht/ThreatHunting-Keywords` | GITHUB | IP-Datei 584d alt |
| `gensecaihq/Wazuh-MCP-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/wildbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaitin/SafeLine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/dep-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prodaft/cradle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `depalmar/ai-dfir-toolkit` | GITHUB | Overlap zu gering: 7.2% |
| `devploit/geminiHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Hacking-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `center-for-threat-informed-defense/attack-flow` | GITHUB | IP-Datei 1539d alt |
| `oasis-open/cti-python-stix2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `center-for-threat-informed-defense/top-attack-techniques` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oasis-open/cti-documentation` | GITHUB | IP-Datei 2145d alt |
| `center-for-threat-informed-defense/attack-powered-suit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `center-for-threat-informed-defense/technique-inference-engine` | GITHUB | IP-Datei 24d alt |
| `benscha/KQLAdvancedHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liudf0716/xfrpc` | GITHUB | IP-Datei 174d alt |
| `sefinek/Cloudflare-WAF-To-AbuseIPDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChiefGyk3D/Clouds-Against-Humanity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/UFW-AbuseIPDB-Reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shgew/cs-firewall-bouncer-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Briella009/Triagebloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `center-for-threat-informed-defense/sightings_ecosystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awarexone/AXguard` | GITHUB | IP-Datei 74d alt |
| `bunkerity/bunkerweb-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre-attack/attack-navigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre-attack/mitreattack-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre-attack/attack-stix-data` | GITHUB | IP-Datei 24d alt |
| `whykusanagi/nikke_malware` | GITHUB | IP-Datei 25d alt |
| `regantemudo/dfir-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mandiant/flare-floss` | GITHUB | IP-Datei 54d alt |
| `honeynet/ochi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Patrowl/PatrowlHears` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Patrowl/PatrowlHearsData` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/wirefilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `F0ran9/forang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/drakvuf-sandbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-galaxy` | GITHUB | Größe: 0 IPs |
| `CERT-Polska/Artemis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-taxonomies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/MISP` | GITHUB | IP-Datei 3768d alt |
| `MISP/misp-training` | GITHUB | IP-Datei 31d alt |
| `MISP/misp-book` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VladPetrariu/Qullamaggie-breakout-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flswld/halo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mazzy-Stars/lain_c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/safebrowsing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skoveit/skovenet` | GITHUB | Größe: 0 IPs |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/cve-lite-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/DockSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/ASST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/mcp-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awesx/battlefield-1-talvana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/Akamai-ASN-and-IPs-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devlab-group/mcp-scanner` | GITHUB | IP-Datei 64d alt |
| `madebyaris/chaca-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dirtyfilthy/siem-from-scratch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bayufedra/ipti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielkutik/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mangod12/OneAlert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbelsis/Segmentra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devone127/OTA-Multi-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webtorrent/load-ip-set` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commaai/qdl.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kraloveckey/threat-intelligence-feeds` | GITHUB | Klon-Verdacht: 100.0% |
| `swoga/mikrotik-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickshui/Win-Top` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linuxfabrik/firewallfabrik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaximeWewer/os-sso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dboudreau00/BruceEDR-Framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patoroco/doorkeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ugorur/os-zapret2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mix-goat-mirai/MR-JUWEL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Syn2Much/Slayer-L7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rosa-Luxemburgstiftung-Berlin/ansible-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sa-akhavani/waffled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fknMega/Discord-Report-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silverwind/dnsbl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BestBcz/BiliURL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mpfr/httpd-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THEKROLL-LTD/Fathometer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raginx/gophish-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilyamk/jev-gmail-ai-spam-filter-and-labeling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fleetpilot-dev/FleetPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SagarBiswas-MultiHAT/Web_Vulnerability_Scanner-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeDead/Advanced-PortChecker-android` | GITHUB | IP-Datei 628d alt |
| `thuongtin/mikrotik-proxy-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0s4ik/thinksmart-view-debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mattmorris-dev/netwatch-sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/defangjs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laugiov/scambuster` | GITHUB | IP-Datei 116d alt |
| `dominicgisler/imap-spam-cleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agit8or1/OPNMGR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stanfrbd/mcp-cyberbro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmrplens/cs-routeros-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcoin-noc/network-entities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toreamun/opnsense-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karib0u/rustinel-rules` | GITHUB | Größe: 0 IPs |
| `PaladinManacle/PortWatch-LocalPortKiller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FreePBX/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/wordpress-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zilleali/mikrotik-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faisalthaheem/surveillance-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lnfernux/log-horizon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telekom-security/ewsposter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phpbbmodders/stopforumspam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/php-looking-glass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `altcha-org/altcha-wordpress-next` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JGeek00/crowdsec-monitor-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/cs-haproxy-spoa-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Opnwall/OPNsense-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priors-agents/priors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afu-it/wa-zip-cleaner` | GITHUB | Größe: 5 IPs |
| `scriptzteam/Tor-Bridges-Collector-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pgadient/TikMan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gnacho/netpulse-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parseword/nolovia` | GITHUB | IP-Datei 3123d alt |
| `alexlinos/threat-feed-me` | GITHUB | Größe: 0 IPs |
| `mjcaley/aiospamc` | GITHUB | IP-Datei 1491d alt |
| `zaneGittins/bifract` | GITHUB | IP-Datei 117d alt |
| `mr-coder20/PortX` | GITHUB | IP-Datei 161d alt |
| `ScorpionC2/ScorpionC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urbanadventurer/Android-PIN-Bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bfuzzy/auditd-attack` | GITHUB | IP-Datei 2924d alt |
| `mubix/repos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasherezade/bearparser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juju4/ansible-MISP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xerub/ios-kexec-utils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidtavarez/pwndb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JasonMorrow43/ProductLoggingTracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noraj/rawsec-cybersecurity-inventory` | GITHUB | IP-Datei 137d alt |
| `malcomvetter/ManagedInjection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mindcrypt/uriDeep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orhun/binsider` | GITHUB | IP-Datei 364d alt |
| `preludeorg/community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcnewlin/presentation-clickers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CIRCL/hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alainesp/CBG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palantir/windows-event-forwarding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JusticeRage/freedomfighting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noncomputable/AgentMaps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eteran/edb-debugger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manifoldco/torus-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BojackThePillager/Slackhound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FIRSTdotorg/global-irt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bw3ll/JOP_ROCKET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s4n7h0/Practical-Reverse-Engineering-using-Radare2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piaolin/DetectDee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sfakiana/SANS-CTI-Summit-2021` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brad-duncan/May-2021-forensic-quiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alebeta90/behindflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nolze/msoffcrypto-tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manoelt/50M_CTF_Writeup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `visualbasic6/chatter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokyoneon/Armor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cryptomator/cryptomator` | GITHUB | IP-Datei 1403d alt |
| `cea-sec/ivre` | GITHUB | IP-Datei 445d alt |
| `lubeskih/enigma-emulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Semmle/ql` | GITHUB | IP-Datei 373d alt |
| `0xRadi/OWASP-Web-Checklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arphid/arphid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mc1arke/sonarqube-community-branch-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomulaprathima24-bit/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kn9annihilator/Adaptive-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sri-Vaishnavi-G/AHEAD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yoavagami/network-honeypot` | GITHUB | IP-Datei 29d alt |
| `ummeabbanatta-art/Cyber-Threat-Detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BTsecurityLLC/ai-phishing-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pwnren/ics-threat-mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuzi-co/btproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shprbaum/server-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nfysx/netdpi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaikhashoaib/SOC-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beyond10x/gates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peleduri/gop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `relative23/garrison` | GITHUB | Größe: 0 IPs |
| `martandjadhav743-sketch/detection-engineering-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `babuskaruska/openhardwaremonitor-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sushma-Nallamaddi/Hybrid-ML-Based-IoT-Botnet-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedzop/usdt-lyd-scanner` | GITHUB | Größe: 0 IPs |
| `sparewall/sparewall` | GITHUB | IP-Datei 51d alt |
| `gravion-ux/wp-cve-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneForAllHub/daily-cve-security-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aleem-Ghafoor/PhishGuard` | GITHUB | Größe: 0 IPs |
| `ambilive-dev/ScanBackDoors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaniiL35/phishing-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `51Degrees/specifications` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naufalfakhreza/soar-intel-triage-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bearyjd/couvre-feu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-satan/laravel-risk-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Talha-Cyber7/deception-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichaelYao88/blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aghdetngf/cybervault-cve-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehnwebmaster/stuff` | GITHUB | IP-Datei 71d alt |
| `manavmalavia18/scoutgrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swjturay/cfnb-ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prateeknishad305/resi-fetcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/TorRelayWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReverseSecurity/ConsentFix-Protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dRafaleD/Malware-analysis-AsphDex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agamalx0/agamalx0.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mallard1983/ferrowarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcaigrp/cipher-toolbox` | GITHUB | Größe: 0 IPs |
| `BenjiTrapp/TrashPandaPaws` | GITHUB | IP-Datei 23d alt |
| `dmarzzz/shade-tree-node` | GITHUB | Größe: 0 IPs |
| `Xipzer/agentic-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akashjadon04/SOC_Automation_using_n8n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badass-data-science/swarm-wars-II--attack-of-the-drones` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahamud41m/ip-reputation-project` | GITHUB | Größe: 0 IPs |
| `Pranith-Jain/dfir-threat-intel-platform` | GITHUB | Overlap zu gering: 0.6% |
| `ravishkarathnayaka/Automated-Malware-Analysis-Sandbox-with-Memory-Forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szyja112/phishing-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jewis1/python-security-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/blocklist` | GITHUB | Identischer Inhalt wie kotivahdit_blocklist |
| `archetech/archon` | GITHUB | IP-Datei 239d alt |
| `Adz1DoubleD/pair-scanner-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmed-Berrada/Order_Book` | GITHUB | Größe: 0 IPs |
| `Chaitya-007/soc-splunk-lab` | GITHUB | Größe: 0 IPs |
| `NovixProxy/Free-Telegram-Proxy-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `officialputuid/KangProxy` | GITHUB | Proxy-Spiegel: 99.8% schon bekannt (max. 95%) |
| `jaym2026/phish-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arefgh72/FLLT-Self-Updating-Free-Proxy` | GITHUB | Größe: 0 IPs |
| `farhannaeem00/cyphernex-threat-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bouzidie/soar-phishing-playbook` | GITHUB | Größe: 0 IPs |
| `hemasreeks456/fraudlens-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krischun1992/reputation-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `227x0/soc-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirlordalbatten/fp-cafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliceGrey/c2magnet-feed` | GITHUB | Overlap zu gering: 0.6% |
| `huzi-663/splunk-siem-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shalevyakobov10-dev/polymarket_paper_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/free-proxy-list` | GITHUB | Proxy-Rohscan: 7.4% Cloudflare-IPs (max. 3%) |
| `yasirshah-analyst/ad-spend-root-cause-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dedsec-terminal/greyfield` | GITHUB | IP-Datei 89d alt |
| `scriptzteam/Tor-Relay-Offline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caiquepedroza3-alt/asn-prefix-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshbpathak/bantime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olizimmermann/decoyra-threatfeed` | GITHUB | Identischer Inhalt wie olizimmermann_decoyra_threatfeed |
| `ramit-mitra/blocklist-ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Serp07/dude_blacklist_ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Serp07/updater_list_for_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tharangini2005/Chronosynaptic-Cyber-Threat-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleitonDosSantoss/medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `daniellitvinchuk7-design/nginx-404-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/security-malware-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myguard-labs/nginx-error-abuse-module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dr20Ervin/205hlab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Buffetbarko/Universal-Proxy-Config-Parser-` | GITHUB | Größe: 0 IPs |
| `gi8lino/keycloak-warden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vasmarfas/networkhelm` | GITHUB | Größe: 0 IPs |
| `puperkarl9-rgb/asn-ombudsman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nguyenduytan/NDT-Proxy-Scraper` | GITHUB | Proxy-Spiegel: 98.0% schon bekannt (max. 95%) |
| `Tgentic/TGENTIC` | GITHUB | Größe: 0 IPs |
| `ice0306-arch/turnstile-breeze-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamiljan11/video-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NycolazSec/tcpcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomcat1984/ipwhois-threat-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ariam-ELSharkawy/Sentinel_intel_update` | GITHUB | Größe: 0 IPs |
| `1276486/ZERO-X-PoJia-Evasion-Shellcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BroodLK/aa-hostile-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ellebeamazing/crawler-agent-signatures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `estul-lachin/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vishalkhare123/bot-or-not` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DERALKERAL/matepad11-hos42-cn-root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JakubMalisz/PersistenceScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rlorenzo/triptape` | GITHUB | Größe: 0 IPs |
| `telesphera/flowsphera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Argh94/ProxyProwler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Basithmohammedali/Malware-Analysis-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yousefrabiee0-oss/intel-nexus-enricher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rebizzz/aur-sentry` | GITHUB | IP-Datei 66d alt |
| `amitvijayan/kql-threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Tor-Relay-Lists` | GITHUB | Größe: 0 IPs |
| `cdragotta/cyber-attack-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfazioli/netfox-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShashankS1011/Sentinel-IP` | GITHUB | IP-Datei 28d alt |
| `ForexRobotics/kevward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rashadphotography3-bot/edlow-redesign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/BogonWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solo2121/security-engineering-lab` | GITHUB | IP-Datei 119d alt |
| `namandhakad712/Mirage` | GITHUB | Größe: 0 IPs |
| `sahilshah-git/ssh-honeypot-project` | GITHUB | Größe: 0 IPs |
| `yasirhamza/AndroDR` | GITHUB | IP-Datei 44d alt |
| `Ahmedhesham3535/jarvis-network-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaysinko/jayblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProWoos-Devs/bot-storm-radar` | GITHUB | IP-Datei 60d alt |
| `aj-silentshadow301b/S.H.A.D.O.W-Self_Healing_Adaptive_Defense_-Observation_Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmiland-lab/pfsense-community-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ian-Lusule/Proxies-GUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/ip_list_fetch` | GITHUB | IP-Datei 94d alt |
| `timliebhaber/elfagent` | GITHUB | Größe: 0 IPs |
| `Shenlooook/Vigilant-Sentinel-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quifl/PlaguardsV2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hove-io/m365-edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Steowbrth/Cobalt-Strike-csload-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Knockoffbot/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `toxyl_ossh_swarm_wordlists` | GITHUB | 32,074 | 68.4% | 1 | 2026-07-14 |
| `infosecuniversity_block_list` | GITHUB | 1,439 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 147,068 | 51.5% | 1 | 2026-10-11 |
| `klonet_it_ip_threat_lists_blocklist_apache` | GITHUB | 9,499 | 9.7% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 42,105 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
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
| `neo_wabow_security_blocklist` | GITHUB | 6,734 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,645 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist` | GITHUB | 12,068 | 62.7% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 7,414 | 56.6% | 0 | 2026-11-29 |
| `jotaqc_fail2ban_ip_observations` | GITHUB | 1,568 | 83.0% | 0 | 2026-11-29 |
| `trontech_inc_cyberspf_blocklists` | GITHUB | 543 | 89.0% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,295 | 41.2% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 19:28 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 13.9 min |
| GitHub Fresh Discovery | 5.3 min |
| GitLab Discovery | 2.1 min |
| Bestehende Feeds refreshen | 2.7 min |
| Kandidaten bewerten | 2.1 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,652 |
| 3-Vorfilter | 9,984 |
| 4-Pruefplatz | 2,854 |
| 5-Bewertung | 371 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 342 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 310 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 225 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 171 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 132 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 104 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,917 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,727 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 395 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 325 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 268 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 215 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,854 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 264 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 47 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 31 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 14 |
| 5-Bewertung | ANGENOMMEN | 6 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 3 |