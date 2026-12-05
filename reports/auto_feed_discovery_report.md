# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 20:43 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 10 |
| Kandidaten gesamt | **10274** |
| davon GitHub (Topics+Code) | **10096** |
| davon GitLab | **178** |
| davon Awesome-Lists | **2426** |
| Tools/Libraries vor Eval gefiltert | **964** |
| davon Hard-Reject (awesome-Liste etc.) | **148** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3102** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **1352** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1344** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **1342** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **109** |
| Abgelehnte Repositories (dieser Run) | **1342** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **109** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **183377** |
| SQLite-Refresh-Cache-Hits | **1/113** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **1087** |
| IP-Datei veraltet (>21d, Proxy >5d) | **138** |
| Falsche Größe (<30 / >2,000,000 IPs) | **99** |
| Sonstige | **13** |
| Overlap mit HQ-Feeds zu gering (<20%) | **7** |
| Klon-Verdacht (Overlap >95%) | **2** |
| Download fehlgeschlagen | **1** |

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
| `iam-py-test/my_filters_001` | GITHUB | IP-Datei 717d alt |
| `Bert-JanP/Hunting-Queries-Detection-Rules` | GITHUB | IP-Datei 1237d alt |
| `nickspaargaren/no-google` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoeSz/Exopite-Anti-Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ganesh030106/LIL_FIREWALL` | GITHUB | IP-Datei 42d alt |
| `Own716/OwnBoxForAndroid` | GITHUB | IP-Datei 29d alt |
| `corazawaf/coraza` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuaiZend/PingWAF` | GITHUB | IP-Datei 63d alt |
| `corazawaf/coraza-spoa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Safe3/uusec-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuardianWAF/GuardianWAF` | GITHUB | IP-Datei 120d alt |
| `ADD-SP/ngx_waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreedyBear-Project/GreedyBear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolasrodetr-cmyk/py-firewall-network-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deminimis/minimalfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/wirefilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PowerDNS/weakforced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitalRuby/IPBan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roflcoopter/viseron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teal33t/osint-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dirtyfilthy/freshonions-torscraper` | GITHUB | IP-Datei 3590d alt |
| `Vette1123/movies-streaming-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaPanel/aaWAF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Hacking-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/txt2stix` | GITHUB | IP-Datei 769d alt |
| `SEKOIA-IO/documentation` | GITHUB | Größe: 0 IPs |
| `EndlessFractal/Threat-Intel-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s4ntrx/Cybersecurity-Threats-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H3llKa1ser/SOC-Assistant-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secutils-dev/secutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasunise/argus` | GITHUB | IP-Datei 33d alt |
| `HydraDragonAntivirus/HydraDragonAntivirus` | GITHUB | IP-Datei 23d alt |
| `chainguard-dev/osquery-defense-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bestbow35/rackward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ozark-Connect/NetworkOptimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valnesfjord/tg-ws-proxy-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wangwanjie/gately` | GITHUB | Größe: 1 IPs |
| `Community-VyProjects/VyManager` | GITHUB | IP-Datei 53d alt |
| `ibehren1/fw-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adamm00/IPSet_ASUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LandDuck/merlin-box` | GITHUB | IP-Datei 106d alt |
| `Azure/aks-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THORCollective/HEARTH` | GITHUB | IP-Datei 132d alt |
| `muchdogesec/obstracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vigil-SOC/vigil` | GITHUB | Größe: 0 IPs |
| `JMousqueton/CTI-MSTeams-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hookprobe/hookprobe` | GITHUB | Größe: 0 IPs |
| `beenuar/AiSOC` | GITHUB | IP-Datei 32d alt |
| `modern-python/that-depends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwemuorg/mwemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `today-tech/today-infrastructure` | GITHUB | IP-Datei 329d alt |
| `IOCoin/DIONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifritnoises/sara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1276486/ZERO-X-Bypass-Jailbreak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spellshift/realm` | GITHUB | IP-Datei 1013d alt |
| `F0ran9/forang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nukeratframework/nukerat` | GITHUB | IP-Datei 29d alt |
| `not-sekiun/Consortium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoasASantos/RTLC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epsylon/ufonet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepfield/public-research` | GITHUB | IP-Datei 129d alt |
| `atilaahmettaner/bollinger-band-screener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdfgjijkdtfh-cmyk/AQW-Packet-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mondoohq/installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogeshojha/rengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `topscoder/nuclei-wordfence-cve` | GITHUB | IP-Datei 232d alt |
| `caido-community/scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjackwills/havn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fabi019/hid-barcode-scanner` | GITHUB | IP-Datei 624d alt |
| `87owo/PYAS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossappscollective/OSS-DocumentScanner` | GITHUB | IP-Datei 12d alt |
| `margelo/react-native-vision-camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PBH-BTN/BTN-Collected-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iorate/ublacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splorp/wordpress-comment-blocklist` | GITHUB | Größe: 0 IPs |
| `VibeTensor/attestix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strongtz/edl-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bl4ko/netbox-ssot` | GITHUB | IP-Datei 6d alt |
| `fortinet/fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheTaylorLee/AdminToolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seifreed/r2morph` | GITHUB | Größe: 0 IPs |
| `toborrm9/malicious_extension_sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cvar1984/sussyfinder` | GITHUB | IP-Datei 38d alt |
| `mpast/mobileAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Reverse-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `animir/node-rate-limiter-flexible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rtulke/AirJack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x90skysn3k/brutespray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/hash-cracker` | GITHUB | IP-Datei 58d alt |
| `mferland/libzc` | GITHUB | IP-Datei 93d alt |
| `0xPugal/fuzz4bounty` | GITHUB | IP-Datei 323d alt |
| `bernardladenthin/BitcoinAddressFinder` | GITHUB | IP-Datei 12d alt |
| `Tuhinshubhra/CMSeeK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chkndrp/OneShot-Extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberRoute/bruter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangjiayang6835-cyber/ai-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatLabz/ransomware_notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RansomLook/RansomLook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `regantemudo/dfir-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-DoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiSiang/PoW-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Z-Labs/bof-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dn9uy3n/Modern-Red-Team-Infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiptideMC/HORIZON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubblegum247/Blaze-Spectra-Automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomi-sec/PoC-in-GitHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joyboy3d2y/Blaze-Signal-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Razikatefo/Roobet-Crash-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureWithUmer/Exploit-Index` | GITHUB | IP-Datei 150d alt |
| `Charcoal-SE/SmokeDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CristianHilerio25/spam-mail-detector-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | IP-Datei 29d alt |
| `Probesys/agentj` | GITHUB | IP-Datei 452d alt |
| `RiskyMH/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airbnb/artificial-adversary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spamscanner/spamscanner` | GITHUB | IP-Datei 58d alt |
| `peasoft/NoMoreWalls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `macgaver/zfsnas-chezmoi` | GITHUB | Größe: 0 IPs |
| `sstklen/trump-code` | GITHUB | IP-Datei 265d alt |
| `skjolber/3d-bin-container-packing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praetorian-inc/brutus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agourlay/zip-password-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sresarehumantoo/ARTEX-CC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyx-sec/nyx` | GITHUB | IP-Datei 224d alt |
| `limbowatch/limbowatch` | GITHUB | IP-Datei 30d alt |
| `artifact-keeper/artifact-keeper` | GITHUB | IP-Datei 6d alt |
| `xiabai2008/ruoyi-scan` | GITHUB | Größe: 0 IPs |
| `erkamyaman/safe-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acepanel/panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHSanaei/3x-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertdebock/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shukiv/jabali-panel` | GITHUB | IP-Datei 105d alt |
| `kdwils/envoy-proxy-crowdsec-bouncer` | GITHUB | IP-Datei 248d alt |
| `TheDuffman85/crowdsec-web-ui` | GITHUB | IP-Datei 137d alt |
| `SecOps-7/MikroDash` | GITHUB | IP-Datei 53d alt |
| `hotspotbilling/phpnuxbill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davie3/mikrotik-cloudflare-iplist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrixs/ru_asn_prefixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AthenaNetworks/mymate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `O-X-L/ansible-opnsense` | GITHUB | IP-Datei 433d alt |
| `AthennaMind/opnsense-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/hass-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olivierb46/PyFRC2G` | GITHUB | Größe: 0 IPs |
| `levi-xy/vantage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfrest/pfSense-pkg-RESTAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lenny-ts/caddy-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hknutzen/Netspoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firewalld/firewalld` | GITHUB | IP-Datei 5204d alt |
| `nadoo/glider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirceanton/mikrotik-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliKarami/MikroMCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Czartriumph/lailai-rpocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloatTech/ZeroBot-Plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YunYouJun/el-bot` | GITHUB | IP-Datei 23d alt |
| `xmrig/xmrig-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jm33-m0/emp3r0r` | GITHUB | IP-Datei 62d alt |
| `marcocesarato/PHP-Antimalware-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carloslack/KoviD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ldpreload/Medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasserbdj96/hiphp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dpangestuw/Free-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iplocate/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxies` | GITHUB | Proxy-Rohscan: 10.6% Cloudflare-IPs (max. 3%) |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/fresh-proxy-list` | GITHUB | Proxy-Rohscan: 8.2% Cloudflare-IPs (max. 3%) |
| `mauricegift/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vakhov/fresh-proxy-list` | GITHUB | IP-Datei 301d alt |
| `3proxy/3proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/proxify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TechnitiumSoftware/TechnitiumLibrary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoneKingCode/free-proxy-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `777genius/social-monitor` | GITHUB | IP-Datei 126d alt |
| `wagga40/LogsTotal` | GITHUB | IP-Datei 69d alt |
| `devops-ia/helm-opencti` | GITHUB | IP-Datei 453d alt |
| `zsazsa-project/zsazsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orion-belt-dev/orion-belt` | GITHUB | IP-Datei 147d alt |
| `ShadowStrike-Labs/ShadowStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karib0u/rustinel` | GITHUB | Größe: 0 IPs |
| `NYBaywatch/AgrusScanner` | GITHUB | IP-Datei 78d alt |
| `AynOps/AynOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/medium-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/cvemapping` | GITHUB | IP-Datei 573d alt |
| `freelabz/secator` | GITHUB | Größe: 0 IPs |
| `therealdreg/okhi` | GITHUB | IP-Datei 118d alt |
| `Marven11/Fenjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/dep-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOpsNews/news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 222d alt |
| `gameworkerkim/CYBER-THREAT-INTELLIGENCE-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilusyon/f-secure-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badhope/workbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BornToBeRoot/NETworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/pphack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `votal-ai-hq/ai-red-teaming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CybercentreCanada/assemblyline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdg9412/artex-ko-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utopia-php/abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudchristoph/az-firewall-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaitin/SafeLine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KnudsenMorten/SecurityInsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benscha/KQLAdvancedHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `offseq/threat-finder` | GITHUB | IP-Datei 30d alt |
| `OpenCTI-Platform/connectors` | GITHUB | IP-Datei 379d alt |
| `OWASP/Nettacker` | GITHUB | IP-Datei 457d alt |
| `OWASP/cve-lite-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-tproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maravento/blackip` | GITHUB | IP-Datei 522d alt |
| `RegadPoleCN/PlumBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel` | GITHUB | IP-Datei 291d alt |
| `macadmins/sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t3chnaztea/unifi-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yinwu01/claude-zhibi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/secure-proxy-manager` | GITHUB | IP-Datei 125d alt |
| `Mazzy-Stars/lain_c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skoveit/skovenet` | GITHUB | Größe: 0 IPs |
| `mikrotik-mcp/mikrotik-mcp` | GITHUB | Größe: 0 IPs |
| `danielkutik/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linuxfabrik/firewallfabrik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flashnuke/mod-rootkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qmadev/CrabLoader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbelsis/Segmentra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bader-Idris/nuxt4-fullstack-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loky-rt/NaxDarks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0s4ik/thinksmart-view-debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zencefilefendi/zerdecalistops` | GITHUB | IP-Datei 290d alt |
| `rix4uni/resolvers` | GITHUB | Overlap zu gering: 0.1% |
| `rix4uni/wordpress-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossianericson/netsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sicuranext/karna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QurtiDev/Xan-RAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chsturm/spamfilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmrplens/cs-routeros-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `altcha-org/altcha-wordpress-next` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMSDOnline/vstacklet` | GITHUB | Größe: 0 IPs |
| `finos-labs/open-eago` | GITHUB | IP-Datei 262d alt |
| `MaximeWewer/os-sso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priors-agents/priors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MADEVAL/BotBlocker-Add-on-Developer-Kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaneGittins/bifract` | GITHUB | IP-Datei 123d alt |
| `pipelab-org/agent-egress-bench` | GITHUB | IP-Datei 174d alt |
| `The-Abhishek1/XCLOAK-SECURITY-SUITE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ScorpionC2/ScorpionC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintph/falconeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugefiver/fakessh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msalihberk/ShadowLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niuhuan/runbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheRealNightmare/nightloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasPoppelgaard/netscaler-ctx697096-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/security-malware-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramit-mitra/blocklist-ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprotest/protest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Argh94/ProxyProwler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surfboardv2ray/TGProto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/zion` | GITHUB | Größe: 0 IPs |
| `Tzeentchnet/BruteForce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenjiTrapp/TrashPandaPaws` | GITHUB | Größe: 0 IPs |
| `KrazePlanet/KrazePlanetLabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/limits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frost-bit-star/stackedge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wjc2821296948/XMRig-Proxy-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wikid82/Charon` | GITHUB | IP-Datei 49d alt |
| `share-daily/node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dynamsoft/mrz-scanner-javascript` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nopoz/pfsense-dnscrypt-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a11mut3d/FullMute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sockrockets/sockrocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flibustier/jwt-online-cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webxtekstudio/hestiacp-toolkit` | GITHUB | IP-Datei 234d alt |
| `AuvaLabs/threatwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkreileder/cf-ips-to-hcloud-fw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliya-bashrc/SubZer0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-xgs-npu` | GITHUB | Größe: 0 IPs |
| `safetylab/ShadowSecurityScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasirhamza/AndroDR` | GITHUB | IP-Datei 50d alt |
| `XTM-One-Platform/xtm-one` | GITHUB | Größe: 0 IPs |
| `Erikgavs/brutecraber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grisuno/beacon` | GITHUB | IP-Datei 25d alt |
| `Nox-HQ/nox` | GITHUB | IP-Datei 296d alt |
| `fortinet/ibm-fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/free-proxy-list` | GITHUB | Proxy-Rohscan: 8.4% Cloudflare-IPs (max. 3%) |
| `NycolazSec/tcpcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector` | GITHUB | Größe: 1 IPs |
| `Loky-rt/linux-bof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CryptoGenNepal/CVE-KEV-RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiyanoShihoo/camty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguelangel-nubla/ipv6ddns` | GITHUB | Größe: 0 IPs |
| `CIDRAM/Docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `posocap/theVault-Darknet-Market` | GITHUB | Größe: 0 IPs |
| `0xVyper/Mihra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `archetech/archon` | GITHUB | Größe: 0 IPs |
| `agentnameservice/agent-trust-discovery` | GITHUB | IP-Datei 145d alt |
| `mohammadaz2/v2rayConfigsForYou` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TEAMBCS/AUTH-NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DejavuMoe/warpsocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telesphera/flowsphera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `little-XI-ZHUO/BigRiceScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pouriyajamshidi/oxipot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SalamoneJack/NetLedger` | GITHUB | IP-Datei 35d alt |
| `1276486/ZERO-X-PoJia-Evasion-Shellcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgmtproxy/mtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `officialputuid/KangProxy` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `nguyenduytan/NDT-Proxy-Scraper` | GITHUB | Proxy-Spiegel: 97.0% schon bekannt (max. 95%) |
| `hugobatista/kuma-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-mcp` | GITHUB | Größe: 0 IPs |
| `gfazioli/netfox-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/dfir-threat-intel-platform` | GITHUB | Overlap zu gering: 0.7% |
| `kasuncsb/Live-Malware-DB` | GITHUB | Größe: 0 IPs |
| `exe-cut3/gcp-permissions-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vflame6/bruter` | GITHUB | IP-Datei 357d alt |
| `KKingZero/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamDignitas/dignitas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pie-with-jam/PulseProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedilabs/terraform-aws-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sattyamjjain/agent-audit-kit` | GITHUB | Größe: 0 IPs |
| `tikoci/quickchr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3vhex/Sentora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cvdoancyber/zt-trust-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baniur/Writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojiWasp/WordgenMoji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsxsentry/vsxsentry.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaimealnassim/wpwafmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gary23w/sentinels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucas-albers-lz4/fwlive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardojoserf/botnet-ssh-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secwexen/security-playbooks` | GITHUB | IP-Datei 152d alt |
| `Infinitum-IT/IOAs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itcmsgr/nftban` | GITHUB | Größe: 0 IPs |
| `joeavanzato/recent_c2_infrastructure` | GITHUB | Overlap zu gering: 0.2% |
| `astroicers/Athena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gogowwww/frp-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BestBcz/SteamWatcherX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RioMMO/ProxyFree` | GITHUB | Proxy-Rohscan: 12.1% Cloudflare-IPs (max. 3%) |
| `CERT-Polska/karton-archive-extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajcyberdefense/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehnwebmaster/stuff` | GITHUB | IP-Datei 77d alt |
| `nmaguiar/socksd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kikobeats/abusive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakeshrm/osquery-defender-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meSingh/polinrider-scanner` | GITHUB | IP-Datei 55d alt |
| `jkerai1/DMARC-WallOfShame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freesdn/freesdn` | GITHUB | IP-Datei 187d alt |
| `boode-hub/4NTL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quidli/connect-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyprai/vyql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krahlos/matrix-webhook-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myguard-labs/nginx-error-abuse-module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkwall-dev/inkwall` | GITHUB | Größe: 0 IPs |
| `VajraSecurity/vajra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensboston/OmniScan.NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcummings14/TrunkDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrXOps/pentool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Snuffy2/aiopnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ariamis/opnsense-themes` | GITHUB | Größe: 0 IPs |
| `JUWEL-CHAT-BOT/BD-BOT-TEAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opensophy-projects/NginxionS` | GITHUB | Größe: 0 IPs |
| `alonsoir/argus` | GITHUB | IP-Datei 192d alt |
| `lidless-labs/soc-stack` | GITHUB | Größe: 0 IPs |
| `dhaupin/crashtest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Am0rphous/Bash` | GITHUB | IP-Datei 1293d alt |
| `CatEacc/vps-linux-tuning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kci-lnk/Go-Reauth-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeiserX/statix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmahmud/proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hett-patell/ShardLure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zts10086/kmf-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/Ransomware-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defensia/agent` | GITHUB | Größe: 0 IPs |
| `iihao/devcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardocasares/next-https` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberGems/CyberWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yottajunaid/Master-Darknet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShmalexM/Vigil-at-Home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eiler2005/ghostroute` | GITHUB | Größe: 0 IPs |
| `ebpfsentinel/ebpfsentinel` | GITHUB | Größe: 0 IPs |
| `peerhub-org/peerhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fosterchild1/Cryptographer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `micheloosterhof/cowrie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omriher/CapTipper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShaneK2/inVtero.net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aol/moloch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BromiumLabs/PackerAttacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xd4d/dnSpy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiddenillusion/NoMoreXOR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LDO-CERT/orochi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crypto2011/IDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbremer/httpreplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jnraber/VirtualDeobfuscator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xd4d/de4dot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiddenillusion/AnalyzePE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `williballenthin/python-evt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `katjahahn/PortEx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michael-yip/MaltegoVT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secretsquirrel/recomposer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hurricanelabs/machinae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unipacker/unipacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elceef/dnstwist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `longld/peda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moyix/panda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/flare-fakenet-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aptnotes/data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keithjjones/fileintel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/flare-floss` | GITHUB | IP-Datei 60d alt |
| `volatilityfoundation/volatility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/capa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JusticeRage/Manalyze` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joxeankoret/pyew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endgameinc/ember` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simsong/bulk_extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maliceio/malice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Konloch/bytecode-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dynetics/Malfunction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Storyyeller/Krakatau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugsy/gef` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extremecoders-re/pyinstxtractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teststuffstash/homelab` | GITHUB | Größe: 0 IPs |
| `grootcyber/eregion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jona0508/Phishing-Email-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mervebayezit/BruteForce_Proje_Siber_Guvenlik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skydog288/node64-ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blockchain-Oracle/tsuneni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Supremex6574/yubi-challenge-4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybagard/cyba-phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneLiteFeatherNET/Strix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vikassheelvant5/scanner-qr` | GITHUB | IP-Datei 17d alt |
| `Balistid/balistid-blue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Honskippo-glitch/local-port-inspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A1B2C32006/Phishing-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtmasters3/nfl-news-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suryadev-sm/free-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shengcun-Scanner/shengcun-showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jitvanChadha/wireshark-malware-traffic-analysis` | GITHUB | Größe: 3 IPs |
| `derekz7/DukeTheBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EDY075/EDY-SOC-Analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morawskidotmy/youtube-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zohakhaderT/adaptive-phishing-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gajdziaa/python-mariadb-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `digi-bots/aya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lnmx7/discord-thanks-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `northnarrow/northnarrow-new` | GITHUB | IP-Datei 29d alt |
| `Ludsonlutze/recaptcha-php-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pj3018815-rgb/ti-blocklist-de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksh1k/triage-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A-Graterol/SVP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k1rpit/K1R-Scan-fantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VasylPopyk/structured-llm-log-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevenboyd78/sdsctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozerozdas/bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HammerTime19/intel60` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `machismo0311/netframe-security-assessment-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexamiryan/res_proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK-Cyber-Defence/wazuh` | GITHUB | Größe: 0 IPs |
| `loeschirodrigues/netforce-wardialer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gachtout/regles-detection-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sad-sat/sad-sat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SmileyTom/mail-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahirxspencer/personal-osint-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedatvaksry53/mtproto-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oznurakaro04/telegram-proxy-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferhatacer90/mtproxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolas-brunel/homelab-lab-local` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gravion-ux/osint-footprint-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bkitagawa/portfolio-ciberseguranca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mar0ls/bladedr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmscaf/workload_galaxy` | GITHUB | Größe: 0 IPs |
| `trivurus/sane-plustek-opticslim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StillOSdev/kev-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FAlhumaid/DFIR_Radar_RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anvecon/pdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elon00/cybersecurity-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/threatcluster-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RachaelTourere/wg2-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhrankan-Chakrabarti/ec2-host-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayzeta/csf-autogroup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yyyyyyynw/IERG4220Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sylvanaswindrunner-proxy/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `ogulcantekines/SiberRecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshu7906/VulnRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rube-heap-2/BruteForcePanels-Multi-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `appsec-foundry/appsec-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aditya091120/AI-Phishing-Detection-Extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Therealwh/MTPproxyLIST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgilles-azure/nsg-rule-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angeline-infosec/SOC-Analyst-Lab-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4DA-Systems/4DA` | GITHUB | Größe: 0 IPs |
| `KeizerSec/KeizerSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandeepmothukuri/sandeepmothukuri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arumes31/fgt-webhook-shaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/windows-firewall-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/Coinetic-AI-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wvoviiivovw/observatory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fidemcheck/fidem-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mindful-AI-Research/3-ai-robotics-intel-agents_cloud-android-rpa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Qyleron/EchidraOSS` | GITHUB | IP-Datei 70d alt |
| `huseyindol/vuln-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `glenlouis8/remedi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fadouse/clash-threat-intel` | GITHUB | Overlap zu gering: 0.0% |
| `lra21711214/security-note` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meltedinhex/meltedinhex.github.io` | GITHUB | IP-Datei 166d alt |
| `usr-wwelsh/homelab` | GITHUB | Größe: 0 IPs |
| `odin1024/jianwei-pinpoint` | GITHUB | Größe: 9 IPs |
| `CharacterCockatoo/fw-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andriyze/shakerscan` | GITHUB | Größe: 0 IPs |
| `chaseakub/rattlecheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khanu123/ai-phishing-analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BAder82t/CyberMesh` | GITHUB | Größe: 0 IPs |
| `Vladimir7xr/smstools3_handler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trehwmm/Email-Bomber-SMTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Incident-Details/incident-details-data` | GITHUB | Größe: 0 IPs |
| `chartmann1590/homelab-the-right-way` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HarchCorp/harch-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saad484/GSBP-CP-For-PV-Systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RopeMailmanPincers/Pirate-token-finder-scaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tisankandev/vetdeps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sivamaniPITTALA/data-plane-security-p4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hetaireia/janissary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/sourcereturn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch1ffr3punk/Pollux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludocius/creep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idleadmin/ThreatFeed` | GITHUB | Sammel-Kopie: nur 0.1% eigene IPs (min. 2%) |
| `thatskriptkid/thatskriptkid.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dantdmnl/ProxyPermit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endriu7777/WP-Hard-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfriloux/nixos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch4120N/Ch4120N-Proxy-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prerakshah10/PortStat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamaraw01/scammer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siriandrino/vulnscope-local-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NikolaiRadke/Funkpetze` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d6falcon/breach-wire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `almegdad/dotnet-vulncheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krischun1992/reputation-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brian-otieno592/SIEM-Simulations-Log-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `photontrooperrise/Webroot-Wifi-Security-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FullJaguar/sekoia-siem-knowledge-base` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/Pranith-Jain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gary23w/garrettstimpson.ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dragosmiron/pangolin-traefik-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redoracle/RedOracle_Articles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickw-c03/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opandey1/AI-SOC-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baebasaur/tail-fin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgofferj/sipblocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securenza/SecurityFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shizukutanaka/HLSE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestroyerComply8/registry-health-scanner-utility-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EDY075/WAR_ROOM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acidvegas/bogonwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urbanescavenger/CFPick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merv3guler/cyber-news-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamegunnerremain/Suricata-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinesoft/watchdog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webrium/xzeroprotect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickw-c03/incident-response-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shah2017/snareline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julioliraup/AT` | GITHUB | Größe: 0 IPs |
| `VulnDreamer/ai-phish-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-img-cloud/opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STongeren/ai-duel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S0Ho0/cloudflare-turnstile-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PROONGIT/CodeAlpha_Phishing-Awareness-and-IDS-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrimeExtremo/JenerScouts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrBham/Mikrotik-RouterOS-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prutxvi/phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OmenTwwnmfm/vaultwarden-hardening-manager` | GITHUB | Größe: 0 IPs |
| `ryanvmorais/portfolio-dinamico` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GM4saken/BlueTeam-Home-SOC-Vulnerability-Management-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grep999/ramshield` | GITHUB | Größe: 0 IPs |
| `wenyonghan/openwrt-netops-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/threatcluster-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MR-N1CK/Odin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Y-elakkaoui/home-soc-lab` | GITHUB | IP-Datei 31d alt |
| `HexZoNetwork/Danex` | GITHUB | IP-Datei 240d alt |
| `fabriziosalmi/proxymate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlsullivan11/umbra-wiki` | GITHUB | IP-Datei 113d alt |
| `rupertgermann/cvesearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `washburn766/dispatch-account-takeover-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zakariasalhi12/Za_Warudo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NullSpace-BitCradle/Threat_Intelligence_Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cdutsov/vulnpocalypse-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Steowbrth/Cobalt-Strike-csload-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dankezo/zeront` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nesaris/MapMyLAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/Cyber-Threat-Intelligence-API` | GITHUB | Größe: 0 IPs |
| `jogit/gatewyn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `contivenv/Vault_tecnologias_guilherme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikeminer/devfridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clivoa/S33R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THeplayws/Encryptix-Crypter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisnzx/SnapAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisnzx/windows-ai-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotgibson/dotfiles-Defense` | GITHUB | IP-Datei 108d alt |
| `TweetFeed/TweetFeed.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cludes/botnet-live-maps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustBeanie/tonewatch` | GITHUB | IP-Datei 44d alt |
| `sl4de0day/wide-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claix-dev/claix-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vecnode/vn-ranger` | GITHUB | IP-Datei 48d alt |
| `atg06/security-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fanqi89/dsh-safe-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casdr/thinksmart-view-kiosk` | GITHUB | Größe: 0 IPs |
| `26zl/netsec-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `islemfarhat1/SOC-Detection-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InledGroup/appinstall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LookoutAkatsuki27/Norton-Password-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgcosenza/fail2ban-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kafkiano/nft-geoblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Codfish789/OpenGFW-for-OpenWrt` | GITHUB | Größe: 0 IPs |
| `GForceIndustries/mikrotik-plex-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-cloudflare-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-zscaler-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilweitzel/xfeeds` | GITHUB | Klon-Verdacht: 96.6% |
| `Celerium/Celerium.Inky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esraa-sh/ssh-log-attack-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zarguell/phishmonger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipanalytics/ASN-Karma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkosegi/routeros2rest-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wendyarie/wdd230-abuse-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNKNOWN0410/portscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersparks/Threat-Intel-Feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seanpor/JA4proxy` | GITHUB | IP-Datei 235d alt |
| `iobroker-community-adapters/ioBroker.mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thushan066/Home-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huzaifa-sigkill/exposuremap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yadavnikhil17102004/CVE-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michidk/CodeTend` | GITHUB | IP-Datei 84d alt |
| `PDasilva22/aisentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trackify-email/trackify-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `john-fotis/IaC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luzifer/named-blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-security-lake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `runer0101/analizador-phishing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-network-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aedart/athenaeum-container` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beezcheyenna/Proxy-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `SiteQ8/KWTCyberWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kid/home-ops` | GITHUB | Größe: 0 IPs |
| `isabella18pgdc/homelab-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thingzio/devradar` | GITHUB | IP-Datei 153d alt |
| `api-evangelist/acalvio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caiquepedroza3-alt/asn-prefix-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/abnormal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hopeglereclaim/dll-hijack-scanner-windows-panel-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dstroke410/mikrotik-routeros-stable-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `readme-SVG/Banned-words` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a2a402-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IRL4YOU/srtla-receiver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Criseda/NetScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Friedinger/localhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneForAllHub/daily-cve-security-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrajwalSaggurthi/hubspot-legacy-api-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahiali0/airdrop-sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9-Security/MyIRTeam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xnothings/tools-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slapopotamus/HuntPack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klaus-kramer/Vigil-Fluminis` | GITHUB | IP-Datei 170d alt |
| `Eddie-dk1/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcomet-post-bar/BTN-IP-LIST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laurigates/terraform-provider-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seameafst/agent-deaddrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DoubtfulTurnip/kql-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chico10117/usdt-trc20-blacklist-stats` | GITHUB | Größe: 0 IPs |
| `mycodedoesnotcompile2/web3isgoinggreat-csv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbilonda/ansible-ssh-hardening` | GITHUB | Größe: 0 IPs |
| `mohitkap12-a11y/MACPeek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/eml-trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuange-hu/firelint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sinnoken/routeros-rsc` | GITHUB | Größe: 0 IPs |
| `G-grbz/G-Hotspot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maythayus/TrustLink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somedevreally/pfsense-doh-blocklist` | GITHUB | Overlap zu gering: 0.1% |
| `ksannedhi/Technical-Sales` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emkay-voice/ovos-PHAL-plugin-netpolicy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alivirgo/SentryLoom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lamissd/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NetIRC/netirc-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4nyroot/Ric0` | GITHUB | Größe: 0 IPs |
| `abdullah-ergul/CIC_IDS2017-Cyber_Attack_Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohankanna/india-threat-tracker` | GITHUB | IP-Datei 31d alt |
| `JasperYubo/Fanqiang-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/xgs-image-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rushilpatel50/Rushilpatel50` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WellKnitTech/ThreatActor.info` | GITHUB | IP-Datei 223d alt |
| `DGxg9420/portscan-fyne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyvorai/zyvor-kavach` | GITHUB | Größe: 0 IPs |
| `alieismy/vps-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emil-02/netboy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/blueboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exinorg/antibot-ia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TurboLabIt/zzfirewall` | GITHUB | Klon-Verdacht: 96.7% |
| `AbdelmonemAwad/opnsense-arabic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Stocks` | GITHUB | Größe: 0 IPs |
| `daggerok/ProShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Invesco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/First-Trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeryZannou/Ansible_home_lab` | GITHUB | Größe: 0 IPs |
| `mcore1976/ollama-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KamiKaramazov/portscreen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Capital-Group` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/WisdomTree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Franklin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/JPMorgan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/VanEck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Amplify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nagarajant37/Nagarajant37` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Themes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/SPDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Goldman-Sachs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Parametric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/AAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Sprott` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Tema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/VictoryShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Xtrackers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/iShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Neos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4ryanMishra/main-hoon-na-fraud-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Fidelity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infosec4tc-hub/cs365-sarab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/aberdeen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhilAnderson1/MilterGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voegelas/Mail-Exim-ACL-Attachments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `catachresis-colloquium/Safe-Brute-Force` | GITHUB | IP-Datei 130d alt |
| `KODE1047/zero-trust-docker-vlan-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Parsa-Emami/Miragemesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roundly-consulting/reports-for-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iodesk/VibesWAF` | GITHUB | IP-Datei 176d alt |
| `hreskiv/koala-emu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prithamredy1/failed-login-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakshithayalla10/Phishing-Email-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KODE1047/zero-trust-dmz-pfsense-esxi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduolihez/eduolihez.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ETFs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenbcollins-2025/splunk-detections-mitre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkfwlgns/sideeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turtle2a/xgs-octeon-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nima-salamat/tor-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apt-gh/pantheon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PurePootato/SOC-Incident-Reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sixbloq/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aprakasa/uservin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mixaoc/VadMull` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Level6me/portguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omooii/Bond-Your-Agent-Promise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaadarsh1337/threat-harbour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lanrat/portquiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirelves/bedrock-ddos-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lastwarrant/trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/tt-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w-index-m/cisco_bugsearch_analyzer` | GITHUB | Größe: 0 IPs |
| `InCaseOfFireBreakGlass/breakglass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logappradeep-M/Logappradeep-M` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pixelash459/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/ks-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meghana13-beep/TRIPWIRE-Network-Based-Intrusion-Detection-and-Detection-Engineering-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Decipline/SOC-Blue-Team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parastejpal987-cmyk/opticparse-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `st0o0/ran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/xhs-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/hermes-cyber-au` | GITHUB | IP-Datei 49d alt |
| `guaikei/dy-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/network-protocol-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cybersolutions-svg/wazuh-custom-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishaantaneja/wazuh-vuln-ir-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Association-CyberZerk/zerk_mailshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliottkennedy52-ux/email-auth-phish-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frand-kod/gobill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c0de-ch/mikrotik-nms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jesof/mikrotik-exporter` | GITHUB | IP-Datei 77d alt |
| `rumaiiis/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/honeypot-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/sentinel-defender-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/firewall-lint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01rabbit/Azazel-Knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Proyecto-Laboratorios-Publicos/ATOMUM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `b-draoui/Flagman-ML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kcayboen/zero-trust-lab-ztna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monero-love/monerod-scanner-research-github` | GITHUB | IP-Datei 13d alt |
| `dayvid-10/cybersecurity-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lumpiasty/mikrotik-tailscale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benjaminchoe123/honeypot-sensor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7queue/opnsense-disasterrecovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LegoTypes/opnsense-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tiamaz-Md/zero-trust-private-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohamad123456789101112/CTI-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brigghouse/soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skyvanguard/mcp-vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsik22/anti-artex` | GITHUB | Overlap zu gering: 5.6% |
| `fontenotjeremy71-hub/jeremyfontenot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rohit16204/hyperpath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radimkulaviak/linux-hardening-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxma` | GITHUB | IP-Datei 628d alt |
| `arnstein99/tinypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manuelveronesi/netblur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BloodMoney605/netspy-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goul4rt/caddy-proxy-base` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddiazcr/corporate-soc-simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thmgpl/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enak223/project-sparring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kojio145/palaterm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitranox/ipscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `26zl/zeek-peek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctiforecast/integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voxpelli/lsrules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HorusTheSonOfOsiris/fireman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David-f6/attack-defense-lab` | GITHUB | Größe: 0 IPs |
| `Krunixbase/seedtools-enterprise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heidrickla/ha-glkvm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valerie2201/phishing-email-investigations` | GITHUB | Größe: 0 IPs |
| `wafaa0FA/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aidarshakirovr/honeypot-lab` | GITHUB | Größe: 0 IPs |
| `wafaa0FA/ai-phishing-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pakdekro/DrawMeAStix` | GITHUB | IP-Datei 115d alt |
| `Airamc76/Centinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inayan60/fortigate-session-observer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solo2121/security-engineering-lab` | GITHUB | IP-Datei 125d alt |
| `gistrec-cloud/infra` | GITHUB | IP-Datei 140d alt |
| `Paketov/Ransom_R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rangarajusaivivek/Unknown-Not-Absent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rangarajusaivivek/portproof` | GITHUB | Größe: 1 IPs |
| `rangarajusaivivek/bruteproof` | GITHUB | Größe: 0 IPs |
| `eduardoklein/soc-lab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leading-AI-IO/the-japan-breach-registry-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masharif46/Enterprise-Cybersecurity-Operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DealAppSeo/trustshell` | GITHUB | IP-Datei 28d alt |
| `franzramadhan/dvarapala` | GITHUB | IP-Datei 33d alt |
| `PedroC2892/PortScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefanpejcic/virtual-patching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noobie017/SOC-Detection-Engineering-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/Gnyida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subrat243/Wazuh-Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Patrick-Kelley/ARTEX-NSM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Premlawand/fw-rule-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Za1ph3r/wazuh-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poq79/zedr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apjapj/Barnacle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `replaycourt/hat-tip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliverthiele/server-install` | GITHUB | IP-Datei 159d alt |
| `foxwaf/foxwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RosettaQuantum/nyx5` | GITHUB | IP-Datei 23d alt |
| `x0jonatanfp/fail2ban-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberfirepulse/CAMT-Updates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ActiveLore/Persistent-Firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e888ie/open-source-sensitive-info-sanitizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `senbascans-cloud/Guardian-Security-Suite-Threat-Scanner-IP-Dataset` | GITHUB | Overlap zu gering: 7.1% |
| `Medina-Telemetry-Systems/detections-public` | GITHUB | Größe: 0 IPs |
| `DannyRuizB/firewallscope` | GITHUB | IP-Datei 121d alt |
| `djalson/EDIVN-LAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladimir7xr/opnsense-esp8266-trng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VP-one/rutealab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitchfen/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesgober/bouncer-io` | GITHUB | IP-Datei 43d alt |
| `teamdepi-s/Network-Traffic-Analysis-C2-Exfiltration-Detection-for-SOC` | GITHUB | IP-Datei 61d alt |
| `vamamurin/tapama-lab` | GITHUB | Größe: 0 IPs |
| `OOPSpam/blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Grinizz/routeros_configuration_script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psyklopp/Cybersecurity-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcosblg/rulescope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spatie/laravel-honeypot-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pintortiedt926-cyber/tg-re-proxy-rust-Keenetic` | GITHUB | Größe: 0 IPs |
| `richardevs/debian13-ansible` | GITHUB | IP-Datei 55d alt |
| `cyberjunky/home-assistant-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doit4everyone/utmstack-lab` | GITHUB | IP-Datei 22d alt |
| `modem7/crowdsec-troubleshooter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amdumdee-labs/global-threat-intel` | GITHUB | IP-Datei 318d alt |
| `etreby/opnsense-wanquota` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsik22/cybertissue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `readystack-dev/crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjinks/wazuh-ar-ipset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ImadAtouani/portscanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bombebreaks/bombe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sngvy/IPSUMInstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georgielovejuice/kimlab-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirhossein-nazemi/mikrotik-routeros-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shantanusaha108/LeetcodeSolutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zhengyuuuui/Pharos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrLuigi938/hivornet` | GITHUB | Größe: 0 IPs |
| `Ethical-Security-Organization/AegisX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshithrao20/leak-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeiraOMG0/s20_analysis_report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shawn-Nichol/Cybersecurity-Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omooii/Bond-Your-Promise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fiderail/fiderail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0v3rgod/medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `Xivizley/xivizley` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-security-radar` | GITHUB | IP-Datei 36d alt |
| `ticfinack/edr-graph` | GITHUB | IP-Datei 286d alt |
| `CTW2000/trust2-hotstuff-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D34THW4RN/DDoS-Skeleton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PROONGIT/Threat-Hunting-AI--MLOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulRasheed03/tripline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rafael-TOZATO/lab-malware-python-ransomware-keylogger-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `runfali/waf-log-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rafael-TOZATO/lab-brute-force-medusa-kali-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnsibleArtisan4711/it-betrieb-uebungen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalmjt/emerging-attackers` | GITHUB | Download-Fehler |
| `HandyDoctor/uban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BryceOB13/cutscene` | GITHUB | Größe: 0 IPs |
| `MaScoozie/SynapseTechLab-LabManagement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PumbaLP/CrowdSec-Smart-AbuseIPDB-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/tanstack-compromise-checker` | GITHUB | IP-Datei 201d alt |
| `0xelitesystem/permission-email-vs-spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelitesystem/email-spam-rule-scorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyeshaChughtaiIsMe/PasswordCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `42Destin/ioc-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgofferj/mailblocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwoitzik/terraform-azurerm-firewall-forced-tunneling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BudhraniM/ai-cybersecurity-incident-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/harvesting-istrusted` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itstyren/LERC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PARTSI14/maritime-fortigate-it-ot-detections` | GITHUB | Größe: 0 IPs |
| `TeurisDev/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faisalcyberx/snort-wazuh-integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marciosaraujo/azure-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neilson-hub/manual-redes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CraftedSignal/threat-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samyxo-bv/ringwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ge0rgino/RustyCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainzonks/spoke` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArtistS24/blackbox-siem-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AixLnyt/8591-view-booster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tecno-consultores/RoSGrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `almericjenith16/login-attempt-limiter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bearyjd/couvre-feu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donxud/Cybersecurity-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diorjuraev/cybersecelite-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `barbacane-dev/parapet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Martinez-EvoX/HomeLab-Network-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cokovali10-sketch/SpectreShield` | GITHUB | IP-Datei 90d alt |
| `s-b-repo/i2cncit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Temucraft/mod-temucraft-account-wide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netztaucher/NT-Forensik-Repair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3589009-alt/RDPDefender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SH1FT-W/unifi-dreamrouter7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mortennordbye/lawless-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damien-delepine/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidthuong/webserver-ir-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberblob/SpamBayes_Rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/ultraguard` | GITHUB | IP-Datei 23d alt |
| `infrafence/infrafence-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/wp-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xCyberLiTech/SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-wordlist-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samebenezer-p/AegisGraph_CTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jerry-TechLearner/network-traffic-analysis-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whiteknightonhorse/provek` | GITHUB | IP-Datei 107d alt |
| `joaohenrique11/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Developmi/hardened` | GITHUB | IP-Datei 131d alt |
| `GH05T-HUNTER5/ziplips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mangesh-Bhattacharya/sdn-dos-dm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samtech-Network/SamTech-Wireshark-Traffic-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fanyicharllson/ethical-hacking-lab-01-recon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parler-haut-interagir-librement/reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thqcyberdivision/thqcyberdivision.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chopmob-cloud/algovoi-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/addon-gf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/addon-cf7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munifaomisi/SOC-CTI-Phishing-and-Account-Takeover-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elmahdaouia241-lang/uits-lab-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehmethirkali/simple-c-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luca-css/soc-automation-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiba-jl/soc-intelligent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tbortolossi/FW-Monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stukenov/spam-call-blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TanbirRamim/pr-doorman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanywst/brtc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `droleary/public-ipset` | GITHUB | Größe: 1 IPs |
| `zentinelproxy/zentinel-agent-ip-reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sujeetkumar122/corp-azure-enterprise-hub-spoke-topology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xbtMelchizedek/agentwork` | GITHUB | Größe: 0 IPs |
| `ig-labs/InfoGuard-Threat-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LostDiscipleAkaza/HawkEyes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shizukutanaka/Orange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyzzklk/Community-DDoS-and-Botnet-Malware-Archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samet-ari/edr-wazuh-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-agent-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalidas806/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaynegraham/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vertigosint/pivothunter` | GITHUB | Größe: 0 IPs |
| `namandhakad712/Mirage` | GITHUB | IP-Datei 9d alt |
| `jfqd/dnsbl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chopmob-cloud/algovoi-atb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobdjwilson/securityincident` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noareyenoar/zapproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HelixNewton/tuoni-android-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DallaSamuel/CyberJKD-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oluwatosinogunjimi/KQL-Query` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonathan-vella/azure-networking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxim/lsrules-gen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evil1morty/antibot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fslrm123/agent-passport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josephchay/gemini-spam-quantum-computing-research-proposals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nigelhorne/blacklist-milter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/rulehawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/ruleforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ernestdefoe/trust-levels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mangesh-Bhattacharya/soc-incident-response-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ar4bnet-MK/attack-inbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erikgraa/firewall-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STongeren/telco-cert-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rRon1n/vulcan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `torvi10997/iot-botnet-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marlboro62/ha-crowdsec-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marlboro62/ha-AbuseIPDB-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buildplan/cs-caddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SMSerg2000/LockWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamm2904/MTFLASH_TOOL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natancabral/brute-force-lab-resilience-tests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somethingwithproof/cloudflare-ufw-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aUpadhyay28/Cyber-Threat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veilleio/veille-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GinCz/Linux_Server_Public` | GITHUB | IP-Datei 112d alt |
| `getlarkwright/netip-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WinterGate-IC/WIC-MAD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cwit-ae/Verlux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sholovii/asuswrt-loe-power-monitor` | GITHUB | Größe: 0 IPs |
| `louay009/redefining-hacking-obsidian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sherifrahim/TFII` | GITHUB | IP-Datei 120d alt |
| `jesky1/orvyn-pass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AgreeableAK/wazuh-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GinCz/GinCz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/huo_jian_qiang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CR1MS0N-Operator/c4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ER723/soc-log-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DealAppSeo/hyperdag-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oweitman/ioBroker.fail2bancontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShashankS1011/Sentinel-IP` | GITHUB | IP-Datei 34d alt |
| `Vimal-Mudalagi/IoT-Security-Assessment-and-Lateral-Movement-Prevention` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `produckx/ESP32-S3_Apple_Juice_Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `systemslibrarian/crypto-lab-subverted-cipher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dominikhoefling/gapsio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OrangeBox-Labs/Wazuh` | GITHUB | IP-Datei 31d alt |
| `JhonCaleroArevalo/infrastructure-engineering-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cityssm/express-abuse-points` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NuhaAedh15/Cashback-Rewards-Optimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mariecreatee/logsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gioxx/spam-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulhiray04-vw/RecoverySeed-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CadWAF/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrCaiola/spam-call-lookup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ridaabbas000000-cloud/Active-Directory-Attack-Detection-using-Microsoft-Defender-for-Endpoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jejex0/tld-abuse-intel` | GITHUB | Größe: 0 IPs |
| `Ozark-Connect/unifi-network-app-categories` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedri77/edr-visual-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xbitx/DEDSEC_PROC-HACKER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodyTseng/fayan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clementcazes/mirai-botnet-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joe-shenouda/iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adlerre/mod_repudiator` | GITHUB | IP-Datei 79d alt |
| `sethosauruss/segmented-security-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tertiarycourses/C28-Security-and-Governance-for-AI-Agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratik982/wazuh-ssh-bruteforce-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khanu123/phishing-triage-automation` | GITHUB | Größe: 0 IPs |
| `Goodbytes-cyber/honeypot-observatory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `otoinobuo/waf-exclusion-loss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sidneypsilva/dio-simulacao-brute-force-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JakubMalisz/Simple_SSH_Brute_Force_Detector` | GITHUB | Größe: 0 IPs |
| `getahun-tech/ai-adversary-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ambilive-dev/ScanBackDoors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ql4b/terraform-aws-x402-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fennek115/Vitriol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladivostok1017/synaptics-impostor` | GITHUB | Größe: 0 IPs |
| `mciver87/aws-waf-wcu-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EAnge1o/skillloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Closegamer/btcpuzzle_snake_gpu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jandrescodes/Encriptacion_PHP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `visiongaiatechnology/gedefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nemesisatwork/threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nachiketsg5535-star/wazuh-snort-idps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zzmzm/tiyi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbotrtx/intrusion-detection-auto-blocking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allsmog/llm-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Auhgnetics/Firewall-Dropper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THANH-DAO-PTY-LTD/BIXSO-Social-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SlateGitOrg/scrubplan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tenthlook/panel-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackalex1/proxmox_Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yiheng8023/home-edge-bootstrap-public` | GITHUB | IP-Datei 143d alt |
| `brandupai/honeylock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eric-rolph/foley-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Melidovskiy/are-you-russian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xmp3/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/tor-ddos-wip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/firec2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Admin12121/venom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hvalero2001-commits/ARE` | GITHUB | IP-Datei 11d alt |
| `caixeta7/phishcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rundiz/device-cookies-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitalCyberSoft/glinet-sshkeymanagement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `winxtxrgit/loghunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibondarenko1/fortigate-lab-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaltonMcauliffe/Wireshark-Data-Exfiltration-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beliveedits/silence-cutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ITArtGuy/Security-Ops-Center-HomeLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luno-pr/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PriyankaDaggubati-png/siem-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xlondra/BasicBruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PriyankaDaggubati-png/cybersecurity-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Valentin-Auger-Laboratoire/poc-reseau-teleradiologie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TYFSADIK/netc2-isac-testbed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SniffCatDB/T-Pot-To-SniffCat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eris-Margeta/adventurevale-malware-analysis` | GITHUB | Größe: 3 IPs |
| `nishikawaakira/Shenron` | GITHUB | IP-Datei 103d alt |
| `Jasurbek2208/Rust-password-brute-force` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SUDARSHANCHAUDHARI/PortScanLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leandroer/KQL-Templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leandroer/Sentinel-Analytics-Rules` | GITHUB | IP-Datei 68d alt |
| `yechielb2000/niffler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WinSe7en/mist-userid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raxwqx/SIREN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kabelo3/Yellow-Cockatoo-Threat-Intelligence-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blueefalcon9/cmdjsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threadlinqs-cmd/intelthreadlinqs-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KhanAadil21/End-to-End-Threat-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sr00t3d/unwrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sr00t3d/scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyzzklk/amplifilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javier3822007/xcpe-mecool-km2plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedBM1099/azure-hub-spoke-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bunenjan/darkweb-guide-darkweb-anleitung-guide-darkweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-PY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-PHP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-Lua` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moritz-poth/CineMosaic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxbfnohom/malware-hunt-and-removal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `annapurnageeks/rathunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leshm0321/AI-Network-Protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WormW/codex2api-incident-2026-11` | GITHUB | Größe: 1 IPs |
| `gufranco/ip-vulture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tttaufiqqq/azure-private-link-dns` | GITHUB | Größe: 0 IPs |
| `kenmwara/threat-hunt-php2shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/sessionkind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nexurasecurity/nexura-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praveen22goal/DSA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hor1zonx64/ImmortalC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FaisalMT3/honeypot-attack-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trymhaak/Alert-Product-Mapping-XDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jaskaranbandral-07/Offensive-Defensive-Security-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashukr321/web-security-essentials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d4rkpr10r-Labs/licenselens` | GITHUB | IP-Datei 90d alt |
| `khalilammarr/Next-Generation_AI_Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fishing-agents/oneplus-coloros-oos-lineageos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frickl/rspamd-rcptwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willowswt/telegram-osint-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreij6/wingman-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SupaOhm/MA-ZeroPhish-Experiments` | GITHUB | IP-Datei 67d alt |
| `FFraud-com/ffraud-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JayHackPro/JaySift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazim/mudi7-cellscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberchitta/literate-monero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bulatme/WinIPBan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoC-MS/ALSO-Microsoft-Security-WindowsServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manojm2004/palo-alto-ngfw-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peteliao/btfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ranjilaleoni-svg/gsdnode-analysis` | GITHUB | Größe: 0 IPs |
| `mjvmsteixeira/wazuh-community-rulesets` | GITHUB | IP-Datei 67d alt |
| `qo/nyx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PremKPG/azure-hub-spoke-landing-zone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnonimusShamshiAlex/bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoangtuvungcao/hydra_botnet_p2p` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3xondev/optimizer-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anicommits/edge-evidence-graphs-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rpavlyuk/miktotik-block-login-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naseer-Abbas/Bash-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `barnabys-drew/tapwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gbao112025-alt/abuse-insight-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venom9974/throttle-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmichel2e-art/sauti-voice-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siddhushete/rapid-fire-broadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `j-dahl7/entra-device-code-phishing-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azudev4/repo-vet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IlhamXkyo/niwo-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `terminalcollective/feed-the-rat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siddarthb07/corvex` | GITHUB | IP-Datei 30d alt |
| `signorrayan/RustScanPy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grimh3xx/cr4ckreap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corifeo/VulnFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hauptem/F5-LTM-iRule-based-DoD-Banners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xulab-collective/VCut2DAW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrM002/NexusSwitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankitpipalia/rmx1901-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DecryptionKey/security-fundamentals-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hproxy-com/n8n-nodes-hproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkjoplin/palm-phone-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aethernetio/aether-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arian24b/wpguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JerryCauser/tcp-exists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredchilada/AL4-DropperURLs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pcranay/kaisa-firewall-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNITRONIX/tb520fu-unbrick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bugblunder/beacon-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/ShadowPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Taeyangmoon/azure-security-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oauramos/s26mini-lineageos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enrico0202/FireDoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestinyO-O/CageSight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ca7ai/Mirage-HoneyPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damnalee/CloudTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voidrelic-security/xworm-analysis-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arsalan-arshad/ai-act-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thesirix/BackDoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devinlaws50-wq/terraform-azure-hub-spoke-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmirAlpKocak/LoginRateLimit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertpakalns/tricko-assets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Notekunn/firewall-gitops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lexx1ngs/C2Panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marioclep/mikrotik-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baharerol/stealth-like-botnet-sna-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IsDerky/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lprm-ufes/Holoscope-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shahid-Wani/honey-globe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charlestephen/unifi-technitium-chunked-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poyrazK/faas` | GITHUB | Größe: 0 IPs |
| `sandbox-quantum/switch` | GITHUB | Größe: 0 IPs |
| `OpenVibers/OpenVibe.Mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CloudNativeWorks/elchi-archive` | GITHUB | IP-Datei 73d alt |
| `rknightion/sf2loki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulnwatch/sentinel-aura` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahuisme/w1700k-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `impsik/linux-central-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lore-Hex/quill-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apache/magpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nico-scheibe/xyntal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darknight11ish/Epic-Jarvis` | GITHUB | IP-Datei 60d alt |
| `KodeStar/audiosilo-meta-community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcunningham-infosec/tucker-payment-processing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NavneetDeshtaa/MATCHSTICK-Low-Latency-Order-Matching-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotbinKing/vast-ether` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `destroyer100-coder/geeta-university-discussion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draqo2337-cmd/faultflow` | GITHUB | Größe: 0 IPs |
| `Stoopids/fantasy-bball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dengjunqian2/word-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivamkr2212/Vokve-Backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Allen-Brian/rotas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninja0x01/oi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `winsznx/whistle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anshik011/uptoware-restaurant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PoulavBhowmick03/SplitFill` | GITHUB | Größe: 0 IPs |
| `fixasabyasachi-alt/auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshknnd1982/visionclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hollingswood/nfl-win-probability` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devantler-tech/ksail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bruha/prwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KartikGupta2007/aurafarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alidirani/terraform-aws-ecs-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaveEliranAssistant/a11ygate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foolish-dev/scythe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iceteaSA/unifi-ptz-better-patrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BeomyoonHeo/toss-front-stream-deck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Factory-AI/migrate-post-quantum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blackleets/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koikoi369/anyenspace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moab2486/mailer_hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarcelGuim/Office_hour_scheduler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adamlawcce-source/qnx-portwise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abderahim-14/Blockchain_project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `articlesmli/agentic_mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tazvera/tazvera-wallet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dean-plude/freemac` | GITHUB | Größe: 0 IPs |
| `princejain756/payproof-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavBitwise/davbitwise-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nhlakaniphomazibuko63-gif/backend-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `txtsamu/homelab-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mattmartinez/azimuth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AFG-design/FPL-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aymeris/nebula-os` | GITHUB | Größe: 0 IPs |
| `Neuralwiz/nyaninja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theopensrcguy/afya-njia-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `todayexam3112-commits/nammatha-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grezoo/AI_delta-p42` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanwal/Rent-A-Ride` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PolitCubes/MebetGuard` | GITHUB | Größe: 0 IPs |
| `xX-its-amit-Xx/functionfollowsform` | GITHUB | Größe: 0 IPs |
| `mcbelton/proofkin` | GITHUB | Größe: 0 IPs |
| `takenthatusernameis-collab/Ethical-Hacking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AJ277/enterprise-cybersecurity-operations-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murilobellatini/oncall-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SolomonisBlack/golden-vector-provenance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the-wilful-youth/Keyloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nasenov/homelab` | GITHUB | Größe: 0 IPs |
| `charangowdamd-cmd/Crupa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theyappie/yappie-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZenoWangzy/zenoforge` | GITHUB | Größe: 0 IPs |
| `ClearGla88/HomeLynkMarketplace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victrvondoom/QNX-TWIG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `triageagent-dev/spot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/cordon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takiboti2/parkinsons-telemonitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kasymking/tsis01-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mostafaelshorbagyofficial/mohamed-elhagan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gutierrezsebasg/Kali-Purple-SOC-Ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Benja201/Taller__DevOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rohitamalraj/Curfew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rishij286/agent-qa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikolavladimirmilicevic/ttny` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cashorcardsir/fictional-waddle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafael-labs-dev/terminal-elite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aethersailor/Custom_OpenClash_Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mysteryzx09/Cybersecurity-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mnaomii/polihack-v20` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arkaone2026/arkaone-audioos-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thisbboya/klausum-otp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Agungagr/physical-hermes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,838 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,463 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,237 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 964 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 16,934 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,300 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,762 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,539 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,363 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,237 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 282 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 511 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 53,481 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,577 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,065 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,767 | 0.2% | 36 | 2026-07-05 |
| `xploits3c_vortex` | GITHUB | 348 | 68.1% | 21 | 2026-12-05 |
| `cbuijs_accomplist` | GITHUB | 110,730 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,066 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 499,127 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,928 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 79,265 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 330,815 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 247,835 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,439 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 3,768 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,097 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,643 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,318 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,908 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,148 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 471 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 157,385 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `solproxy_sol_free_proxy_list` | GITHUB | 725 | 90.5% | 11 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,906 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 23,568 | 0.9% | 9 | 2026-12-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,238 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 595,543 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 4 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 103 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,752 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 81 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 139 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 62,070 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 152,363 | 28.5% | 1 | 2026-11-29 |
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
| `cercatrova21_blocklist` | GITHUB | 9,758 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,709 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,125 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 48,321 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,326 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,076 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 204 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,802 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,246 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,062 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,005 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 447 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,736 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 345 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |

---
*Generiert: 2026-12-05 20:43 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 0.9 min |
| GitHub Fresh Discovery | 2.1 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 4.6 min |
| Code-Treffer | 0.1 min |
| Kandidaten bewerten | 8.4 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,350 |
| 3-Vorfilter | 6,156 |
| 4-Pruefplatz | 2,756 |
| 5-Bewertung | 1,352 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 308 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 214 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 133 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 107 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 106 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 82 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,098 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,730 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 816 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 179 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 146 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 114 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 2,756 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 1,087 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 138 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 99 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 7 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 6 |
| 5-Bewertung | abgelehnt: Proxy-Spiegel: N.N% schon bekannt (max. N%) | 4 |