# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 20:14 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **12785** |
| davon GitHub (Topics+Code) | **12615** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2416** |
| Tools/Libraries vor Eval gefiltert | **1186** |
| davon Hard-Reject (awesome-Liste etc.) | **183** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **4434** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **432** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **432** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **430** |
| Neu angenommene Feed-Dateien | **3** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **205** |
| Abgelehnte Repositories (dieser Run) | **430** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **208** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **174094** |
| SQLite-Refresh-Cache-Hits | **191/205** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **351** |
| IP-Datei veraltet (>21d, Proxy >5d) | **38** |
| Falsche Größe (<30 / >2,000,000 IPs) | **22** |
| Sonstige | **10** |
| Repo zu alt (>30d) | **8** |
| Overlap mit HQ-Feeds zu gering (<20%) | **3** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `ziyadnz_threat_intel_ip_feeds_blacklist_full` | [ziyadnz/threat-intel-ip-feeds](https://github.com/ziyadnz/threat-intel-ip-feeds) | GITHUB | 95,263 | 53.9% | 0.0% | 8 | 🆕 NEU |
| `fontaine_cloud_threat_intel` | [Fontaine-Cloud/threat-intel](https://github.com/Fontaine-Cloud/threat-intel) | GITHUB | 8,397 | 57.8% | 0.0% | 0 | 🆕 NEU |
| `anaveragebeing_openshield_blocklists` | [AnAverageBeing/openshield-blocklists](https://github.com/AnAverageBeing/openshield-blocklists) | GITHUB | 192,864 | 22.4% | 0.0% | 3 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramyarabdulrhaman/self-iot-ad-benchmark` | GITHUB | Zu alt: 38d |
| `MadhumithraaTS/adaptive-zero-day-honeypot` | GITHUB | IP-Datei 17d alt |
| `RageAlpha/AgentNIDS` | GITHUB | Zu alt: 56d |
| `fr9rx/PackGuard` | GITHUB | IP-Datei 34d alt |
| `nmit-1NT23CS267/Generative-AI-for-Automated-Cyber-threat-prediction-and-response` | GITHUB | Zu alt: 94d |
| `HimaruMuthuhansa-Dora/privacy-soc-pipeline` | GITHUB | Größe: 0 IPs |
| `ansari-in/iri-shield` | GITHUB | Zu alt: 62d |
| `archit7-beep/URBANTIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NitinTheGreat/Enigma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Staxxiepooh/IoT-Threat-Attribution` | GITHUB | Zu alt: 390d |
| `AneyShravani/Insider-Threat-Detection` | GITHUB | Zu alt: 61d |
| `thenudasahas2008/sentinel-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnujPatel089/sentinel-ai-soc-platform` | GITHUB | Zu alt: 101d |
| `ryan312-cpu/Log_Analysis_Suspicious_Activity_Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neoboii23/NISec-Firewall` | GITHUB | Zu alt: 78d |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `njuj/unmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THORCollective/HEARTH` | GITHUB | IP-Datei 126d alt |
| `adulau/the-art-of-pivoting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOpsNews/news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eschultze/phishstats-api-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zsazsa-project/zsazsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urlquery/urlquery-api-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whos-zycher/opsec-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chu0119/Pojun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spellshift/realm` | GITHUB | IP-Datei 1007d alt |
| `maxDcb/C2Implant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/C2TeamServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Z-Labs/bof-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YDHCUI/manjusaka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dn9uy3n/Modern-Red-Team-Infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SquidSec/SquidC5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Team-intN18-SoybeanSeclab/prtstrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberCoreAccess/BMHacker-Botnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burningwave/core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samsung/CredSweeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `librats/rats-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdfgjijkdtfh-cmyk/AQW-Packet-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdventDevInc/kudu` | GITHUB | IP-Datei 85d alt |
| `cyanfish/naps2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossappscollective/OSS-DocumentScanner` | GITHUB | IP-Datei 6d alt |
| `GamehunterKaan/AutoPWN-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tusharh619/advanced-ip-scanner-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i18next/i18next-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fabi019/hid-barcode-scanner` | GITHUB | IP-Datei 618d alt |
| `87owo/PYAS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Udayraj123/OMRChecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimulPiscator/AirSane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/oxo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manisandro/gImageReader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greenbone/openvas-scanner` | GITHUB | IP-Datei 122d alt |
| `margelo/react-native-vision-camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonaslejon/malicious-pdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wpscanteam/wpscan` | GITHUB | IP-Datei 2986d alt |
| `saraff-9EB1047A4BEB4cef8506B29BA325BD5A/Saraff.Twain.NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aiperceivable/apexe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0liverFlow/HookPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `John00-crypto/sbft-bip39-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `animir/node-rate-limiter-flexible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xPugal/fuzz4bounty` | GITHUB | IP-Datei 317d alt |
| `x90skysn3k/brutespray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanhauser-thc/thc-hydra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bernardladenthin/BitcoinAddressFinder` | GITHUB | IP-Datei 6d alt |
| `rtulke/AirJack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tuhinshubhra/CMSeeK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chkndrp/OneShot-Extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberRoute/bruter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rem01Gaming/OneShot-Termux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mferland/libzc` | GITHUB | IP-Datei 87d alt |
| `WithSecureOpenSource/chainsaw` | GITHUB | IP-Datei 749d alt |
| `calebevans/mulder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OISF/suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Root0ne/Malspark` | GITHUB | IP-Datei 23d alt |
| `SlimKQL/Detections.AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyb3rmik3/KQL-threat-hunting-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Privacy-Commons-Institute/chrome-mal-ids` | GITHUB | Größe: 0 IPs |
| `kunai-project/kunai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a2awais/Threat-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHSanaei/3x-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahanKenway/Freedom-V2Ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alireza0/s-ui` | GITHUB | IP-Datei 90d alt |
| `zhuhaiuk/free-nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shenaba/2s-ui` | GITHUB | IP-Datei 89d alt |
| `Barabama/FreeNodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoneKingCode/free-proxy-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peasoft/NoMoreWalls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirillskultan-art/Zemana-Threat-Defense-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmwengxing/CFPilot` | GITHUB | Größe: 0 IPs |
| `mheidari98/.proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeilaoMi/AutoMergePublicNodes-Optimized` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdibland/V2RayAggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahdi0024/ProxyCollector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhyrzt/xrat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tony-wang1990/laowang-sub-converter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2macapp/v2mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiddify/Hiddify-Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2dust/v2rayN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lunavaledev/muti_xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-NeXT-Project/NeXT-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skjolber/3d-bin-container-packing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sstklen/trump-code` | GITHUB | IP-Datei 259d alt |
| `joshspeagle/brutus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agourlay/zip-password-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anvaka/isect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xdea/tactical-exploitation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dawn-lc/ArchivePasswordTestTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahuisme/vps-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acepanel/panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crazy-max/docker-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertdebock/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SubleXBle/Fail2Ban-Report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonish/evebox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OISF/suricata-intel-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rulezet/rulezet-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrixs/ru_asn_prefixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mark99i/WinboxPatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cacti/plugin_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hotspotbilling/phpnuxbill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Csontikka/ha-mikrotik-extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sakib-m/IP-Prefix-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodePagol/ISP-Mikrotik-Billing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AthenaNetworks/mymate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `levi-xy/vantage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfrest/pfSense-pkg-saml2-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfrest/pfSense-pkg-RESTAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-tproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ukanth/afwall` | GITHUB | IP-Datei 2375d alt |
| `qoomon/docker-host` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anipaleja/nginx-defender` | GITHUB | IP-Datei 491d alt |
| `splify2/steer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FoobarOy/foomuuri` | GITHUB | IP-Datei 243d alt |
| `onyks-os/TransparentTorProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `black-desk/cgtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carloslack/KoviD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasserbdj96/hiphp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cvar1984/sussyfinder` | GITHUB | IP-Datei 32d alt |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mauricegift/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyScraper/ProxyScraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `Surfboardv2ray/TGParse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berkay-digital/Proxy-Scraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skillter/ProxyGather` | GITHUB | IP-Datei 141d alt |
| `papapapapdelesia/Emilia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yourworstnightmare1/proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/socks5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3proxy/3proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wzshiming/socks5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maximko/mullvad-socks-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tkzcfc/npipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techshield-tech/proxyv6-mmo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mezantrop/ts-warp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferama/rospo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erebe/wstunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hgoldfish/qtnetworkng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TechnitiumSoftware/TechnitiumLibrary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airbus-seclab/soxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sauravrao637/oproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokyoxpa3/5G-Proxy-Pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Decodo/Decodo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jackarain/proxy` | GITHUB | IP-Datei 954d alt |
| `spacemeowx2/rabbit-digger-pro` | GITHUB | IP-Datei 1646d alt |
| `fastfire/deepdarkCTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devops-ia/helm-opencti` | GITHUB | IP-Datei 447d alt |
| `ThreatRecall/zettelforge` | GITHUB | IP-Datei 228d alt |
| `ssnkhan/adversarial-threat-modelling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gripebomb/ThreatDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stnolting/neorv32-setups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AynOps/AynOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `curated-intel/Initial-Access-Broker-Landscape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre-attack/attack-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axi0mX/ipwndfu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kholia/airspy-utils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r3vn/badKarma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eleemosynator/writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aappleby/smhasher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scrapbird/sarlacc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zodiacon/AllTools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shieldfy/API-Security-Checklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CCob/SweetPotato` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `byt3bl33d3r/OffensiveNim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecurityRiskAdvisors/TALR` | GITHUB | IP-Datei 2859d alt |
| `MicrosoftDocs/microsoft-365-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `o-o-overflow/dc2019q-ooops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bashfuscator/Bashfuscator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DissectMalware/PySameSame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lief-project/LIEF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Grayhat-Co/hacker-tracker-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Glorf/lear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trailofbits/sinter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossf/scorecard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `knight0x07/pyc2bytecode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/turbinia` | GITHUB | IP-Datei 144d alt |
| `DNSCrypt/dnscrypt-resolvers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bohops/WSMan-WinRM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IGRSoft/KisMac2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cryfs/cryfs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epi052/recon-pipeline` | GITHUB | IP-Datei 2417d alt |
| `sad0p/d0zer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klezVirus/CheeseTools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Viralmaniar/Remote-Desktop-Caching-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boy-hack/hack-requests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niemand-sec/AntiCheat-Testing-Framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgreen27/Powershell-IR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ScorpionesLabs/DVS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helviojunior/shellcodetester` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merces/pev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JuxhinDB/OOB-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `facebookresearch/Cupcake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arc-depth/arc-depth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielguillaumont/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salihcantekin/ruvio` | GITHUB | IP-Datei 40d alt |
| `Rakshit1606/PhishSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fuyuki0/unlimitedpipe-feeds` | GITHUB | Größe: 0 IPs |
| `korkmazgozC/scanfend-browserguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jjatk/Botpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratham-1002-adg/fmhy-blocklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shrey1-1/alfred` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dihniel/IP-Information-Collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soderlind/jev-comment-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `St4Isy/HomeSOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smithdavedesign/botchelor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxyproinsight/omeganexus-fresh-proxy-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khanu123/phishing-triage-automation` | GITHUB | Größe: 0 IPs |
| `joelstephen97/scamshield-feed` | GITHUB | IP-Datei 91d alt |
| `sepiol026-wq/Kestrel` | GITHUB | Größe: 0 IPs |
| `Khanu123/threat-hunting-case-files` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CankayaUniversity/ceng-407-408-2026-2027-A-Zero-Trust-Policy-Proxy-and-Anomaly-Detection-Gateway-for-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gbrooks90/Forever-Blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ourostack/housesitter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexisdevise/payment-gateway-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CherrugDeveloper/omniroute-bandit-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmadakhan/Product-Threat-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eng-shalaby/email-spam-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albond/InverterScout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoJammin/Cloud-Security-Engineering-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icarogabrielc85-ai/ip-scan-igt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmahmud/proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siiick-brain/Vigil-SOC-Lab` | GITHUB | Größe: 0 IPs |
| `rumaiiis/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fuchsiaovercover/Fuchsiaovercover.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tempest-Solutions-Company/threat-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConquerorFlameHose/ConquerorFlameHose.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootsiemen/loophole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aksh-19/genetic-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoldDragonfly/HoldDragonfly.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazar-A00030464/firewall-auth-log-investigation` | GITHUB | Größe: 0 IPs |
| `grep999/ramshield` | GITHUB | Größe: 0 IPs |
| `sortcyclecultivate/sortcyclecultivate.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ak4cse/DigitVision-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solproxy/sol-free-proxy-list` | GITHUB | Proxy-Spiegel: 95.2% schon bekannt (max. 95%) |
| `Pulseinhypnotize6/Pulseinhypnotize6.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LimitDentist/LimitDentist.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucasrolim96/dio-lab-bruteforce-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KaiDeWitzka/fox_netmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/Gnyida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LouseApplaud/LouseApplaud.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Natureiecycle/Natureiecycle.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MetropolisCaliph/MetropolisCaliph.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esoadamo/micro-cti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyerderenergy/Destroyerderenergy.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Codezumriddle/Codezumriddle.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ultracluplaza/Ultracluplaza.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BarrierRanger/BarrierRanger.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StuccoHealerPulse/StuccoHealerPulse.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mciver87/aws-waf-wcu-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RetroBusinessSieve/RetroBusinessSieve.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LaneSeaCompress/LaneSeaCompress.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatronMarina/PatronMarina.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slatewindstitch/slatewindstitch.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adz1DoubleD/crypto-scanner-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voluhar-hub/blocklists-public` | GITHUB | Klon-Verdacht: 99.8% |
| `ALANDVO/threat-intel-analyzer-alan-vo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apexsupplierdash/apexsupplierdash.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anysda/ai-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SurgeNoteRecord/SurgeNoteRecord.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedatvaksry53/mtproto-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oznurakaro04/telegram-proxy-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CraftsmanStage/CraftsmanStage.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mKs2609/casewright` | GITHUB | Größe: 0 IPs |
| `ferhatacer90/mtproxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NucleusStarfishOrbit/NucleusStarfishOrbit.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XTM-One-Platform/xtm-one` | GITHUB | Größe: 0 IPs |
| `Planetkacreate/Planetkacreate.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DiscordControl/DiscordControl.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgmtproxy/mtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secwexen/security-playbooks` | GITHUB | IP-Datei 146d alt |
| `tankwindhallway89/tankwindhallway89.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberViewTools/CyberView` | GITHUB | Größe: 0 IPs |
| `FacetBackerPlain/FacetBackerPlain.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `savagebuilderfall52/savagebuilderfall52.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suryadev-sm/free-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeraldMetro13/HeraldMetro13.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QuakePrinceTie/QuakePrinceTie.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phasekrafortress/Phasekrafortress.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BeastDistributor/BeastDistributor.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c0de-ch/mikrotik-nms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpecterLegendCutter/SpecterLegendCutter.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `name-8391-settled/ScanGuard-Multi-Engine-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chambervemoon/Chambervemoon.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwoitzik/homelab-infrastructure` | GITHUB | IP-Datei 44d alt |
| `BurrowTrailHub/BurrowTrailHub.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shrutimalik123/ai-incident-response-change-healthcare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TunnelHelpNotice/TunnelHelpNotice.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NadirGrubBraid/NadirGrubBraid.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KyojurosBestFan/risk-net-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SenseiPrincipalLabel/SenseiPrincipalLabel.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EveningKaiser/EveningKaiser.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RakTikoo/skillscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Screwgretrimmer/Screwgretrimmer.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llm011/buddy-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skintonesoul/skintonesoul.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akramxonkiyomov-ctrl/mmtb-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eshin087/gcdRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vectorclasschange/vectorclasschange.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeechVanquish/LeechVanquish.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanquisherladyjump/vanquisherladyjump.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikrabaser/ai-cyber-attack-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NinjaBeeFactory/NinjaBeeFactory.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidborzek/suho` | GITHUB | IP-Datei 130d alt |
| `marko812-52/varta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stringrealmdone/stringrealmdone.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pie-with-jam/PulseProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrgluek/passage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vicecheengage/Vicecheengage.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crossagentpier/crossagentpier.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CheetahCupola/CheetahCupola.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpitfireTN/RoFGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConjurerRegenerate/ConjurerRegenerate.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tagoletta/Fed0gaT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scoope3/groundwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Michaelhoang8/packet-porch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irfanpradya/phishguard-ai-nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxnorris01-bot/portfolio-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgzones/apt-cacher-rs` | GITHUB | Größe: 0 IPs |
| `Yash19k/small-hotel-lan-packet-tracer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HammerTime19/intel60` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Infinitum-IT/IOAs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prabhath-de/AWS_Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.SDK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.openapiclientutil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Corey-rp/job-feed-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alessandromatera/lanowl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julioliraup/AT` | GITHUB | Größe: 0 IPs |
| `rix4uni/medium-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnnusShahzad/Threadline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ojasvi-Poonia/Tracebait` | GITHUB | Größe: 3 IPs |
| `bansheedreamfigure/bansheedreamfigure.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LookoutAkatsuki27/Norton-Password-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gentlekapath/Gentlekapath.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielguillaumont/blink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatrolGatorTreat/PatrolGatorTreat.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RioMMO/ProxyFree` | GITHUB | Proxy-Rohscan: 12.3% Cloudflare-IPs (max. 3%) |
| `trio666/proxy-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austinhttps/ndrcapstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcasrom/zona-gris-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector` | GITHUB | Größe: 1 IPs |
| `soenneker/soenneker.clamav.linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryanguenthner/365` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/draco-insomnis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiyokoSauna37/honeypot-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boukdair/N-IPS-Suricata-RandomForest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sylvanaswindrunner-proxy/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `SoraaaID/proxy-scraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `milahu/hocr-files-template-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IT-Space-ltd/Arktos-Desktop` | GITHUB | Größe: 0 IPs |
| `burningwave/json` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevinb361/routeros-inspector-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersparks/Threat-Intel-Feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bzd/thost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tiberious01/threat-intel-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkwall-dev/inkwall` | GITHUB | Größe: 0 IPs |
| `sandeepmothukuri/sandeepmothukuri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Huigenp6/QRScanKing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiyanoShihoo/camty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fadouse/clash-threat-intel` | GITHUB | Overlap zu gering: 0.0% |
| `siriandrino/vulnscope-local-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `21e8-miner/idiot-flow-bourse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `share-daily/node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `companionintelligence/Companion-Scan` | GITHUB | Größe: 0 IPs |
| `coo-quack/vigilant-heron` | GITHUB | IP-Datei 35d alt |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie anaveragebeing_openshield_blocklists |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `otoinobuo/waf-exclusion-loss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DNSZLSK/muad-dib` | GITHUB | IP-Datei 24d alt |
| `17-of-12/fleet-filter` | GITHUB | Größe: 0 IPs |
| `bropines/rdpanel` | GITHUB | IP-Datei 44d alt |
| `13-Prabhat/flowsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mihaicata/intel` | GITHUB | Größe: 0 IPs |
| `morawskidotmy/youtube-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `houssainjacoum91-hue/AI-Phishing-Email-Detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeizerSec/KeizerSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/resolvers` | GITHUB | Overlap zu gering: 0.1% |
| `FAlhumaid/DFIR_Radar_RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EchoDev7/Mikrozia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucasdlg5/ArgusBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AgreeableAK/wazuh-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobertoDeLaCamara/Cognitive-Intrusion-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.runners.openapiclient` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `developingchet/blocklist-abuseipdb-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uzbatsu-beep/Modbus_SCANNER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vo1dfull/security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `houssainjacoum91-hue/AI-WAF-Python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zany4r/maa` | GITHUB | Größe: 0 IPs |
| `Denisyoya/Proxy-List-Gamt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huyrick/phish-guardian-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprotest/protest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J2K0000/wp_security_ForSure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teakowa/blockhole` | GITHUB | IP-Datei 131d alt |
| `Dahono-com/free-proxy-list` | GITHUB | Proxy-Spiegel: 96.9% schon bekannt (max. 95%) |
| `gravion-ux/rulebench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TM-threemavithana/SOC-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krampus6339/blue-team-espionage-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/Pranith-Jain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `womanpower763-cell/Threat-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `basher83/Omni-Scale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kosty-cloud/kosty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryangodburn/llm-honeypot-ssh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grbqq/rulekit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KnudsenMorten/SecurityInsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securenza/SecurityFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suseheule-boop/file-typology-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_asteroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestroyerComply8/registry-health-scanner-utility-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `fontaine_cloud_threat_intel` | GITHUB | 8,397 | 57.8% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 20:14 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 13.8 min |
| GitHub Fresh Discovery | 5.0 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 1.5 min |
| Kandidaten bewerten | 2.5 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,813 |
| 3-Vorfilter | 7,679 |
| 4-Pruefplatz | 4,659 |
| 5-Bewertung | 433 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 445 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 376 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 187 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 106 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 102 |
| 1-Suche | Ausschluss-Stichwort 'country' | 98 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 4,428 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,493 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 1,003 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 220 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 216 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 181 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 4,659 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 351 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 38 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 22 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 8 |
| 5-Bewertung | abgelehnt: Proxy-Spiegel: N.N% schon bekannt (max. N%) | 6 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 3 |