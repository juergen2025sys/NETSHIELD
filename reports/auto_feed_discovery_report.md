# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 22:46 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 10 |
| Kandidaten gesamt | **12748** |
| davon GitHub (Topics+Code) | **12578** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2418** |
| Tools/Libraries vor Eval gefiltert | **1155** |
| davon Hard-Reject (awesome-Liste etc.) | **182** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **4439** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **405** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **405** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **403** |
| Neu angenommene Feed-Dateien | **3** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **217** |
| Abgelehnte Repositories (dieser Run) | **403** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **220** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **174561** |
| SQLite-Refresh-Cache-Hits | **212/217** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **308** |
| IP-Datei veraltet (>21d, Proxy >5d) | **50** |
| Repo zu alt (>30d) | **20** |
| Falsche Größe (<30 / >2,000,000 IPs) | **19** |
| Sonstige | **5** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `armor_64_rosenritter` | [Armor-64/RosenRitter](https://github.com/Armor-64/RosenRitter) | GITHUB | 109,890 | 28.5% | 0.0% | 1 | 🆕 NEU |
| `armor_64_rosenritter_ipv4last30` | [Armor-64/RosenRitter](https://github.com/Armor-64/RosenRitter) | GITHUB | 94,919 | 53.4% | 0.0% | 1 | 🆕 NEU |
| `enendugodwin_threat_intelligence_platform` | [Enendugodwin/Threat-Intelligence-Platform](https://github.com/Enendugodwin/Threat-Intelligence-Platform) | GITHUB | 14,211 | 48.5% | 0.0% | 1 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arelove/goliath-siem` | GITHUB | IP-Datei 63d alt |
| `a-oneil/IntelFeed` | GITHUB | IP-Datei 59d alt |
| `pipelab-org/pipelock` | GITHUB | IP-Datei 133d alt |
| `Whispergate/InfraGuard` | GITHUB | Zu alt: 38d |
| `eded333/TheFuckingList` | GITHUB | Zu alt: 1653d |
| `meddle-connect/jev-fault-diagnosis-poc` | GITHUB | IP-Datei 65d alt |
| `tomkabel/tomabel.ee` | GITHUB | IP-Datei 53d alt |
| `GrupoANDevelopment-m/github-integration` | GITHUB | Zu alt: 38d |
| `PaloAltoNetworks/Unit42-timely-threat-intel` | GITHUB | IP-Datei 115d alt |
| `DauphinDM/snobble-Discord-Server-Bot` | GITHUB | Zu alt: 83d |
| `OrderofChaos33/SINCOR2` | GITHUB | IP-Datei 48d alt |
| `redhat-best-practices-for-k8s/telco-bot` | GITHUB | IP-Datei 317d alt |
| `shizukutanaka/Muten` | GITHUB | IP-Datei 141d alt |
| `kicka5h/tf-modules` | GITHUB | Zu alt: 249d |
| `Sucuri/sucuri-wordpress-plugin` | GITHUB | Zu alt: 46d |
| `UninvitedActivity/UninvitedActivity` | GITHUB | Zu alt: 138d |
| `zebpalmer/dns_blocklists` | GITHUB | Zu alt: 479d |
| `islippers/claudeguard` | GITHUB | Zu alt: 247d |
| `sh1vmani/wp-reaper` | GITHUB | Zu alt: 203d |
| `insightglacier/Dictionary-Of-Pentesting` | GITHUB | Zu alt: 1227d |
| `Aetherinox/csf-firewall` | GITHUB | IP-Datei 422d alt |
| `pengelana/blocklist` | GITHUB | Größe: 0 IPs |
| `tennc/fuzzdb` | GITHUB | Zu alt: 2002d |
| `WordpressPluginDirectory/sucuri-scanner` | GITHUB | Zu alt: 45d |
| `vmware-labs/attack-surface-framework` | GITHUB | Zu alt: 922d |
| `RealCrazyAnonymous/Filter-Lists` | GITHUB | IP-Datei 109d alt |
| `vu-aml/adlib` | GITHUB | Zu alt: 2971d |
| `shounak-de/misc-scripts` | GITHUB | Zu alt: 3324d |
| `maus-me/minecraft_scanners` | GITHUB | Zu alt: 790d |
| `breachnode/log-triage-tool` | GITHUB | Größe: 1 IPs |
| `kwiecien-rafal/histamine-fighter` | GITHUB | Zu alt: 70d |
| `shounak-de/iblocklist-loader` | GITHUB | Zu alt: 3462d |
| `Lleooli/authlog-sentinel` | GITHUB | Zu alt: 76d |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `njuj/unmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/obstracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THORCollective/HEARTH` | GITHUB | IP-Datei 126d alt |
| `777genius/social-monitor` | GITHUB | IP-Datei 120d alt |
| `RavinduRathnayaka/LiveThreatMap-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `kdfgjijkdtfh-cmyk/AQW-Packet-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burningwave/core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samsung/CredSweeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `librats/rats-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `x90skysn3k/brutespray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `John00-crypto/sbft-bip39-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `animir/node-rate-limiter-flexible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xPugal/fuzz4bounty` | GITHUB | IP-Datei 317d alt |
| `bernardladenthin/BitcoinAddressFinder` | GITHUB | IP-Datei 6d alt |
| `vanhauser-thc/thc-hydra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rtulke/AirJack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tuhinshubhra/CMSeeK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chkndrp/OneShot-Extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberRoute/bruter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `random-robbie/bruteforce-lists` | GITHUB | IP-Datei 2350d alt |
| `Rem01Gaming/OneShot-Termux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mferland/libzc` | GITHUB | IP-Datei 87d alt |
| `WithSecureOpenSource/chainsaw` | GITHUB | IP-Datei 749d alt |
| `Bert-JanP/Hunting-Queries-Detection-Rules` | GITHUB | IP-Datei 1231d alt |
| `calebevans/mulder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Root0ne/Malspark` | GITHUB | IP-Datei 23d alt |
| `SlimKQL/Detections.AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyb3rmik3/KQL-threat-hunting-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Privacy-Commons-Institute/chrome-mal-ids` | GITHUB | Größe: 0 IPs |
| `kunai-project/kunai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a2awais/Threat-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdibland/V2RayAggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhuhaiuk/free-nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeilaoMi/AutoMergePublicNodes-Optimized` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alireza0/s-ui` | GITHUB | IP-Datei 90d alt |
| `MHSanaei/3x-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahdi0024/ProxyCollector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peasoft/NoMoreWalls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirillskultan-art/Zemana-Threat-Defense-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mheidari98/.proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahanKenway/Freedom-V2Ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shenaba/2s-ui` | GITHUB | IP-Datei 89d alt |
| `Barabama/FreeNodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoneKingCode/free-proxy-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmwengxing/CFPilot` | GITHUB | Größe: 0 IPs |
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
| `GhostTroops/scan4all` | GITHUB | IP-Datei 1170d alt |
| `0xdea/tactical-exploitation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dawn-lc/ArchivePasswordTestTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahuisme/vps-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acepanel/panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crazy-max/docker-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertdebock/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SubleXBle/Fail2Ban-Report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonish/evebox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rulezet/rulezet-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrixs/ru_asn_prefixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `travisghansen/kubernetes-pfsense-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mauricegift/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `papapapapdelesia/Emilia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyScraper/ProxyScraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `Surfboardv2ray/TGParse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berkay-digital/Proxy-Scraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `Skillter/ProxyGather` | GITHUB | IP-Datei 141d alt |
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
| `ayxkaddd/Osint-ToolKit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BloodHoundAD/SharpHound3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `postrequest/link` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Microsoft/WinDbg-Samples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `curi0usJack/ADImporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robinhouston/image-unshredding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheBinitGhimire/NtHiM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/MISP-sizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wenzel/oswatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NettleSec/TriOp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcfontana/ContentSharing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hunters-forge/notebooks-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maddiestone/ConPresentations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soffensive/windowsblindread` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infosecn1nja/MaliciousMacroMSBuild` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mez-0/CSharpWinRM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jserv/MazuCC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JavierOlmedo/OWASP-Calculator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pe3zx/my-infosec-awesome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bytebutcher/decoder-plus-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h2hconference/2018` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Paradoxis/StegCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielbohannon/Invoke-CradleCrafter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Graylog2/graylog-guide-snort` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoogleChrome/puppeteer` | GITHUB | IP-Datei 202d alt |
| `aptnotes/tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/BitsParser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojtabaTajik/Robber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepseagirl/degoogle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PSKeePass/PoShKeePass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PortSwigger/portable-data-exfiltration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mullender/python-ntlm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gtworek/PSBits` | GITHUB | IP-Datei 697d alt |
| `atc-project/atc-react` | GITHUB | IP-Datei 2258d alt |
| `secvisogram/secvisogram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fox-it/aclpwn.py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a13xp0p0v/kconfig-hardened-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbousseaden/Panache_Sysmon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jobertabma/virtual-host-discovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrphrazer/hitb2021ams_deobfuscation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smithdavedesign/botchelor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `braaten-stack/tryggsystems-blocklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r4y79/ti-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arc-depth/arc-depth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.SDK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberViewTools/CyberView` | GITHUB | Größe: 0 IPs |
| `kayitsang1/mail-blacklist` | GITHUB | IP-Datei 53d alt |
| `dan2022005/Multi-Agent-SOAR-Wazuh-n8n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ian-Lusule/Proxies-GUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhriz-requiem/alice-shimada-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `futuretechlc-pixel/lan-scanner-android` | GITHUB | IP-Datei 13d alt |
| `hajarbaais/c2-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxharris1/factory` | GITHUB | Größe: 0 IPs |
| `Abolfazl-bagheri/Lbank_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dolukadehiterstut/rmap` | GITHUB | Größe: 0 IPs |
| `dataatsky/Agentic-BOM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SirGoldenTaco/agoldendiagnose-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaid-akroush/mcp-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anne-LaureS/Kubernetes-Kind-HA-Lab` | GITHUB | IP-Datei 103d alt |
| `Mattronix7200/MalwardVPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tempest-Solutions-Company/threat-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmahmud/proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Screwgretrimmer/Screwgretrimmer.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utkuvolkanuzunhan/MCP-vol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linkoge/Linko-Bot-Boss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skintonesoul/skintonesoul.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kieran-gannon/cowrie-ioc-feeds` | GITHUB | Größe: 8 IPs |
| `vectorclasschange/vectorclasschange.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solproxy/sol-free-proxy-list` | GITHUB | Proxy-Spiegel: 95.6% schon bekannt (max. 95%) |
| `tqk2811/TqkLibrary.Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeechVanquish/LeechVanquish.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanquisherladyjump/vanquisherladyjump.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ql4b/terraform-aws-x402-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NinjaBeeFactory/NinjaBeeFactory.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stringrealmdone/stringrealmdone.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vicecheengage/Vicecheengage.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crossagentpier/crossagentpier.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CheetahCupola/CheetahCupola.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConjurerRegenerate/ConjurerRegenerate.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fuchsiaovercover/Fuchsiaovercover.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConquerorFlameHose/ConquerorFlameHose.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoldDragonfly/HoldDragonfly.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sortcyclecultivate/sortcyclecultivate.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pulseinhypnotize6/Pulseinhypnotize6.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LimitDentist/LimitDentist.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XTM-One-Platform/xtm-one` | GITHUB | Größe: 0 IPs |
| `LouseApplaud/LouseApplaud.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lwazin083-bot/Azure-Sentinel-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devsoftx/local-firewall-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Natureiecycle/Natureiecycle.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MetropolisCaliph/MetropolisCaliph.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlienatedAliens/epistemic-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyerderenergy/Destroyerderenergy.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xnothings/tools-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilweitzel/xfeeds` | GITHUB | Klon-Verdacht: 96.3% |
| `Codezumriddle/Codezumriddle.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kochurin/telegram-mtproto-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ultracluplaza/Ultracluplaza.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grep999/ramshield` | GITHUB | Größe: 0 IPs |
| `BarrierRanger/BarrierRanger.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StuccoHealerPulse/StuccoHealerPulse.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RetroBusinessSieve/RetroBusinessSieve.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MFSGA/Chimera_Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LaneSeaCompress/LaneSeaCompress.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatronMarina/PatronMarina.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slatewindstitch/slatewindstitch.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apexsupplierdash/apexsupplierdash.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `overcuriousity/effractor` | GITHUB | IP-Datei 59d alt |
| `PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector` | GITHUB | Größe: 1 IPs |
| `SurgeNoteRecord/SurgeNoteRecord.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CraftsmanStage/CraftsmanStage.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NucleusStarfishOrbit/NucleusStarfishOrbit.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Planetkacreate/Planetkacreate.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DiscordControl/DiscordControl.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tankwindhallway89/tankwindhallway89.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladivostok1017/synaptics-impostor` | GITHUB | Größe: 0 IPs |
| `FacetBackerPlain/FacetBackerPlain.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neesenk/model-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `savagebuilderfall52/savagebuilderfall52.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suryadev-sm/free-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpecterLegendCutter/SpecterLegendCutter.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chambervemoon/Chambervemoon.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BurrowTrailHub/BurrowTrailHub.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobertoDeLaCamara/Cognitive-Intrusion-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TunnelHelpNotice/TunnelHelpNotice.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NadirGrubBraid/NadirGrubBraid.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SenseiPrincipalLabel/SenseiPrincipalLabel.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EveningKaiser/EveningKaiser.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndyMcLeod/ASV-Console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhc316/astrbot_plugin_listening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harperaa/ai-cyber-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pie-with-jam/PulseProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anT0ny54/dnscrypt-doh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Belovida/blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `overcuriousity/peephole` | GITHUB | IP-Datei 56d alt |
| `aghdetngf/cybervault-cve-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HammerTime19/intel60` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Master-AI-007/ai-link-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chicken187Nice/Meine-Werkbank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pbump/ct-news-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgzones/apt-cacher-rs` | GITHUB | Größe: 0 IPs |
| `greenblacked/ops-toolbox` | GITHUB | IP-Datei 38d alt |
| `alegarsan11/nftables-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rube-heap-2/BruteForcePanels-Multi-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RioMMO/ProxyFree` | GITHUB | Proxy-Rohscan: 11.2% Cloudflare-IPs (max. 3%) |
| `HishamAbed/trawiq-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CallesnikovProduction/onionall-github-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SharheeSaad/Cybersecurity-Log-Analyzer-Threat-Triage-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anzaca0330-pixel/AndreTaker-BabaYaga-Core-CyberDefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprotest/protest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/mecfeedmcp` | GITHUB | Größe: 0 IPs |
| `magda-uk/malware-triage-lab` | GITHUB | Größe: 0 IPs |
| `Vishruti-USC/ASTE-577-Term-Project-on-EDL-Flight-Controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.httpclients` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `photontrooperrise/Webroot-Wifi-Security-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sovereigninfralab/headgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rovero/experienced-jobs-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vitorius-Crazy-Alchemy/Crazy-Alchemy-AV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/rustpanosmcp` | GITHUB | Größe: 0 IPs |
| `vedatvaksry53/mtproto-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oznurakaro04/telegram-proxy-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferhatacer90/mtproxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgmtproxy/mtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exploitcartel/c2-communication-investigation-writeup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QuakePrinceTie/QuakePrinceTie.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phasekrafortress/Phasekrafortress.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BeastDistributor/BeastDistributor.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johannesths/agent-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/network-pcap-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcossantos200480/Simulando-um-Malware-de-Captura-de-Dados-Simples-em-Python-e-Aprendendo-a-se-Proteger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuhammadUsamaMX/Free-Proxy-Hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/i2cncit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdalrahmantawfiqsultan/malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_asteroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tertiarycourses/TGS-2023039344-AI-for-IT-Security-Professionals` | GITHUB | Größe: 0 IPs |
| `Tagoletta/Fed0gaT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DimiDr0l/telegram-proxy-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oenrico/mikrotik-blacklist` | GITHUB | Größe: 25 IPs |
| `emmanuelgjr/genai_incidents` | GITHUB | IP-Datei 149d alt |
| `esutwo/EdTechBlockFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donxud/Cybersecurity-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Therealwh/MTPproxyLIST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.openapiclientutil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.runners.openapiclient` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyperpolymath/safe-brute-force` | GITHUB | IP-Datei 124d alt |
| `Developmi/caddy-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pipelab-org/agent-egress-bench` | GITHUB | IP-Datei 168d alt |
| `rumaiiis/sentinel-defender-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `basriakkaya/kagebot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/evtx-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morawskidotmy/youtube-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SahilVakkani/CyberPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bonhold-tech/server-compliance-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nachtschatt3n/cberg-home-nextgen` | GITHUB | IP-Datei 68d alt |
| `kinshu7777/safepulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ella-Bakshi/ai-attacker-threat-research` | GITHUB | Größe: 6 IPs |
| `CharacterCockatoo/fw-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naigaxb-svg/virustotal-sql-sleuth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `REV3R5ED/PhishScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shitoxq/SOC-Threat-feeds-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enendugodwin/Threat-Intelligence-Platform` | GITHUB | Identischer Inhalt wie enendugodwin_threat_intelligence_platform |
| `chenzhihan1751-cyber/node-sub-zixf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BBBBBBBBBBBBBBQ/rss-sec-stix-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeraldMetro13/HeraldMetro13.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GnomeMan4201/GnomeMan4201` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamegunnerremain/Suricata-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliya-bashrc/SubZer0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iAm-182/cracksentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `aptwatcher_aptwatch` | GITHUB | 593,064 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,514 | 1.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_medium` | GITHUB | 9,847 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,351 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 112 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,988 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,418 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 102 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 107,830 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,967 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,721 | 69.0% | 4 | 2026-06-28 |
| `maximewewer_heimdallblocklists_prod_data_shield_ipv4_blocklist_aa` | GITHUB | 108,822 | 82.1% | 4 | 2026-11-29 |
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
| `armor_64_rosenritter` | GITHUB | 109,890 | 28.5% | 1 | 2026-11-29 |
| `armor_64_rosenritter_ipv4last30` | GITHUB | 94,919 | 53.4% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,211 | 48.5% | 1 | 2026-11-29 |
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
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,570 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 5,094 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 12,981 | 74.1% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs_blocklist_high` | GITHUB | 5,178 | 83.8% | 0 | 2026-11-29 |
| `tn3w_opendata` | GITHUB | 1,695 | 77.5% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 22:46 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| Discovery-Graph | 13.9 min |
| GitHub Fresh Discovery | 5.2 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 1.8 min |
| Kandidaten bewerten | 2.5 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,821 |
| 3-Vorfilter | 7,751 |
| 4-Pruefplatz | 4,578 |
| 5-Bewertung | 405 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 502 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 274 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 198 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 118 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 117 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 95 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 4,433 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,577 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 973 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 227 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 218 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 180 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 4,578 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 308 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 50 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 20 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 19 |
| 5-Bewertung | abgelehnt: Proxy-Spiegel: N.N% schon bekannt (max. N%) | 3 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 1 |