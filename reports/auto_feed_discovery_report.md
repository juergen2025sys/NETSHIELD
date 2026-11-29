# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 18:29 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 7 |
| Kandidaten gesamt | **12887** |
| davon GitHub (Topics+Code) | **12717** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2303** |
| Tools/Libraries vor Eval gefiltert | **637** |
| davon Hard-Reject (awesome-Liste etc.) | **193** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6795** |
| Vorfilter: DI-/IoC-Bibliotheken | **1** |
| EVAL-Kandidaten (nach Stratifizierung) | **385** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **385** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **384** |
| Neu angenommene Feed-Dateien | **5** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **187** |
| Abgelehnte Repositories (dieser Run) | **384** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **192** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **173996** |
| SQLite-Refresh-Cache-Hits | **184/187** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **260** |
| Repo zu alt (>30d) | **74** |
| IP-Datei veraltet (>21d, Proxy >5d) | **44** |
| Falsche Größe (<30 / >2,000,000 IPs) | **4** |
| Sonstige | **2** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `brandontroidl_blocklist_all_90d_v2` | [brandontroidl/blocklist](https://github.com/brandontroidl/blocklist) | GITHUB | 6,067 | 47.6% | 0.0% | 0 | 🆕 NEU |
| `brandontroidl_blocklist_all_60d` | [brandontroidl/blocklist](https://github.com/brandontroidl/blocklist) | GITHUB | 2,740 | 56.2% | 0.0% | 0 | 🆕 NEU |
| `blawoblowa_blackened_ip_list` | [blawoblowa/blackened](https://github.com/blawoblowa/blackened) | GITHUB | 1,775 | 40.3% | 0.0% | 0 | 🆕 NEU |
| `mrmarble_proxy_list` | [MrMarble/proxy-list](https://github.com/MrMarble/proxy-list) | GITHUB | 1,230 | 79.4% | 0.0% | 109 | 🆕 NEU |
| `mrmarble_proxy_list_http` | [MrMarble/proxy-list](https://github.com/MrMarble/proxy-list) | GITHUB | 476 | 12.8% | 0.0% | 109 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisco-joe/Intel-CoralPalace` | GITHUB | Zu alt: 907d |
| `phl0/MMDVM_HS_Dual_Hat` | GITHUB | Zu alt: 2233d |
| `bwack/KU-14194HB-RevB-KiCad` | GITHUB | Zu alt: 1828d |
| `kf0jvt/sonyhack` | GITHUB | Zu alt: 4182d |
| `EdissonMC/ProgrammingWithAPurpose` | GITHUB | Zu alt: 1529d |
| `zhaoj8333/data` | GITHUB | Zu alt: 88d |
| `agkaminski/Pocket265` | GITHUB | Zu alt: 1169d |
| `svaksha/pythonidae` | GITHUB | Zu alt: 1244d |
| `spiritLHLS/speedtest.net-CN-ID` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subpos/subpos_node` | GITHUB | Zu alt: 3950d |
| `DiscoStarslayer/XOSVP` | GITHUB | Zu alt: 2283d |
| `Jana-Marie/USB-LED-Otter` | GITHUB | Zu alt: 2535d |
| `staticintlucas/goldfish` | GITHUB | Zu alt: 355d |
| `Rich-Nelson/voron-stealthchanger-cmyk` | GITHUB | Zu alt: 79d |
| `sarnesjo/nearness` | GITHUB | Zu alt: 2498d |
| `sawaiz/artDecoEarrings` | GITHUB | Zu alt: 2403d |
| `citrus3000psi/Time-Sleuth` | GITHUB | Zu alt: 2085d |
| `rand-tech/GCC_IoT_research` | GITHUB | Zu alt: 1382d |
| `polpo/imagescribbler` | GITHUB | Zu alt: 630d |
| `analogdevicesinc/m1k-cad` | GITHUB | Zu alt: 4216d |
| `isaac879/2.5W-laser-gun` | GITHUB | Zu alt: 2826d |
| `Miceuz/PlantWateringAlarm` | GITHUB | Zu alt: 1272d |
| `arturo182/serpente_hw` | GITHUB | Zu alt: 2518d |
| `oskitone/four-step-octaved-sequencer` | GITHUB | Zu alt: 262d |
| `umd-lib/solr-textbook` | GITHUB | Zu alt: 811d |
| `rnplus/ESP8266-RELAYBOARD-V1` | GITHUB | Zu alt: 3922d |
| `lucedoriente/TI99-4A-internal-TIPI` | GITHUB | Zu alt: 42d |
| `hiddendevj/JDPackage` | GITHUB | Zu alt: 1819d |
| `rishiktiwari/powerbaby-100` | GITHUB | Zu alt: 446d |
| `FabioLolix/LinuxTimeline` | GITHUB | Zu alt: 355d |
| `xiaoli110/kvm_vm_setup` | GITHUB | Zu alt: 4122d |
| `mastrogippo/Prism-Core-DIN` | GITHUB | Zu alt: 2623d |
| `GalaxyGamingBoy/6502-Microcontroller` | GITHUB | Zu alt: 472d |
| `mathisschmieder/MMDVM_RPT_Hat` | GITHUB | Zu alt: 2253d |
| `ChartreuseK/ch375serial` | GITHUB | Zu alt: 865d |
| `geodezjafan/IOCs` | GITHUB | Zu alt: 712d |
| `biomimetics/imageproc_pcb` | GITHUB | Zu alt: 4603d |
| `Konjkov/QMC-snakemake-workflow` | GITHUB | Zu alt: 2639d |
| `Hanz-Tech/midi-adapter-hardware` | GITHUB | Zu alt: 2131d |
| `briandorey/RaspberryPiBarcodeScanner` | GITHUB | Zu alt: 3394d |
| `Astralis1409/VikramSat-RF-subsystem` | GITHUB | Zu alt: 470d |
| `woile/aws-cert` | GITHUB | Zu alt: 2057d |
| `Jana-Marie/OtterScreenAdapter` | GITHUB | Zu alt: 1154d |
| `mayermakes/MyGenWashy` | GITHUB | Zu alt: 323d |
| `0Zane/Nomad` | GITHUB | Zu alt: 121d |
| `rares9301/Proiect-TSC` | GITHUB | Zu alt: 226d |
| `4ryanwalia/Phishing-detection` | GITHUB | Zu alt: 296d |
| `Redstone1024/Fursuit-CylinderFan` | GITHUB | Zu alt: 523d |
| `PatrickBaus/LT3045_breakout` | GITHUB | Zu alt: 3153d |
| `felix-myrie/USBean` | GITHUB | Zu alt: 162d |
| `EmanuelKrabNL/Fishy8` | GITHUB | Zu alt: 40d |
| `danushk97/my_curl` | GITHUB | Zu alt: 1606d |
| `DhairyaAPImaster/60-Agni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcolag/AutoStory` | GITHUB | Zu alt: 2318d |
| `Nadoooor/SnakeHome` | GITHUB | Zu alt: 144d |
| `TKontu/ltc4368-2s-protector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JairoRB8/birds-x-poas` | GITHUB | Zu alt: 998d |
| `LtBrain/MuBook` | GITHUB | Zu alt: 473d |
| `NEOgHacking/Keyboadr` | GITHUB | Zu alt: 242d |
| `CubeShifter/flappy-birb` | GITHUB | Zu alt: 70d |
| `xore2/Luxion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YoussefAymanJo/Hubbly` | GITHUB | Zu alt: 178d |
| `bcancinov/4-channel-adc-module` | GITHUB | Zu alt: 529d |
| `Sadrita404/Hack-Boat` | GITHUB | Zu alt: 118d |
| `Mineinjava/ffellowship` | GITHUB | Zu alt: 526d |
| `wenbang24/volt` | GITHUB | Zu alt: 502d |
| `AinaSnow/FFXIV-Datamining` | GITHUB | Zu alt: 852d |
| `krishivjoshi219-collab/Ohara-75` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduardofilo/RG350_auto_ra_installer` | GITHUB | Zu alt: 697d |
| `tharejarehan0-a11y/Fleeboard` | GITHUB | Zu alt: 172d |
| `WRansohoff/STM32WB55Cx_minimal` | GITHUB | Zu alt: 2469d |
| `Keyaan-07/shen` | GITHUB | Zu alt: 100d |
| `cschethana03-hash/Kryptek` | GITHUB | Zu alt: 57d |
| `Ondulab/Sp3ctra_CIS_electronics` | GITHUB | Zu alt: 74d |
| `sarthakmmishra/macropad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dialgorithm/prosoma` | GITHUB | Zu alt: 87d |
| `dialgorithm/anorith` | GITHUB | Zu alt: 91d |
| `dialgorithm/vael` | GITHUB | Zu alt: 72d |
| `NeerajR18/version-dongle` | GITHUB | Zu alt: 94d |
| `cloudglides/apex` | GITHUB | Zu alt: 166d |
| `THORCollective/HEARTH` | GITHUB | IP-Datei 126d alt |
| `njuj/unmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fastfire/deepdarkCTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogsec/Hacking-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrwadams/attackgen` | GITHUB | IP-Datei 138d alt |
| `chadi0x/TheBigBrother` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoblerWorks-HQ/IRONSIGHT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 216d alt |
| `decoderloop/rust-malware-gallery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Securonix/AutonomousThreatSweeper` | GITHUB | IP-Datei 1276d alt |
| `vmkspv/lenspect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adulau/the-art-of-pivoting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninedter/pcap-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7WaySecurity/cloud_osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintph/threatintel-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YDHCUI/manjusaka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spellshift/realm` | GITHUB | IP-Datei 1007d alt |
| `chu0119/Pojun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Z-Labs/bof-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dn9uy3n/Modern-Red-Team-Infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/C2TeamServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SquidSec/SquidC5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/C2Implant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Team-intN18-SoybeanSeclab/prtstrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberCoreAccess/BMHacker-Botnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maurosoria/dirsearch` | GITHUB | IP-Datei 766d alt |
| `shadow1ng/fscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justcallmekoko/ESP32Marauder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wpscanteam/wpscan` | GITHUB | IP-Datei 2986d alt |
| `margelo/react-native-vision-camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greenbone/openvas-scanner` | GITHUB | IP-Datei 122d alt |
| `cyanfish/naps2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdventDevInc/kudu` | GITHUB | IP-Datei 85d alt |
| `jonaslejon/malicious-pdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5rahim/seanime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RetireJS/retire.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossappscollective/OSS-DocumentScanner` | GITHUB | IP-Datei 6d alt |
| `ramonvermeulen/whosthere` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `librats/rats-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manisandro/gImageReader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZupIT/horusec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marven11/Fenjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Udayraj123/OMRChecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GamehunterKaan/AutoPWN-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chuot/rdio-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i18next/i18next-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jflex-de/jflex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakobwilm/slstudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Symph0nia/CyberEdge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `87owo/PYAS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/oxo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohitcoder/hawk-eye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roccomuso/netcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimulPiscator/AirSane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0liverFlow/HookPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanhauser-thc/thc-hydra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `animir/node-rate-limiter-flexible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tuhinshubhra/CMSeeK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x90skysn3k/brutespray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `random-robbie/bruteforce-lists` | GITHUB | IP-Datei 2350d alt |
| `0xPugal/fuzz4bounty` | GITHUB | IP-Datei 317d alt |
| `bernardladenthin/BitcoinAddressFinder` | GITHUB | IP-Datei 6d alt |
| `John00-crypto/sbft-bip39-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chkndrp/OneShot-Extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rem01Gaming/OneShot-Termux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rtulke/AirJack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberRoute/bruter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mferland/libzc` | GITHUB | IP-Datei 87d alt |
| `OISF/suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WithSecureOpenSource/chainsaw` | GITHUB | IP-Datei 749d alt |
| `kunai-project/kunai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x783kb/Threat-Analysis-Handbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GossiTheDog/ThreatHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SlimKQL/Detections.AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f-bader/DefenderAndSentinelQueries` | GITHUB | IP-Datei 297d alt |
| `AtlasFO/Atlas-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2dust/v2rayN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bannedbook/fanqiang` | GITHUB | IP-Datei 2403d alt |
| `MHSanaei/3x-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2rayA/v2rayA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alireza0/s-ui` | GITHUB | IP-Datei 90d alt |
| `hiddify/Hiddify-Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdibland/V2RayAggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peasoft/NoMoreWalls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Barabama/FreeNodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmwengxing/CFPilot` | GITHUB | Größe: 0 IPs |
| `qr243vbi/nekobox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyPanel/ProxyPanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhuhaiuk/free-nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sower-proxy/sower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahdi0024/ProxyCollector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abao130/xingjiabijichang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shenaba/2s-ui` | GITHUB | IP-Datei 89d alt |
| `mheidari98/.proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xdea/tactical-exploitation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sstklen/trump-code` | GITHUB | IP-Datei 259d alt |
| `agourlay/zip-password-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skjolber/3d-bin-container-packing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dawn-lc/ArchivePasswordTestTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anvaka/isect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wobqqq/oc-fortify-smart-ip-blocker-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshspeagle/brutus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acepanel/panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crazy-max/docker-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SubleXBle/Fail2Ban-Report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertdebock/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahuisme/vps-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonish/evebox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OISF/suricata-update` | GITHUB | IP-Datei 3314d alt |
| `rulezet/rulezet-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OISF/suricata-intel-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hotspotbilling/phpnuxbill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vadims06/topolograph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sakib-m/IP-Prefix-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cacti/plugin_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrixs/ru_asn_prefixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mark99i/WinboxPatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Csontikka/ha-mikrotik-extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AthenaNetworks/mymate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodePagol/ISP-Mikrotik-Billing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfrest/pfSense-pkg-RESTAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `levi-xy/vantage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfrest/pfSense-pkg-saml2-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ukanth/afwall` | GITHUB | IP-Datei 2375d alt |
| `qoomon/docker-host` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-tproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anipaleja/nginx-defender` | GITHUB | IP-Datei 491d alt |
| `jaymzh/iptstate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drsound/polywan` | GITHUB | IP-Datei 57d alt |
| `mintyYuki/antiddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FoobarOy/foomuuri` | GITHUB | IP-Datei 243d alt |
| `metal-stack/firewall-controller` | GITHUB | IP-Datei 2411d alt |
| `alexhaydock/pinewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onyks-os/TransparentTorProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `black-desk/cgtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carloslack/KoviD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasserbdj96/hiphp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cvar1984/sussyfinder` | GITHUB | IP-Datei 32d alt |
| `salarcode/SmartProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Decodo/Decodo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxies` | GITHUB | IP-Datei 23d alt |
| `Surfboardv2ray/TGParse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyScraper/ProxyScraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skillter/ProxyGather` | GITHUB | IP-Datei 141d alt |
| `por-cli/por-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berkay-digital/Proxy-Scraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoneKingCode/free-proxy-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhatsApp-Proxy/whatsapp-proxies-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mauricegift/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `papapapapdelesia/Emilia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yourworstnightmare1/proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erebe/wstunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoSecure/malware-ioc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberSecurityUP/Mitre-Attack-Matrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fuad00/dodopizza-abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infosecn1nja/AD-Attack-Defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DNSCrypt/dnscrypt-proxy` | GITHUB | IP-Datei 27d alt |
| `patrickwire/attack-defense-CTF-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nshalabi/ATTACK-Tools` | GITHUB | IP-Datei 944d alt |
| `nachiketrathod/HTTP.Request.Smuggling.Desync.Attack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sophoslabs/IoCs` | GITHUB | IP-Datei 1762d alt |
| `gmatuz/cve-scanner-exploiting-pocs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ckane/CS7038-Malware-Analysis` | GITHUB | IP-Datei 1804d alt |
| `mitre/attack-navigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasherezade/malware_training_vol1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrrrDog/weird_proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atc-project/atomic-threat-coverage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberThreatIntelligenceENTEL/malware-IoC` | GITHUB | IP-Datei 1672d alt |
| `advanced-threat-research/IOCs` | GITHUB | IP-Datei 2755d alt |
| `3gstudent/Smbtouch-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lovasoa/bad_json_parsers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcusbotacin/Linux.Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `federicodotta/Java-Deserialization-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edermi/go-tomcat-mgmt-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fouroctets/Android-Malware-Samples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mosesrenegade/cyber-threat-response-clinic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usnistgov/mobile-threat-catalogue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekultek/zeus-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AltraMayor/gatekeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rj-chap/BaselineTraining` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colental/byob` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evilsocket/quijote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jsitech/relayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pwndbg/pwndbg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corelan/mona` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TURROKS/Maltego_WhatsMyName` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yadox666/The-Hackers-Hardware-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boazbk/crypto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `revolver-ocelot-saa/GhidraX64Dbg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xoreaxeaxeax/rosenbridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidBuchanan314/dlinject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fnord0/hURL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trendmicro/telfhash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Top-Hat-Sec/thsosrtl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m8r0wn/subscraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juliocesarfort/public-pentesting-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azsk/DevOpsKit-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brad-duncan/June-2021-forensic-quiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarkSpiritz/DarkSpiritz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antonio-morales/Fuzzing101` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkw1z/Ps1jacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwrlabs/dref` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RUB-SysSec/syntia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cutesunshine/ThreadBoat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2factorauth/twofactorauth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zodiacon/DriverMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aflnet/aflnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silence-is-best/files` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nospaceships/raw-socket-sniffer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwall/lkrg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marconae/tinypw` | GITHUB | IP-Datei 294d alt |
| `Srinivas11789/PcapXray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `federicodotta/ghidra-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ggerganov/kbd-audio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1lastBr3ath/XSleaks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utmapp/UTM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `te-k/apkcli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `two06/Inception` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StrangerealIntel/DailyIOC` | GITHUB | IP-Datei 2464d alt |
| `smaranchand/bucky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scythe-io/community-threats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/mu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RhinoSecurityLabs/Cloud-Security-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `outflanknl/Excel4-DCOM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p0dalirius/MSSQL-Analysis-Coerce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rr-debugger/rr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FrenchYeti/dexcalibur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zerosum0x0/koadic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `korczis/foremost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Konnor88/anti-grabify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oasis-tcs/csaf` | GITHUB | IP-Datei 39d alt |
| `pr0xylife/Emotet` | GITHUB | IP-Datei 1760d alt |
| `jaredhaight/PowerShellClassLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onSec-fr/Http-Asynchronous-Reverse-Shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasherezade/dll_to_exe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `binarymaster/3WiFi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/CheatSheetSeries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr0gger/yeti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guitmz/midrashim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Un1k0d3r/PowerLessShell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-modules` | GITHUB | IP-Datei 3562d alt |
| `mandiant/Ghidrathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IoT-PTv/IoT-PT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sud0woodo/DCOMrade` | GITHUB | IP-Datei 2960d alt |
| `UnkL4b/GitMiner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clr2of8/Commentator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TrungNguyen1909/qemu-t8030` | GITHUB | IP-Datei 1889d alt |
| `quarantyne/quarantyne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/0x0g-2018-badge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChiChou/wiggle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matterpreter/OffensiveCSharp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/nuclei` | GITHUB | IP-Datei 229d alt |
| `nongiach/arm_now` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alephre/aleph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/hammer-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `P0cL4bs/kadimus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sametmax/0bin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lazenca/Kernel-exploit-tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artgromov/CorrectHorse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klezVirus/SharpSelfDelete` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utkusen/urlhunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usnistgov/NFIQ2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lmacken/pyrasite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samyk/slipstream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `g-solaria/OSINTforPenTests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mkearney/resist_oped` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ragibson/Steganography` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `godaddy/yara-rules` | GITHUB | IP-Datei 3422d alt |
| `aj-code/TimingIntrusionTool5000` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eset-la/Lord-Of-The-Strings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickboucher/trojan-source` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SEC642/SEC642_papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtg007/rcbot2-empires` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashish-Bhushan-Singh/HTB-Sherlocks-Writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salticidae-io/owl` | GITHUB | Größe: 0 IPs |
| `Tenrion618/agent-tarpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ironspectretr/-Spectre-DPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryangodburn/llm-honeypot-ssh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreguard-global/CoreGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jithinlalk25/likeness-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `im9552831-bo/intel-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nilaydeotale/adversary-intel-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baaltazar25/feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grbqq/rulekit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snipsonic-studio/snipsonic-studio.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VIJIGEESHU/envguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoelLucasIO/ansible-homelab` | GITHUB | Größe: 0 IPs |
| `chrislarry/myscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `estul-lachin/detections` | GITHUB | Größe: 0 IPs |
| `KnudsenMorten/SecurityInsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `760hdz-creator/Project-Blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sneakercreepers/creep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrummDrumm/ProtogenVirtualDisplays` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HishamAbed/trawiq-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kolline17-cell/noid-privacy-hardening-tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `mrmarble_proxy_list` | GITHUB | 1,230 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 476 | 12.8% | 109 | 2026-11-29 |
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
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 6,067 | 47.6% | 0 | 2026-11-29 |
| `brandontroidl_blocklist_all_60d` | GITHUB | 2,740 | 56.2% | 0 | 2026-11-29 |
| `blawoblowa_blackened_ip_list` | GITHUB | 1,775 | 40.3% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 18:29 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 14.5 min |
| GitHub Fresh Discovery | 5.3 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 1.6 min |
| Kandidaten bewerten | 1.9 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,638 |
| 3-Vorfilter | 9,253 |
| 4-Pruefplatz | 3,227 |
| 5-Bewertung | 387 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 393 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 334 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 209 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 126 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 110 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 69 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,784 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,312 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 444 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 232 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 191 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 189 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 3,227 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 260 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 74 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 44 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 4 |
| 5-Bewertung | ANGENOMMEN | 3 |
| 5-Bewertung | abgelehnt: Proxy-Spiegel: N.N% schon bekannt (max. N%) | 2 |