# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 19:50 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 9 |
| Kandidaten gesamt | **10740** |
| davon GitHub (Topics+Code) | **10545** |
| davon GitLab | **195** |
| davon Awesome-Lists | **2420** |
| Tools/Libraries vor Eval gefiltert | **1008** |
| davon Hard-Reject (awesome-Liste etc.) | **171** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3294** |
| Vorfilter: DI-/IoC-Bibliotheken | **3** |
| EVAL-Kandidaten (nach Stratifizierung) | **1122** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1109** |
| davon angenommene Repositories | **5** |
| davon abgelehnte Repositories | **1104** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **126** |
| Abgelehnte Repositories (dieser Run) | **1104** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **126** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182746** |
| SQLite-Refresh-Cache-Hits | **104/126** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **841** |
| IP-Datei veraltet (>21d, Proxy >5d) | **128** |
| Falsche Größe (<30 / >2,000,000 IPs) | **102** |
| Sonstige | **18** |
| Repo zu alt (>30d) | **11** |
| Overlap mit HQ-Feeds zu gering (<20%) | **10** |
| Klon-Verdacht (Overlap >95%) | **3** |
| Download fehlgeschlagen | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chinchiang/MultiAgentDelta` | GITHUB | IP-Datei 63d alt |
| `hoardcti/c2-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spac3gh0st00/Cybersecurity-Threat-Intelligence-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khanh0209q/NextDNS-Config-Set-And-Forget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itcmsgr/nftban` | GITHUB | Größe: 0 IPs |
| `denkoushi/RaspberryPiSystem_002` | GITHUB | IP-Datei 336d alt |
| `goog-cmmartin/secops_soar_adk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasirhamza/AndroDR` | GITHUB | IP-Datei 51d alt |
| `helio4k/Bad-IP` | GITHUB | Bekannter Mirror-/Klon-Feed |
| `OpenCTI-Platform/connectors` | GITHUB | IP-Datei 380d alt |
| `drduh/config` | GITHUB | Größe: 0 IPs |
| `Niranjan20061907/ai-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `littlebizzy/slickstack` | GITHUB | Größe: 0 IPs |
| `SHAdd0WTAka/Zen-Ai-Pentest` | GITHUB | IP-Datei 274d alt |
| `Defensive-Networks/ARTEX_IOC_FEED` | GITHUB | Overlap zu gering: 0.6% |
| `arcjet/arcjet-js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybershujin/Threat-Actors-use-of-Artifical-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UmarFarooqueJi/SafeSignal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NethServer/nethsecurity` | GITHUB | Größe: 0 IPs |
| `opnsense/src` | GITHUB | IP-Datei 258d alt |
| `amayer1983/docksentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlmasters02/AEGIS-threat-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AffPapa/neantik` | GITHUB | IP-Datei 36d alt |
| `profullstack/threatcrush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Darkhorse31/Tracelyn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mspreij/d` | GITHUB | IP-Datei 166d alt |
| `Dev-Lahrani/Thor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-netreport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr9rx/PackGuard` | GITHUB | IP-Datei 41d alt |
| `quadrantsec/sagan-rules` | GITHUB | IP-Datei 950d alt |
| `Saurav-Kumar-Tripathi01/KittyGuard` | GITHUB | Größe: 0 IPs |
| `jgwak1/Agentic-SoC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelikhan/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReuxM13/prefixopt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LDoomD/AI-Development-Residency` | GITHUB | IP-Datei 29d alt |
| `TRXAlpha/ghost-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersheepdog/Adversary-Hunter` | GITHUB | Overlap zu gering: 0.8% |
| `deepfield/public-research` | GITHUB | IP-Datei 130d alt |
| `cloudfieldcz/shieldoo-gate` | GITHUB | IP-Datei 247d alt |
| `A3sal0n/FalconGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robingreig/raspi-git` | GITHUB | IP-Datei 1495d alt |
| `abdulrahim-ramadan/oranovix-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rookiestar28/ComfyUI-OpenClaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mthamil107/prompt-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAdvaita/Darkweb_Watchdog_Threat_Intel_Platform` | GITHUB | IP-Datei 27d alt |
| `deeztek/Hermes-Secure-Email-Gateway` | GITHUB | IP-Datei 169d alt |
| `mthcht/ThreatHunting-Keywords` | GITHUB | IP-Datei 591d alt |
| `Entware/entware-packages` | GITHUB | IP-Datei 879d alt |
| `thenudasahas2008/sentinel-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HuffmanMainNode/OIF-Cyber-Intelligence` | GITHUB | Größe: 0 IPs |
| `goog-cmmartin/logjammer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xdea/configurations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonertari/UTMFW` | GITHUB | IP-Datei 1954d alt |
| `HimaruMuthuhansa-Dora/privacy-soc-pipeline` | GITHUB | IP-Datei 24d alt |
| `zoulasc/blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `archit7-beep/URBANTIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadhumithraaTS/adaptive-zero-day-honeypot` | GITHUB | IP-Datei 24d alt |
| `helixmap/sigwood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maebsy/linux-server-ops` | GITHUB | IP-Datei 26d alt |
| `cosmos-esi-2026/sigeru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SwagataGhosh7/TrustGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbrahy/nexguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hussein2112/text` | GITHUB | Zu alt: 851d |
| `iveteran/HelloWorldSquare` | GITHUB | Zu alt: 180d |
| `OverlordAkise/website-sources` | GITHUB | Zu alt: 425d |
| `RohitGaj/Enterprise-Network-Defense-Secure-Application-Monitoring` | GITHUB | Zu alt: 302d |
| `ilyabobrusev/alpha` | GITHUB | Zu alt: 566d |
| `MrKay12/holbertonschool-cybersecurity` | GITHUB | IP-Datei 24d alt |
| `icodeforlove/slickstack` | GITHUB | Zu alt: 691d |
| `AKASH991833/linux-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c0m4r/iptables-analyzer` | GITHUB | Größe: 0 IPs |
| `bspeelm/silverblue-sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Machi-Systems/wpcd-community-edition` | GITHUB | Zu alt: 833d |
| `developvi/dvi-cloud-deploy` | GITHUB | Zu alt: 81d |
| `fmateo05/provisioner-linphone` | GITHUB | Zu alt: 1088d |
| `danielpoliakov/lisa` | GITHUB | Zu alt: 1315d |
| `sontek/reputation` | GITHUB | Zu alt: 1253d |
| `njcx/blackip_list` | GITHUB | Größe: 2810926 IPs |
| `duck5583479/dns-record` | GITHUB | IP-Datei 74d alt |
| `kgoode517/abuseipdb-blacklist` | GITHUB | Klon-Verdacht: 98.8% |
| `t11z/pan-edl` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `kawintan/panos-edl-stevenblack` | GITHUB | Größe: 0 IPs |
| `NavonLi/EDL` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `maxim-yource/AzureConnectors.IpRange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iplocate/free-proxy-list` | GITHUB | Proxy-Spiegel: 99.5% schon bekannt (max. 95%) |
| `samrasmail681-sys/solana-pump-fun-sniper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `votal-ai-hq/ai-red-teaming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vigil-SOC/vigil` | GITHUB | Größe: 0 IPs |
| `beenuar/AiSOC` | GITHUB | IP-Datei 33d alt |
| `CybercentreCanada/assemblyline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdg9412/artex-ko-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utopia-php/abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuaiZend/PingWAF` | GITHUB | IP-Datei 64d alt |
| `Safe3/uusec-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza-spoa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuardianWAF/GuardianWAF` | GITHUB | IP-Datei 121d alt |
| `ADD-SP/ngx_waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreedyBear-Project/GreedyBear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolasrodetr-cmyk/py-firewall-network-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deminimis/minimalfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/wirefilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PowerDNS/weakforced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitalRuby/IPBan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roflcoopter/viseron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dirtyfilthy/freshonions-torscraper` | GITHUB | IP-Datei 3591d alt |
| `G-OTW/OpenTraderWorld` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vette1123/movies-streaming-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/txt2stix` | GITHUB | IP-Datei 770d alt |
| `secutils-dev/secutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7onez/cti-expert` | GITHUB | Größe: 0 IPs |
| `mytechnotalent/Hacking-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EndlessFractal/Threat-Intel-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SEKOIA-IO/documentation` | GITHUB | Größe: 0 IPs |
| `s4ntrx/Cybersecurity-Threats-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H3llKa1ser/SOC-Assistant-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chainguard-dev/osquery-defense-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bestbow35/rackward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ozark-Connect/NetworkOptimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valnesfjord/tg-ws-proxy-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timofey-maykov/be7000-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Community-VyProjects/VyManager` | GITHUB | Größe: 0 IPs |
| `ibehren1/fw-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adamm00/IPSet_ASUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/obstracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THORCollective/HEARTH` | GITHUB | IP-Datei 133d alt |
| `hookprobe/hookprobe` | GITHUB | Größe: 0 IPs |
| `rix4uni/medium-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMousqueton/CTI-MSTeams-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reactiveui/splat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vercube/vercube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `today-tech/today-infrastructure` | GITHUB | IP-Datei 330d alt |
| `tsedio/tsed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spellshift/realm` | GITHUB | IP-Datei 1014d alt |
| `1276486/ZERO-X-Bypass-Jailbreak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jm33-m0/emp3r0r` | GITHUB | IP-Datei 63d alt |
| `chu0119/Pojun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `F0ran9/forang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nukeratframework/nukerat` | GITHUB | IP-Datei 30d alt |
| `not-sekiun/Consortium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epsylon/ufonet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossappscollective/OSS-DocumentScanner` | GITHUB | IP-Datei 13d alt |
| `DiamondGrackle/crypto-arbitrage-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khoren93/flutter_zxing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fabi019/hid-barcode-scanner` | GITHUB | IP-Datei 625d alt |
| `kdfgjijkdtfh-cmyk/AQW-Packet-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apstack/callpact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atilaahmettaner/bollinger-band-screener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PBH-BTN/BTN-Collected-Rules` | GITHUB | Overlap zu gering: 0.0% |
| `trustgraph/trustgraph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VibeTensor/attestix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strongtz/edl-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bl4ko/netbox-ssot` | GITHUB | IP-Datei 7d alt |
| `fortinet/fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Reverse-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sourcentis/pandora-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xPugal/fuzz4bounty` | GITHUB | IP-Datei 324d alt |
| `x90skysn3k/brutespray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `animir/node-rate-limiter-flexible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rtulke/AirJack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/hash-cracker` | GITHUB | IP-Datei 59d alt |
| `mferland/libzc` | GITHUB | IP-Datei 94d alt |
| `bernardladenthin/BitcoinAddressFinder` | GITHUB | IP-Datei 13d alt |
| `Tuhinshubhra/CMSeeK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chkndrp/OneShot-Extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberRoute/bruter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangjiayang6835-cyber/ai-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiskyMH/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OISF/suricata` | GITHUB | Größe: 0 IPs |
| `f6-dfir/Ransomware` | GITHUB | IP-Datei 13d alt |
| `ThreatLabz/ransomware_notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RansomLook/RansomLook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-DoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiSiang/PoW-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Z-Labs/bof-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dn9uy3n/Modern-Red-Team-Infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoasASantos/RTLC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubblegum247/Blaze-Spectra-Automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomi-sec/PoC-in-GitHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joyboy3d2y/Blaze-Signal-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Razikatefo/Roobet-Crash-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureWithUmer/Exploit-Index` | GITHUB | IP-Datei 151d alt |
| `RiptideMC/HORIZON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Charcoal-SE/SmokeDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CristianHilerio25/spam-mail-detector-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | IP-Datei 30d alt |
| `Probesys/agentj` | GITHUB | IP-Datei 453d alt |
| `spamscanner/spamscanner` | GITHUB | IP-Datei 59d alt |
| `nextcloud/suspicious_login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `macgaver/zfsnas-chezmoi` | GITHUB | Größe: 0 IPs |
| `dawn-lc/ArchivePasswordTestTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sstklen/trump-code` | GITHUB | IP-Datei 266d alt |
| `skjolber/3d-bin-container-packing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agourlay/zip-password-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scottsturrock/open-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vigolium/vigolium` | GITHUB | Größe: 0 IPs |
| `0sec-labs/0security` | GITHUB | Größe: 0 IPs |
| `artifact-keeper/artifact-keeper` | GITHUB | IP-Datei 7d alt |
| `wangwanjie/gately` | GITHUB | Größe: 1 IPs |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acepanel/panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHSanaei/3x-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shukiv/jabali-panel` | GITHUB | IP-Datei 106d alt |
| `kdwils/envoy-proxy-crowdsec-bouncer` | GITHUB | IP-Datei 249d alt |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davie3/mikrotik-cloudflare-iplist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrixs/ru_asn_prefixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/hass-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `O-X-L/ansible-opnsense` | GITHUB | IP-Datei 434d alt |
| `olivierb46/PyFRC2G` | GITHUB | Größe: 0 IPs |
| `ukanth/afwall` | GITHUB | IP-Datei 2382d alt |
| `heiher/hev-socks5-tproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firewalld/firewalld` | GITHUB | IP-Datei 5205d alt |
| `nadoo/glider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexhaydock/pinewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansible-collections/community.routeros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-7/MikroDash` | GITHUB | IP-Datei 54d alt |
| `ifritnoises/sara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirceanton/mikrotik-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RegadPoleCN/PlumBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Czartriumph/lailai-rpocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloatTech/ZeroBot-Plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YunYouJun/el-bot` | GITHUB | IP-Datei 24d alt |
| `xmrig/xmrig-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cvar1984/sussyfinder` | GITHUB | IP-Datei 39d alt |
| `marcocesarato/PHP-Antimalware-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carloslack/KoviD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ldpreload/Medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasserbdj96/hiphp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dpangestuw/Free-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxies` | GITHUB | Proxy-Rohscan: 10.9% Cloudflare-IPs (max. 3%) |
| `mauricegift/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/fresh-proxy-list` | GITHUB | Proxy-Rohscan: 8.5% Cloudflare-IPs (max. 3%) |
| `vakhov/fresh-proxy-list` | GITHUB | IP-Datei 302d alt |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoneKingCode/free-proxy-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mvanhorn/last30days-skill` | GITHUB | IP-Datei 12d alt |
| `fastfire/deepdarkCTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blitzcrieg1/agentmetry` | GITHUB | Größe: 0 IPs |
| `Karib0u/rustinel` | GITHUB | Größe: 0 IPs |
| `ShadowStrike-Labs/ShadowStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NYBaywatch/AgrusScanner` | GITHUB | IP-Datei 79d alt |
| `freelabz/secator` | GITHUB | Größe: 0 IPs |
| `therealdreg/okhi` | GITHUB | IP-Datei 119d alt |
| `SecOpsNews/news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/dep-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 223d alt |
| `gameworkerkim/CYBER-THREAT-INTELLIGENCE-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilusyon/f-secure-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmap/nmap` | GITHUB | IP-Datei 984d alt |
| `usamaiqb/network-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BornToBeRoot/NETworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjackwills/havn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/pphack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudchristoph/az-firewall-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaitin/SafeLine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KnudsenMorten/SecurityInsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benscha/KQLAdvancedHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azure/aks-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `offseq/threat-finder` | GITHUB | IP-Datei 31d alt |
| `seifreed/r2morph` | GITHUB | Größe: 0 IPs |
| `OWASP/Nettacker` | GITHUB | IP-Datei 458d alt |
| `Yamato-Security/hayabusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airbnb/artificial-adversary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/cve-lite-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maravento/blackip` | GITHUB | IP-Datei 523d alt |
| `zentinelproxy/zentinel` | GITHUB | IP-Datei 292d alt |
| `oxylabs/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t3chnaztea/unifi-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yinwu01/claude-zhibi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mazzy-Stars/lain_c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_asteroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skoveit/skovenet` | GITHUB | Größe: 0 IPs |
| `mikrotik-mcp/mikrotik-mcp` | GITHUB | Größe: 0 IPs |
| `quodeq/quodeq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielkutik/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linuxfabrik/firewallfabrik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flashnuke/mod-rootkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qmadev/CrabLoader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbelsis/Segmentra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loky-rt/NaxDarks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bader-Idris/nuxt4-fullstack-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0s4ik/thinksmart-view-debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zencefilefendi/zerdecalistops` | GITHUB | IP-Datei 291d alt |
| `rix4uni/resolvers` | GITHUB | Overlap zu gering: 0.1% |
| `rix4uni/wordpress-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossianericson/netsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sicuranext/karna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QurtiDev/Xan-RAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/defangjs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StormWorld0/storm-framework` | GITHUB | IP-Datei 242d alt |
| `altcha-org/altcha-wordpress-next` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMSDOnline/vstacklet` | GITHUB | Größe: 0 IPs |
| `finos-labs/open-eago` | GITHUB | IP-Datei 263d alt |
| `priors-agents/priors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MADEVAL/BotBlocker-Add-on-Developer-Kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaneGittins/bifract` | GITHUB | IP-Datei 124d alt |
| `pipelab-org/agent-egress-bench` | GITHUB | IP-Datei 175d alt |
| `The-Abhishek1/XCLOAK-SECURITY-SUITE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ScorpionC2/ScorpionC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintph/falconeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stvemillertime/cerebro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msalihberk/ShadowLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elvin-li/esphome-xiaomi-mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenjiTrapp/TrashPandaPaws` | GITHUB | Größe: 0 IPs |
| `niuhuan/runbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasPoppelgaard/netscaler-ctx697096-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/security-malware-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramit-mitra/blocklist-ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprotest/protest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Argh94/ProxyProwler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surfboardv2ray/TGProto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/zion` | GITHUB | Größe: 0 IPs |
| `KrazePlanet/KrazePlanetLabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/limits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frost-bit-star/stackedge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thebristolsound/birdbrain` | GITHUB | IP-Datei 73d alt |
| `wjc2821296948/XMRig-Proxy-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wikid82/Charon` | GITHUB | IP-Datei 50d alt |
| `jp1337/easywall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dynamsoft/mrz-scanner-javascript` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elhenro/endlessh-auto-report-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nopoz/pfsense-dnscrypt-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a11mut3d/FullMute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chainguard-dev/ghscan` | GITHUB | IP-Datei 164d alt |
| `webxtekstudio/hestiacp-toolkit` | GITHUB | IP-Datei 235d alt |
| `jkreileder/cf-ips-to-hcloud-fw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliya-bashrc/SubZer0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sockrockets/sockrocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XTM-One-Platform/xtm-one` | GITHUB | Größe: 0 IPs |
| `Erikgavs/brutecraber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elqahtani/wphunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grisuno/beacon` | GITHUB | IP-Datei 26d alt |
| `Nox-HQ/nox` | GITHUB | IP-Datei 297d alt |
| `fortinet/ibm-fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/free-proxy-list` | GITHUB | Proxy-Rohscan: 7.3% Cloudflare-IPs (max. 3%) |
| `Loky-rt/linux-bof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiyanoShihoo/camty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DejavuMoe/warpsocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `posocap/theVault-Darknet-Market` | GITHUB | Größe: 0 IPs |
| `0xVyper/Mihra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `archetech/archon` | GITHUB | Größe: 0 IPs |
| `agentnameservice/agent-trust-discovery` | GITHUB | IP-Datei 146d alt |
| `stlynnxx/Slippery-Penguin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TEAMBCS/AUTH-NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telesphera/flowsphera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ju571nK/lodeline` | GITHUB | Größe: 0 IPs |
| `little-XI-ZHUO/BigRiceScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arillso/ansible.system` | GITHUB | Größe: 0 IPs |
| `SalamoneJack/NetLedger` | GITHUB | IP-Datei 36d alt |
| `tgmtproxy/mtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `officialputuid/KangProxy` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `lidless-labs/maltego-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugobatista/kuma-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `straightchlorine/honeywatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-mcp` | GITHUB | Größe: 0 IPs |
| `aspectran/aspectran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KKingZero/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noah-ebrt/LabLantern` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1276486/ZERO-X-PoJia-Evasion-Shellcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/dfir-threat-intel-platform` | GITHUB | Overlap zu gering: 0.7% |
| `kasuncsb/Live-Malware-DB` | GITHUB | Größe: 0 IPs |
| `exe-cut3/gcp-permissions-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vflame6/bruter` | GITHUB | IP-Datei 358d alt |
| `Baniur/Writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamDignitas/dignitas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JUWEL-CHAT-BOT/BD-BOT-TEAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pie-with-jam/PulseProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gary23w/sentinels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedilabs/terraform-aws-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sattyamjjain/agent-audit-kit` | GITHUB | Größe: 0 IPs |
| `tikoci/quickchr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3vhex/Sentora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojiWasp/WordgenMoji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsxsentry/vsxsentry.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ian-Lusule/Proxies-GUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucas-albers-lz4/fwlive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardojoserf/botnet-ssh-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-archive-extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meSingh/polinrider-scanner` | GITHUB | IP-Datei 56d alt |
| `joeavanzato/recent_c2_infrastructure` | GITHUB | Overlap zu gering: 0.2% |
| `astroicers/Athena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gogowwww/frp-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BestBcz/SteamWatcherX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RioMMO/ProxyFree` | GITHUB | Proxy-Rohscan: 12.7% Cloudflare-IPs (max. 3%) |
| `Kikobeats/abusive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajcyberdefense/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Huluti/ossatrisk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakeshrm/osquery-defender-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zts10086/kmf-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ariamis/opnsense-themes` | GITHUB | Größe: 0 IPs |
| `jkerai1/DMARC-WallOfShame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myguard-labs/nginx-error-abuse-module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freesdn/freesdn` | GITHUB | IP-Datei 188d alt |
| `boode-hub/4NTL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quidli/connect-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyprai/vyql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krahlos/matrix-webhook-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkwall-dev/inkwall` | GITHUB | IP-Datei 22d alt |
| `VajraSecurity/vajra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krutoo/utils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qrcode-ai-com/qrcode-barcode-scanner-rust` | GITHUB | IP-Datei 15d alt |
| `Snuffy2/aiopnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opensophy-projects/NginxionS` | GITHUB | Größe: 0 IPs |
| `Vitorius-Crazy-Alchemy/Crazy-Alchemy-AV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hett-patell/ShardLure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JasperYubo/Fanqiang-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alonsoir/argus` | GITHUB | IP-Datei 193d alt |
| `ESTsecurity/remedy` | GITHUB | Größe: 0 IPs |
| `lidless-labs/soc-stack` | GITHUB | Größe: 0 IPs |
| `nwiecz/C2IntelFeedsFGT` | GITHUB | Sammel-Kopie: nur 2.0% eigene IPs (min. 2%) |
| `nwiecz/C2IntelFeedsFGT` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `nwiecz/C2IntelFeedsFGT` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `CatEacc/vps-linux-tuning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Am0rphous/Bash` | GITHUB | IP-Datei 1294d alt |
| `kci-lnk/Go-Reauth-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmahmud/proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardocasares/next-https` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defensia/agent` | GITHUB | Größe: 0 IPs |
| `rpavlyuk/miktotik-block-login-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iihao/devcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yottajunaid/Master-Darknet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShmalexM/Vigil-at-Home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eiler2005/ghostroute` | GITHUB | Größe: 0 IPs |
| `peerhub-org/peerhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fosterchild1/Cryptographer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ebpfsentinel/ebpfsentinel` | GITHUB | Größe: 0 IPs |
| `modem7/crowdsec-troubleshooter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonxtt/atom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xbitx/DEDSEC_PROC-HACKER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/wp-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Barnes70/TLCTC` | GITHUB | IP-Datei 26d alt |
| `heidrickla/ha-glkvm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-security-radar` | GITHUB | IP-Datei 37d alt |
| `shahvatsalofficial/vigilsutra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ozark-Connect/unifi-network-app-categories` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SMSerg2000/LockWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pakdekro/DrawMeAStix` | GITHUB | IP-Datei 116d alt |
| `PowerShellMafia/CimSweep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbevilacqua/appcompatprocessor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orlikoski/CyLR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DidierStevens/DidierStevensSuite` | GITHUB | IP-Datei 1452d alt |
| `spender-sandbox/cuckoo-modified` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davehull/Kansa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jymcheong/AutoTTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/grr` | GITHUB | IP-Datei 1034d alt |
| `redhuntlabs/RedHunt-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swisscom/PowerSponse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagga40/Zircolite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ufrisk/MemProcFS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cynative/cynative` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olafhartong/sysmon-modular` | GITHUB | IP-Datei 1622d alt |
| `DFIRKuiper/Kuiper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PagerDuty/incident-response-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/munin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spyre-project/spyre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TryCatchHCF/DumpsterFire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muteb/Hoarder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MutableSecurity/mutablesecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jipegit/OSXAuditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TonyPhipps/Meerkat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fox-it/dissect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `countercept/chainsaw` | GITHUB | IP-Datei 756d alt |
| `cyb3rfox/Aurora-Incident-Response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/stenographer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `etsy/morgue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JPCERTCC/LogonTracer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mkorman90/VolatilityBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fox-it/acquire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nogoodconfig/pyarascanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rizinorg/rizin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DFIR-ORC/dfir-orc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eshin087/gcdRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wvoviiivovw/observatory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fuyuki0/unlimitedpipe-feeds` | GITHUB | Größe: 0 IPs |
| `hi3ris/atlas-si` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ascajc/nss-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kmartel360/marquee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loeschirodrigues/netforce-wardialer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Huzaifaaazhar/Detecting-Phishing-Websites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ticoteam/tico` | GITHUB | Größe: 0 IPs |
| `RubynVedder/scamlight-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecH0us3/veripii` | GITHUB | Größe: 0 IPs |
| `quantforge-data/quantforge-mcp-hub` | GITHUB | Größe: 0 IPs |
| `wrenagent-app/wren` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stolls32/quant-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `21xthSerenade/wp-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stream365vip-bot/stream365-oversaetter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeaBar26/ai-security-incidents-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgrofsky/winnie-the-agent` | GITHUB | IP-Datei 7d alt |
| `sylvanaswindrunner-proxy/free-proxy-list` | GITHUB | Proxy-Spiegel: 99.9% schon bekannt (max. 95%) |
| `ethosagent/warden` | GITHUB | IP-Datei 40d alt |
| `chetansachan/Fastify-Reverse-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `visiongaiatechnology/gedefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emrecan484-hash/Trade-bot-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suryadev-sm/free-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cazzwastaken/tincazz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HatomugiApps/ctxbase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daemonhorn/pq-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersparks/Threat-Intel-Feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maildoctor/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishu69/PhishGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `normahubcc/mcpsheriff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rafnuss/ioc2026-ebird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bulebear2000-dot/amd-helios-silicon-enclave-optimization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tshwanelomiya/SOC-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatzzi/clickfix-campaign-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hunterinvariants/bitcoin-pq-exposure` | GITHUB | Größe: 0 IPs |
| `DamianPala/lonewrt` | GITHUB | Größe: 0 IPs |
| `sandeepmothukuri/sandeepmothukuri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HammerTime19/intel60` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sosakarla2703-cloud/workflow-triaje-phishing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linkoge/Linko-Bot-Boss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KlettIT/Huntress-Fortigate-AddressFeed` | GITHUB | Overlap zu gering: 0.0% |
| `jfms7s/unifi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucaskeven5700-coder/Sants-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gary23w/garrettstimpson.ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilanoh/cve-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jobin-jr/cloud-devops-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NikolaiRadke/Funkpetze` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qays3/Canopy` | GITHUB | Größe: 0 IPs |
| `DenizKaraman461/VOID` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahiali0/airdrop-sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mangesh-Bhattacharya/soc-incident-response-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bauka123/scamlens-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DealAppSeo/trustshell` | GITHUB | IP-Datei 29d alt |
| `magda-uk/soc-analyst-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exploitcartel/malware-re-static-analysis-writeup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-sflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morawskidotmy/youtube-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForexRobotics/kevward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loupe-tools/Loupe` | GITHUB | IP-Datei 233d alt |
| `simra-imran-1/CounterShift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayush-Tapashetti/Kavach_CLI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Melonaris/generic-reverse-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atimofeev/homelab` | GITHUB | IP-Datei 89d alt |
| `Arefgh72/FLLT-Self-Updating-Free-Proxy` | GITHUB | Größe: 0 IPs |
| `tayoatoki/tayoatoki.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `norbert-endoh/mastercard-phishing-awareness-simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedatvaksry53/mtproto-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oznurakaro04/telegram-proxy-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferhatacer90/mtproxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Martyn0324/DeFacer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `laurigates/terraform-provider-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-useridentity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-quota` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-hotspotpolicy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `appsec-foundry/appsec-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `udaysh134/repx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StillOSdev/kev-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nachtschatt3n/cberg-home-nextgen` | GITHUB | IP-Datei 75d alt |
| `oenrico/mikrotik-blacklist` | GITHUB | Größe: 18 IPs |
| `tony-pitchblack/edl26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tecno-consultores/mcp-mikrotik-rest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BravoDeltaThr33/netzilla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bli1-95CHIB/WebHackingTutorial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kakanda007/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sima-lang/aether-sentinel-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tecno-consultores/RoSGrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-pimd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Buffetbarko/Universal-Proxy-Config-Parser-` | GITHUB | Größe: 0 IPs |
| `jayantirnaik2006-coder/Honeymesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grootcyber/eregion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flaveh/project-hive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Denisyoya/Proxy-List-Gamt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gowreesh-VT/polinrider-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Balistid/balistid-blue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahrehmangujjar/sentrylog` | GITHUB | Größe: 0 IPs |
| `FranciscoWallison/cyberradar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oracleidt/lemni-srcds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `L4zyK0ala/Cat-Egory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hichamelbi/Wazuh-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RopeMailmanPincers/Pirate-token-finder-scaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grep999/ramshield` | GITHUB | Größe: 0 IPs |
| `Sbabdullahi/CAP-GSBE-Leakage-Safe-Uncertainty-Aware-Intrusion-Detection-under-Extreme-Class-Imbalance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KongaYvan/mail-verifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anym001/emby-proxy-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siriandrino/vulnscope-local-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SahilVakkani/CyberPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `th30l0g0s/HomeUTM-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/stixviewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayush97130/DPI-deep-inspection-system-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NullSpace-BitCradle/Threat_Intelligence_Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adekunle-sec/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomaspolak82-commits/poznej-podvod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `franciscogfsm/Veyl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranav-Nexus/Network-Intrusion-Detection-System-implemented-using-Machine-Learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranav-Nexus/HTTP-C2-Detection-and-Analysis-using-MongoDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aggelospapadakis/NyxHoneypot` | GITHUB | Größe: 6 IPs |
| `idleadmin/ThreatFeed` | GITHUB | Sammel-Kopie: nur 0.1% eigene IPs (min. 2%) |
| `SmileyTom/mail-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giriaryan694-a11y/AryterLog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.clamav.runners.definitions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wiqa-dev/wiqa-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xnuvers007/free-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanvmorais/portfolio-dinamico` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rube-heap-2/BruteForcePanels-Multi-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pduggusa/dugganusa-sentinel` | GITHUB | Größe: 2 IPs |
| `photontrooperrise/Webroot-Wifi-Security-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Therealwh/MTPproxyLIST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angeline-infosec/SOC-Analyst-Lab-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/vervet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FullJaguar/sekoia-siem-knowledge-base` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hajarbaais/c2-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redoracle/RedOracle_Articles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Friedinger/localhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Paketov/Ransom_R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baebasaur/tail-fin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bde-labs/pqc-score-row-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securenza/SecurityFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xpert4cyber/xpert4cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9-Security/MyIRTeam` | GITHUB | Größe: 0 IPs |
| `Mindful-AI-Research/3-ai-robotics-intel-agents_cloud-android-rpa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/web-scraping-lead-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Codfish789/OpenGFW-for-OpenWrt` | GITHUB | Größe: 0 IPs |
| `merv3guler/cyber-news-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Solitude-Echoes/JY-AVSS` | GITHUB | Größe: 0 IPs |
| `kinshu7777/safepulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.runners.openapiclient` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unullable/ryepot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CharacterCockatoo/fw-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Squ1zM0/GitSecure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamegunnerremain/Suricata-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frank-Igbokwe/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dantdmnl/ProxyPermit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KaiDeWitzka/fox_netmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d6falcon/breach-wire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dan15here/Mini-SOC-Architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_whatweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xpert4cyber/auditvane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trehwmm/Email-Bomber-SMTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kid/home-ops` | GITHUB | Größe: 0 IPs |
| `tayfun476/cyberpanel-security-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaguirre0311/wazuh-hybrid-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lra21711214/security-note` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gaofeng21cn/opl-netfleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestroyerComply8/registry-health-scanner-utility-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamaraw01/scammer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TurboLabIt/zzfirewall` | GITHUB | Klon-Verdacht: 96.6% |
| `Lucas18062025/Portafolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaditripi18/leakcheck` | GITHUB | IP-Datei 24d alt |
| `rjzak/malware-modeler-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtnvencenzo/cezzis-platform-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgofferj/sipblocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MariusVava/acidripp-threat-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RMDonesa/rm-wifi-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/threatcluster-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beezcheyenna/Proxy-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usr-wwelsh/homelab` | GITHUB | Größe: 0 IPs |
| `sofset-dev/boteraser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlsullivan11/umbra-wiki` | GITHUB | IP-Datei 114d alt |
| `HarchCorp/harch-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DS09AT/keycloak-altcha-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sasoun1366/secwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StanimirTenev/qrp-mcp` | GITHUB | Größe: 0 IPs |
| `IRL4YOU/srtla-receiver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vandman/pareflux-traefik-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clivoa/S33R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikeminer/devfridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparewall/sparewall` | GITHUB | IP-Datei 58d alt |
| `THeplayws/Encryptix-Crypter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wuesteon/sbom-audit` | GITHUB | IP-Datei 20d alt |
| `TweetFeed/TweetFeed.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opandey1/AI-SOC-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobdjwilson/securityincident` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logappradeep-M/Logappradeep-M` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gh-hamza/proxmox-single-ip-nat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhxdltx/IPK-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanvmorais/paginas-vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teststuffstash/homelab` | GITHUB | Größe: 0 IPs |
| `georgielovejuice/kimlab-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `norandom/log2decision` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gorstaks/Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piecioshka/printer-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Master-creox/sentinel-ai-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wbizmo/toolip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `senarda155/SENTINEL-ISCTurkiye-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayush-prajapati27/tracehawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carbon-evolution/THOTH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaanozkan-81/stratum-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizi-cybsec/PhishParse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbfavre/mikrotik-fleet-autopilot` | GITHUB | IP-Datei 55d alt |
| `gi8lino/keycloak-warden` | GITHUB | Größe: 0 IPs |
| `dgcosenza/fail2ban-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhrankan-Chakrabarti/ec2-host-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TechIdiots-LLC/airscribe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ogawa-utnoa/homograph-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `john-fotis/IaC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casdr/thinksmart-view-kiosk` | GITHUB | Größe: 0 IPs |
| `Tobek94/soc-dfir-homelab-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-plex-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/ultrasec` | GITHUB | IP-Datei 173d alt |
| `GForceIndustries/mikrotik-cloudflare-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-zscaler-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ochmunkh/Tatar-Triage` | GITHUB | Größe: 0 IPs |
| `fidemcheck/fidem-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/threatcluster-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CR1MS0N-Operator/c4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jejex0/tld-abuse-intel` | GITHUB | Größe: 0 IPs |
| `ingrest-dev/ingrest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipanalytics/ASN-Karma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seinz100754-eng/vt-warden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Medina-Telemetry-Systems/detections-public` | GITHUB | Größe: 0 IPs |
| `seanpor/JA4proxy` | GITHUB | IP-Datei 236d alt |
| `Nicolas-Delahaie/home-srv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `egberts/mensa-nftables` | GITHUB | Größe: 0 IPs |
| `chiissuu/computer-networks-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReyesHouse/Hearthwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkbugx/REDEYE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayzeta/csf-autogroup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilweitzel/xfeeds` | GITHUB | Klon-Verdacht: 96.8% |
| `Ch4120N/Ch4120N-Proxy-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VauntlekV/vkit` | GITHUB | Größe: 0 IPs |
| `Pranith-Jain/Pranith-Jain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wendyarie/wdd230-abuse-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kingarthuria/laphish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbologna/image-cve-alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amir-samiee/pytgproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/blueboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `desilva23/scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azin799/abuse-response-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harungecit/rust-email-validator` | GITHUB | Größe: 0 IPs |
| `pablocpas/calcoscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `susi798798-lgtm/tg-proxy-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e888ie/open-source-sensitive-info-sanitizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `copissblog-alt/server-setup-ar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yadavnikhil17102004/CVE-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CraftedSignal/threat-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kube-on-the-cheap/onprem-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anvecon/pdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julioliraup/AT` | GITHUB | Größe: 0 IPs |
| `Sampaio12/soc-alert-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xnothings/tools-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slapopotamus/HuntPack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwemu/mwemu.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgillinger/opticfilm135i-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AtharDar/smart-decoy-ransomware-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajrajak99/kavach-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aalmaz1/hooyneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gersonsn27-prog/infra-automation-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magda-uk/mitre-attack-mapping` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InledGroup/appinstall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forbiddenlink/consent-compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seameafst/agent-deaddrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nourzeth/secure-web-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praneeth132006/Unmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonathan-vella/azure-networking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omobolajiadeyan/phishguard-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wxiach/m-spring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chico10117/usdt-trc20-blacklist-stats` | GITHUB | Größe: 0 IPs |
| `daniellitvinchuk7-design/nginx-404-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahm0udhazem/TBD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fi4Ka/kufar-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anpa1200/anpa1200.github.io` | GITHUB | IP-Datei 136d alt |
| `czwstc/routeros-cloudflare-ddns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anpa1200/medium-blog-navigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luno-pr/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sinnoken/routeros-rsc` | GITHUB | Größe: 0 IPs |
| `kimoQian/Private-Vps-Exit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OmenTwwnmfm/vaultwarden-hardening-manager` | GITHUB | Größe: 0 IPs |
| `WellKnitTech/ThreatActor.info` | GITHUB | IP-Datei 224d alt |
| `suseheule-boop/file-typology-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibrafall-tech/wazuh-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hopeglereclaim/dll-hijack-scanner-windows-panel-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dstroke410/mikrotik-routeros-stable-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m-abukwaik/mikrotik-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somedevreally/pfsense-doh-blocklist` | GITHUB | Overlap zu gering: 0.1% |
| `HerbiusYang/VIGILYX-Training-Data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SonitBahl/SSHintel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coo-quack/vigilant-heron` | GITHUB | IP-Datei 42d alt |
| `caiquepedroza3-alt/asn-prefix-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fat1hkaya/saldirilar-ve-tespit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apjapj/Barnacle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `21e8-miner/idiot-flow-bourse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `durvanksmhatre/Industrial-Cybersecurity-Steel-Manufacturing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alivirgo/SentryLoom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `st0o0/ran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohankanna/india-threat-tracker` | GITHUB | IP-Datei 32d alt |
| `HorusTheSonOfOsiris/fireman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludsonlutze/recaptcha-php-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trishula-dev/trishula` | GITHUB | IP-Datei 57d alt |
| `uzbatsu-beep/Modbus_SCANNER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK-Cyber-Defence/wazuh` | GITHUB | Größe: 0 IPs |
| `KELLERBABG/Vantablack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thewhitewizard/rempart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Stocks` | GITHUB | Größe: 0 IPs |
| `esraa-sh/ml-network-intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhilAnderson1/MilterGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brian-otieno592/SIEM-Simulations-Log-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/SPDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/ShadowPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/NetHawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Schwab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doit4everyone/utmstack-lab` | GITHUB | IP-Datei 23d alt |
| `turtle2a/xgs126-armada-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyzzklk/Community-DDoS-and-Botnet-Malware-Archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `themsquared/agent-honeypot-llm-decoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Neos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/JPMorgan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Xtrackers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nagarajant37/Nagarajant37` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J-A-R-N-I-S/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/WisdomTree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k1rpit/K1R-Scan-fantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/VictoryShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikarh/snitchhiker` | GITHUB | Größe: 0 IPs |
| `Protocol-30/stellar-p30-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icarrr/EduHotspotPortal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolas-brunel/homelab-lab-local` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/VanEck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LookoutAkatsuki27/Norton-Password-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e2289450629/web3guard-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirillastashin/cloudflare-waf-rules-opencart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Themes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arsh0x/network-log-diagnostics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Franklin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Tema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Pacer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Sprott` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w-index-m/cisco_bugsearch_analyzer` | GITHUB | Größe: 0 IPs |
| `daggerok/Goldman-Sachs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JHabli20/Projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Parametric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalisSingh/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduolihez/eduolihez.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/First-Trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ProShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Invesco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apt-gh/pantheon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Capital-Group` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/aberdeen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notnomoro/phpwn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krunixbase/seedtools-enterprise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IEISI-ORG/464xlat_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turtle2a/xgs-octeon-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmmz/selvedge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `innerwall-dev/innerwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KODE1047/zero-trust-docker-vlan-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaadarsh1337/threat-harbour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirelves/bedrock-ddos-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Incident-Details/incident-details-data` | GITHUB | Größe: 0 IPs |
| `nima-salamat/tor-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theosintvault/theosintvault-content` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruzen05/mini-nmap-reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parastejpal987-cmyk/opticparse-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chartmann1590/homelab-the-right-way` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sodejm/copilot-operation-plugin-for-security` | GITHUB | Größe: 0 IPs |
| `northnarrow/northnarrow-new` | GITHUB | IP-Datei 30d alt |
| `Mangesh-Bhattacharya/sdn-dos-dm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KNT048/vedette` | GITHUB | Größe: 0 IPs |
| `0sumTX/agent-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahialjaber/investigation-casefiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MICKYSOFT101/wazuh-soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ti-renan-security/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Level6me/portguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `catachresis-colloquium/Safe-Brute-Force` | GITHUB | IP-Datei 131d alt |
| `xuange-hu/firelint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saraivaruas/sentinel-hids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toscani-tenekeu/litepanel-addons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matheuslab-bit/soc-blue-team-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benjaminchoe123/honeypot-sensor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lumpiasty/mikrotik-tailscale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/cyberbrief` | GITHUB | Größe: 0 IPs |
| `SamantaFerro/dio-lab-brute-force-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/zeek-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/misp-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshacreate/NeuralEdge-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iprodev/LightWarp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Greelan/os-plugins` | GITHUB | Größe: 0 IPs |
| `geneailbstr/network-plus-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/cau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucianoscs/pentest-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karan-cy/Trace-OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalmjt/emerging-attackers` | GITHUB | Download-Fehler |
| `thmgpl/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JerryCauser/tcp-exists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igarcia-sec/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OApkscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/sentinel-defender-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobollis/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David-f6/attack-defense-lab` | GITHUB | Größe: 0 IPs |
| `brigghouse/soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DoubtfulTurnip/falcon-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DoubtfulTurnip/kql-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bkitagawa/portfolio-ciberseguranca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pokemonlove9812-cpu/grok-firewall-reviewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ImadAtouani/portscanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `William-De71/gladys-fail2ban` | GITHUB | IP-Datei 49d alt |
| `MrLuigi938/hivornet` | GITHUB | Größe: 0 IPs |
| `William-De71/gladys-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csigelo/sigelo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaaawael/Network-Traffic-Analysis-with-Deep-Learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-img-cloud/opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Association-CyberZerk/zerk_mailshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/Threat-Intelligence-MCP` | GITHUB | Größe: 0 IPs |
| `A-Graterol/SVP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lnmx7/discord-thanks-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmscaf/workload_galaxy` | GITHUB | Größe: 0 IPs |
| `elon00/cybersecurity-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RachaelTourere/wg2-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ogulcantekines/SiberRecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brian-otieno592/secure-computing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arumes31/fgt-webhook-shaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/windows-firewall-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/Coinetic-AI-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gustavobergercangiani/logsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Qyleron/EchidraOSS` | GITHUB | IP-Datei 71d alt |
| `Khanu123/ai-phishing-analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladimir7xr/smstools3_handler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saad484/GSBP-CP-For-PV-Systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch1ffr3punk/Pollux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endriu7777/WP-Hard-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfriloux/nixos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prerakshah10/PortStat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dragosmiron/pangolin-traefik-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VulnDreamer/ai-phish-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PROONGIT/CodeAlpha_Phishing-Awareness-and-IDS-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrBham/Mikrotik-RouterOS-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HexZoNetwork/Danex` | GITHUB | IP-Datei 241d alt |
| `Jam0k/Cyber-Threat-Intelligence-API` | GITHUB | Größe: 0 IPs |
| `jogit/gatewyn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `contivenv/Vault_tecnologias_guilherme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisnzx/windows-ai-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claix-dev/claix-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kafkiano/nft-geoblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Celerium/Celerium.Inky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNKNOWN0410/portscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trackify-email/trackify-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/agari-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/agari` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/afmr-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isabella18pgdc/wireshark-port-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/aegisai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/acalvio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/abnormal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a2a402-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Criseda/NetScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneForAllHub/daily-cve-security-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klaus-kramer/Vigil-Fluminis` | GITHUB | IP-Datei 171d alt |
| `cbilonda/ansible-ssh-hardening` | GITHUB | Größe: 0 IPs |
| `mohitkap12-a11y/MACPeek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maythayus/TrustLink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksannedhi/Technical-Sales` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NetIRC/netirc-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4nyroot/Ric0` | GITHUB | Größe: 0 IPs |
| `Rushilpatel50/Rushilpatel50` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DGxg9420/portscan-fyne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyvorai/zyvor-kavach` | GITHUB | Größe: 0 IPs |
| `alieismy/vps-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emil-02/netboy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exinorg/antibot-ia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeryZannou/Ansible_home_lab` | GITHUB | Größe: 0 IPs |
| `KamiKaramazov/portscreen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4ryanMishra/main-hoon-na-fraud-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voegelas/Mail-Exim-ACL-Attachments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roundly-consulting/reports-for-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hreskiv/koala-emu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prithamredy1/failed-login-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KODE1047/zero-trust-dmz-pfsense-esxi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenbcollins-2025/splunk-detections-mitre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PurePootato/SOC-Incident-Reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aprakasa/uservin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mixaoc/VadMull` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omooii/Bond-Your-Agent-Promise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lanrat/portquiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lastwarrant/trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/tt-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InCaseOfFireBreakGlass/breakglass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/ks-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/xhs-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/dy-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c0de-ch/mikrotik-nms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jesof/mikrotik-exporter` | GITHUB | IP-Datei 78d alt |
| `chasebuilds/firewall-lint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohamad123456789101112/CTI-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsik22/anti-artex` | GITHUB | Overlap zu gering: 5.6% |
| `fontenotjeremy71-hub/jeremyfontenot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rohit16204/hyperpath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radimkulaviak/linux-hardening-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxma` | GITHUB | IP-Datei 629d alt |
| `arnstein99/tinypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manuelveronesi/netblur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goul4rt/caddy-proxy-base` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kojio145/palaterm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitranox/ipscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `26zl/zeek-peek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctiforecast/integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voxpelli/lsrules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rangarajusaivivek/bruteproof` | GITHUB | Größe: 0 IPs |
| `Leading-AI-IO/the-japan-breach-registry-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masharif46/Enterprise-Cybersecurity-Operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `franzramadhan/dvarapala` | GITHUB | IP-Datei 34d alt |
| `PedroC2892/PortScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefanpejcic/virtual-patching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subrat243/Wazuh-Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `replaycourt/hat-tip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foxwaf/foxwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RosettaQuantum/nyx5` | GITHUB | IP-Datei 24d alt |
| `cyberfirepulse/CAMT-Updates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vscode228/aegis-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `senbascans-cloud/Guardian-Security-Suite-Threat-Scanner-IP-Dataset` | GITHUB | Overlap zu gering: 7.1% |
| `djalson/EDIVN-LAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VP-one/rutealab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitchfen/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesgober/bouncer-io` | GITHUB | IP-Datei 44d alt |
| `vamamurin/tapama-lab` | GITHUB | Größe: 0 IPs |
| `OOPSpam/blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Grinizz/routeros_configuration_script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psyklopp/Cybersecurity-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcosblg/rulescope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spatie/laravel-honeypot-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsik22/cybertissue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `readystack-dev/crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjinks/wazuh-ar-ipset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bombebreaks/bombe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sngvy/IPSUMInstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shantanusaha108/LeetcodeSolutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ethical-Security-Organization/AegisX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeiraOMG0/s20_analysis_report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omooii/Bond-Your-Promise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0v3rgod/medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `ticfinack/edr-graph` | GITHUB | IP-Datei 287d alt |
| `CTW2000/trust2-hotstuff-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D34THW4RN/DDoS-Skeleton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PROONGIT/Threat-Hunting-AI--MLOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulRasheed03/tripline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `runfali/waf-log-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rafael-TOZATO/lab-brute-force-medusa-kali-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HandyDoctor/uban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BryceOB13/cutscene` | GITHUB | Größe: 0 IPs |
| `MaScoozie/SynapseTechLab-LabManagement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PumbaLP/CrowdSec-Smart-AbuseIPDB-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/tanstack-compromise-checker` | GITHUB | IP-Datei 202d alt |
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
| `Ge0rgino/RustyCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainzonks/spoke` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AixLnyt/8591-view-booster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `almericjenith16/login-attempt-limiter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bearyjd/couvre-feu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donxud/Cybersecurity-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diorjuraev/cybersecelite-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `barbacane-dev/parapet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Martinez-EvoX/HomeLab-Network-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/i2cncit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Temucraft/mod-temucraft-account-wide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netztaucher/NT-Forensik-Repair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3589009-alt/RDPDefender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mortennordbye/lawless-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damien-delepine/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidthuong/webserver-ir-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberblob/SpamBayes_Rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/ultraguard` | GITHUB | IP-Datei 24d alt |
| `infrafence/infrafence-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xCyberLiTech/SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-wordlist-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samebenezer-p/AegisGraph_CTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whiteknightonhorse/provek` | GITHUB | IP-Datei 108d alt |
| `joaohenrique11/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Developmi/hardened` | GITHUB | IP-Datei 132d alt |
| `GH05T-HUNTER5/ziplips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuelliquid21/CyberSecurity-ServerTesting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parler-haut-interagir-librement/reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thqcyberdivision/thqcyberdivision.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chopmob-cloud/algovoi-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/addon-gf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/addon-cf7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munifaomisi/SOC-CTI-Phishing-and-Account-Takeover-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elmahdaouia241-lang/uits-lab-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehmethirkali/simple-c-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luca-css/soc-automation-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tbortolossi/FW-Monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stukenov/spam-call-blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TanbirRamim/pr-doorman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanywst/brtc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `droleary/public-ipset` | GITHUB | Größe: 1 IPs |
| `zentinelproxy/zentinel-agent-ip-reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sujeetkumar122/corp-azure-enterprise-hub-spoke-topology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xbtMelchizedek/agentwork` | GITHUB | Größe: 0 IPs |
| `ig-labs/InfoGuard-Threat-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,171 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,806 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,245 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,199 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,679 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,595 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,394 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,215 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 355 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 860 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `telekom_security_listbot` | GITHUB | 543 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper` | GITHUB | 54,630 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,599 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,857 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,846 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,731 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,174 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,783 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 174,290 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 78,243 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 331,605 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 248,904 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,516 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,309 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,721 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,967 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 33,362 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,122 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 804 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 158,682 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,914 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 379,184 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,660 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 314,522 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 762 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 594,641 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 7 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 74 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 80 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 82 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 334,449 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 307,417 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 64,801 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 155,947 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,511 | 48.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 183,649 | 64.5% | 0 | 2026-05-30 |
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
| `cercatrova21_blocklist` | GITHUB | 9,895 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,651 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,121 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,391 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,104 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 828 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 211 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,807 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,043 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,116 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 535 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,748 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,347 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,364 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,127 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,037 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 391,478 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,511 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 200 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 141 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,882 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,113 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,447 | 2.4% | 0 | 2026-12-06 |
| `soc_easi_cti_ipblocklist` | GITHUB | 119,551 | 57.2% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 177,968 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 130 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 856 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 19:50 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.4 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.3 min |
| Code-Treffer | 0.5 min |
| Kandidaten bewerten | 9.3 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,412 |
| 3-Vorfilter | 6,612 |
| 4-Pruefplatz | 2,996 |
| 5-Bewertung | 1,122 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 283 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 240 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 128 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 127 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 107 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 100 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,290 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,840 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 837 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 221 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 169 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 138 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,996 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 841 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 128 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 102 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 11 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 10 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 7 |