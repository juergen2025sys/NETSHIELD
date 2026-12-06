# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 10:52 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 12 |
| Kandidaten gesamt | **11103** |
| davon GitHub (Topics+Code) | **10905** |
| davon GitLab | **198** |
| davon Awesome-Lists | **2409** |
| Tools/Libraries vor Eval gefiltert | **1012** |
| davon Hard-Reject (awesome-Liste etc.) | **179** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3314** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **1131** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1120** |
| davon angenommene Repositories | **7** |
| davon abgelehnte Repositories | **1113** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **124** |
| Abgelehnte Repositories (dieser Run) | **1113** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **124** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182062** |
| SQLite-Refresh-Cache-Hits | **105/124** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **865** |
| IP-Datei veraltet (>21d, Proxy >5d) | **113** |
| Falsche Größe (<30 / >2,000,000 IPs) | **90** |
| Repo zu alt (>30d) | **22** |
| Sonstige | **21** |
| Overlap mit HQ-Feeds zu gering (<20%) | **10** |
| Klon-Verdacht (Overlap >95%) | **2** |
| Download fehlgeschlagen | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itcmsgr/nftban` | GITHUB | Größe: 0 IPs |
| `spac3gh0st00/Cybersecurity-Threat-Intelligence-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `njcx/blackip_list` | GITHUB | Größe: 2813273 IPs |
| `neilweitzel/xfeeds` | GITHUB | Klon-Verdacht: 96.8% |
| `helio4k/Bad-IP` | GITHUB | Bekannter Mirror-/Klon-Feed |
| `hoardcti/c2-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marinade-finance/ds-sam-pipeline` | GITHUB | Größe: 0 IPs |
| `HydraDragonAntivirus/HydraDragonAntivirus` | GITHUB | IP-Datei 24d alt |
| `Niranjan20061907/ai-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ADWMC/helm-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SHAdd0WTAka/Zen-Ai-Pentest` | GITHUB | IP-Datei 274d alt |
| `Defensive-Networks/ARTEX_IOC_FEED` | GITHUB | Overlap zu gering: 0.6% |
| `arcjet/arcjet-js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybershujin/Threat-Actors-use-of-Artifical-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UmarFarooqueJi/SafeSignal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NethServer/nethsecurity` | GITHUB | Größe: 0 IPs |
| `amayer1983/docksentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlmasters02/AEGIS-threat-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AffPapa/neantik` | GITHUB | IP-Datei 36d alt |
| `yasirhamza/AndroDR` | GITHUB | IP-Datei 51d alt |
| `profullstack/threatcrush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dev-Lahrani/Thor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khanh0209q/NextDNS-Config-Set-And-Forget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-netreport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr9rx/PackGuard` | GITHUB | IP-Datei 41d alt |
| `LETHAL-FORENSICS/Microsoft-Analyzer-Suite` | GITHUB | Größe: 0 IPs |
| `Saurav-Kumar-Tripathi01/KittyGuard` | GITHUB | Größe: 0 IPs |
| `0xelikhan/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReuxM13/prefixopt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TRXAlpha/ghost-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersheepdog/Adversary-Hunter` | GITHUB | Overlap zu gering: 0.8% |
| `deepfield/public-research` | GITHUB | IP-Datei 130d alt |
| `cloudfieldcz/shieldoo-gate` | GITHUB | IP-Datei 247d alt |
| `A3sal0n/FalconGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulrahim-ramadan/oranovix-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlackVenom7405/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rookiestar28/ComfyUI-OpenClaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mthamil107/prompt-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAdvaita/Darkweb_Watchdog_Threat_Intel_Platform` | GITHUB | IP-Datei 27d alt |
| `mthcht/ThreatHunting-Keywords` | GITHUB | IP-Datei 591d alt |
| `Entware/entware-packages` | GITHUB | IP-Datei 879d alt |
| `thenudasahas2008/sentinel-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HuffmanMainNode/OIF-Cyber-Intelligence` | GITHUB | Größe: 0 IPs |
| `HimaruMuthuhansa-Dora/privacy-soc-pipeline` | GITHUB | IP-Datei 24d alt |
| `archit7-beep/URBANTIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadhumithraaTS/adaptive-zero-day-honeypot` | GITHUB | IP-Datei 24d alt |
| `helixmap/sigwood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SwagataGhosh7/TrustGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbrahy/nexguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shervinhariri/telemetry-api` | GITHUB | Zu alt: 454d |
| `bnssaanirudh/TrustGraph` | GITHUB | Zu alt: 174d |
| `Baskar022/honeypot-dashboard` | GITHUB | Zu alt: 528d |
| `ismai1sa/Threat_Detection` | GITHUB | Zu alt: 526d |
| `MISP/pCraft` | GITHUB | Zu alt: 830d |
| `gundimeda-jaita-shri/soc-threat-triage-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnandBinuArjun/AI-Cyber-Threat-Advisor` | GITHUB | Zu alt: 262d |
| `Adamminiaoui/CYBERIA` | GITHUB | Zu alt: 224d |
| `kfidur/Tedteam-security` | GITHUB | Zu alt: 639d |
| `pannaAwesome/ai-threat-model-evaluation` | GITHUB | Zu alt: 549d |
| `jeanimal/LogGenie` | GITHUB | Zu alt: 512d |
| `saraedum/spacealert` | GITHUB | Zu alt: 1225d |
| `Rozzay22/cyber-risk-assessment` | GITHUB | Zu alt: 555d |
| `BranLang/worm-sign` | GITHUB | Zu alt: 167d |
| `BAKROOT/leo-mlat-threat-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lmacuisdean/mitre-mcp-cti-explorer` | GITHUB | Zu alt: 34d |
| `avulaapreethi-cyber/threat-scraper` | GITHUB | Zu alt: 217d |
| `Viru1998/csf-sme-coverage` | GITHUB | Zu alt: 43d |
| `MasterRohitPatil/sentinel-grid` | GITHUB | IP-Datei 35d alt |
| `Sankarsh100/LLM-Threat-Fusion-Risk-Analysis-for-Large-Language-Models` | GITHUB | Zu alt: 402d |
| `jasonachkar/crm-threat-model` | GITHUB | Zu alt: 330d |
| `Geekmaster-General/IOCs` | GITHUB | IP-Datei 1413d alt |
| `ExabeamLabs/new-scale-content-hub` | GITHUB | IP-Datei 424d alt |
| `SlimKQL/Hunting-Queries-Detection-Rules` | GITHUB | IP-Datei 63d alt |
| `akamai/akamai-security-research` | GITHUB | Zu alt: 256d |
| `stratosphereips/StratosphereLinuxIPS` | GITHUB | IP-Datei 1404d alt |
| `blacklotuslabs/IOCs` | GITHUB | Zu alt: 60d |
| `sophos/solarwinds-threathunt` | GITHUB | Zu alt: 1989d |
| `wiz-sec-public/wiz-research-iocs` | GITHUB | Größe: 0 IPs |
| `huntresslabs/threat-intel` | GITHUB | Zu alt: 47d |
| `infobloxopen/threat-intelligence` | GITHUB | IP-Datei 542d alt |
| `opensourcesecurity-inc/OSS-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `kyriakosxn/.github-workflows-build-blacklist.yml` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `iplocate/free-proxy-list` | GITHUB | Proxy-Spiegel: 99.7% schon bekannt (max. 95%) |
| `ChiefGyk3D/Clouds-Against-Humanity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chainguard-dev/osquery-defense-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ozark-Connect/NetworkOptimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bestbow35/rackward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wangwanjie/gately` | GITHUB | Größe: 1 IPs |
| `Community-VyProjects/VyManager` | GITHUB | Größe: 0 IPs |
| `ibehren1/fw-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adamm00/IPSet_ASUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azure/aks-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THORCollective/HEARTH` | GITHUB | IP-Datei 133d alt |
| `muchdogesec/obstracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/medium-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fastfire/deepdarkCTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hookprobe/hookprobe` | GITHUB | Größe: 0 IPs |
| `JMousqueton/CTI-MSTeams-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsedio/tsed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IOCoin/DIONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reactiveui/splat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1276486/ZERO-X-Bypass-Jailbreak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spellshift/realm` | GITHUB | IP-Datei 1014d alt |
| `jm33-m0/emp3r0r` | GITHUB | IP-Datei 63d alt |
| `chu0119/Pojun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `F0ran9/forang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nukeratframework/nukerat` | GITHUB | IP-Datei 30d alt |
| `not-sekiun/Consortium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epsylon/ufonet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tersite1/DepthViz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimulPiscator/AirSane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manticore-projects/aurscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdfgjijkdtfh-cmyk/AQW-Packet-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PBH-BTN/BTN-Collected-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splorp/wordpress-comment-blocklist` | GITHUB | Größe: 0 IPs |
| `VibeTensor/attestix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strongtz/edl-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fortinet/fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toborrm9/malicious_extension_sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cvar1984/sussyfinder` | GITHUB | IP-Datei 39d alt |
| `AdvDebug/Brovan` | GITHUB | Größe: 0 IPs |
| `kirillskultan-art/Zemana-Threat-Defense-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x90skysn3k/brutespray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `animir/node-rate-limiter-flexible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rtulke/AirJack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/hash-cracker` | GITHUB | IP-Datei 59d alt |
| `mferland/libzc` | GITHUB | IP-Datei 94d alt |
| `0xPugal/fuzz4bounty` | GITHUB | IP-Datei 324d alt |
| `bernardladenthin/BitcoinAddressFinder` | GITHUB | IP-Datei 13d alt |
| `Tuhinshubhra/CMSeeK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chkndrp/OneShot-Extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberRoute/bruter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiskyMH/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangjiayang6835-cyber/ai-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OISF/suricata` | GITHUB | Größe: 0 IPs |
| `Vigil-SOC/vigil` | GITHUB | Größe: 0 IPs |
| `AtlasFO/Atlas-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatLabz/ransomware_notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RansomLook/RansomLook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `regantemudo/dfir-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-DoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiSiang/PoW-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Safe3/uusec-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Z-Labs/bof-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dn9uy3n/Modern-Red-Team-Infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoasASantos/RTLC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomi-sec/PoC-in-GitHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubblegum247/Blaze-Spectra-Automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureWithUmer/Exploit-Index` | GITHUB | IP-Datei 151d alt |
| `Joyboy3d2y/Blaze-Signal-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Razikatefo/Roobet-Crash-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiptideMC/HORIZON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CristianHilerio25/spam-mail-detector-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Charcoal-SE/SmokeDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | IP-Datei 30d alt |
| `Probesys/agentj` | GITHUB | IP-Datei 453d alt |
| `spamscanner/spamscanner` | GITHUB | IP-Datei 59d alt |
| `LeilaoMi/AutoMergePublicNodes-Optimized` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdibland/V2RayAggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhuhaiuk/free-nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nextcloud/suspicious_login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `macgaver/zfsnas-chezmoi` | GITHUB | Größe: 0 IPs |
| `dawn-lc/ArchivePasswordTestTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sstklen/trump-code` | GITHUB | IP-Datei 266d alt |
| `skjolber/3d-bin-container-packing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agourlay/zip-password-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiabai2008/ruoyi-scan` | GITHUB | Größe: 0 IPs |
| `commixproject/commix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artifact-keeper/artifact-keeper` | GITHUB | IP-Datei 7d alt |
| `scottsturrock/open-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyx-sec/nyx` | GITHUB | IP-Datei 225d alt |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acepanel/panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHSanaei/3x-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shukiv/jabali-panel` | GITHUB | IP-Datei 106d alt |
| `kdwils/envoy-proxy-crowdsec-bouncer` | GITHUB | IP-Datei 249d alt |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davie3/mikrotik-cloudflare-iplist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-7/MikroDash` | GITHUB | IP-Datei 54d alt |
| `hotspotbilling/phpnuxbill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/hass-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `O-X-L/ansible-opnsense` | GITHUB | IP-Datei 434d alt |
| `AthennaMind/opnsense-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olivierb46/PyFRC2G` | GITHUB | Größe: 0 IPs |
| `levi-xy/vantage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrixs/ru_asn_prefixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hknutzen/Netspoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firewalld/firewalld` | GITHUB | IP-Datei 5205d alt |
| `nadoo/glider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexhaydock/pinewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifritnoises/sara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirceanton/mikrotik-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliKarami/MikroMCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Czartriumph/lailai-rpocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloatTech/ZeroBot-Plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YunYouJun/el-bot` | GITHUB | IP-Datei 24d alt |
| `xmrig/xmrig-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcocesarato/PHP-Antimalware-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carloslack/KoviD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ldpreload/Medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasserbdj96/hiphp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dpangestuw/Free-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxies` | GITHUB | Proxy-Rohscan: 10.2% Cloudflare-IPs (max. 3%) |
| `rix4uni/fresh-proxy-list` | GITHUB | Proxy-Rohscan: 8.0% Cloudflare-IPs (max. 3%) |
| `vakhov/fresh-proxy-list` | GITHUB | IP-Datei 302d alt |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoneKingCode/free-proxy-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3proxy/3proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7onez/cti-expert` | GITHUB | Größe: 0 IPs |
| `EndlessFractal/Threat-Intel-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagga40/LogsTotal` | GITHUB | IP-Datei 70d alt |
| `devops-ia/helm-opencti` | GITHUB | IP-Datei 454d alt |
| `zsazsa-project/zsazsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beenuar/AiSOC` | GITHUB | IP-Datei 33d alt |
| `elsechord/CyberGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShadowStrike-Labs/ShadowStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogeshojha/rengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NYBaywatch/AgrusScanner` | GITHUB | IP-Datei 79d alt |
| `AynOps/AynOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `therealdreg/okhi` | GITHUB | IP-Datei 119d alt |
| `owasp-dep-scan/dep-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Galeax/CVE2CAPEC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 223d alt |
| `gameworkerkim/CYBER-THREAT-INTELLIGENCE-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilusyon/f-secure-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexRosbach/LanLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usamaiqb/network-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmap/nmap` | GITHUB | IP-Datei 984d alt |
| `BornToBeRoot/NETworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjackwills/havn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badhope/workbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/pphack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `votal-ai-hq/ai-red-teaming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CybercentreCanada/assemblyline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdg9412/artex-ko-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utopia-php/abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuaiZend/PingWAF` | GITHUB | IP-Datei 64d alt |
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
| `Vette1123/movies-streaming-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Hacking-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/txt2stix` | GITHUB | IP-Datei 770d alt |
| `SEKOIA-IO/documentation` | GITHUB | Größe: 0 IPs |
| `s4ntrx/Cybersecurity-Threats-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H3llKa1ser/SOC-Assistant-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secutils-dev/secutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasunise/argus` | GITHUB | IP-Datei 34d alt |
| `cloudchristoph/az-firewall-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KnudsenMorten/SecurityInsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benscha/KQLAdvancedHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `offseq/threat-finder` | GITHUB | IP-Datei 31d alt |
| `seifreed/r2morph` | GITHUB | Größe: 0 IPs |
| `OWASP/Nettacker` | GITHUB | IP-Datei 458d alt |
| `chaitin/SafeLine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airbnb/artificial-adversary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/cve-lite-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drduh/config` | GITHUB | Größe: 0 IPs |
| `heiher/hev-socks5-tproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RegadPoleCN/PlumBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/proxify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel` | GITHUB | IP-Datei 292d alt |
| `Aqr325/BaiZe` | GITHUB | Overlap zu gering: 1.0% |
| `crowdsecurity/crowdsec-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t3chnaztea/unifi-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yinwu01/claude-zhibi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mazzy-Stars/lain_c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_asteroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skoveit/skovenet` | GITHUB | Größe: 0 IPs |
| `echelongraph/echelongraph-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikrotik-mcp/mikrotik-mcp` | GITHUB | Größe: 0 IPs |
| `danielkutik/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flashnuke/mod-rootkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linuxfabrik/firewallfabrik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qmadev/CrabLoader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbelsis/Segmentra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loky-rt/NaxDarks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `looomix/Node-Configs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bader-Idris/nuxt4-fullstack-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0s4ik/thinksmart-view-debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/resolvers` | GITHUB | Overlap zu gering: 0.1% |
| `rix4uni/wordpress-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zencefilefendi/zerdecalistops` | GITHUB | IP-Datei 291d alt |
| `ossianericson/netsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mpfr/httpd-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draugr-dev/draugr` | GITHUB | IP-Datei 16d alt |
| `QurtiDev/Xan-RAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sicuranext/karna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chsturm/spamfilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmrplens/cs-routeros-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsasoft/nsauditor-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErSilh0x/bitrixprobe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `stvemillertime/cerebro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msalihberk/ShadowLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintph/falconeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenjiTrapp/TrashPandaPaws` | GITHUB | Größe: 0 IPs |
| `niuhuan/runbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasPoppelgaard/netscaler-ctx697096-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/security-malware-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramit-mitra/blocklist-ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprotest/protest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Argh94/ProxyProwler` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `Surfboardv2ray/TGProto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `molangning/fire-av` | GITHUB | IP-Datei 24d alt |
| `fabriziosalmi/zion` | GITHUB | Größe: 0 IPs |
| `KrazePlanet/KrazePlanetLabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thebristolsound/birdbrain` | GITHUB | IP-Datei 73d alt |
| `Phishcan/phishcan-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wjc2821296948/XMRig-Proxy-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/limits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frost-bit-star/stackedge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wikid82/Charon` | GITHUB | IP-Datei 50d alt |
| `share-daily/node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dynamsoft/mrz-scanner-javascript` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nopoz/pfsense-dnscrypt-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a11mut3d/FullMute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flibustier/jwt-online-cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webxtekstudio/hestiacp-toolkit` | GITHUB | IP-Datei 235d alt |
| `AuvaLabs/threatwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliya-bashrc/SubZer0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-xgs-npu` | GITHUB | Größe: 0 IPs |
| `jkreileder/cf-ips-to-hcloud-fw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sockrockets/sockrocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XTM-One-Platform/xtm-one` | GITHUB | Größe: 0 IPs |
| `Erikgavs/brutecraber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grisuno/beacon` | GITHUB | IP-Datei 26d alt |
| `Nox-HQ/nox` | GITHUB | IP-Datei 297d alt |
| `fortinet/ibm-fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/free-proxy-list` | GITHUB | Proxy-Rohscan: 8.7% Cloudflare-IPs (max. 3%) |
| `NycolazSec/tcpcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loky-rt/linux-bof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiyanoShihoo/camty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguelangel-nubla/ipv6ddns` | GITHUB | Größe: 0 IPs |
| `DejavuMoe/warpsocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xVyper/Mihra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DerKezorm/nexpaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `archetech/archon` | GITHUB | Größe: 0 IPs |
| `agentnameservice/agent-trust-discovery` | GITHUB | IP-Datei 146d alt |
| `posocap/theVault-Darknet-Market` | GITHUB | Größe: 0 IPs |
| `TEAMBCS/AUTH-NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telesphera/flowsphera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `little-XI-ZHUO/BigRiceScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pouriyajamshidi/oxipot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arillso/ansible.system` | GITHUB | Größe: 0 IPs |
| `SalamoneJack/NetLedger` | GITHUB | IP-Datei 36d alt |
| `tgmtproxy/mtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `officialputuid/KangProxy` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `nguyenduytan/NDT-Proxy-Scraper` | GITHUB | Proxy-Spiegel: 97.2% schon bekannt (max. 95%) |
| `hugobatista/kuma-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1276486/ZERO-X-PoJia-Evasion-Shellcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/maltego-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfazioli/netfox-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-mcp` | GITHUB | Größe: 0 IPs |
| `coreguard-global/CoreGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/dfir-threat-intel-platform` | GITHUB | Overlap zu gering: 0.7% |
| `kasuncsb/Live-Malware-DB` | GITHUB | Größe: 0 IPs |
| `exe-cut3/gcp-permissions-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vflame6/bruter` | GITHUB | IP-Datei 358d alt |
| `cvdoancyber/zt-trust-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KKingZero/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamDignitas/dignitas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pie-with-jam/PulseProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedilabs/terraform-aws-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sattyamjjain/agent-audit-kit` | GITHUB | Größe: 0 IPs |
| `tikoci/quickchr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3vhex/Sentora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gary23w/sentinels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baniur/Writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojiWasp/WordgenMoji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chenzhihan1751-cyber/node-sub-zixf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsxsentry/vsxsentry.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ian-Lusule/Proxies-GUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardojoserf/botnet-ssh-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucas-albers-lz4/fwlive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joeavanzato/recent_c2_infrastructure` | GITHUB | Overlap zu gering: 0.2% |
| `astroicers/Athena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BestBcz/SteamWatcherX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RioMMO/ProxyFree` | GITHUB | Proxy-Rohscan: 13.0% Cloudflare-IPs (max. 3%) |
| `CERT-Polska/karton-archive-extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JUWEL-CHAT-BOT/BD-BOT-TEAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmaguiar/socksd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kikobeats/abusive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajcyberdefense/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meSingh/polinrider-scanner` | GITHUB | IP-Datei 56d alt |
| `rakeshrm/osquery-defender-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ariamis/opnsense-themes` | GITHUB | Größe: 0 IPs |
| `jkerai1/DMARC-WallOfShame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freesdn/freesdn` | GITHUB | IP-Datei 188d alt |
| `boode-hub/4NTL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quidli/connect-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyprai/vyql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krahlos/matrix-webhook-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlkSword/XuanArmor` | GITHUB | IP-Datei 35d alt |
| `myguard-labs/nginx-error-abuse-module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `overkazaf/cap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VajraSecurity/vajra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Snuffy2/aiopnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkwall-dev/inkwall` | GITHUB | IP-Datei 22d alt |
| `Jam0k/Ransomware-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alonsoir/argus` | GITHUB | IP-Datei 193d alt |
| `Am0rphous/Bash` | GITHUB | IP-Datei 1294d alt |
| `CatEacc/vps-linux-tuning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kci-lnk/Go-Reauth-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmahmud/proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JBlond/dnsblacklist` | GITHUB | IP-Datei 78d alt |
| `zts10086/kmf-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3inker/v2ray-subscription` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defensia/agent` | GITHUB | Größe: 0 IPs |
| `rpavlyuk/miktotik-block-login-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iihao/devcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardocasares/next-https` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hett-patell/ShardLure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/soc-stack` | GITHUB | Größe: 0 IPs |
| `ShmalexM/Vigil-at-Home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eiler2005/ghostroute` | GITHUB | Größe: 0 IPs |
| `peerhub-org/peerhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fosterchild1/Cryptographer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laramies/theHarvester` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yt-dlp/yt-dlp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xPloits3c/DorkEye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Belluxx/Aleph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snooppr/shotstars` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its0x08/duckduckgo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loseys/Oblivion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiektoja/instagram_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-rah/onionscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stanfrbd/cyberbro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proseltd/Telepathy-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NPCmillionaire/dread-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `megadose/toutatis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsvine/waybackpack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `renkagod/tg-chat-dump` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sundowndev/PhoneInfoga` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subzeroid/insto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IvanGlinkin/CCTV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xzerolight/topic_watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khashashin/ogi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zbetcheckin/Security_list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mxrch/GHunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiektoja/lol_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiektoja/github_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spmedia/Telegram-Channel-Joiner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Turner-Levey/section-16-deadline-calculator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bibanon/tubeup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gorhill/uBlock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devdavidejesus/btc-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeehanLax/Hyperlapse.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `milo2012/osintstalker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ANG13T/SatIntel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejado/telegram-nearby-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NPCmillionaire/recap-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shadawck/glit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beezcheyenna/Proxy-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarshakPatel2004/Droidforensix` | GITHUB | IP-Datei 79d alt |
| `ingrest-dev/ingrest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elcfilmhk/clash-royale-autoplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abolfazl-bagheri/Lbank_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stolls32/quant-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securagenai/pqc-tls-benchmark-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rabbitvillage/kill-bot-clean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtmasters3/nfl-news-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techdetechtives/AD-Audit-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForexRobotics/kevward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `durvanksmhatre/Industrial-Cybersecurity-Steel-Manufacturing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bulebear2000-dot/amd-helios-silicon-enclave-optimization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vandman/pareflux-traefik-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quantumflarefun/quantumflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zeeekrom/ai-code-security-showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9-Security/MyIRTeam` | GITHUB | Größe: 0 IPs |
| `geterrilo/cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VALE-SOLUTIONS/SignalScout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kid/home-ops` | GITHUB | Größe: 0 IPs |
| `Areen404/crypbridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dppel/Intelligent-Cyber-Threat-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grootcyber/eregion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soldiers222/quant-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the13th-undecimber/intel-arc-win-4g` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnimeshShaw/mal-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rehmanmaliksafi-star/codealpha_tasks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BUNDI364/phishing-triage-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Param1630/siem-ssh-bruteforce-detection-automated-response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sinnoken/routeros-rsc` | GITHUB | Größe: 0 IPs |
| `KELLERBABG/Vantablack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pagyew/pokemon-card-scanner-local` | GITHUB | Größe: 0 IPs |
| `thewhitewizard/rempart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suryadev-sm/free-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mfar1984/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Stocks` | GITHUB | Größe: 0 IPs |
| `jstaylor11/OnePlus9-LE2117-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/KWTCyberWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esraa-sh/ml-network-intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morawskidotmy/youtube-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhilAnderson1/MilterGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rune-gh/twitch-vod-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arc-depth/arc-depth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arefgh72/FLLT-Self-Updating-Free-Proxy` | GITHUB | Größe: 0 IPs |
| `Ravindhu/Algo-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hetaireia/janissary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TurboLabIt/zzfirewall` | GITHUB | Klon-Verdacht: 96.3% |
| `HammerTime19/intel60` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabankick888/security-checker-for-contarct-solana-check-for-honeypot.-sell-and-buy-tax-and-how-many-bot-snipers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rona346/ai-scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acciento89-bot/onemorefloor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pj3018815-rgb/ti-blocklist-de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yardworkdev/botglass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brian-otieno592/SIEM-Simulations-Log-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/SPDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/ShadowPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/NetHawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/ConduitShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `byeolki/korean-cti-hedge-chain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tuquangnam07/up-locket-gold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coo-quack/vigilant-heron` | GITHUB | IP-Datei 42d alt |
| `doit4everyone/utmstack-lab` | GITHUB | IP-Datei 23d alt |
| `turtle2a/xgs126-armada-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `photontrooperrise/Webroot-Wifi-Security-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyzzklk/Community-DDoS-and-Botnet-Malware-Archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhrankan-Chakrabarti/ec2-host-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yadavnikhil17102004/CVE-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `themsquared/agent-honeypot-llm-decoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Neos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedatvaksry53/mtproto-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oznurakaro04/telegram-proxy-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferhatacer90/mtproxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.httpclients` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ochmunkh/Tatar-Triage` | GITHUB | Größe: 0 IPs |
| `grep999/ramshield` | GITHUB | Größe: 0 IPs |
| `DV1-321/whitehat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/JPMorgan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StillOSdev/kev-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaishnavi-799/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wulegang/puridoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `millennialdreamer/millen-mirage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Xtrackers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nbosa/mirage-deception` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/WisdomTree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiripeterka-hub/signature-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FranciscoWallison/cyberradar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k1rpit/K1R-Scan-fantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifykyk0/nokia-aap321nk-wifi-optimization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK-Cyber-Defence/wazuh` | GITHUB | Größe: 0 IPs |
| `YasuoBey32/alper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcasrom/zona-gris-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CosminMilica/ariguard` | GITHUB | IP-Datei 36d alt |
| `kitsunetrail/kestrelynx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/VictoryShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamegunnerremain/Suricata-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FLAMINGOFF/cve-monitor-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikarh/snitchhiker` | GITHUB | Größe: 0 IPs |
| `Protocol-30/stellar-p30-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icarrr/EduHotspotPortal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobertoDeLaCamara/Cognitive-Intrusion-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andriyze/shakerscan` | GITHUB | Größe: 0 IPs |
| `SahilVakkani/CyberPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RohanRastogi1/FRAUDGUARD-AI-Powered-Fraud-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shitoxq/SOC-Threat-feeds-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.openapiclientutil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secnotes/cvedaily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d6falcon/breach-wire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `navaneethkrishnan1-TW/threatfox-iocs` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Xnuvers007/free-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolas-brunel/homelab-lab-local` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fadouse/clash-threat-intel` | GITHUB | Overlap zu gering: 0.0% |
| `hitesh091/Datacentre-threat-modelling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `catgrandfa/vuln-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StokerRouter/Start-Me-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/VanEck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `montimage-projects/security-rule-generator` | GITHUB | Größe: 0 IPs |
| `LookoutAkatsuki27/Norton-Password-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertkeus/keep-me-secure-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RopeMailmanPincers/Pirate-token-finder-scaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rube-heap-2/BruteForcePanels-Multi-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e2289450629/web3guard-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Therealwh/MTPproxyLIST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fakih-Hamid/Predwen-SECCAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirillastashin/cloudflare-waf-rules-opencart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Themes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raxwqx/STYX-VEIN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `norandom/log2decision` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `AnAverageBeing/openshield-blocklists` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `Arsh0x/network-log-diagnostics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Franklin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Tema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roqueribeiro/roqueos-shield` | GITHUB | Größe: 0 IPs |
| `MuhammadUsamaMX/Free-Proxy-Hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TweetFeed/TweetFeed.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kadohack12/CheckSafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gaofeng21cn/opl-netfleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Pacer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kinshu7777/safepulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urbanescavenger/CFPick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CharacterCockatoo/fw-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Sprott` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w-index-m/cisco_bugsearch_analyzer` | GITHUB | Größe: 0 IPs |
| `theSiegs/aislist-channel-ids` | GITHUB | Größe: 0 IPs |
| `Baebasaur/tail-fin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Goldman-Sachs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yyyyyyynw/IERG4220Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GnomeMan4201/GnomeMan4201` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JHabli20/Projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Parametric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalisSingh/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduolihez/eduolihez.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mysteryzx09/Cybersecurity-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FullJaguar/sekoia-siem-knowledge-base` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/First-Trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ProShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshu7906/VulnRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Invesco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trehwmm/Email-Bomber-SMTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apt-gh/pantheon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VulnRadar/vulnradar-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krischun1992/reputation-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Capital-Group` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aalmaz1/hooyneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sylvanaswindrunner-proxy/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `daggerok/aberdeen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notnomoro/phpwn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securenza/SecurityFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersparks/Threat-Intel-Feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgofferj/sipblocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wbizmo/toolip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Amplify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idleadmin/ThreatFeed` | GITHUB | Sammel-Kopie: nur 0.1% eigene IPs (min. 2%) |
| `DestroyerComply8/registry-health-scanner-utility-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CR1MS0N-Operator/c4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realizelol/torblocklist` | GITHUB | Sammel-Kopie: nur 0.4% eigene IPs (min. 2%) |
| `Krunixbase/seedtools-enterprise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IEISI-ORG/464xlat_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Friedinger/localhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turtle2a/xgs-octeon-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/iShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmmz/selvedge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `innerwall-dev/innerwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lynk4/mare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Fidelity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KODE1047/zero-trust-docker-vlan-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmg1249-gif/SecureBiz-Network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `witnyx/witnyx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayzeta/csf-autogroup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teststuffstash/homelab` | GITHUB | Größe: 0 IPs |
| `Sarang-Shaikh/cybersecurity-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `instax-dutta/PhishTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `witnyx/check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FAlhumaid/DFIR_Radar_RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Incident-Details/incident-details-data` | GITHUB | Größe: 0 IPs |
| `RUMBO-IA/rumbo-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nima-salamat/tor-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logappradeep-M/Logappradeep-M` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduolihez/kev-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DealAppSeo/trustshell` | GITHUB | IP-Datei 29d alt |
| `maxgfr/package-checker.sh` | GITHUB | IP-Datei 25d alt |
| `rajrajak99/kavach-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.runners.openapiclient` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonxtt/atom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theosintvault/theosintvault-content` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Squ1zM0/GitSecure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruzen05/mini-nmap-reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonathan-vella/azure-networking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seinz100754-eng/vt-warden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-satan/laravel-risk-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4DA-Systems/4DA` | GITHUB | Größe: 0 IPs |
| `parastejpal987-cmyk/opticparse-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chartmann1590/homelab-the-right-way` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Global-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sodejm/copilot-operation-plugin-for-security` | GITHUB | Größe: 0 IPs |
| `trishula-dev/trishula` | GITHUB | IP-Datei 57d alt |
| `thatskriptkid/thatskriptkid.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trishula-dev/trishula-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `northnarrow/northnarrow-new` | GITHUB | IP-Datei 30d alt |
| `amudijog-eng/cve-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mindful-AI-Research/3-ai-robotics-intel-agents_cloud-android-rpa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.clamav.runners.definitions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mangesh-Bhattacharya/sdn-dos-dm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/AAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MoonFire711/TRP-ScannerPro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ETFs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hunterinvariants/bitcoin-pq-exposure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KNT048/vedette` | GITHUB | Größe: 0 IPs |
| `tamaraw01/scammer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laurigates/terraform-provider-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acongkuy/opencode-antivirus` | GITHUB | Größe: 0 IPs |
| `Wendyarie/wdd230-abuse-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch4120N/Ch4120N-Proxy-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sumTX/agent-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliandaskalov/m365-phish-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nhill5/civil-war-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MICKYSOFT101/wazuh-soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/Pranith-Jain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clivoa/S33R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wenyonghan/openwrt-netops-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ti-renan-security/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julioliraup/AT` | GITHUB | Größe: 0 IPs |
| `Level6me/portguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevenboyd78/sdsctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suseheule-boop/file-typology-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YottaNext/PhishyScanConsole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JasperYubo/Fanqiang-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotgibson/dotfiles-Defense` | GITHUB | IP-Datei 109d alt |
| `lidless-labs/vervet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azin799/abuse-response-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `catachresis-colloquium/Safe-Brute-Force` | GITHUB | IP-Datei 131d alt |
| `dstroke410/mikrotik-routeros-stable-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuange-hu/firelint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohankanna/india-threat-tracker` | GITHUB | IP-Datei 32d alt |
| `saraivaruas/sentinel-hids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toscani-tenekeu/litepanel-addons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matheuslab-bit/soc-blue-team-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanvmorais/portfolio-dinamico` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caiquepedroza3-alt/asn-prefix-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludsonlutze/recaptcha-php-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lumpiasty/mikrotik-tailscale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtnvencenzo/cezzis-platform-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahiali0/airdrop-sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/cutsheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/mitre-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/cortex-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamantaFerro/dio-lab-brute-force-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/zeek-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/misp-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshacreate/NeuralEdge-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loeschirodrigues/netforce-wardialer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RubynVedder/scamlight-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casdr/thinksmart-view-kiosk` | GITHUB | Größe: 0 IPs |
| `zarguell/phishmonger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandeepmothukuri/sandeepmothukuri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SmileyTom/mail-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m4bwav/scamwright` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toxyl/ossh-swarm-wordlists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `visiongaiatechnology/gedefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DS09AT/keycloak-altcha-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iprodev/LightWarp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Greelan/os-plugins` | GITHUB | Größe: 0 IPs |
| `geneailbstr/network-plus-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/cau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucianoscs/pentest-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karan-cy/Trace-OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HarchCorp/harch-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nicolas-Delahaie/home-srv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cruzamilcars/huntdeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalmjt/emerging-attackers` | GITHUB | Download-Fehler |
| `thmgpl/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MintKangaroo/Cyber-Offensive-and-Defensive-Exercise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JerryCauser/tcp-exists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igarcia-sec/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybagard/cyba-phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OApkscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emkay-voice/ovos-PHAL-plugin-netpolicy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/sentinel-defender-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/honeypot-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `137985990/aapanel-gpt-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobollis/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xpert4cyber/auditvane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Paketov/Ransom_R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Balistid/balistid-blue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ovo-coder/sql-threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xnothings/tools-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David-f6/attack-defense-lab` | GITHUB | Größe: 0 IPs |
| `brigghouse/soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DoubtfulTurnip/falcon-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DoubtfulTurnip/kql-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Medina-Telemetry-Systems/detections-public` | GITHUB | Größe: 0 IPs |
| `CyberGems/CyberWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bkitagawa/portfolio-ciberseguranca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tayfun476/cyberpanel-security-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pokemonlove9812-cpu/grok-firewall-reviewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `najuaircrack/terrabpf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Codfish789/OpenGFW-for-OpenWrt` | GITHUB | Größe: 0 IPs |
| `ImadAtouani/portscanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotbinKing/vast-ether-extensions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `William-De71/gladys-fail2ban` | GITHUB | IP-Datei 49d alt |
| `MrLuigi938/hivornet` | GITHUB | Größe: 0 IPs |
| `AbdelmonemAwad/xgs-image-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `William-De71/gladys-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csigelo/sigelo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wiltzsu/platform` | GITHUB | Größe: 0 IPs |
| `alaaawael/Network-Traffic-Analysis-with-Deep-Learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-img-cloud/opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Association-CyberZerk/zerk_mailshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ovo-coder/pcap-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/Threat-Intelligence-MCP` | GITHUB | Größe: 0 IPs |
| `Charles6439/wazuh-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedaKarrach/mcpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A-Graterol/SVP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gajdziaa/python-mariadb-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lnmx7/discord-thanks-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bli1-95CHIB/WebHackingTutorial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sad-sat/sad-sat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gravion-ux/osint-footprint-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmscaf/workload_galaxy` | GITHUB | Größe: 0 IPs |
| `elon00/cybersecurity-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/threatcluster-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RachaelTourere/wg2-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pyhroff/chrono-leak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pyhroff/attack-chain-mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ogulcantekines/SiberRecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angeline-infosec/SOC-Analyst-Lab-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arumes31/fgt-webhook-shaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/windows-firewall-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/Coinetic-AI-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gustavobergercangiani/logsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Qyleron/EchidraOSS` | GITHUB | IP-Datei 71d alt |
| `meltedinhex/meltedinhex.github.io` | GITHUB | IP-Datei 167d alt |
| `usr-wwelsh/homelab` | GITHUB | Größe: 0 IPs |
| `Khanu123/ai-phishing-analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladimir7xr/smstools3_handler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saad484/GSBP-CP-For-PV-Systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch1ffr3punk/Pollux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endriu7777/WP-Hard-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfriloux/nixos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prerakshah10/PortStat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dragosmiron/pangolin-traefik-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickw-c03/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misecx/mazetrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merv3guler/cyber-news-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shah2017/snareline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VulnDreamer/ai-phish-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STongeren/ai-duel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S0Ho0/cloudflare-turnstile-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PROONGIT/CodeAlpha_Phishing-Awareness-and-IDS-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrBham/Mikrotik-RouterOS-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prutxvi/phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OmenTwwnmfm/vaultwarden-hardening-manager` | GITHUB | Größe: 0 IPs |
| `GM4saken/BlueTeam-Home-SOC-Vulnerability-Management-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/threatcluster-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Y-elakkaoui/home-soc-lab` | GITHUB | IP-Datei 32d alt |
| `HexZoNetwork/Danex` | GITHUB | IP-Datei 241d alt |
| `NullSpace-BitCradle/Threat_Intelligence_Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Steowbrth/Cobalt-Strike-csload-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nesaris/MapMyLAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jam0k/Cyber-Threat-Intelligence-API` | GITHUB | Größe: 0 IPs |
| `jogit/gatewyn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `contivenv/Vault_tecnologias_guilherme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisnzx/SnapAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisnzx/windows-ai-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claix-dev/claix-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `islemfarhat1/SOC-Detection-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InledGroup/appinstall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgcosenza/fail2ban-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kafkiano/nft-geoblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-plex-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-cloudflare-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-zscaler-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Celerium/Celerium.Inky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipanalytics/ASN-Karma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkosegi/routeros2rest-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNKNOWN0410/portscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seanpor/JA4proxy` | GITHUB | IP-Datei 236d alt |
| `iobroker-community-adapters/ioBroker.mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thushan066/Home-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trackify-email/trackify-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `john-fotis/IaC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-network-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/agari-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/agari` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/afmr-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isabella18pgdc/wireshark-port-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harungecit/rust-email-validator` | GITHUB | Größe: 0 IPs |
| `api-evangelist/aegisai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isabella18pgdc/homelab-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherCortex/artex-iocs` | GITHUB | Sammel-Kopie: nur 1.9% eigene IPs (min. 2%) |
| `CipherCortex/artex-iocs` | GITHUB | Sammel-Kopie: nur 1.9% eigene IPs (min. 2%) |
| `api-evangelist/acalvio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/abnormal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a2a402-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IRL4YOU/srtla-receiver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Criseda/NetScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneForAllHub/daily-cve-security-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ebpfsentinel/ebpfsentinel` | GITHUB | Größe: 0 IPs |
| `klaus-kramer/Vigil-Fluminis` | GITHUB | IP-Datei 171d alt |
| `Eddie-dk1/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbilonda/ansible-ssh-hardening` | GITHUB | Größe: 0 IPs |
| `mohitkap12-a11y/MACPeek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/eml-trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `G-grbz/G-Hotspot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maythayus/TrustLink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somedevreally/pfsense-doh-blocklist` | GITHUB | Overlap zu gering: 0.1% |
| `ksannedhi/Technical-Sales` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alivirgo/SentryLoom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lamissd/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NetIRC/netirc-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4nyroot/Ric0` | GITHUB | Größe: 0 IPs |
| `abdullah-ergul/CIC_IDS2017-Cyber_Attack_Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rushilpatel50/Rushilpatel50` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WellKnitTech/ThreatActor.info` | GITHUB | IP-Datei 224d alt |
| `DGxg9420/portscan-fyne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyvorai/zyvor-kavach` | GITHUB | Größe: 0 IPs |
| `alieismy/vps-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emil-02/netboy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/blueboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exinorg/antibot-ia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/opnsense-arabic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeryZannou/Ansible_home_lab` | GITHUB | Größe: 0 IPs |
| `KamiKaramazov/portscreen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4ryanMishra/main-hoon-na-fraud-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voegelas/Mail-Exim-ACL-Attachments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roundly-consulting/reports-for-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hreskiv/koala-emu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prithamredy1/failed-login-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakshithayalla10/Phishing-Email-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KODE1047/zero-trust-dmz-pfsense-esxi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenbcollins-2025/splunk-detections-mitre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkfwlgns/sideeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PurePootato/SOC-Incident-Reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sixbloq/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aprakasa/uservin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mixaoc/VadMull` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omooii/Bond-Your-Agent-Promise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lanrat/portquiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lastwarrant/trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/tt-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InCaseOfFireBreakGlass/breakglass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pixelash459/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/ks-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meghana13-beep/TRIPWIRE-Network-Based-Intrusion-Detection-and-Detection-Engineering-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Decipline/SOC-Blue-Team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/xhs-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaikei/dy-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/network-protocol-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cybersolutions-svg/wazuh-custom-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c0de-ch/mikrotik-nms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jesof/mikrotik-exporter` | GITHUB | IP-Datei 78d alt |
| `chasebuilds/firewall-lint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01rabbit/Azazel-Knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kcayboen/zero-trust-lab-ztna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7queue/opnsense-disasterrecovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tiamaz-Md/zero-trust-private-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `HorusTheSonOfOsiris/fireman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drg-src/wallgap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heidrickla/ha-glkvm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aidarshakirovr/honeypot-lab` | GITHUB | Größe: 0 IPs |
| `pakdekro/DrawMeAStix` | GITHUB | IP-Datei 116d alt |
| `solo2121/security-engineering-lab` | GITHUB | IP-Datei 126d alt |
| `gistrec-cloud/infra` | GITHUB | IP-Datei 141d alt |
| `rangarajusaivivek/Unknown-Not-Absent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rangarajusaivivek/portproof` | GITHUB | Größe: 1 IPs |
| `rangarajusaivivek/bruteproof` | GITHUB | Größe: 0 IPs |
| `Leading-AI-IO/the-japan-breach-registry-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masharif46/Enterprise-Cybersecurity-Operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `franzramadhan/dvarapala` | GITHUB | IP-Datei 34d alt |
| `PedroC2892/PortScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefanpejcic/virtual-patching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subrat243/Wazuh-Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Premlawand/fw-rule-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apjapj/Barnacle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `replaycourt/hat-tip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliverthiele/server-install` | GITHUB | IP-Datei 160d alt |
| `foxwaf/foxwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RosettaQuantum/nyx5` | GITHUB | IP-Datei 24d alt |
| `x0jonatanfp/fail2ban-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberfirepulse/CAMT-Updates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vscode228/aegis-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ActiveLore/Persistent-Firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e888ie/open-source-sensitive-info-sanitizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `GeiserX/statix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spatie/laravel-honeypot-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hexagonecyber/honeypot-cowrie-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberjunky/home-assistant-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modem7/crowdsec-troubleshooter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amdumdee-labs/global-threat-intel` | GITHUB | IP-Datei 319d alt |
| `jsik22/cybertissue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `readystack-dev/crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjinks/wazuh-ar-ipset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bombebreaks/bombe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sngvy/IPSUMInstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georgielovejuice/kimlab-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirhossein-nazemi/mikrotik-routeros-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shantanusaha108/LeetcodeSolutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ethical-Security-Organization/AegisX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeiraOMG0/s20_analysis_report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omooii/Bond-Your-Promise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0v3rgod/medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `aws-samples/sample-security-radar` | GITHUB | IP-Datei 37d alt |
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
| `CraftedSignal/threat-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samyxo-bv/ringwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ge0rgino/RustyCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainzonks/spoke` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArtistS24/blackbox-siem-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `wp-fail2ban/wp-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xCyberLiTech/SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-wordlist-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samebenezer-p/AegisGraph_CTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jerry-TechLearner/network-traffic-analysis-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whiteknightonhorse/provek` | GITHUB | IP-Datei 108d alt |
| `joaohenrique11/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Developmi/hardened` | GITHUB | IP-Datei 132d alt |
| `GH05T-HUNTER5/ziplips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samtech-Network/SamTech-Wireshark-Traffic-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuelliquid21/CyberSecurity-ServerTesting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parler-haut-interagir-librement/reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h0me5k1n/dvr-iptv-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `LostDiscipleAkaza/HawkEyes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shizukutanaka/Orange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samet-ari/edr-wazuh-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-agent-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalidas806/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaynegraham/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vertigosint/pivothunter` | GITHUB | Größe: 0 IPs |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,332 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,735 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 808 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,349 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,669 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,042 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,384 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,232 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 335 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 860 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `telekom_security_listbot` | GITHUB | 543 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper` | GITHUB | 53,218 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,085 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,871 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,463 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,731 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,174 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,783 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 174,306 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 78,243 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 331,252 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 248,510 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,485 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,223 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,687 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,592 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 33,191 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,139 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 804 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 158,121 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,944 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 23,724 | 0.9% | 9 | 2026-12-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,660 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 314,251 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 762 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 595,543 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 7 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 74 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 82 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 334,449 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 307,417 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 63,775 | 1.4% | 1 | 2026-11-29 |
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
| `cercatrova21_blocklist` | GITHUB | 9,305 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,038 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,368 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,094 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 206 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,807 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 990 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,116 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 471 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,743 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,264 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,809 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,127 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,037 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 389,872 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,406 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 200 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 141 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,882 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,148 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,377 | 2.4% | 0 | 2026-12-06 |
| `soc_easi_cti_ipblocklist` | GITHUB | 117,871 | 57.2% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 177,968 | 14.8% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 10:52 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.8 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 7.0 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,357 |
| 3-Vorfilter | 6,579 |
| 4-Pruefplatz | 3,383 |
| 5-Bewertung | 1,131 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 319 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 211 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 131 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 102 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 100 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 59 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,310 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,807 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 833 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 213 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 177 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 125 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 3,383 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 865 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 113 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 90 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 22 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 10 |
| 5-Bewertung | abgelehnt: Sammel-Kopie: nur N.N% eigene IPs (min. N%) | 6 |