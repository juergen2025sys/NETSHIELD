# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-07 18:08 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **11798** |
| davon GitHub (Topics+Code) | **11603** |
| davon GitLab | **195** |
| davon Awesome-Lists | **2443** |
| Tools/Libraries vor Eval gefiltert | **602** |
| davon Hard-Reject (awesome-Liste etc.) | **160** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6035** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **734** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **718** |
| davon angenommene Repositories | **11** |
| davon abgelehnte Repositories | **707** |
| Neu angenommene Feed-Dateien | **6** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **129** |
| Abgelehnte Repositories (dieser Run) | **707** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **135** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **185021** |
| SQLite-Refresh-Cache-Hits | **107/130** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **609** |
| Falsche Größe (<30 / >2,000,000 IPs) | **53** |
| IP-Datei veraltet (>21d, Proxy >5d) | **43** |
| Sonstige | **9** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `mraxu_hackip` | 1,248,113 | 13 % | 0.0 % | 0 T | 596,738 | – | ❌ Overlap 13 % < 55 % |
| `razorlabs_blacklist` | 41,942 | 20 % | 0.0 % | 0 T | 22,183 | – | ❌ Overlap 20 % < 55 % |
| `nasiadkamaciej_web_abusers` | 11,009 | 45 % | 0.0 % | 0 T | 4,906 | – | ❌ Overlap 45 % < 55 % |
| `vituperative_i2pplus` | 630 | 53 % | 0.0 % | 0 T | 1 | – | ❌ Overlap 53 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `stoykovstoyk_ip_blacklist` | 471 | 20 % | 0.0 % | 0 T | 283 | – | ❌ Overlap 20 % < 55 %; nur 471 IPs |
| `itsecuser1_bmblocklistioa` | 393 | 14 % | 0.0 % | 0 T | 165 | – | ❌ Overlap 14 % < 55 %; nur 393 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `stoykovstoyk_ip_blacklist` | [stoykovstoyk/ip-blacklist](https://github.com/stoykovstoyk/ip-blacklist) | GITHUB | 471 | 19.5% | 0.0% | 0 | 🆕 NEU |
| `nasiadkamaciej_web_abusers` | [NasiadkaMaciej/Web-Abusers](https://github.com/NasiadkaMaciej/Web-Abusers) | GITHUB | 11,009 | 44.6% | 0.0% | 0 | 🆕 NEU |
| `razorlabs_blacklist` | [razorlabs/blacklist](https://github.com/razorlabs/blacklist) | GITHUB | 41,942 | 19.9% | 0.0% | 0 | 🆕 NEU |
| `itsecuser1_bmblocklistioa` | [itsecuser1/bmblocklistioa](https://github.com/itsecuser1/bmblocklistioa) | GITHUB | 393 | 13.7% | 0.0% | 0 | 🆕 NEU |
| `vituperative_i2pplus` | [vituperative/i2pplus](https://github.com/vituperative/i2pplus) | GITHUB | 630 | 53.0% | 0.0% | 0 | 🆕 NEU |
| `mraxu_hackip` | [mraxu/hackip](https://github.com/mraxu/hackip) | GITHUB | 1,248,113 | 13.1% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `curbengh/botnet-filter` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `julian560/ngp-threat-feed` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `RushiG85/Malicious_URL_Detection_System_Original` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chelsinforce/malicious_ip_addresses` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `chelsinforce/malicious_ip_addresses` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `chelsinforce/malicious_ip_addresses` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `chelsinforce/malicious_ip_addresses` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `chelsinforce/malicious_ip_addresses` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Study08765/IPS-RESULT-PORTAL-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faruk-guler/midnight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cameronm77/mikrotik` | GITHUB | IP-Datei 864d alt |
| `yeoku290/Block_lists` | GITHUB | IP-Datei 41d alt |
| `wirawiray48-cpu/wira-ban-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jesse-CyberSix/malicious-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idevslop/mass-attack-recomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hit0x/tdos-checker` | GITHUB | IP-Datei 113d alt |
| `sp967673/taiwan_isp_ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `re-verse/cross_sub_ban_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TSCNEO/hayahora-blocked-ips` | GITHUB | Overlap zu gering: 0.0% |
| `Gerr1dan/IPS-memeboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greyhat-academy/lists.d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CatEacc/vps-xray-runbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sepd0x/pickroute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HappyHackingSpace/ai-security-arsenal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m8team/sendmate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emon5122/onionforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ascension-association/FLTR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/slogx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shitodcy/cozylife-ln882hki-local-freedom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nefr0/harden-vps` | GITHUB | IP-Datei 45d alt |
| `AUPLA-Labs/loupe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YohanRen/hiderox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SnehaPaull/CTI-Adversary-Emulation-Detection-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keith-Smith/privai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wn2try/luci-app-ptb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andresaragon/text-to-sql-rag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rdrouche/ngx-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Silvacy/SOC-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saivignesh-1177/detection-engineering-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BABY-CLOUD001/aws-ssh-intrusion-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SansrkingsGOD/pcap-threat-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Usama-HealthInformatics/python-ioc-log-analyzer` | GITHUB | Größe: 0 IPs |
| `iyotee/oxrtc` | GITHUB | Größe: 0 IPs |
| `AES256Afro/MacVulCheck` | GITHUB | Größe: 0 IPs |
| `sania-nazeer06/CyberShield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dashaun-tanzu/recent-cve-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bots/hull-breach` | GITHUB | Größe: 0 IPs |
| `Project-Arrakis/dune-storage-inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spamagent2500-tech/phantomx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dellanio/bot-room` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FarfallaJ/pathfinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chetan251088/polymarketbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NTRU-QUANT/ntru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivanshu-singh-dev/LLM-Prompt-Injection-Firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinayAdhithya/Legal-Scope-Asset-Inventory-Threat-Model` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tdmathison/mare-work-sequencer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chiomu711-spec/phishing-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramesh-subburam/PhishGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `copyleftdev/kilo-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adpaolucci/cloudflare-edge-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mary1270/skillbond` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a-skera/FortiGate_VM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matheuslab-bit/microsoft-infra-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `altanmelihhh-web/cyberwebeyeos-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jfblanchard/phishing-spam-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siddheart07/CyberEye-Threat-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomvps/vps-first-steps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itefix/ulaknode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vel21ripn/ipset` | GITHUB | IP-Datei 5786d alt |
| `knylbyte/cs-firewall-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmad-SDev/linux-server-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzarem01/soc-home-lab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caglarsu/ai-coders-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyridd/cmpunlocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jin66god/workbuddy2api-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javierbits/repobeagle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Viprasol-Tech/claude-video-editing-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yushang657/DSH-YS-pojia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zahin4/fivem-hwid-spoofer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbeeswax/software-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johsua092-ui/xrouter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `larivierec/home-cluster` | GITHUB | IP-Datei 831d alt |
| `sbhooley/ainativelang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hickory-dns/hickory-dns` | GITHUB | IP-Datei 40d alt |
| `ovh/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reddelexc/hackerone-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irsdl/webhacklist` | GITHUB | IP-Datei 84d alt |
| `ajaysenr/HackerOne-Disclosed-Reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freebsd/freebsd-doc` | GITHUB | IP-Datei 1347d alt |
| `chronicle/content-hub` | GITHUB | IP-Datei 122d alt |
| `itarqos5/Falcon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulncheck-oss/sdk-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GaloisField2718/tldr_news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3a7/CVE-Watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xaviercallens/HiveMind` | GITHUB | IP-Datei 36d alt |
| `tholinka/home-ops` | GITHUB | Größe: 0 IPs |
| `opendr-io/causality` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blookot/elastic-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jburgess-r7/zimbra-vulnerability-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AirKyzzZ/hermes-superagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joaquincuevas/clarent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danitrrga/forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coff0xc/cofflab` | GITHUB | Größe: 0 IPs |
| `vulncheck-oss/sdk-go-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HolmHaensel/omcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merill/defender-docs-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NicoleXeon/Gemnium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nszmak35/progressive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OwlsNightCatch/ctipilot` | GITHUB | IP-Datei 29d alt |
| `Yescrypt/ToolBook` | GITHUB | Größe: 0 IPs |
| `arandomguyhere/Google-News-Scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudycelekli/rudycelekli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FreeBSD-Ask/FreeBSD-relnotes-CN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n-at-han-k/krew.nix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YSheldon/0dayWatchDog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cap-go/Capve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zoan37/llm-verification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J1ezds/some-star` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scobru/radica` | GITHUB | IP-Datei 42d alt |
| `dyxushuai/quepaxa` | GITHUB | IP-Datei 55d alt |
| `oatlabs/terraform-aws-k8s-lima` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmit-ir/NeurIPS-MMU-RAG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danieljohnmorris/peer-bus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanduguid/DrDebits` | GITHUB | Größe: 0 IPs |
| `drkostas/claude-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Henrique-All/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sam-CodesAI/SutraDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashhart/BlackwellBoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hexatrust/cyberpanorama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DistilledSlop/fortnite-12.60-reconstruction` | GITHUB | IP-Datei 30d alt |
| `Seerendo/grafito` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MSP-ALIGN/MSP-ALIGN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DinnuDino/EverySkill` | GITHUB | Größe: 0 IPs |
| `LarsArtmann/nix-email` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rustiqtech/pqready` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliveiratc/Grid402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fizzl13/presign-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agrynco/dirlume` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karacocukk/neoforum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PDG-Global/rchat-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vivek-gelp/crossdrive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avasol/aedelgard-memory-gauntlet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kure1919/drift2alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soubhagya-behera/Reachloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justcamop555-pixel/HookIP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ALI88708/CloudMesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blagoslov333-cloud/quadgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sivadotblog/tldr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kkthnx-Wow/NexEnhance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ktgorekore/hotpathcplusplus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ffscz/oksnap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fx2-t1d/MFS_DEV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tictac46/SpotReality` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanielBradley1/MicrosoftLearnPublicRepos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hexide-io/vb6-behaviour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laserrapt0r/vibeboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhishek-T99/cryptid-films-be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeemplugins/ironveil-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `K3rn3l-P/sysadmin-field-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serhabdel/SeraBot` | GITHUB | IP-Datei 30d alt |
| `Mosaic-Browser/mosaic-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `writeCasually/deepseek-harness-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nvlass/chess-trainer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adambarber/crawlutron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pavithran-R-A/Cutlyra` | GITHUB | IP-Datei 70d alt |
| `TheBat1972/StartForMac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PedroPinho17/vh-team-fighters` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lsulibraries/palefire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kddavis7/otbcontent-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itchybuttocks/RaspberryPi_improve_reliability` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiki-in/gocommerce-connector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omkarjagtap15/Omkarjagtap15` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `g-johnson21/ERPL-GC4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vladislav-ionov2/Dogear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qingshanjiluo/music3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ohdele/EDR-SOAR-Integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flamegrain/daex` | GITHUB | IP-Datei 47d alt |
| `neqro/creator-deal-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helloupendra/ira` | GITHUB | IP-Datei 36d alt |
| `link-foundation/sensitive-data-sanitizer` | GITHUB | IP-Datei 32d alt |
| `hugalafutro/Harmony3StrictCompat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcrigby/offkilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kielforeman-collab/opensolarpi` | GITHUB | Größe: 0 IPs |
| `optimiumnexusllc/SYNDRAKON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-authn/bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toomas5/smail` | GITHUB | Größe: 0 IPs |
| `gsas-bit23/stalkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshit-nimje/printloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dasomel/openforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rayenthestrongest/wifi-spectre-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SkyVex12/career-pilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foghorn/dawnpatrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veer-hub/Koda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yousefkhaled2005/yousefkhaled2005` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ebnimaa/hummingbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThanvikaNJ/SentinelX-AI-SOC-Automation` | GITHUB | Größe: 0 IPs |
| `SARezaHashemi/vibeflightsimulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MAGNC/cryptography-weekly-digests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fahzan1296/kestrel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fcshen/news-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leeerickson/StreamScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fredax07/filmtracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jarrodruggiero/opsbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vroncevic/gen_rpc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaryan-aistrike/aaryan-aistrike.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaksimGalatin/padam-nocturne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesgober/h2-net` | GITHUB | IP-Datei 55d alt |
| `hanzmizuki/JejakAnomali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Veldora-0/NetSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muradislamzada/nv-projectlab-login-review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnonymousSingh-007/Router_Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `titanentteamhub/TitanSISdnBhd` | GITHUB | Größe: 3790181 IPs |
| `shixusongpolaris-droid/2027-thesis-network-anomaly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bfoon/EasyHotSpot_Network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryanrajtiwari47-cell/HoneyPulse-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salginci/agents-in-war` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheEduMarin/Intercambiao2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mendozapuji/detector-dmarc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keshmaSalgado/securewatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kimanicollier44-cmyk/Network-Snifferx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sathwikdunaboina/market-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nihadbaghirov/IT-Diagnostics-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anton-asnitsky/priority-hospitality-assessment` | GITHUB | Größe: 0 IPs |
| `openartifact/terraform-aws-openartifact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charlie123853/CSgame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowskeleton/snowdoku-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oum731/kaislo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sergmudrea/PentaFrame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `almuthanna1/filesmagic-security-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emberian/pvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v3rm1/tn-hud-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Isaacsol211/Pen-F-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcab41-sys/RFID_K2_Bobines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reprohealth/repro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EcoreAi/adabox-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anthonyhermes/smart-computer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-pickle-rickk/td-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mnimtz/pluginstore-powerpdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gauravkamble4955/thames-water-cyberattack-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nahidzaman1996271-sketch/floodlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VSAVENKOV88/codis-agents-codex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aditya-Deshwal23/GrayBench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SudheendraSripada/MCP-Gemini_Broswer_Control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Michael-Oluajayi/detection-engineering-attackk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zephyrxeth/Anthropic-Cybersecurity-Skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joetheuri/Cyber-Sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1800bobrossdotcom-byte/50CharlotteSquare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caretak3r/x-ai-development-tips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ander-lab/cve-lens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aamiruem/AI-Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pythonicshariful/amarnexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ameliadavis905/playground-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liuyejinghong/agy-pi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dilavaramirani/dilavar-movies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THEpranavsomalraju/internship-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NaveedShk/MiniCode-Agentic-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jnikhil652/tabpilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tangentabacus/vowel-play` | GITHUB | Größe: 0 IPs |
| `FREYXXx10/Almera-Browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tognet/maiamailguard-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ceduardorodrig/STENIO-SENTINEL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyleonbiz/adflo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkmax/valheim-resource-pins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolf1306/Zeroshield-browser` | GITHUB | Größe: 0 IPs |
| `Cong-ty-TNNH-Q-Tech/EduFocus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myronsi/messenger-moderation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RishytP/CipherForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shakaratmakshaktimusic-droid/Krishna-Smaranam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fascari/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VoHoang07/tool_scan_video_tiktok` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M-TalhaAnsari/AI-Integrated-Web-Scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruoxizhnya/tellurion-contracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kencherian/spring4shell-telemetry-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DMNerd/MasterOptions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BryanGEP/AgroIA-Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BiNeurale/BiNeurale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THAOMYLTR/corp_income_final` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonny3828/TwitchViewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NiSmux/InkTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `calscin/calscin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpeedySebas/polyranked` | GITHUB | Größe: 0 IPs |
| `KartikKrishnan05/mecanum-ugv-slam-nav2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SardarAnmolsingh/CV_Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stasia-bmp/penetration-test-report-for-RecruitX-application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `team-blue-savery42/xe-bug-report` | GITHUB | IP-Datei 26d alt |
| `malekdev0/studioagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkf0587-lgtm/mint-radar` | GITHUB | IP-Datei 35d alt |
| `shadmann23/loganalyzer` | GITHUB | Größe: 2 IPs |
| `niko3x/rtl8xxxu-dkms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ungerik/go-hotconfig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsmanzur/noksha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xxhtpnxx/CallRecorderXS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rush2347-gif/agent-webhook-inbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghostnode-labs/ghostenode` | GITHUB | Größe: 0 IPs |
| `NiranjanHirematt1/organicgoose` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `venkatchinta/tax-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Liyucheng1997/358_lab-movie-robot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhe30/pbx-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dharanivaibhav/-ai-assisted-dev-internship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Donniedarko45/Proofr-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pawel123j/Linux-System-Guard-SSH-Log-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LichenZhu/lichenzhu.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stasia-bmp/purple-team-recruitx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airamanotnes/microTCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zeynepkaya28/sql-preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahirFadha/smartcity-cloud-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhitalkamal/ferry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mateus1pereira3/SmartTube-5.1` | GITHUB | IP-Datei 298d alt |
| `arman080325/TCS-HackQuest-S11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RajendraMutyala/multi-app-kubernetes` | GITHUB | IP-Datei 24d alt |
| `Double-IQ/Transfer-IQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bharath1603-1603/login-security-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avadhut-kapurkar/Advent-of-Cyber-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nisha123-eng/project-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HumbleBuildoor/Prep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dearry12/aether-tactics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wkkkis/weavenly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ElNeMeR70/ElNeMeR70` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bernardofernandezz/lair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hemanthnayaka121-code/ScamLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Igboke/stow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtuozzo1616/HealthLens-AI-Explainable-Symptom-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Func86/cloudflare-sdk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omujaj/chronos-nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Efon845939/the-island-of-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `campossalex/cloudera-cyberlake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedwael201193/verireceipt` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Alehu-Tech-PLC/Alehu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeevakumarr48/Beacon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pisland-apps/test_ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blitzshark/slopthing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HelaFaye/OmniCortex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YasinCoder0x0/scroder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KothiyalAkshat99/greenfield-ideas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Simlalsy/skyward-dandelion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamadmoin/coldopen` | GITHUB | Größe: 0 IPs |
| `eurus0919/oppo-a5-pbam00-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qyr0721/oppowatchx-temp-root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kutipansenja7-cmyk/legendary-octo-carnival` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aimindseye/aimindseye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balderasmx2/portable-dit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tolkostik/NfcEggrafa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jolman009/joel-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `espranav10/Interactive-Restaurant-Website-QR-TableOrdering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karlaxmipriyakar1234/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lucasnunnes74/Lucasnunnes74` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CheekyPaulie/solana-safety-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syedsaqib12/ausx-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahemadjuneja-stack/outlets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TharunBejawada/dr_kumars_hair_transplant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnkitCodesHub/Ankit-mac-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stolencenturies/everwell-clinic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irish-mickeyy/irish-digital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nasvank7/ek_portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bxlia/BuliaPortfolioWEB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edydclough-a11y/rescuenow-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sayanm24/Eutopia-Ventures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epodlad/pds-source-gate-transfer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raghunathbhandari/ASJR` | GITHUB | IP-Datei 27d alt |
| `vnknowledge2014/learn-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imdonix/hw-scale-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deforddm/from-the-ranks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aakash-Kumar-Kundan/ContractSentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qdung2003/https-github.com-qdung2003-K5-L3L4-Track2-Day21-VuQuangDung-2A202603486-VectorFeatureMemory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nodecoda/Learning-with-Claude` | GITHUB | IP-Datei 33d alt |
| `lifepassfilter/LPF_Sediments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aiden20613/pump-slot2-sniper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phattoohigh/K5-L3L4-Track2-Day21-TranHoangPhat-2A202603536-VectorFeatureMemory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ppppppfas-creator/vatli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alt-Text-DocSurvey/1234` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheUn4given123jkbkjs/human-tracking-drone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unpatentable/innovation-charge-packet-inchworm-electrosorption-stack-for-short-chain-pfas-focusing-and-o` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vladislav-ionov2/lesezeichen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lorefile/lorefile` | GITHUB | Größe: 0 IPs |
| `janjua321/pipelineIq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dqk2210/K5-L3L4-Track2-DAY21-DoQuocKhanh-2A202603823-VectorFeatureMemory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rishithaa231/comp_672_project_rishitha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josevarela90/multisupport-mpc-landing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiaoyanLi629/NucSeg3D` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshivpatel/soar-incident-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsdyer/takedown-watcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nagesh144369/aegiszt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vidyapower7-dev/Cybersecurity-Tools-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boluwajioadepojuw/boluwajioadepojuw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `void4121/LogLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wonbi/security-intelligence-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EGRNEGR/EGRNEGR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Niraj9283/NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `puthasaiharshita/detection-investigation-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `puthasaiharshita/puthasaiharshita` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberTTopic/SOC-Lens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jairusjimenez/tower-dnd-companion-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Infinite-potential/zycrawl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Checkmarx/kics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k4m4/movies-for-hackers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spectralops/preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `undeadlist/trust-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bearer/bearer` | GITHUB | IP-Datei 903d alt |
| `lirantal/is-website-vulnerable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-sec/ansible-os-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spectralops/teller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafael-santiago/pig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfq/PFQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endgameinc/binarypig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sergiomarotco/Network-segmentation-cheat-sheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `segmentio/chamber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcwebbie/passpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fingerprintjs/fingerprint-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rapid7/metasploit-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StackExchange/blackbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cossacklabs/themis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khadinxc/TerraSigma` | GITHUB | IP-Datei 278d alt |
| `khast3x/Redcloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RIPE-NCC/hadoop-pcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaplanelad/shellfirm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amocrenco/owasp-testing-checklist-v4-markdown` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ClickSecurity/data_hacking` | GITHUB | IP-Datei 4574d alt |
| `google/rekall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `insidersec/insider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apache/incubator-spot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rfunix/Pompem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lyft/confidant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isgasho/finshir` | GITHUB | IP-Datei 2782d alt |
| `Vamshidathrika/Vamshidathrika` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DansuraitoAhiru/CNTT4_IT301_Session01_Ex14` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjichichi/olympic-hsg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parkjaeha1827-jpg/banloung-school-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `finality-en/finality-en.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zombiecowboyOG/Mega-Arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balakodavati123-ops/Website-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnuragIC2026/bengaluru-icai-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meierdesigns/GLXEE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cibernakaq/FrankenLucca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmxb88/QryptPath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gkusahljain/kitchen-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moatasem-aboubakr/stockwright` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mario-1981/Archivium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TortoiseWolfe/Claude_Commandz` | GITHUB | Größe: 0 IPs |
| `bombarules/ParkUniverse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manatoshtech09-collab/ts-job-matcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-go-ccpa-risk-assessments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SmecherosFERB/TRADING-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NathaBarbosa/CodeGuard_CS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tato10861-code/memaudit-context-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edaubert42/applai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgarg123/anti-studio-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZephyrusZorro/ZephyrusZorro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amerhwitat/amerhwitat.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `westindiandev/nexport-canary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yihaabim/best-soccer-game-20261207-1600` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clemenspayer/SAFI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niranjan8294/Zomato-Business-Analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chiraggoenka17512-coder/rewind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raphael-Queiroz/service-order-rescue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klambox/apistack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Badr-Ed/Pentest_Auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oussema-Profile/Early-Diagnosis-of-Pulmonary-Tuberculosis-Using-Deep-Learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jm8515/ComicsCache` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-go-gdpr-dpia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `developersbiuro/qattend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokens-4-patches/tokens-4-patches` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aesgalexis/mouse-without-borders` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NickETH/AutoPkg-Win-Wizard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epicstudiohelpdesk-arch/GYMDECK` | GITHUB | Größe: 0 IPs |
| `blrbiran/cafe` | GITHUB | Größe: 0 IPs |
| `badda71/uae3DSng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ochsyp/portable-vm-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EGait/raventracer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bradley0710/shipvet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SCAI-NGO/kumbukumbu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wobujidao/agent-kb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lkykor77/supplier-risk-copilot-gcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RabiatuMohammed/RabiatuMohammed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Printf-PedroCardoso/portal-b2b-kit-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SkyTalker/tradingbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emmanuelagullo/petits-pas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `westindiandev/nexport-button-canary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saish-dekate/olist-ecommerce-sql-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pablorodriguezsouza/sheglam-tienda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EdJ/wsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `va3mw/SliceOled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RutuRaj-1/LifelineAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CentEyee/CentEyee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baconlive/enigma-bbs-mods` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lijiabao1998/DefendTaipei-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GMshield/GMshield-pipeline` | GITHUB | Größe: 0 IPs |
| `nihad707/hook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdmjack/bica` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vavvivvui/netsec-journey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0Cluster/AI-incident-anomly-detection-and-remedation-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hrithick05/cybersec-ai` | GITHUB | Größe: 0 IPs |
| `PlotNode-Field-Robotics/flynnos` | GITHUB | Größe: 0 IPs |
| `skewtape/skewtape-ts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skewtape/skewtape-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spellwarden-ai/scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AustinKelsay/waw-zombies-mods` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oripka/pcap-ai-graveyard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NexusFang-tech/entrawatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metrograph-labs/alerts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boda888/marketing-automation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IronVico/homme-environnement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peyday007/V5` | GITHUB | Größe: 0 IPs |
| `Mayurkhalse/Sarthi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alkur123/trace-witness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xx1132/dallopay-seeker-mobile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saivignesh-1177/Saivignesh-1177` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kings489/KINSY-PREDICTS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sommeetm/toutpres-territoire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hullashoo6/goldenfinger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamadhajabbasi-dev/unified-platform-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChargeyXD/BlessForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshuawowk/sentinel-components` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruapotato/hamnix-micro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brendan4linux/webux-vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yodaeichen/pmon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `b-neless/bl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ladrost/princesspink` | GITHUB | Größe: 0 IPs |
| `modibhupendra532-stack/netsentary-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikedisdimitris-debug/archon-technology-intelligence-distribution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArIonMark1/IrenBeauty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thechandan08/Hospital-management-systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadnuman340/Block-forge-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MartinMcFlyRN/Bmon-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmmarBasha2011/apl-pan_python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ray12514/hpc-software-inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadhanif777/Jameel-Stoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crispiest0210/AI-Calorie-App` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ihyatafsir/wyrenet-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mischa-thisness/physproof-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirotechsol/mirodesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wonsuk-EMSEC/modern-cryptography-2026` | GITHUB | IP-Datei 76d alt |
| `SyedAbbas2001/Proton-HR-Portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sahanisachin/Xbird-Prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarkLernReBar/MarkLernReBar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mshaikh19/Jobify-2.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PassMortGrim/Dring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usahasampingan/soccer-floodlight-six` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `srivatsacool/m2labo-ichigo-3d-supply-chain_v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberclarities/cruxable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koushikvikram/dog-ear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahtabmashuq/whatsapp-task-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aashiquear/pinn-cp-pfd-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drsumaiya/drsumaiya.com-upptime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t0m-a/lemon-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vibecoded-ezme/dnscacher` | GITHUB | Größe: 0 IPs |
| `eltonaguiar/findtorontoevents_antigravity.ca` | GITHUB | Größe: 0 IPs |
| `ait-detectmate/DetectMateWorkspace` | GITHUB | Größe: 0 IPs |
| `ahmedshekooo/walmart_store_analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shiv-anii/CurrencyShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TonyDAtigerr/Landlord` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prabeshx12/clanpulse-coc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TranSon2707/AI-Agent-in-PenTest-ts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elialbert/shpindex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mullassery/Mullassery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dougcoburn/your-accounting` | GITHUB | Größe: 0 IPs |
| `mlowe317/Munin-Labs-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shyber/network-traffic-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raphntc/VEXZORD-M5STICK-S3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajeshjaluka/specgait` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bahuncoder/ActuNode` | GITHUB | IP-Datei 58d alt |
| `opennms-forge/olab` | GITHUB | Größe: 0 IPs |
| `xgbtxy/coingecko-longtail-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Git-Hub-Fun/cyber-watch-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sujith-A1108/MirageNet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shreyas-tech7/TITAN-Runner` | GITHUB | IP-Datei 57d alt |
| `LoreanXavier/gravecord` | GITHUB | IP-Datei 27d alt |
| `turkatron2099/stegosoft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanithi20250795-iit/telco-churn-cw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshaldonarkar/redrob-candidate-ranker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adeboyemoses/Cloudrock-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `np03cs4a240007-design/final_year_project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phishscope-ops/phishscope-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `varun3264-pardeshi/yashpardeshi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cafe51/homelab-hybrid-zero-trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opsclawd/inventory` | GITHUB | Größe: 0 IPs |
| `myabdur2121-cpu/manimgl-myplugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `z354prance/watchpost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `varun3264-pardeshi/varun3264-pardeshi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lightningstudiosx/lightningstudiosx.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manpreet28111995/early-exit-snn-iot-detection` | GITHUB | Größe: 0 IPs |
| `MonodeepMukherjee/gromov_filling_area` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidDeez/AegisNet-AI-` | GITHUB | Größe: 0 IPs |
| `GaudiestTooth17/toy-tracking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansh-vashisht2003/Sentinel-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cipherx7/reconflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Team-Visored/Team-Visored` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kagome6/Universal-Brain-3D-v2.3-InkBlitz-3D` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DEEPESH-845/DEEPESH-845` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yusuf-Siyam/AgroConnect-App` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karstnet/karstnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kiki-byte-io/Kiki-byte-io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clanford06/op-price-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hieuvancode99/TNVer4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zulasalim49-beep/skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobtblalock3-cmd/AegorX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elabunsky/vps_tune_script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HS1HYDRAX7/monocross-studios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sruwat/nightbox-creator-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivamwebdesigns/Shivam-Web-Designs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gromif/nixos_config` | GITHUB | IP-Datei 119d alt |
| `triodelab/leneege` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiaomilin123/cfip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kayy9961/Data-Base-Personal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mypehlakhat-pixel/site-config` | GITHUB | Größe: 0 IPs |
| `SwagatoBose/cyberdefenders-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svilsen/rmb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruturaj998/Global-vision` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infogservindia-dev/gserv-ai-agency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cool-zimo/drive-bans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eliotthbn/Projet_machine_learning_OCC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sreekanth9885/snit-cybersess` | GITHUB | Größe: 0 IPs |
| `navadiadharmik05-hub/CybraneX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JasnRathore/jobcrawler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `softwareengineerabdullah/aether2d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k1dory/argus` | GITHUB | IP-Datei 36d alt |
| `llevintza/credit-desk-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flepo-hack/Wifiatk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k-cys/miran-password-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neelabh16/Unified-Developer-Ecosystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joel-heath/AdventOfCode2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OmertosaxDuy/DACN_Nhom_6_23DTHD4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlliedEdge/intriqo` | GITHUB | Größe: 0 IPs |
| `astraquantlabs/Mail_Mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isaloonat/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `athallarizky/guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helixml/ebpf-djinn-microverse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raymond493/flaskwholesale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scaramuzzino/GPMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mabaniprojects-cpu/glex-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirmustafamtp/blynite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Weareepic12backup/new` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mpea3/mpea3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sangeerth-BG/LogSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elqiser00/1002` | GITHUB | Overlap zu gering: 0.0% |
| `Farhandir/CrowbarAF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjszn1/SP-Tool-license` | GITHUB | Größe: 0 IPs |
| `rjszn1/GP-Tool-license` | GITHUB | Größe: 0 IPs |
| `rjszn1/BFX-Tool-license` | GITHUB | Größe: 0 IPs |
| `Avijal/Avijal-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayuush224/Alumini-Mentorship-and-Career-Network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonwong0255-lgtm/LocalForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RendellRich/grant-matcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VPrasannaVenkatesh/phase2fraud` | GITHUB | Größe: 0 IPs |
| `manvendrasingh231105-dot/PhishGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `29sara29/iot-intrusion-detection-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datltptit/BTL_LTW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yamawebjpspike-del/kantan-setup-filters` | GITHUB | Größe: 2 IPs |
| `nvl-laravel-suite/forms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RPiList/specials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmedSobhy28/dynamic-qr-gen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kp181094/PeerReview` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `I2PPlus/i2pplus` | GITHUB | Identischer Inhalt wie vituperative_i2pplus |
| `victorem33/desafio-forca-bruta-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nlckysolutions/FlockStats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ameba-AIoT/ameba-rtos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snitmycloud/SNWebShield` | GITHUB | Größe: 0 IPs |
| `logiqed/LogiQED` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eikarna/AdZeroList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GTNO87/fairer` | GITHUB | Größe: 0 IPs |
| `oktamatija/oktamagenerator` | GITHUB | Größe: 0 IPs |
| `moreauremi/dashu` | GITHUB | Größe: 0 IPs |
| `aasimahussain2006-spec/HEXASLUTHE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deltaruneboards/forum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MidManStudio/gindema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BUNDI364/log-anomaly-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArpanGyawali/da-studio` | GITHUB | IP-Datei 27d alt |
| `rebbasrujan1607-hue/RailEase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohammedmarzuk17/EduShield` | GITHUB | Größe: 19 IPs |
| `STEVEtheYAG/subnetpal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vuola/denoiser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manojxshrestha/openswarm` | GITHUB | IP-Datei 49d alt |
| `phantomsujal/SIEM-SOC-LAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patitogit/CO-MX` | GITHUB | IP-Datei 33d alt |
| `egvsanthoshkumarcy24-glitch/federated-iot-anomaly-detection-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DAV0H/netscan-diff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pulkit0092005/Fake_Review_Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shawpbx/DVSwitch-Console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1abdala/LogSift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aqmal1/oscpchecklistprivate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c360e5f1/wpa_supplicant_mips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonashomelab/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parthikCyber/Final-Year-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdabuzar18/evidenceos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n-indraprasta/Project-LinkGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muety/anchr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jard1n/ASN_China` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dollson-me/Cyber_Infrastructure_Technology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anjanaa1312/cyber_shield_` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xanquisher/vyos-ansible-network-automation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QAQMMMMMAAAAA/Public-apis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SarvAce/glimpse-tinyml-ids` | GITHUB | IP-Datei 32d alt |
| `NanaAkwasiAbayieBoateng/cybersecurity-fraud-graph-networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abbasdvd3/clash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jenansaadatmand/Python_Crash_Course` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modayports2016-hue/maktabatuna-releases` | GITHUB | Größe: 0 IPs |
| `breach-game/packs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schiffy91/btrc` | GITHUB | Größe: 0 IPs |
| `nadeaujonny/nadeaujonny.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aahmadm/EduSmart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defuse/auditician` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ezo-mas/Watcht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kaioguilherme1/dns-log-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cribl-Community/cc-pack-generator` | GITHUB | IP-Datei 52d alt |
| `phobetor-ops/Syntergic-Telemetry-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keller-IO/infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatt3r/OpenXDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnmolNisar/wazuh-cis-hardening` | GITHUB | Größe: 0 IPs |
| `orkun022/NetShield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomHaoZi/TomTrader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdfadhih/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pantelis6/diploma-thesis-iomt-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rootless-Ghost/ClusterIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `achandy3/mini-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erzsebetnagykave-gif/crown-exploit` | GITHUB | IP-Datei 35d alt |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,791 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,970 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,505 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 812 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,980 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,194 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,584 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,100 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,430 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,227 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 256 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 413 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `telekom_security_listbot` | GITHUB | 543 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper` | GITHUB | 53,510 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,176 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,233 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,562 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,733 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,177 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,354 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,893 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 78,273 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 332,545 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 249,514 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,579 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,463 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,772 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 16,138 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 33,614 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,096 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 381 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 159,750 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `pourih_pfs_servers_list` | GITHUB | 1,508 | 4.9% | 10 | 2026-12-06 |
| `ian_lusule_proxies` | GITHUB | 2,977 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 392,000 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,887 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 315,002 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 768 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,703 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 11 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,445 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 61 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 72 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 55 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 350,025 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 320,193 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,455 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 67,794 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 158,713 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,858 | 48.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 69,439 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 142,770 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,166 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,239 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 494 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,333 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,118 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,186 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 543 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 614 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 475 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 785 | 6.0% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 9,872 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,673 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,718 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,946 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,460 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,131 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 216 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,810 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 990 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,281 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 559 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 603 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,789 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 349 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 40,094 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,840 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,237 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,056 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 391,290 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,601 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 365 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,881 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,105 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,498 | 2.4% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 179,919 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 133 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 858 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,146 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,772 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,726 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 1,935 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `stoykovstoyk_ip_blacklist` | GITHUB | 471 | 19.5% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 11,009 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 41,942 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 393 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 630 | 53.0% | 0 | 2026-12-07 |
| `mraxu_hackip` | GITHUB | 1,248,113 | 13.1% | 0 | 2026-12-07 |

---
*Generiert: 2026-12-07 18:08 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 0.1 min |
| GitHub Fresh Discovery | 2.6 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 3.8 min |
| Code-/Commit-Suche | 2.2 min |
| Code-Treffer | 0.5 min |
| Kandidaten bewerten | 7.9 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,357 |
| 2-Kandidat | 79 |
| 3-Vorfilter | 9,589 |
| 4-Pruefplatz | 1,383 |
| 5-Bewertung | 734 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 347 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 240 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 169 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 97 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 65 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 54 |
| 2-Kandidat | - | 79 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,028 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,259 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 442 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 321 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 168 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 158 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,383 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 609 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 53 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 43 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 11 |
| 5-Bewertung | ANGENOMMEN | 6 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 5 |