# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-01 18:00 CET (Europe/Berlin)

**Suchmodus:** HQ-Kandidaten (manueller Lauf, nur frisch gepflegte Repos)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **1904** |
| davon GitHub (Topics+Code) | **1862** |
| davon GitLab | **42** |
| davon Awesome-Lists | **0** |
| Tools/Libraries vor Eval gefiltert | **387** |
| davon Hard-Reject (awesome-Liste etc.) | **20** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **27** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **420** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **420** |
| davon angenommene Repositories | **3** |
| davon abgelehnte Repositories | **417** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **207** |
| Abgelehnte Repositories (dieser Run) | **417** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **208** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **177742** |
| SQLite-Refresh-Cache-Hits | **202/208** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **333** |
| IP-Datei veraltet (>21d, Proxy >5d) | **46** |
| Falsche Größe (<30 / >2,000,000 IPs) | **36** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |
| Sonstige | **1** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `nawabs11_terrarium` | 8,808 | 80 % | 0.0 % | None T | 0 | – | ❌ schon in Combined eingetragen; wirkt wie Kopie (kaum eigene IPs); Datei None Tage alt |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4,843 | 1 % | 0.0 % | 7 T | 2 | – | ❌ Overlap 1 % < 55 %; wirkt wie Kopie (kaum eigene IPs); Datei 7 Tage alt |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `nawabs11_terrarium` | [nawabs11/terrarium](https://github.com/nawabs11/terrarium) | GITHUB | 8,808 | 80.2% | 0.0% | 0 | 🔄 Update |
| `navaneethkrishnan1_tw_threatfox_iocs` | [navaneethkrishnan1-TW/threatfox-iocs](https://github.com/navaneethkrishnan1-TW/threatfox-iocs) | GITHUB | 4,843 | 1.0% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `kdfgjijkdtfh-cmyk/AQW-Packet-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shiperoid/YT-DPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samsung/CredSweeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `navchandar/look-like-scanned` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mondoohq/installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manuc66/node-hp-scan-to` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manticore-projects/aurscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atilaahmettaner/bollinger-band-screener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fabi019/hid-barcode-scanner` | GITHUB | IP-Datei 620d alt |
| `NodeSecure/scanner` | GITHUB | IP-Datei 841d alt |
| `AdamWhiteHat/Judge-Jury-and-Executable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hounddogai/hounddog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burningwave/core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tusharh619/advanced-ip-scanner-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangjiayang6835-cyber/ai-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sec-labs/0security` | GITHUB | Größe: 0 IPs |
| `hevnsnt/CVEngine` | GITHUB | IP-Datei 7d alt |
| `xalgorix/xalgorix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KKloudTarus/synapse-ce` | GITHUB | IP-Datei 67d alt |
| `sresarehumantoo/ARTEX-CC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lintsinghua/DeepAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `limbowatch/limbowatch` | GITHUB | IP-Datei 26d alt |
| `erkamyaman/safe-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aryma-f4/gulpsuite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commixproject/commix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scottsturrock/open-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tc4dy/CVE-2026-98432-PoC-Exploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `capture0x/redwitness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artifact-keeper/artifact-keeper` | GITHUB | Größe: 0 IPs |
| `nyx-sec/nyx` | GITHUB | IP-Datei 220d alt |
| `anchore/harbor-scanner-adapter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vigolium/vigolium` | GITHUB | Größe: 0 IPs |
| `403errors/repomind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dsgnr/portchecker.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmap/zmap` | GITHUB | IP-Datei 2336d alt |
| `t21dev/porter-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NYBaywatch/AgrusScanner` | GITHUB | IP-Datei 74d alt |
| `nmap/nmap` | GITHUB | IP-Datei 979d alt |
| `BornToBeRoot/NETworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usamaiqb/network-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badhope/workbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chara-Freedom/vps-psiphon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Own716/OwnBoxForAndroid` | GITHUB | IP-Datei 25d alt |
| `profullstack/threatcrush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `presidio-v/presidio-hardened-vuln-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootsiemen/loophalt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trailofbits/it-depends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devlab-group/mcp-scanner` | GITHUB | IP-Datei 66d alt |
| `OWASP/cve-lite-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_asteroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenediktSchackenberg/octofleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/QianKunQuan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickshui/Win-Top` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zencefilefendi/zerdecalistops` | GITHUB | IP-Datei 286d alt |
| `hleliofficiel/ExaAiAgent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyun92/trilane` | GITHUB | IP-Datei 169d alt |
| `opena2a-org/opena2a` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draugr-dev/draugr` | GITHUB | IP-Datei 11d alt |
| `Aqr325/BaiZe` | GITHUB | Overlap zu gering: 1.0% |
| `nsasoft/nsauditor-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErSilh0x/bitrixprobe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StormWorld0/storm-framework` | GITHUB | IP-Datei 237d alt |
| `osintph/falconeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DNSZLSK/muad-dib` | GITHUB | IP-Datei 26d alt |
| `fstubner/netscli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tzeentchnet/BruteForce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elhenro/endlessh-auto-report-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `computablefacts/cywise` | GITHUB | IP-Datei 117d alt |
| `chainguard-dev/ghscan` | GITHUB | IP-Datei 159d alt |
| `flibustier/jwt-online-cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThirdKeyAI/agentsniff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oqidi3/brynet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliya-bashrc/SubZer0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Voskan/vulncheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bugb-Technologies/cert-x-gen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BoaThor/CVE-Resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cpeoples/ansible-security-scanner` | GITHUB | IP-Datei 151d alt |
| `dest4590/CollapseScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nox-HQ/nox` | GITHUB | IP-Datei 292d alt |
| `DerKezorm/nexpaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r4nd0mth1ngs/brainproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `posocap/theVault-Darknet-Market` | GITHUB | Größe: 0 IPs |
| `jimmy058910/jmo-security-repo` | GITHUB | IP-Datei 403d alt |
| `NycolazSec/tcpcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pouriyajamshidi/oxipot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zelon88/ScanCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eulogik/OpenTrustBench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projecthellhound/bounty-hunter` | GITHUB | IP-Datei 111d alt |
| `gfazioli/netfox-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mafarricos/badbox-tv-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notdodo/tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exe-cut3/gcp-permissions-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shellrow/nrev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeClarityCE/codeclarity-dev` | GITHUB | Größe: 0 IPs |
| `sattyamjjain/agent-audit-kit` | GITHUB | IP-Datei 10d alt |
| `CoolCat467/Scanner-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_nuclei` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojiWasp/WordgenMoji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x90skysn3k/grdp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VulnRadar/vulnradar.dev` | GITHUB | IP-Datei 111d alt |
| `ViktorJp/IOCMON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfichtner/log4shell-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SECBLOK/belay` | GITHUB | IP-Datei 132d alt |
| `nisconder/npm-safe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Huluti/ossatrisk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericcornelissen/js-regex-security-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turbot/steampipe-plugin-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericcornelissen/ades` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boode-hub/4NTL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SilentMesh-Systems/Lure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NexusFireMan/gomap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myguard-labs/nginx-error-abuse-module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kanha-Team/MeowRobot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrXOps/pentool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcummings14/TrunkDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defensia/agent` | GITHUB | Größe: 0 IPs |
| `fosterchild1/Cryptographer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberGems/CyberWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exceev-consulting/server-prep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iihao/devcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevenboyd78/sdsctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SMSerg2000/LockWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foster-oss/foster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peg/snare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kitsunetrail/kestrelynx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webamon-org/Daily-Threat-Brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loeschirodrigues/netforce-wardialer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StanimirTenev/qrp-mcp` | GITHUB | Größe: 0 IPs |
| `architecpoint/plesk-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartytime4life/MEGALODON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RicardoBiazin/raptor-win` | GITHUB | IP-Datei 80d alt |
| `visiongaiatechnology/gedefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eliseorobles/ScanDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orohde/Ordnung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShieldCI/laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/package-checker.sh` | GITHUB | IP-Datei 20d alt |
| `roqueribeiro/roqueos-shield` | GITHUB | IP-Datei 23d alt |
| `kun9497/assay` | GITHUB | Größe: 1 IPs |
| `mohitkap12-a11y/MACPeek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vdmkenny/minilab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbubakerAfzal01/foodlens-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeClarityCE/deployment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForexRobotics/kevward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Parsa-Emami/Miragemesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SonitBahl/SSHintel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kaushik2210/scam-khel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huseyindol/vuln-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeepakV077/securetrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karim-Bazooka/SafeScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zhengyuuuui/Pharos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shorlist/shorlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `milahu/hocr-files-template-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikeminer/devfridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sane-apps/SaneScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayzeta/csf-autogroup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ehtasham-Arif01/cryptoswarm-attack-lab` | GITHUB | Größe: 0 IPs |
| `Gh0xE9/lve_website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `odin1024/jianwei-pinpoint` | GITHUB | Größe: 9 IPs |
| `serhat-dirik/parasol-agent-prod` | GITHUB | Größe: 0 IPs |
| `AmongJaded/TorrentGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adribor/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pragatijadhav1796-png/Malware-research-milestone-3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomoe95/phishing-mail-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kbongcawel-viatrm/shadow-fiend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suyash-04/mcp-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baaltazar25/feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tyreezebreezy/capstone-phishing-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azitc-ac/exo-smtp-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackswanunagi/pfsense-suricata-network-monitoring-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbduF/CyberMap-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `im9552831-bo/intel-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Niranjan20061907/ai-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Httpsanas111/Phishing-Malware-End-to-End-Incident-Response-Case-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palsk1/poly-paper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HangChi/AlertCopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Scovant/scovant-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhuvana-636245/AI-Phishing-Website-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PranjalRathi1/phishing-url-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mimukit/flarealoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohitxhkr/content-creator-multiagent-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranith-Jain/daily-threat-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toscani-tenekeu/litepanel-addons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hevolusinnovation/xrcopilotlab-intrusion-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saloniambatkar93-dev/AI-Powered-NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ImperatorKeksi/roa-community-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `companionintelligence/Companion-Scan` | GITHUB | Größe: 0 IPs |
| `mcore1976/ollama-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_whatweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexseymer/haetae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surya-Hariharan/Stack-Parity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andriyze/shakerscan` | GITHUB | Größe: 0 IPs |
| `ASR017-dot/forensics-malware-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludsonlutze/recaptcha-php-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `developingchet/blocklist-abuseipdb-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OmenTwwnmfm/vaultwarden-hardening-manager` | GITHUB | Größe: 0 IPs |
| `Esrevorter/OnionShop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakubkrzysztofsikora/supply-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getlarkwright/secops-field-notes-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.httpclients` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.openapiclientutil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.runners.openapiclient` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IsaacSs-Ss/soc-detection-lab-wazuh` | GITHUB | Größe: 0 IPs |
| `wbizmo/toolip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrashed98/heimdall` | GITHUB | Größe: 0 IPs |
| `PHPatch/phpscan` | GITHUB | IP-Datei 31d alt |
| `forbiddenlink/consent-compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Propeller-Crew/vuln-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caleb57912/Threat-Triages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicholas1990/botnet-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iFael/leakd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anvarsadathk/nexascan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seameafst/agent-deaddrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cwit-ae/Verlux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nuanu-ai/immunity-core` | GITHUB | Größe: 0 IPs |
| `jh-infosec/Maltriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PT-Tool/VerdictPT-MCP` | GITHUB | Größe: 0 IPs |
| `Project-Gifted1/pg1-ai-agent` | GITHUB | Größe: 0 IPs |
| `go-satan/laravel-risk-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Talha-Cyber7/deception-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6r33z3/ros-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tien-bap/url-safety-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kakanda007/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PerryLink/dsh-plugin-upgrade-016` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PerryLink/dsh-plugin-upgrade-015` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hiu-ga/portkeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cra-alerts-service/sbom-signal-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emil-02/netboy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hetaireia/janissary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cpeoples/grackle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itefix/ulaknode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hassannaeem453256-ctrl/csf-regex-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliverthiele/server-install` | GITHUB | IP-Datei 155d alt |
| `mithraadevi/portwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kibet-Cleo/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sosusethtornyelikwame-arch/threat-vault-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctrlaltdean/flintek-sigma-rules` | GITHUB | Größe: 1 IPs |
| `shrihan25-spec/ioc-sysmon-enricher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jqassistant-plugin/jqassistant-nexusiq-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sankettaware16/jassi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-threat-intelligence` | GITHUB | Identischer Inhalt wie kraloveckey_ipsets_blocklist_bds_atif |
| `Wh1teHatUn1c0rn/ScanMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sentryx-labs/sentryx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matteogalfre/PixelScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enigmacker/mcp-authprobe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suryaprashanth63-web/phishing-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MariusVava/acidripp-threat-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jeipidevs/anti-rea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikrabaser/ai-cyber-attack-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumiocraft/lumio-authwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imwyvern/agent-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gistrec-cloud/infra` | GITHUB | IP-Datei 136d alt |
| `Unmesh28/pqward` | GITHUB | Größe: 0 IPs |
| `ctkqiang/huo_jian_qiang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siriandrino/vulnscope-local-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `21e8-miner/idiot-flow-bourse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `femogo/mcp-senuelo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krischun1992/reputation-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AttackScout/attackscout-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomcat1984/ipwhois-threat-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chengxiaoyu1119/Yucedu-Vlunhub-Scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `professor3333/PatchSight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestroyerComply8/registry-health-scanner-utility-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nourahlafi/PortWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TOMOSIA-VIETNAM/ci-sentinel-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `withsim99/brotherbridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ice0306-arch/turnstile-breeze-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `puperkarl9-rgb/asn-ombudsman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arm21n/ssh-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LookoutAkatsuki27/Norton-Password-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yuvraj-26-k/Sentinel-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArushJain-697/SIH-2026` | GITHUB | IP-Datei 64d alt |
| `ZaperMaster/WebAudit-Sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bigwalkdoe/spectre-k8s` | GITHUB | Größe: 0 IPs |
| `bigwalkdoe/spectre-docker` | GITHUB | Größe: 0 IPs |
| `oweitman/ioBroker.fail2bancontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joelstephen97/scamshield-feed` | GITHUB | IP-Datei 93d alt |
| `daniellitvinchuk7-design/nginx-404-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suseheule-boop/file-typology-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShashankS1011/Sentinel-IP` | GITHUB | IP-Datei 30d alt |
| `caiquepedroza3-alt/asn-prefix-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wendyarie/wdd230-abuse-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberwareX/cyberwarex-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jessegonzalez/small-box-blocklist` | GITHUB | Klon-Verdacht: 100.0% |
| `uzbatsu-beep/Modbus_SCANNER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ffy223/ai-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sowoi/check-opencloud-security` | GITHUB | IP-Datei 102d alt |
| `second-desk-data/bulwark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agammann/rust-cve-sniffer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `copyleftdev/kilo-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azin799/abuse-response-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HuginCyber/Hugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mamorune-com/sanadamaru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hopeglereclaim/dll-hijack-scanner-windows-panel-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guaidao2/secraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ibrahim404-cyber/WiFuX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kraaxiom/woma` | GITHUB | Größe: 0 IPs |
| `imagewize/wp-ops` | GITHUB | IP-Datei 34d alt |
| `infrafence/infrafence-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rube-heap-2/BruteForcePanels-Multi-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshadk99/agentic-deception-white-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michidk/CodeTend` | GITHUB | IP-Datei 80d alt |
| `decoy-run/decoy-tripwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Friedinger/localhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monero-love/monerod-scanner-research-github` | GITHUB | IP-Datei 9d alt |
| `portrino/cms-observer` | GITHUB | Größe: 0 IPs |
| `tinesoft/watchdog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gerencia154/gerencia154.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MVladislav/ansible-security` | GITHUB | Größe: 0 IPs |
| `styayur/developer-security-workspace` | GITHUB | Größe: 0 IPs |
| `NicoMSH-plugins/keyhelp-kernel-ipset-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OCrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OBLE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OBannerGrab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.clamav.linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sl4de0day/wide-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toxyl/ossh-swarm-wordlists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelsoje/linux-sysadmin-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x0jonatanfp/fail2ban-telegram-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x0jonatanfp/server-status` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ojasvi-Poonia/Tracebait` | GITHUB | Größe: 3 IPs |
| `cityssm/express-abuse-points` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NuhaAedh15/Cashback-Rewards-Optimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sthenos-security/reach-dist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanvmorais/paginas-vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aallevi/scancut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mariecreatee/logsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulhiray04-vw/RecoverySeed-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veilleio/veille-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IRL4YOU/srtla-receiver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BxOne1/React2Shell-Post-Exploitation-Shenanigans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `petrovicistefan/mcp-dependency-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tordagaz-ops/goplus-token-safety` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EduM22/froosh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/ultrasec` | GITHUB | IP-Datei 168d alt |
| `Ar4bnet-MK/attack-inbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Werner1303/canon-p208-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNKNOWN0410/portscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/local-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhrankan-Chakrabarti/ec2-host-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nowo-tech/BarcodeInputBundle` | GITHUB | IP-Datei 96d alt |
| `ridaabbas000000-cloud/Active-Directory-Attack-Detection-using-Microsoft-Defender-for-Endpoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ge0rgino/RustyCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vedant005/Anikastha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agenvoy/skill-go-vuln-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChainK9/chaink9-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simo-ansel/HardServer` | GITHUB | Größe: 0 IPs |
| `ygpanonimus12/QoderZeroDay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredchilada/cyfar-detections` | GITHUB | Größe: 0 IPs |
| `cryptostrapon/crypto-scam-glossary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkbugx/REDEYE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `North-web-dev/ja4-threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Goncalo-Dias-Rodrigues/MaxSat-Solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secrypta/drain-scan` | GITHUB | Größe: 0 IPs |
| `tn3w/asn-abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TechIdiots-LLC/airscribe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Codifaa/codifaa-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `namandhakad712/Mirage` | GITHUB | Größe: 0 IPs |
| `Oviainc/nfs2root-check-ovia-inc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Laker16114/HP-LaserJet-M28a-scanner-not-detected-on-macOS-solved-case` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anzieu-labs/meeple-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oviainc/gt13-checkpoint-check-ovia-inc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dennislee928/vuln-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hex/claude-bloodhounds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slxt47/command-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `canardu1/docfix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkjokerben/remove-cs-watermark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ismailaydemiriu/lomp` | GITHUB | IP-Datei 39d alt |
| `zsc1505998/VulnArena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedorigawa001/PersonalDeviceScanner-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Proyecto-Laboratorios-Publicos/ATOMUM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OMG-Software/adversarial-code-audit-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `furkancarcabuk/cybersec-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sidon/vulnerwise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojiX-Tech/Automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joe-shenouda/clawdbot-moltbot-openclaw-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `canyrlmz/LANPortScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eliel-Emmanuel/mail-server-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozayyyy/Jargon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jackpeking/solana-swap-agent-guarddog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jackpeking/guarddog-rug-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrVempiree/cors-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aldofebrian-af/digimasi-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajrajak99/kavach-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryansvt/hacktx2026` | GITHUB | IP-Datei 37d alt |
| `Matthew-Garay/WeftScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratik982/wazuh-ssh-bruteforce-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wvfly/honeypot-go` | GITHUB | IP-Datei 71d alt |
| `BeatsAD/printscan-windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreaskasper/http-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewhao/alakazam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khanu123/phishing-triage-automation` | GITHUB | Größe: 0 IPs |
| `FerchoDuque/nmap-custom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doublegate/ProRT-IP` | GITHUB | IP-Datei 95d alt |
| `kattcraftt/automata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgrofsky/winnie-the-agent` | GITHUB | Größe: 0 IPs |
| `Shuvo-code-dev/Oi-QR-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austinhttps/ndrcapstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sidneypsilva/dio-simulacao-brute-force-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mariohungry6009/wideband-sdr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanywst/brtc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxaxa/rmap` | GITHUB | Größe: 0 IPs |
| `JakubMalisz/Simple_SSH_Brute_Force_Detector` | GITHUB | Größe: 0 IPs |
| `ambilive-dev/ScanBackDoors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `overcuriousity/peephole` | GITHUB | IP-Datei 58d alt |
| `catachresis-colloquium/safe-brute-force` | GITHUB | IP-Datei 126d alt |
| `bonhold-tech/server-compliance-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bzd/thost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burningwave/json` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Huigenp6/QRScanKing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshbpathak/bantime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SnehaN99/PORTFOLIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bernhard-s2/NoMessToday` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Closegamer/btcpuzzle_snake_gpu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HandyDoctor/uban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomkp/scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanvmorais/portfolio-dinamico` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 23,474 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | GITHUB | 4,387 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,799 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,883 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,540 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_http_anonymous` | GITHUB | 592 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,236 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 675 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_elite` | GITHUB | 577 | 8.5% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl_elite` | GITHUB | 490 | 9.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 291 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,745 | 1.4% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_http` | GITHUB | 5,887 | 1.9% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks4` | GITHUB | 6,662 | 2.0% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks5` | GITHUB | 7,260 | 2.9% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,614 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,701 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,111 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,644 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,260 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,238 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 511 | 12.8% | 109 | 2026-11-29 |
| `mohammedcha_proxripper` | GITHUB | 54,634 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,811 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,100 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,071 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,721 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,319 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 137,979 | 0.6% | 20 | 2026-05-28 |
| `bilsectr_sgb_api_bridge` | GITHUB | 16,974 | 5.7% | 9 | 2026-08-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,620 | 36.7% | 8 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_emerging_threats` | GITHUB | 586 | 36.7% | 8 | 2026-07-03 |
| `ankaboot_source_email_open_data` | GITHUB | 499,767 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 102,164 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,038 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,476 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,919 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 116,569 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 327,777 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 68,474 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 242,967 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,616 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 13,589 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 12,671 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,215 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_forums` | GITHUB | 15,409 | 5.5% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,511 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 1,857 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,535 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,348 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,055 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,820 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_attacks_bots` | GITHUB | 1,343 | 29.5% | 10 | 2026-07-06 |
| `configserverapps_service_blocklists_attacks_ssh` | GITHUB | 3,992 | 86.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_abusers_1d` | GITHUB | 3,090 | 4.1% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,108 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 893 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_attacks_imap` | GITHUB | 4,753 | 40.8% | 10 | 2026-07-09 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 3,918 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,929 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 2,963 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 152,996 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_attacks_bruteforce` | GITHUB | 750 | 47.1% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,161 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 4,892 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,857 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 5,946 | 64.3% | 10 | 2026-10-11 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,456 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,332 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,835 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,805 | 2.4% | 9 | 2026-07-05 |
| `ian_lusule_proxies_socks5` | GITHUB | 1,515 | 3.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 386,252 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 230,915 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_cidr_agg` | GITHUB | 239,313 | 9.4% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_stale_ip_over_90days` | GITHUB | 206,988 | 4.0% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 754 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 591,597 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,514 | 1.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_medium` | GITHUB | 9,847 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,358 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 73 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,898 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,425 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 94 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 107,725 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,762 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,721 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,210 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 193,832 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,445 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 183,569 | 51.5% | 1 | 2026-10-11 |
| `klonet_it_ip_threat_lists_blocklist_apache` | GITHUB | 9,888 | 9.7% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 50,300 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `aozora_kenzu_threats_collections` | GITHUB | 179,755 | 64.7% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 2 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,281 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 50,865 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 67,619 | 13.1% | 0 | 2026-05-24 |
| `kraloveckey_ipsets_blocklist_dm_tor` | GITHUB | 7,274 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 179,756 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 178,905 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_blocklist_net_ua` | GITHUB | 194,520 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,238 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_2` | GITHUB | 38,145 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 16,420 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_3` | GITHUB | 16,662 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_4` | GITHUB | 7,400 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,341 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_yoyo_adservers` | GITHUB | 6,614 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_30d` | GITHUB | 3,250 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_30d` | GITHUB | 3,117 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,120 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_5` | GITHUB | 2,454 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,153 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_bds_atif` | GITHUB | 463 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_c2intel_unverified` | GITHUB | 10,518 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_gpf_comics` | GITHUB | 972 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_tor_exits` | GITHUB | 1,268 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 738 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 655 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 733 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 554 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 791 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_7d` | GITHUB | 1,297 | 40.9% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_iblocklist_onion_router` | GITHUB | 605 | 41.2% | 0 | 2026-07-05 |
| `kraloveckey_ipsets_blocklist_cleantalk_7d` | GITHUB | 997 | 4.9% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,464 | 46.7% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_7d` | GITHUB | 498 | 8.1% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 12,337 | 44.4% | 0 | 2026-08-08 |
| `feezony_feezony_ip_inbound_blocklist_split` | GITHUB | 94,117 | 1.3% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | GITHUB | 93,232 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | GITHUB | 92,887 | 2.5% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | GITHUB | 95,743 | 1.4% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | GITHUB | 89,786 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | GITHUB | 93,894 | 1.4% | 0 | 2026-08-09 |
| `taylored_itmail_blacklists` | GITHUB | 111,324 | 5.9% | 0 | 2026-08-09 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 10,461 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 39,308 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,735 | 2.7% | 0 | 2026-08-10 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_7d` | GITHUB | 500 | 5.7% | 0 | 2026-08-11 |
| `theseuss_usom_siber_edl` | GITHUB | 16,380 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,947 | 23.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_all_feed` | GITHUB | 17,470 | 53.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_honeypot_feed` | GITHUB | 10,933 | 46.6% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_nginx_feed` | GITHUB | 3,188 | 71.1% | 0 | 2026-08-12 |
| `zgzyh_malicious_website_detection` | GITHUB | 33,747 | 3.1% | 0 | 2026-08-15 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,063 | 9.3% | 0 | 2026-09-13 |
| `brandontroidl_blocklist` | GITHUB | 2,539 | 67.4% | 0 | 2026-09-24 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 90,678 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 96,247 | 1.9% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | GITHUB | 93,215 | 2.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | GITHUB | 94,528 | 2.1% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 45,771 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 6,999 | 84.4% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_ai_infra` | GITHUB | 2,507 | 76.9% | 0 | 2026-09-25 |
| `brandontroidl_blocklist_all_90d` | GITHUB | 5,791 | 61.9% | 0 | 2026-10-11 |
| `helio4k_bad_ip` | GITHUB | 1,301 | 43.3% | 0 | 2026-10-25 |
| `verkombr_block_list_firewalls` | GITHUB | 3,021 | 46.9% | 0 | 2026-10-25 |
| `blawoblowa_blackened` | GITHUB | 1,975 | 56.0% | 0 | 2026-11-01 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,306 | 13.1% | 0 | 2026-11-08 |
| `kraloveckey_ipsets_blocklist_secops_tor_exits` | GITHUB | 1,231 | 69.7% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | GITHUB | 157,193 | 1.6% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | GITHUB | 15,417 | 19.8% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 579 | 32.4% | 0 | 2026-11-22 |
| `kraloveckey_ipsets_blocklist_myip_full` | GITHUB | 198,010 | 2.0% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | GITHUB | 144,543 | 0.1% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip` | GITHUB | 1,099 | 57.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,491 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,114 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 170 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,769 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,646 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 8,249 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,616 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,794 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 6,782 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,484 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 553 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,753 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | GITHUB | 8,481 | 69.3% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `nawabs11_terrarium` | GITHUB | 8,808 | 80.2% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |

---
*Generiert: 2026-12-01 18:00 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 7.2 min |
| GitHub Fresh Discovery | 3.2 min |
| GitLab Discovery | 0.9 min |
| Bestehende Feeds refreshen | 0.4 min |
| Kandidaten bewerten | 2.6 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 2,459 |
| 3-Vorfilter | 663 |
| 4-Pruefplatz | 821 |
| 5-Bewertung | 420 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | HQ-Modus: letzter Push N-N-N aelter als N Tage | 2,060 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 119 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 54 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 51 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 36 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 34 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 367 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 184 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 28 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 27 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 20 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 17 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 821 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 333 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 46 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 36 |
| 5-Bewertung | ANGENOMMEN | 2 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 1 |
| 5-Bewertung | abgelehnt: Klon-Verdacht: N.N% | 1 |