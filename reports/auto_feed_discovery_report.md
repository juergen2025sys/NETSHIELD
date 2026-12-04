# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-04 16:10 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2698** |
| davon GitHub (Topics+Code) | **2656** |
| davon GitLab | **42** |
| davon Awesome-Lists | **184** |
| Tools/Libraries vor Eval gefiltert | **172** |
| davon Hard-Reject (awesome-Liste etc.) | **28** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1446** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **241** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **241** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **241** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **147** |
| Abgelehnte Repositories (dieser Run) | **241** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **147** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **180935** |
| SQLite-Refresh-Cache-Hits | **146/147** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **210** |
| IP-Datei veraltet (>21d, Proxy >5d) | **15** |
| Falsche Größe (<30 / >2,000,000 IPs) | **15** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `markets/invisible_captcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DorianChn/shanchuanzhi-agent-canary` | GITHUB | IP-Datei 55d alt |
| `dynatrace-oss/koney` | GITHUB | IP-Datei 340d alt |
| `diamondrubinny/Norea` | GITHUB | Größe: 0 IPs |
| `hedgerow-dev/coldframe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adanalvarez/HoneyTrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wobqqq/oc-fortify-smart-ip-blocker-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makushingu/harness-maxxing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cauliflowermossgrape/idrive7-apps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tracebit-com/turingpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricDriussi/host-your-own` | GITHUB | IP-Datei 666d alt |
| `Bader-Idris/nuxt4-fullstack-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mattmorris-dev/netwatch-sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laugiov/scambuster` | GITHUB | IP-Datei 121d alt |
| `qfdk/anubis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ENIACore/server-configs` | GITHUB | IP-Datei 113d alt |
| `HackingLZ/AgentProvocateur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XTM-One-Platform/xtm-one` | GITHUB | Größe: 0 IPs |
| `infOpen/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oweitman/fail2bancontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madalinpopa/ubuntu-server-automation` | GITHUB | IP-Datei 36d alt |
| `LeisureLinux/ebook-ssh-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tansir-1/vps-security-bootstrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szzxli/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Choffolo/spikes402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roisantoso-id/lock-every-bit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omar123JR/SAQR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxma` | GITHUB | IP-Datei 627d alt |
| `foundata/ansible-collection-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igor-batrakov/new-vps-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludocius/creep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliceGrey/c2magnet-feed` | GITHUB | Overlap zu gering: 0.6% |
| `jvS0uzx/dockkeeper_collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juliedavila/seamline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stolls32/quant-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `genaropass/Gen-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xWuWux/wlb-golden-image` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-lonewolf/auditoria-seguranca-instalacao` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vamamurin/SOC-and-Threat-Hunting-Lab` | GITHUB | Größe: 0 IPs |
| `devttyac/llm-keygate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rickykazaf/proxy_manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e888ie/open-source-sensitive-info-sanitizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michal-bowanko/container-security-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nehin17/NetGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abakus2k/AbaKit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kol-ri/modernuo-shardfolk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanketnichit/cti-evidence-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laaielichter/Gulliver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `storytold/craft-libs` | GITHUB | IP-Datei 23d alt |
| `storytold/deckcraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmegasuporte/roblox-experience-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laaielichter/Threesmith` | GITHUB | IP-Datei 30d alt |
| `sergiomanzur/ariaOfSorrow-recomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnknownDev2018/Kov-Sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asaslaw/stackvend` | GITHUB | Größe: 0 IPs |
| `Dittobyte/Crest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chaoqi31/starwave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spacegit09/openrocketcloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DefiAudit0x/sentinel-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ui-west3/parallax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nguyenthuan155632/secwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dionyziuz/proof_harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daddyg88/Starling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhlevi/world-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pyxorium/raku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kartar-sachmeet/ExperimentEML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davebee123/Blackbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `varshithaaaagedda/Vyuham-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manvithofficial2007/Hackstorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirusigan03/Portfolio-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chinchiang/MultiAgentGama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bamchoh/tsukuraku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bceverly/restate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bsbachhav06-creator/foodbridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajkhatri08/source-governed-rag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javixeneize/kova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aaronjacobs000/sophos-fusion-skills` | GITHUB | Größe: 0 IPs |
| `RahulPant1/clipforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drakeo338/drakeo338` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ElkanMining/NOLA-RC-plane-W-espnow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bezoon5/JimsBarDartsScoringApp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wiam-bahri/petmatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitwithmasum/Aurora-Planet-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clpi/software-is-a-closed-loop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsrijith/pocketplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jackdavis7298/Dotfiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OlivedOlive/olived-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JKershaw/lighthouse` | GITHUB | IP-Datei 66d alt |
| `503vincent24-spec/Rest-Assured` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsonmac96/gamatechsystems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuxrajKayal/Luxraj-Blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodie4004-coder/grok-desk-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgeniust/cong-ty-kim-ngoan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luzdoluar-br/SITEANUBIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leanershahid/GymBro-Sales-Desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyvo-app/kyvo-app.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cphkami/fillox.dk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Astaa25/GenBI-PNL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YohanVallier/VALLIERFLUX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `etran8/willowbrook-push` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernandojlodeiro/laucen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JulianDavelaar/ticket-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cestercian/automation-oss-findings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aljaz-h/hopover` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `revelino01/vscode-in-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bertranMiquel/experiment-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CRYPY7/crypy` | GITHUB | Größe: 0 IPs |
| `cush4prez/disa-stig-rhel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marvin-lampe/opensuse-leap-hardened` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `begics/genai-rag-mvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marketscanner247/crypto-grabber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `android-4-linux/meta-android-4-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NyrfHello/retro-uninstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hariharagangabusiness/venkateshwara-erp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pranav162074/OpsPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamidmatiny/JANUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TveitTheGhost/TveitTheGhost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jihaabhar/LAB-WEEK-6-7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TsoupeisEleftherios/QSCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samflipppy/mcp-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samflipppy/dvagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vuola/denoiser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kishore007447/submap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shinjikhun73/Hybrid-Quantum-Classical-Timetable-Optimization-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joel-heath/AdventOfCode2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmmarBasha2011/apl-zxcvbn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `puberty-ux/ps4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ofelipeguimaraes/codeman` | GITHUB | IP-Datei 51d alt |
| `mihalera/first` | GITHUB | Größe: 0 IPs |
| `sudheer898/novaretail-sentinel-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tharungowdapr/Click-fraud-detection-with-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuffyxYash1044/ml-ids-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shubhangamK/soc-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toussamakram-lab/tems` | GITHUB | Größe: 0 IPs |
| `nyimbi/nyimbi-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wpiotrw/MS_SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joomo-enterprises/suricata-cve-2026-57227` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IhleMa/ashenvale-idle` | GITHUB | Größe: 0 IPs |
| `RonahDev/Kietfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumitgoxlofficial-jpg/Medoro` | GITHUB | IP-Datei 35d alt |
| `agent-memory-atlas-archive/darshan-gowdaa--MeetMaxxing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UFOBob069/seniorlivingplus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CEODriveClear/gd-enhance-consultant-team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Badutitem/bsc-token-safety-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gustavojg/duchas2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deyoungjohn/shear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faaatopoa-byte/long-tail-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mediator5/meridian-freightworks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getermayi/geter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mediator5/ironroute-logistics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahadevrdalvi20-coder/RKDalvi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tato10861-code/memaudit-context-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuradxPulsar/TraceGraph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bobisme/playpen` | GITHUB | Größe: 0 IPs |
| `HarshkumarG007/DLSM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Austine247-droid/End-to-End-Security-Monitoring.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAM-DS/TAM-DS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SzymonZaw/TestD2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnPaKo/bb-mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KhalidNazih/Tetraveil` | GITHUB | IP-Datei 41d alt |
| `HakanURAL06/alumni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bigtaoo/potion-siege` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ixkipe/card-synth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `petrhromadka/agent-tag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoskoLatin/ulEditor` | GITHUB | IP-Datei 61d alt |
| `AadithyanRaju/Aadithyan_Minor_Project_QSAC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EssoToni/cybersecurity-soc-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wobo-ai/Remote-Tech-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josejavish1/intentlock` | GITHUB | Größe: 0 IPs |
| `deeptouchit/deeptouchit-isp-erp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kumardkdeepak196-create/ranjith-r-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mayaritchie95/busy-boys-roofing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaishnavi-shaji0714/AI-Newsletter-AIBrief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gulbaztariq/newnfcportalfaisal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sporium/veyra-orbital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yusufpputra694-stack/biro-kasus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d-even/Dulcius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shadehq-dev/shade-module-forms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shadehq-dev/shade-module-commerce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shadehq-dev/shade-module-appointments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguel150815/hidraulica-pastors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishnachaubey0097-afk/leadNivash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samhithaharini/catering-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xusan-077/maktab365-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hajeklu/rodinny-dum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hojin8811-dev/Dot-soccer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexMoriquand/WEB_3D_motor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angelraph/vantline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChicAfricanCulture/fufu-for-mama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aimansyed033-wq/Dastarkhawan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nirvaannair/SportsAnalyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diogorbg/gdMana-Glade` | GITHUB | Größe: 0 IPs |
| `aminelli/OVED756-Kubernetes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sssstavrossss/gym-bro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aussierulesdynasties/Afl-auto-battler` | GITHUB | Größe: 0 IPs |
| `makov-dev/Repository-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WaifaiMT/susu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trgianghuynh1808/tea-party-two-player` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Filip-01S/claude-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuelling/blackhole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mignaciolopez/WaterPumpController` | GITHUB | Größe: 0 IPs |
| `BjarturBlaer99/hearthvale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jurekopac26-beep/dirkaska-igra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lahdlahd/taxpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anishnadella-stack/backyardgolf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuelSavanovic/gem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dolagobindamohanty/india-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SrResult/erp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javimdq90-lgtm/ai-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinytruthsai-sudo/celestial-laser-heart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DERRECKtangram/slhr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAUCEPAN-Astro/Saucepan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erikvanberkel/solar-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yargf0/people-graph-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Studio-Goud/KidsVaultv2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebi0813/fakten-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beknar/battlecruiser-4000-bc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SolutionsAsService/terraria-khemet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itaiag/rc-sheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loyd001/loyd-overlay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TylerNicastro/dnd_engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thesubh213/revlyra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WaarlandIT/cve-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfuid/CRM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Priyanshh1407/MailMind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KalinTodorov/the-deliberation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igbaskin/cmf-qsar` | GITHUB | Größe: 0 IPs |
| `MarcoTonutto/H4CK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai-ecoverse/slicc-browsers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LautaroOrellano/cyber-ai-daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matthijsgg/maplestory-classic-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `srujansushma8-glitch/CallShield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shapon7k/mystic-maze-3d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AleonSC/Top-down-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alisiabentley2-lgtm/sagaedition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magisterquis/vnclowpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BinaryDefense/artillery` | GITHUB | IP-Datei 3476d alt |
| `threatstream/mhn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MartinIngesen/HonnyPotter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ziemeck/bifrozt-ansible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,841 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,800 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,570 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,682 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 956 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 508 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 259 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,745 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,400 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,573 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,153 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,635 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,316 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,191 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 402 | 12.8% | 109 | 2026-11-29 |
| `cbuijs_hagezi` | GITHUB | 29,119 | 36.4% | 133 | 2026-12-01 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 726 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 54,527 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,670 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,985 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,051 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,728 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 6,932 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 143,022 | 0.6% | 20 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,949 | 36.7% | 8 | 2026-05-28 |
| `ankaboot_source_email_open_data` | GITHUB | 498,703 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 104,073 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,402 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,157 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,144 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 120,319 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 329,849 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 70,775 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 246,536 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,789 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 15,193 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 13,806 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,370 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,499 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 3,695 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,936 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,548 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,248 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,514 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,155 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 686 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 2,763 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,540 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,037 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,109 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 28,770 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 5,293 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,868 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,343 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,308 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,475 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,866 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 353,217 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 231,927 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,894 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,374 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 30 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,316 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,427 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 71 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,440 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 70 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 192,964 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 187,292 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 58,224 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 146,392 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,533 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 51,897 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 184,368 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 184,367 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,104 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 15,869 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,332 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,116 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,155 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 576 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 653 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 500 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 798 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,469 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 9,358 | 44.4% | 0 | 2026-08-08 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,378 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 39,305 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,666 | 2.7% | 0 | 2026-08-10 |
| `theseuss_usom_siber_edl` | GITHUB | 16,420 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,588 | 23.4% | 0 | 2026-08-12 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,633 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,103 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 89,612 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 96,950 | 1.9% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 47,751 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,223 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,025 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 631 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,539 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,154 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 193 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,795 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,420 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,124 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,722 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,890 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 8,183 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,895 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 555 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 15,266 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 325 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,619 | 37.2% | 0 | 2026-12-01 |
| `kyos0109_bad_bad_ips` | GITHUB | 55,012 | 58.3% | 0 | 2026-12-04 |
| `gennadii75_sml_network_v2` | GITHUB | 337 | 62.0% | 0 | 2026-12-04 |

---
*Generiert: 2026-12-04 16:10 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 3.5 min |
| GitHub Fresh Discovery | 2.0 min |
| GitLab Discovery | 1.0 min |
| Bestehende Feeds refreshen | 0.3 min |
| Kandidaten bewerten | 1.6 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 120 |
| 3-Vorfilter | 2,451 |
| 5-Bewertung | 241 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 31 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 20 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 14 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 13 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 9 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 9 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,441 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 710 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 144 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 67 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 44 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 28 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 210 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 15 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 15 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 1 |