# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-07 22:08 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **10956** |
| davon GitHub (Topics+Code) | **10757** |
| davon GitLab | **199** |
| davon Awesome-Lists | **2421** |
| Tools/Libraries vor Eval gefiltert | **1007** |
| davon Hard-Reject (awesome-Liste etc.) | **181** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3276** |
| Vorfilter: DI-/IoC-Bibliotheken | **4** |
| EVAL-Kandidaten (nach Stratifizierung) | **444** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **418** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **416** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **137** |
| Abgelehnte Repositories (dieser Run) | **416** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **138** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **185189** |
| SQLite-Refresh-Cache-Hits | **119/137** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **341** |
| IP-Datei veraltet (>21d, Proxy >5d) | **41** |
| Falsche Größe (<30 / >2,000,000 IPs) | **32** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |
| Sonstige | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `tazboyz16_unifi_blocklists` | 16,845 | 13 % | 0.0 % | 0 T | 8,733 | – | ❌ Overlap 13 % < 55 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `tazboyz16_unifi_blocklists` | [tazboyz16/unifi-blocklists](https://github.com/tazboyz16/unifi-blocklists) | GITHUB | 16,845 | 13.4% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x-wrt/packages` | GITHUB | IP-Datei 970d alt |
| `isaaclins/freesnitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `decionis/agent-safe-pipeline` | GITHUB | IP-Datei 81d alt |
| `justcallmekoko/ESP32Marauder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `calebevans/mulder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boydhacks/ntlmscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infinri/A.S.E` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ponomarenko/verdaccio-security-filter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mziqudhd92/honeypot-auditor` | GITHUB | IP-Datei 76d alt |
| `CyberViewTools/CyberView` | GITHUB | Größe: 0 IPs |
| `Hotte512/hotte-pve-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pletch/opnsense-cake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SnishaperTeam/FlowWeaver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebastianspicker/rootstock-macos` | GITHUB | IP-Datei 131d alt |
| `dev-rudran/argus-detect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarwa4c0/weplay-scam-investigation` | GITHUB | Größe: 3 IPs |
| `netspeedy/blackhole-threats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cruzamilcars/huntdeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-rudran/pipelineguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thinkinginbinary-cmd/dropmap` | GITHUB | Größe: 0 IPs |
| `marcolusvarghi1997/catalogatore-yu-gi-oh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `can-yazicioglu/authlog-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoamAbra1/MalRE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `singhrastu/rastu.tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dharmeshdev1/goldenhour` | GITHUB | IP-Datei 28d alt |
| `thesubtlety/breach-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndrewDauti/zambia-cyber-threat-map` | GITHUB | IP-Datei 46d alt |
| `k9o-community/k9o-pci-dss-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mastifdogo/printserver-lxc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `delucatech/StreamAnywhere` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KillmeNull/http-proxy-cache` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burcuyasanerr/phish-guard` | GITHUB | Größe: 0 IPs |
| `wxlla/messi-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberwareX/daily-token-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajaishtiaq6/spam-filter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suburbazine/OpenRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `selimtp/cti-bench` | GITHUB | Größe: 0 IPs |
| `trin02bot/video-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iendure/levault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anshul45-github/Federated-Backdoor-Unlearning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Heavy70/TheYaqiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kerwood/netbird-proxy-operator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PDGamerSG/foothold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akincenk/stock-count` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Romario-Curiosidade/dio-desafio-bruteforce-kali-linux-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sana1569/qr-shield-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesusfhdzcnd-ML/clash-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CuriousAntics/Maru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rizwankarimlam/Honeypot-Attack-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HasanAsgap/qnx-imagelens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tttdattt/mouse-deck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asettles/Security-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skynet-Marwen/homeqos-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeizerSec/KeizerSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opsight-intelligence/opsight-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EduardoBalbin/enlace-seguro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trustsniffer/trustsniffer-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GermanCars/BaitGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hardenlab/veltrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Voltunderborder/pia-s5-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tg12/phantomcreds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsoehner/nvd-cache` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kahz12/NetPresence-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olizimmermann/s3dns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pursae/pursae` | GITHUB | IP-Datei 41d alt |
| `braedonsaunders/ether` | GITHUB | IP-Datei 39d alt |
| `nvdriver/nvdriver` | GITHUB | Größe: 0 IPs |
| `arius77R/patchbay-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ymatrix1/nd-matrix-1` | GITHUB | Größe: 0 IPs |
| `JJGadgets/Biohazard` | GITHUB | IP-Datei 859d alt |
| `NiREvil/vless` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `macports/macports-ports` | GITHUB | IP-Datei 2685d alt |
| `NapoleonWils0n/cerberus` | GITHUB | IP-Datei 588d alt |
| `openbsd/src` | GITHUB | IP-Datei 98d alt |
| `NetBSD/src` | GITHUB | IP-Datei 508d alt |
| `mitchweaver/dots` | GITHUB | Größe: 0 IPs |
| `iredmail/iRedMail` | GITHUB | IP-Datei 2555d alt |
| `DragonFlyBSD/DragonFlyBSD` | GITHUB | IP-Datei 5969d alt |
| `fusionpbx/fusionpbx-install.sh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbsd/cbsd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luka-dev/mib2q-carplay-rgi` | GITHUB | IP-Datei 54d alt |
| `TheSledgeHammer/2.11BSD_X44` | GITHUB | IP-Datei 1882d alt |
| `0dayInc/pwn` | GITHUB | IP-Datei 965d alt |
| `pzaino/thecrowler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Almamu/sa_modern` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nicolas11Leon/Tunner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrandArcher/Packeteer` | GITHUB | IP-Datei 37d alt |
| `JoonasFI/OpenHolter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DFXswiss/agent` | GITHUB | Größe: 0 IPs |
| `ughhlarpers/larp-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AntiDajjal/m0-mod-menu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OSINTResourcesHub/osintresourceshub.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shlokkokk/ShellStack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheShellLand/exo` | GITHUB | IP-Datei 3879d alt |
| `Hryhorii77/afterbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IronsideXXVI/omarchy-j604` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cujud/methics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Opaland/Job-Finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alperen585858/vetmind-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tylerrosnett/homelab` | GITHUB | Größe: 0 IPs |
| `domw99/Gods-Eye-UAPs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elcattivo66/home-ops` | GITHUB | IP-Datei 130d alt |
| `Sushegaad/AgentDossier` | GITHUB | Größe: 0 IPs |
| `nextcloud/intrusion_detection` | GITHUB | IP-Datei 47d alt |
| `benji2k2/ha_zyxel_switch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ofloo/PagerMCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hmepas/obi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dean-plude/freemac` | GITHUB | Größe: 0 IPs |
| `Szorgos/ee-phase-waterfall-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jvvk/mathematics` | GITHUB | IP-Datei 58d alt |
| `Termix-SSH/Plugin-Network-Devices` | GITHUB | IP-Datei 6d alt |
| `d4ytox/CVE-2020-13671` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trid147/heelele` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arcana-org/arcana` | GITHUB | IP-Datei 32d alt |
| `Davebee123/Blackbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rikhin99/lazy-pundit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReddyUgesh-Fullstack/SDLC-Agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dontWatchMeCode/ikarus-server-pmg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ebubekiryigit/blackbox-ebpf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dazacode/vilauncher-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kis4r4gi/CyberManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kabe89/BioLabCalc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShiroiKuma0/shiroikuma-kako-media` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KyleKeane/AxKit` | GITHUB | IP-Datei 23d alt |
| `chauhan2987/PAPIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LiamSDD/LiamSDD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hackrange/ctem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `60F10/AutoCut-Drive-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jayanez/spec-torque` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louisbelot/zeta-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xeophon/prime-orbs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thirdbase1/entry-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gladir/Pasdows95` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LucasRPC/darkwing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EdgeServers/fireflo-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bannaar/Helion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cjchanh/cjchanh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MangoCode13/NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yo61/unifi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikel38487/podkop-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Glyndor/podman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zqh7y/RobloxExploits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilielucianno/snortml-sql-injection-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `medeiros08/Snort-p4` | GITHUB | IP-Datei 88d alt |
| `FritbjornLabs/FritShield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rh33t/dns-tunneling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flawharbor/cve-bz-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zerostorypoints/coding-agent-exfil-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuCamachoJr/ForenSynth-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexboscolo954/squero` | GITHUB | Größe: 0 IPs |
| `Huseyin-Arda-Hoscan/fuzzy-radac-access-control` | GITHUB | Größe: 0 IPs |
| `android-4-linux/meta-android-4-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ammaryasser263/aws-enterprise-security-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `istiakhossainsiam/omniflow-pos-saas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vcthuc-maker/coin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `disciplex8403-art/COIN_MODEL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valentinlemarieGit/NETWORK-MANAGER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louis-Q14/Pay243` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coopersplayground/My-Home-Lab-and-Network-Architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marvin-lampe/opensuse-leap-hardened` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kia-Dragon/Pinginator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NobuChan702/new-beginnings-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `longa2/CAI-with-FastDownward` | GITHUB | IP-Datei 107d alt |
| `bsdevda/cyber-job-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `298A-Team-2-Topic-23/Low-Resource-and-Code-Switched-Language-Systems` | GITHUB | IP-Datei 27d alt |
| `Qwerex56/HomeApps.Chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NagyLP/ARAKR-RESEARCH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ice-wzl/mythic_scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsenDev96/MagicTown` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rutvik-afk/getbiostar` | GITHUB | IP-Datei 110d alt |
| `sanyasiproject/bluff-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cush4prez/windows_patching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dom1911k/Travel-quest-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yousif-M-M-H/job-alerts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keshav-gehlot/nullroute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomwoodall98-hue/History-Game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sameernayak02/AI-IDPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AkshayNagdiya/School_Bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejas-j/balanced-translocation-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `possn/Vestra` | GITHUB | Größe: 0 IPs |
| `d4v1dsassistant-a11y/D4V1D-s-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohamadBehboodi/target` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biaruuu/anikazu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liavdahari/gensec-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SerigneAmdyCISSE/sae502-patch-management` | GITHUB | Größe: 0 IPs |
| `wam-coin/wam-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Juan-Felipe-Palacios/SC-Sentinel` | GITHUB | Größe: 0 IPs |
| `eyosyasgg/omarchy-power-draw-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Grokeador/SIGAME` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesusmeamafgg7090-lab/Dem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HFedorovskyi/antumbra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brandon-Allshouse/CPSC488` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TIROK547/ttv-music` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wescc-dev/gogo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n-geraldo/pingomni-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Papymankan/TeamUp_backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MMRStorm/pc-control-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honorens/tunnelvision` | GITHUB | Overlap zu gering: 0.0% |
| `phubbard/autodidact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rpeters1430/solverr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moatasemDev/deployment-security-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chirag2793/orcinusbot` | GITHUB | Größe: 0 IPs |
| `aas140/real-time-network-anomaly-detection-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudosys-org/sudoos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruby1517/smart-graph-simulation-engin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ssam232/schedule-narrative-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anthonyallard-cmyk/stpetebjj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenyaminZadehmoradian/my-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SallahTech/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mike-kopp01/gensec-Koppelmann-mkoppelmann2022` | GITHUB | Größe: 0 IPs |
| `motebaya/protobear-mk1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saminathanlabs/agent-eval-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CrankHub/crankmagic` | GITHUB | IP-Datei 56d alt |
| `TheBanjolorian/7hills-deck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lowkeydawg-cee/Internship_basics` | GITHUB | Größe: 0 IPs |
| `Ibrahim35pe/VioletToolBox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anbu-2006/davinci-resolve-studio-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ps23102004/Ps23102004` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdiZeljkovic/auta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Design-Cosmics/Multiverse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Purdie-Analytics/purdie-analytics.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahizhavarthinir/my-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bithemant/bithemant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0535MANIDEEP/manideepdaram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ivien920/cafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sven353/kumapartners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamPixel8/m7-sales-page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psd401/psd401-prr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adeliyinecourage/edytech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FaizAwan/codeaibc-faiza123-retail-shop-system-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexShyjada/papeloteca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ievhenfastrade-hash/zurichstay-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlgofootPrint/Gatewright` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alihassanatthework/Blanklabel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pizza63/pizza63` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veeresh-bikkaneti/homeport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dondischl12/Guapo-Digital_Closet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gareui/kabut-abu-abu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `people2management-create/morrow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lu4hne/espcydaprs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taichiiiiiiii/molecule-id-from-mass-spectra` | GITHUB | Größe: 0 IPs |
| `dylancronin/kolach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `highlvmami/PackWhisper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushiR33/operation-agent-containment-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ohararp/ESP32-Relay-B` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ewlusky/megamloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nnoally/rk-r65-trimode-qmk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i-dehghan/exam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yoldoshevb/worddrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aiman0x/SentinelX-AI-SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wn-mitch/one-sixty-two` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sherr31/terraform-aws-modular` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunkencity999/wrench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blg-technologies/t3-grok-dispatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jon2G/NoBackgroundMobileData` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daescha/presidio-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mike-ayele/ai-dev-patterns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elthiero/rainwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NouredeenSameh/CMP309-Lab09-230408919` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashrobertsdragon/session-rag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ismaelnjatonirina/Datheon_Application_Security_API_Pentesting_Internship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Breadway/breadarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wungschris/ai-trader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chollimahunter/chollimahunter.github.io` | GITHUB | Overlap zu gering: 0.9% |
| `Tharun-Maheswararao/exchange-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emirhanoks/vuln-scout-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NadineNJ/JemaaNadine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkft007/VeilVia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonaraphael/global-gw-watch` | GITHUB | Größe: 0 IPs |
| `yaserhadigholami-boop/NUCLEAR-MEDICINE-RESEARCH-WORKBENCH-Public-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codeandsolder/ci-workflows` | GITHUB | Größe: 0 IPs |
| `bfcoder/self-hosted-github-runners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evaaliya/nerve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rnortman/ccc-agentgen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cush4prez/disa-stig-rhel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koehnb79/localtask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YardQuit/niwaniwa` | GITHUB | Größe: 0 IPs |
| `brunoleos/homelab-gatekeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spies-at-tamu/certagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anaremore/centerpiece-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1-Gaurav/retail-demand-forecasting-mlops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozknScalebor/kurultay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sibylline-labs/opencode-teleport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Malwurf/latveria-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jahnavisaxena/Terragoeat-secure-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Moriel-Malinski/parcel-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danieldh00/Aquatech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AaravBendre/AaravBendre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ciciodean/aamva-pdf417-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ostracn/almux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArcanaMorior/aether-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miracle352/touchstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gideonkosgei/party-vouchers` | GITHUB | Größe: 0 IPs |
| `permittivity2/hearth` | GITHUB | Größe: 0 IPs |
| `aguyennon/url_shortener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JordanDaudu/MailMate` | GITHUB | Größe: 0 IPs |
| `vsntll/xValue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nader11-hub/Cloud_project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GlowDermatology/frontend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alanbulan/sub2apipro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Monkmode-tech/Monkmode-tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kushal1402/Strivexx-Technical-Task` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilfrogdev/vulnfrog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Guitts8/scoreLog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrielsnowboy/Hunt-Keys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VaishakhVN/snapfix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `godwinsec/Home-SOC-Lab-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwarsss/transfers-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xaxis/outlive.diy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yossi338/pq-secure-channel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haeflimi/concretecms-shoutbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulkumar200410/BESS-Twin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irfan796khan-pixel/Ai_World` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Glowbrands1/ask-sunny` | GITHUB | IP-Datei 41d alt |
| `rdndany/srift-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rdndany/srift-frontend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scallbe1/wotlkbuddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meshkatsharif1/Sajag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reheight/Umbra` | GITHUB | Größe: 0 IPs |
| `kaziakil/sajag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevilDeveloper7/AI-RDR` | GITHUB | Größe: 0 IPs |
| `xByEMPE/Nexusio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ogmoses/cbtdev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NgocBao205/DatVeXemPhim-Backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Slayyy22/long-tail-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thejamesnick/sniff-long-tail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burhan93/saifee-burhani-sbmaa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PixiDigital/Gumshoe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoBa28/Survey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SPOTLESS1998/ejentic-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngleko/reticore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skaR4554/ad-lab-kerberoasting-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MacallanTheRoot/macallan-pick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CultureReset/Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `host4ideas/LocalWarmEdge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stackbyRoy/stackbyRoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohedwa1234-rgb/ai-code-security-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AxiomsAwake/web` | GITHUB | IP-Datei 56d alt |
| `heisnature1/Godfred_Online_shop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muzsielod/AIOrchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaloneJJ/collatz-thin-families` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsebai/hicelltek-3gpp-decoder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolasva/solid-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fsantibanezleal/CAOS_BlastFrag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GauravAkoliya02/BlueMoon-Windows-Exploit-Chain-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fnmoral/toronto-transit-subway-delay-prediction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loasti/Atelier1Phone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jvvk/jvvk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TetraHarte/hok-draft-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `supermax01/chartwalker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesser0103/AI-DevSecOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arsalan-Khan17/RustBlade` | GITHUB | Größe: 0 IPs |
| `matthiasrohr/appsec-analyzer-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yousuf11211/Raw_Script_DPT` | GITHUB | Größe: 0 IPs |
| `ygorsmc/deteccao-animais-yolov4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roberteinsle/filmlog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamjuaness/VeoVeo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarlosAndresErazoGarzon/Hum_nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chapter87/boundary-dynamic-creds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gacist/Security-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javuto/javuto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cg089/esp32-wps-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hjalves/openwrt-wr841n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xavierbe278/gl-be3600-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eric1932/rogui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrianCodez/edge-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svetlyobg/Linux-Maintenance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cokedupp/Nullify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qompassai/apple` | GITHUB | IP-Datei 374d alt |
| `chrischarrisofficial-tech/oneconfig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newsmoneymaker/scash-nodejs-pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newsmoneymaker/scala-nodejs-pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newsmoneymaker/sal-nodejs-pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newsmoneymaker/arqma-nodejs-pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rory-Reid/Basemix` | GITHUB | IP-Datei 861d alt |
| `jakka351/Plery-R802-Security-Issues` | GITHUB | IP-Datei 30d alt |
| `MarkLernReBar/measured-osint-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/relief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asheroto/Uninstall-SentinelOne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulnwatch/sentinel-aura` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AllRates-Today/banco-de-cabo-verde-exchange-rate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soin8293/linux-kernel-patches` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dnsdoctor/langchain-dnsdoctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Schnuecks/mailreports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CandiedCode/agent_sandboxes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nor0x/Alastor` | GITHUB | Größe: 0 IPs |
| `cwhde/hashi` | GITHUB | IP-Datei 34d alt |
| `VirusTotal/yara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSLMate/certspotter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nccgroup/ScoutSuite` | GITHUB | IP-Datei 1007d alt |
| `spaceraccoon/manuka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `censys/censys-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `latchset/clevis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firstlookmedia/gpgsync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tonarino/innernet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apple/password-manager-resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/santa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/mitmengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreos/clair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitnami-labs/sealed-secrets` | GITHUB | IP-Datei 1008d alt |
| `nsacyber/GRASSMARLIN` | GITHUB | IP-Datei 3450d alt |
| `darkbitio/mkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JupiterOne/starbase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/gvisor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Apr4h/CobaltStrikeScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Infocyte/PSHunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cruise-automation/k-rail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `essandess/macOS-Fortress` | GITHUB | IP-Datei 2863d alt |
| `theupdateframework/notary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snyk-labs/snync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/ukip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DmitryDem/VFSPolandQueueBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wilfgrainger/gasi-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `probal08/neuro-trap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `I2PPlus/i2pplus` | GITHUB | Identischer Inhalt wie vituperative_i2pplus |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,791 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,257 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,911 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 899 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,980 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,194 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,716 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,079 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,430 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,211 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 366 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 413 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `telekom_security_listbot` | GITHUB | 545 | 13.6% | 22 | 2026-12-06 |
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
| `cercatrova21_blocklist` | GITHUB | 10,103 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,673 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,718 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 50,035 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,473 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,136 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 217 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,811 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 990 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,281 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 559 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 618 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,875 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 349 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 40,186 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,845 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,237 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,056 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 396,164 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,601 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 368 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,881 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,105 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,498 | 2.4% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 181,839 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 133 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 858 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,287 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,772 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,726 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 1,935 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 11,009 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 42,133 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 393 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 630 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,586 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 50,264 | 39.6% | 0 | 2026-12-07 |
| `raphael_attias_clubcyber` | GITHUB | 465,863 | 30.3% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 830 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 384 | 58.1% | 0 | 2026-12-07 |
| `tazboyz16_unifi_blocklists` | GITHUB | 16,845 | 13.4% | 0 | 2026-12-07 |

---
*Generiert: 2026-12-07 22:08 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.7 min |
| GitLab Discovery | 2.6 min |
| Bestehende Feeds refreshen | 3.4 min |
| Code-/Commit-Suche | 2.3 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 2.8 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,427 |
| 2-Kandidat | 96 |
| 3-Vorfilter | 9,097 |
| 4-Pruefplatz | 1,309 |
| 5-Bewertung | 444 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 357 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 276 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 144 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 87 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 86 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 76 |
| 2-Kandidat | - | 96 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 3,809 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,272 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 826 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 512 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 322 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 179 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,309 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 341 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 41 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 32 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 18 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 8 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 2 |