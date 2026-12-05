# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 17:11 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **1751** |
| davon GitHub (Topics+Code) | **1709** |
| davon GitLab | **42** |
| davon Awesome-Lists | **229** |
| Tools/Libraries vor Eval gefiltert | **168** |
| davon Hard-Reject (awesome-Liste etc.) | **20** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **659** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **199** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **199** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **199** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **113** |
| Abgelehnte Repositories (dieser Run) | **199** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **113** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182987** |
| SQLite-Refresh-Cache-Hits | **154/156** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **176** |
| Falsche Größe (<30 / >2,000,000 IPs) | **16** |
| IP-Datei veraltet (>21d, Proxy >5d) | **7** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `opena2a-org/a2a-security-examples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomka700/Minimal-path` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josephevenson08/Benchmarking-Defenses-against-Webscrapers-local-test` | GITHUB | Größe: 0 IPs |
| `louisbelot/mm-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fuyuki0/unlimitedpipe-feeds` | GITHUB | Größe: 0 IPs |
| `ConfortiAngelo/log-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extreme-russian-dsh-fandom/dsh-ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/slogx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sampaio12/ares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rwrz/ai-control-plane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dexaran/ai-pqc-threat-crypto-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Boneman23/Attacking-password-by-Bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanianis/FOX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stolls32/quant-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amxrac/kred` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prutxvi/phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustAundre/shellcam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codingseeker/ravelin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Timikana/rootwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenOzgu/asterisk-gcp-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saizul/wp-login-limit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomvps/vps-first-steps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itefix/ulaknode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaxxchen003/muse-use-cases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JunLin615/os-optics` | GITHUB | Größe: 0 IPs |
| `lefttosolve2/open-math-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svetlovtech/capsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siamform/yumeiro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ransomleak/training-application-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffarese/chompy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moqui/mr-boss` | GITHUB | Größe: 0 IPs |
| `X-netrunner/Halcyon` | GITHUB | IP-Datei 25d alt |
| `synexo/synthlink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiwoomap/treering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chaoqi31/starwave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shimoza/tcp-awb` | GITHUB | IP-Datei 54d alt |
| `prasadm1022/nexus` | GITHUB | Größe: 0 IPs |
| `NuraChain/SmartContract` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pyxorium/raku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RifatMuhtasim/blue_skye_international` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joeypc6/JEI-Sunrise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patelkenil26/ReplyForm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gintingism/skillforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AltiooBV/altioo-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThaddeusHackz/ANTICODEX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fizzl13/x402-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mateuszoleksy/aircargo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andiministrator/schnapp` | GITHUB | Größe: 0 IPs |
| `rosvik/epoch-clock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bajgaisandesh8-gif/portfolioooo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `septagos/subcento` | GITHUB | IP-Datei 46d alt |
| `suhasagg/FoundryEvolutionOS-RecursiveAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Hacker-2/Viora-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhamadalvinrahmadhani-tech/siomay-business-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dtphjbooth/ClaudeBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberhooman/airdrop-inbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adedara-samuel/Sapok-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hhddyhiid/realexit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashweak/vendra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SebHarmsworth/riverside-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priyanshushrma01/boardstory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Johnogunlola/eLoud_business_development` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `augustinendubuisicharles-cell/tradingbot` | GITHUB | Größe: 0 IPs |
| `tylerkenyon/yougame-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarba04/wisushi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenjaminCarrel/ScamChas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SayeeshNaik/event-maker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ICTLAB1/Website` | GITHUB | IP-Datei 93d alt |
| `cbx100/seeker-token-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deba710/Portfolio-AG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cheeseonamonkey/fucking-minimal-linux` | GITHUB | Größe: 0 IPs |
| `jdonnell96/GOTMAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zlElo/localMailserver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JEESAN2225/whm-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdverserialAI/cyberseek-transparency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `resanul/Nulvix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tasbeehaanum84-cell/Module-02-Linux-Security-Reconnaissance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pablokaer/BeeHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nurulrabiatul/vulnerability-analysis-lab6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepsea2510/NetDiag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK-Cyber-Defence/wazuh-zeek-pinode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `relux-works/haligward-pantheon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StrataDragon/cnproj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luudinhmac/ssh-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seyfullahbilgic/nGoServer-community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vantaflow/claude-sessions-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nemolize/judge-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayan-Ansari-18/NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sagarsahil/sensei` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WolfdeerNerd/ensign-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CharonXXI/TrophyForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeathHapyness/Loger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qdiss/SOC-Level-1-Path-THM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirisithhh/ContextAwareFirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jamesjiwei19981027/sub2api-runway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prabeshx12/clanpulse-coc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thurimellachaitanya20-source/SentinelAI` | GITHUB | Größe: 0 IPs |
| `aegis-soc/aegis-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mishtisethi12/yubi-challenge-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marzlio/threatfeed-for-wp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdsiddi/abdsiddi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eksalogistic/eksa-logistics-websitee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DonDavis123/LMS_BACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diki023/long-tail-risk-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aafthabali08/SpectoV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikolasgm/dedalus-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obtusenet/scholia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sameer0288/portfolio-sameer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudheerkumard/ratflea-cortex` | GITHUB | Größe: 0 IPs |
| `Nekonic/fsl-project-mvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stellarock-Industries/telemetry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frankokeepme/addressing-browser-driven-cryptographic-deprecation-and-market-risks-amid-ai-adv-bfb2b0cf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnstonjesse329/slay-my-stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoskoLatin/ulEditor` | GITHUB | IP-Datei 62d alt |
| `beny0102/olb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Victor-Maciel-Vieira/repo-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamed-abdelahi-haibelty/tornika` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumukhbhat22/trustnet-mainfinal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rob-c/llm-office` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VinamPal/NetTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deeptouchit/deeptouchit-isp-erp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realcap63-veli/Self` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohamed-529/Ebom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meksico/JodaChess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `systemslibrarian/crypto-lab-shelf-oracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vnvsvv/nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cryptonoise/ratburrow` | GITHUB | Größe: 0 IPs |
| `saarthaktripathi/saniawebsite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umaer-islam/huurbaken-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolassalute2003-beep/fornada` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angeel003/VCV-Play-2627` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duby690/valandala-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kshaurya-07/Avora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crisnc100/firstcall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `collins-muchiri/kamama-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pranavsomawar17/WaterWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrgyarmati/mrgyarmaticom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klmalviya77/Mylight-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iAway7/Emmvi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kushal2212/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeaBoiii/ridgefront` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kothf/tube-amp-cad` | GITHUB | Größe: 0 IPs |
| `njzjz/mota51-ne26164-proof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tere-chu/advent-of-slop-05-pelican-on-a-bike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tameralali/fairdeal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `estrategia-web-es/estrategia-web-wp-plugin` | GITHUB | IP-Datei 37d alt |
| `niwkvi/f1-history-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reese-max/video-timeline-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaoese/openfpga-7800-cheats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endframe-exe/swayam-pbl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lpopovic008/BUFF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aussierulesdynasties/Afl-auto-battler` | GITHUB | Größe: 0 IPs |
| `MarleyS439/kchat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `my-social-club/games` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mouadai1/voltaica` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhymes-with-tree/catdoku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dageggb/ScreenTranslate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alfredowh/botville` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrefelipe-tech/Slides` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RomainBouchez/livechat-overlay-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nivetha81/nws-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrei-makieiev/lontier-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirzazarar971-glitch/Develvia-Tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hemmas1954/mohamedhms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `entermiketeam/open-road-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FigurinePanda43/AstroCast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soumitrag/EPANET-OPL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strattila90-hue/DrillUp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elionhutnguyen/nixos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veg/squint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaveSeidman/riiffs.interactive.wall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FalconXYX/Overhead` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DGalanDieguez/PANORAMA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodingWithEisbar/Bundschuh_Rebellion_Astra_6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bbuckets5/wnba-scouting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hitesh-006/CivicTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `punith2625158-afk/nexusagent-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shxp3/CityBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AleonSC/Top-down-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WisperGatis/Chaldea-helper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArndRosemeier/Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redplane/tactical-force` | GITHUB | Größe: 0 IPs |
| `stephenlclarke/meridian` | GITHUB | IP-Datei 9d alt |
| `Pranav-Kumar-Singh-038/Peritia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shrippen/Kante` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mauryamayank4326/A.T.A.N.A.S.I.A.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JEESAN2225/cpanel-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bluenerd8/MultiSector` | GITHUB | Größe: 0 IPs |
| `Isaiah-54/rootline-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9-7-8/LC_ModpackHarmonizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `renklmor/renklmor.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elisazyt/adversarial-training-medmnist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdrianArtacho/InstrumentError` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuel025/versura` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awais1903/animood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZuricZ/quant-rl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aspick/rails_masked_replica` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rahaf-Abubaker/DL_network-intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monimanpro/RedTune` | GITHUB | Größe: 0 IPs |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,838 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 1,600 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 1,618 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 462 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 281 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 198 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 16,934 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,330 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,719 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 6,978 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,351 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,230 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 209 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 511 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 52,471 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,099 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,508 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,387 | 0.2% | 36 | 2026-07-05 |
| `xploits3c_vortex` | GITHUB | 348 | 68.1% | 21 | 2026-12-05 |
| `cbuijs_accomplist` | GITHUB | 110,730 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,066 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 499,127 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,375 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 79,265 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 330,520 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 247,349 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,406 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 581 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,019 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,617 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,294 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,769 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,153 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 471 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,235 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,933 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,849 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `solproxy_sol_free_proxy_list` | GITHUB | 725 | 90.5% | 11 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,964 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 23,568 | 0.9% | 9 | 2026-12-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,238 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,892 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 4 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 103 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,314 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 98 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 139 | 71.2% | 3 | 2026-12-05 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 61,371 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 146,388 | 28.5% | 1 | 2026-11-29 |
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
| `cercatrova21_blocklist` | GITHUB | 9,229 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,709 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,125 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 48,252 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,296 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,072 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,148 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 199 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,804 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,248 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,124 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,326 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,005 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 390 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,698 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 344 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |

---
*Generiert: 2026-12-05 17:11 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 0.5 min |
| GitHub Fresh Discovery | 0.4 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 1.6 min |
| Kandidaten bewerten | 1.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 58 |
| 3-Vorfilter | 1,550 |
| 5-Bewertung | 199 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'ads' | 11 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 11 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 7 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 7 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 6 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 4 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 657 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 617 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 148 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 56 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 36 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 20 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 176 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 16 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 7 |