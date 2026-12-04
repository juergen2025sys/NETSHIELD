# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-04 15:33 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2730** |
| davon GitHub (Topics+Code) | **2688** |
| davon GitLab | **42** |
| davon Awesome-Lists | **226** |
| Tools/Libraries vor Eval gefiltert | **251** |
| davon Hard-Reject (awesome-Liste etc.) | **25** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1099** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **281** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **281** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **281** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **147** |
| Abgelehnte Repositories (dieser Run) | **281** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **147** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **180737** |
| SQLite-Refresh-Cache-Hits | **144/147** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **256** |
| IP-Datei veraltet (>21d, Proxy >5d) | **13** |
| Falsche Größe (<30 / >2,000,000 IPs) | **11** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `YauheniPo/popot-bot-2.0` | GITHUB | IP-Datei 89d alt |
| `vishalmysore/layaVsArtex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jaskaranbandral-07/mirage-junior` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safetycatch/safetycatch-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safetycatch/safetycatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NghiaBT71/asn-shield-policy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrNINE-Bot/TheGodScalper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Polinabs28/solana-longtail-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lloydsmart/aruba-cert-renewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harsh-mr/check-vuln-in-keys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `senbascans-cloud/Guardian-Security-Suite-Threat-Scanner-IP-Dataset` | GITHUB | Overlap zu gering: 7.1% |
| `mahadev1234-jpg/enterprise-multistage-attack-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arc-depth/arc-depth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/kotivahdit.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernandesrocky165-boop/ai-malware-research-intern-2407` | GITHUB | Größe: 0 IPs |
| `Medina-Telemetry-Systems/detections-public` | GITHUB | Größe: 0 IPs |
| `danilocmarino/soc-linux-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeRabbit-byte/honeywire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benjaminceo315-bot/week-4-network-walks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dashaun-tanzu/recent-cve-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JackRushante/DBZ-Super-Saiya-Densetsu-Rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gonzalo-araoz/SV3DS-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thesupersupersigma/rustyAC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mxr-software/marso-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DerekTurtleRoe/Turtle64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucemia/game-dna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoonasFI/OpenHolter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qfiber/q-pbx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `milletcode/milletcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mansi0xc/otter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peak-brosmao/CamHost.space-Open-Soucre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MokuTeam/herdr-agent-board` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luuvasara/unraid-cve-lens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackattackly/brute-force-recomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nassami1/tracedd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sattle-tech/sattle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mu2e/analysis-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ywk20030521/pfc-scientific-research-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fyodoriv/agentbrew` | GITHUB | IP-Datei 47d alt |
| `Planetbiru/GUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LEO-FRANCIS-A/XSS-Web-Security-Academy-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hrabanazviking/RuneForgeAI-Samverk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yomiplush/2026-world-is-a-fuck-incident` | GITHUB | IP-Datei 27d alt |
| `sanhua1/MAIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dislab-gzhu/JPPO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jatgm/colors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShantanuKyada/VsCodesLabs-portfolio-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Auyante/LumoHQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KoenVdH/sommerwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AMRISHKUMARDWIVEDI08/NaiKiDukaan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-hyperscale-agent-meta-harness` | GITHUB | Größe: 0 IPs |
| `vitorhmina/QoSI_TP3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nhl94dotcom/NOSE4Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hurelhuyag/hostroute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duttaanubhab777-code/Email-Sender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheSamLePirate/black-hole-gpu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shardfall-Dev/Shardfall` | GITHUB | Größe: 0 IPs |
| `r0waiu/Oenotrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ljmerza/zwave-multicast-group` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devonflap/RYNOSCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xalzeroph/Structologics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtabedi1390-design/GALFOLD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reddappareddy3694/College-Website-Authentication-Security-Assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vis6473/Comptia-Study-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zoeanderson1884/misc-5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S18-01/Siddharth-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mediator5/freshhaven-cleaning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solarveedu-mdu/sathish-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumadigitalacademy-hub/ruma-news-stage-1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freelighttakahashi/ECsite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lno-Mier/mierco-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavelsilinskiiwork/pavelsilinskiiwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mediator5/the-spotless-standard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grantstephens/parley` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camster91/ashbi-testimonials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `easyecommercemarketing/leadgen-cms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mediator5/lumen-key-stays` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radoamws/toulouseweb_refonte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PauseAI/pfp-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mediator5/driftwell-stays` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17yyamada-tech/dealwire_dailyupdate` | GITHUB | Größe: 0 IPs |
| `0xKroveth/reconhawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arfnsan/Warung-Banjar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlveeeRahman/AliasZero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crisnc100/firstcall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mediator5/haven-row-realty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sopjaniedon/pips-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Christian8799/that-is-a-ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Benoni-tech/Steward-Eye-Marketing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benascode/coiffeur-www` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahnur07/cloud-security-learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmmreckman/opdracht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paolo-depa/opencode-complexity-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mindkind1337/tessel-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seiixdd/6-triaged-vulnerability-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHaziqIdrus/Lab-6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akuvvet/wwok` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `era-oss/broomie` | GITHUB | Größe: 0 IPs |
| `kinipradeep/Kamao` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trevordcampbell/mise-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KreesM7/QuantumScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliaydemir/nfa-src` | GITHUB | Größe: 0 IPs |
| `patricklai3/ism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JackBerck/mcp-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `topbrain901/countscore` | GITHUB | IP-Datei 77d alt |
| `Nanopaniago/npeh-music` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tobiasosDev/gespann-core` | GITHUB | Größe: 0 IPs |
| `Your-Web-Page/your-seamstress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Branly-Net/linux_sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anushree06004/Lab-6-VA-Week-7-L01-B01` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `borabaysal/Agent_Supply_Chain_Auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thikari/homeos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notsobs/Alert-enrichment-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solo-projects-org/solo-09c03bb4-89f3531d-bf33-418a-815f-edbd6b5ceb0d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SOLOMBARATOJO/novae-ecommerce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jejesssss/n-queen_P1_08` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khaneilcampbell/khaneilcampbell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yacinehrc/Dev_Studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emmanuelagullo/petits-pas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saniamactelinap/Placement-Prep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Delkatonne/Academie-Diplomatie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersafetywitharbaz/cyber-safety-with-arbaz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7r5995wx/Kinetic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CaptinAdventure/BeamIt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TryHackX/ZitroStats-Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarshMeadowAlt/Cybersecurity-Resources-backup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Servosity/ai-tabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jeremiah-D/webhook-relay-ts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chinedunkem1/tpot-honeynet-regional-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indocanadian416/CyberDetect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukrejaagirish/jarvis-soc-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishnpatel0/baz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xddesigners/silverstripe-passwordless-login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caretak3r/x-ai-development-tips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tohidpourjalali/tohid-pourjalali-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smjemd/smjemd.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chadjective/avoid-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArIonMark1/IrenBeauty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rflorian476/trestle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ViditaArolkar/ViditaArolkar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `braveneworg/braveneworg.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liamesika21-sudo/mia-robotics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `menj/bestofislam` | GITHUB | Größe: 0 IPs |
| `Habibakhan77/University-of-swat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4r6ie/class_pay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nbhattara/utkrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paladin2005/winctrl-icp-info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yeagerist0/Yeagerist0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devesh6996/f1-energy-strategy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajeevnetworksolutions-lgtm/MedBlock-Share` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMFlin/everquest-companion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jourlez/plangraph` | GITHUB | Größe: 0 IPs |
| `Add-Interactive/Nexus-Gearworks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yedman3585/Machine-Learning-Winter-26-IITU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrieleviolait/starfront-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pilgrimage123/Flannel-storm3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mangaltepe/2DSpriteMaker` | GITHUB | Größe: 0 IPs |
| `Little-Sufi/OMNIFORGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ttahsin124-wq/Cha-Bagan-MU-Hackathon-Team-Nexus-Builders` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mnowfalcyberxtron-cmyk/THREATLEDGER1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvgeniyKrishtopa/Poetry-Hub` | GITHUB | IP-Datei 49d alt |
| `christinesimbolon/project-sewa-jas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leoruinikita-beep/wayofadragon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bomarko/kurzy.medovnikysona.sk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GabrielBrandCast31/TrackWhatsapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EYONET/DEMO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bernabas-Tesema/arbaminch_tourism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HukumDon/suman-Bhandari-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hemiscope/Hemiscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geisera/map-maker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashleycog88/crypto-war-room` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nielsentronte0-alt/landingpage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Norantio/BetterBallotsNebraska` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Biomar-digital/bond007` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matthewdgreen/fridges` | GITHUB | IP-Datei 31d alt |
| `eka0789/alltools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnuragDarji/tmkoc-web-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gufran-ansari/mn-shah` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `officialdawg25-ai/Noctra-Hours-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wampus1/Minceraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joegaudet/ember-formwright` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llpujadas/medieval.gavpc.cat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oscarmadd/pool-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yusefmustafa/iso-sniper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nr1414-dev/word-game-letter-thief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blockstraveler/randygoat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uozumi212/potepan-timerWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeoffersondelapena/xiv-helper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gfrisella/Presentation_UZH_target_prod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luccet/diagrams` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alomoa/What-I-ve-Done-Blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hojin8811-dev/Dot-baseball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sang-HCMUT/stm32-autosar-multi_ecu-can` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linusluef/2isar2heat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viizx/projekt-midi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `branneman/money` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k0eeee/dumplingpassport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LinuxGroove/potluck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `generoi/gds-llms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vidnewgen/simtele-risk-proyecto-inf-373` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeerthiVasan11411/LegalHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gouthamlal666/gitex_lp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oficialraphaelbruno-pixel/Julia-Santos-Epil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teamtrailhq/teamtrail-landing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farisareziq/masjid-bandar-labis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charlesmdp/magicmillfair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kummahiih/python-lattice-filtration-equations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astrophile73/H-I-Auto-Hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reheight/Umbra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simmeh024/edictumgame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stamworkspace-hue/google-ai-lens-mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahlex2/PASSWORD-CRACKING-WITH-NETWORKWALKS-TOOLS-WK3-PM2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnIdiotMods/hearthsheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SCAI-NGO/kumbukumbu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChaseCoble/FinalProjectChaseCoble` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pixian5/oneknife999` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rGnng/tab5capsule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huanghuangdaquan-beep/Unhollowed-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinsanitypow/chess-tutor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tapiokada/RacingIBR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevinelong/local-llm-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imburk/hextable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jerryjuche/padi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohammad-faqusa/java-remastered` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CCKrish10/kingdom-of-ember` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `todoakira/RDM_JAVA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harveynguyen33/gobstack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmanldn/smoothcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vector-lab-tools/abliterator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `E-An-143/TermFolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivanCipriano/MultiMark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Danyalsk/bhelpuri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ramazan-Mohaqeq/windows-security-log-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeNic0la/Agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tahamahmooddiyal-code/second` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammedsara/eew-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tahns/hemicycle-france` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `basim900/The-Hash-and-Revoke-Trap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AkoTaco-student/Hackathon2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitmaximilian/rookie-chess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cossacklabs/acra` | GITHUB | IP-Datei 816d alt |
| `buffer/libemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mkishere/sshsyrup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blaverick62/SIREN` | GITHUB | IP-Datei 3184d alt |
| `jedie/django-kippo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `referefref/modpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrew-morris/kippo_detect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buffer/thug` | GITHUB | IP-Datei 1431d alt |
| `honeytrap/honeytrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregcmartin/Kippo_JunOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kingtuna/go-emulators` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cypwnpwnsocute/RedisHoneyPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CanadianJeff/honeywrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marist-Innovation-Lab/PasitheaHoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buffer/pylibemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushorg/tanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefcom/honeyplc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honeynet/apkinspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joss-Steward/honeypotDisplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsmfoo/antivmdetection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/honeybits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaitin/mimicry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/galah` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stamparm/hontel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ciscocsirt/dhp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GovCERT-CZ/Shockpot-Frontend` | GITHUB | IP-Datei 4049d alt |
| `Plazmaz/MongoDB-HoneyProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WebDecoy/FCaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cymmetria/MTPot` | GITHUB | IP-Datei 3676d alt |
| `mfontani/kippo-stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glaslos/honeyprint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertdavidgraham/telnetlogger` | GITHUB | IP-Datei 3688d alt |
| `upa/ofpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dutchcoders/troje` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huuck/ADBHoney` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajackal/arctic-swallow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmalle/medpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ppacher/honeyssh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threatstream/shockpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaksi/sshesame` | GITHUB | IP-Datei 1992d alt |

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
*Generiert: 2026-12-04 15:33 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 3.9 min |
| GitHub Fresh Discovery | 2.7 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 0.4 min |
| Kandidaten bewerten | 1.7 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 121 |
| 3-Vorfilter | 2,435 |
| 4-Pruefplatz | 11 |
| 5-Bewertung | 281 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 26 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 25 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 15 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 11 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 10 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 10 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,099 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 919 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 224 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 80 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 70 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 25 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 11 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 256 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 13 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 11 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 1 |