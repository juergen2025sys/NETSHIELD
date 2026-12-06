# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 21:57 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **11833** |
| davon GitHub (Topics+Code) | **11634** |
| davon GitLab | **199** |
| davon Awesome-Lists | **2431** |
| Tools/Libraries vor Eval gefiltert | **614** |
| davon Hard-Reject (awesome-Liste etc.) | **158** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6151** |
| Vorfilter: DI-/IoC-Bibliotheken | **5** |
| EVAL-Kandidaten (nach Stratifizierung) | **736** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **722** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **721** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **127** |
| Abgelehnte Repositories (dieser Run) | **721** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **127** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182961** |
| SQLite-Refresh-Cache-Hits | **102/128** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **407** |
| Repo zu alt (>30d) | **212** |
| IP-Datei veraltet (>21d, Proxy >5d) | **51** |
| Falsche Größe (<30 / >2,000,000 IPs) | **47** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |
| Klon-Verdacht (Overlap >95%) | **2** |
| Sonstige | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hackebein/feedback.vrchat.com` | GITHUB | Größe: 0 IPs |
| `cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` | GITHUB | IP-Datei 61d alt |
| `openctemio/openctem` | GITHUB | Größe: 0 IPs |
| `UtkarshOver9000/alibi` | GITHUB | IP-Datei 57d alt |
| `jusso-dev/drover` | GITHUB | Größe: 0 IPs |
| `cameronpsutcliff/magpie` | GITHUB | Größe: 0 IPs |
| `DataDog/integrations-core` | GITHUB | IP-Datei 3065d alt |
| `aryxan/AndroMalHut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `select/music-player-deluxe` | GITHUB | IP-Datei 362d alt |
| `johnnyxmas/ScanCannon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marinade-finance/ds-sam-pipeline` | GITHUB | Größe: 0 IPs |
| `Lincoln-cn/JAiRouter` | GITHUB | Größe: 0 IPs |
| `NotaInutilis/Super-SEO-Spam-Suppressor` | GITHUB | Größe: 0 IPs |
| `tominarievo/sitechecker` | GITHUB | Größe: 0 IPs |
| `HaiderAbbas0/FYP` | GITHUB | IP-Datei 23d alt |
| `luarss/hwz-data` | GITHUB | IP-Datei 39d alt |
| `Jatinkumar78/PacketIQ` | GITHUB | IP-Datei 151d alt |
| `DataHaskell/sabela` | GITHUB | IP-Datei 156d alt |
| `schu51/stocktrader` | GITHUB | IP-Datei 61d alt |
| `galaxyecology/tools-ecology` | GITHUB | IP-Datei 2825d alt |
| `xalgorix/xalgorix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudofox/mojang-blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samugit83/redamon` | GITHUB | Größe: 0 IPs |
| `pvpiv/pogo_search_string` | GITHUB | IP-Datei 741d alt |
| `musicislife08/TelegramGroupsAdmin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zimperium/IOC` | GITHUB | IP-Datei 423d alt |
| `JoeSz/Exopite-Anti-Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/pytm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FelixIsaac/whatsapp-mcp-extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x7AK7/RedVector` | GITHUB | Größe: 0 IPs |
| `We5ter/Scanners-Box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `janvip16/Network-Security-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coffeestained/public-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tejas-Acharya-C/ForensiQ` | GITHUB | IP-Datei 95d alt |
| `leo2006-206/Third_Year_Project` | GITHUB | IP-Datei 39d alt |
| `random-robbie/cloud-cidr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usmamalik345/bleedstop` | GITHUB | IP-Datei 47d alt |
| `paulveillard/cybersecurity-threat-modeling` | GITHUB | Zu alt: 1016d |
| `Stefouch/sebedius-yearzero-discord-bot` | GITHUB | Zu alt: 901d |
| `miguke/CyberCertPrepExams` | GITHUB | Zu alt: 349d |
| `mjmcphee/clus25_attack` | GITHUB | Zu alt: 556d |
| `darfaz/clawmoat` | GITHUB | Zu alt: 111d |
| `Bisonai/orakl` | GITHUB | IP-Datei 884d alt |
| `jhonprima/RAG-FINETUNING_LLM-WEB-CYBER` | GITHUB | Zu alt: 143d |
| `uvasrg/uvasrg.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kennyanju/cyberprojects` | GITHUB | Zu alt: 547d |
| `SaitamaCoderVN/ShitFire-Contract-Foundary` | GITHUB | Zu alt: 779d |
| `muhammad-zainal-muttaqin/Research-Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youssef-mous/TextMining` | GITHUB | Zu alt: 746d |
| `cgshuo/Graduation-Project` | GITHUB | Zu alt: 2303d |
| `nathanqiu07/AutoResearch` | GITHUB | Größe: 0 IPs |
| `tenzir/library` | GITHUB | Größe: 0 IPs |
| `csirtgadgets/csirtg-fm-v2` | GITHUB | Zu alt: 1222d |
| `Bor-Code/CyberLab-Toolkit` | GITHUB | Zu alt: 163d |
| `geeknik/test-proxy` | GITHUB | Zu alt: 299d |
| `ibrahimhamod/ioc-checker` | GITHUB | Zu alt: 161d |
| `zscole/twitter-oauth-unicode-phishing` | GITHUB | Zu alt: 438d |
| `muratustunova/telegram-malware-analysis` | GITHUB | Zu alt: 569d |
| `VincenSanjaya/phishing-email-analysis-lab` | GITHUB | Zu alt: 68d |
| `haroonk2607/arzens-assignment4-threat-intel` | GITHUB | Zu alt: 126d |
| `SAIM-SEC-DEV/Threat-Intel-Tool` | GITHUB | Zu alt: 125d |
| `UJ2406/Elevate_phishing-email_task2` | GITHUB | Zu alt: 411d |
| `Pract1tioner/malware-research-portfolio` | GITHUB | Zu alt: 126d |
| `swastiksatwork-ui/PhishGuard-Pro_v2` | GITHUB | Zu alt: 130d |
| `Juniper-ThreatLabs/IoC` | GITHUB | Zu alt: 1004d |
| `duyhoang05/Windows-malware-api-call-analysis` | GITHUB | Zu alt: 167d |
| `createunique/linux-memory-forensics-lime-volatility3` | GITHUB | Zu alt: 338d |
| `PUNJABe/Network-Traffic-Analysis-Using-Wireshark-and-Zeek` | GITHUB | Zu alt: 131d |
| `TheVantaDev/BOI-Hackathon` | GITHUB | Zu alt: 112d |
| `gouravramgopidesh/ca-cti-model` | GITHUB | Größe: 0 IPs |
| `Rajaravi99/Log_Onboarding_and_Threat_Detection` | GITHUB | IP-Datei 150d alt |
| `0xNyk/agent-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayus1n9/ThreatLens` | GITHUB | Zu alt: 57d |
| `Vibe-Coding-Base/HiewLM` | GITHUB | Zu alt: 52d |
| `Eswar163/YARA-Malware-Detector` | GITHUB | Zu alt: 157d |
| `bradgeigermanager-sketch/Mitre-ATTACK-Framework-Applied-To-Criminal-Deception-Criminal-Violence-Personal-Behavior-Paradigms` | GITHUB | Zu alt: 187d |
| `roots3rg10/HoneypotSEC` | GITHUB | Zu alt: 203d |
| `rydrafi13/Tutor_Honeypot_Cowrie` | GITHUB | Zu alt: 2080d |
| `Zury7/APNIC-InfoSec-Workshops` | GITHUB | Zu alt: 585d |
| `janetcat1212/my-cf-ip` | GITHUB | Overlap zu gering: 0.6% |
| `NethServer/toulouse-bl-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h1de0x/transmission-blocklist` | GITHUB | Klon-Verdacht: 99.4% |
| `lucacanonica/unifi-blocklist-mirror` | GITHUB | Klon-Verdacht: 95.8% |
| `farseer-go/fs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/defango` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgzones/apt-cacher-rs` | GITHUB | Größe: 0 IPs |
| `ps2alerts/aggregator` | GITHUB | IP-Datei 1617d alt |
| `CybercentreCanada/assemblyline-service-frankenstrings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hevolusinnovation/xrcopilotlab-intrusion-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiWestworth/omarchy-cyber-sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gethacked-ai/agent-security-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhyAlllOfThemTaken/NLGEP-Wisp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fareedfauzi/offensive-ai-intel` | GITHUB | Größe: 0 IPs |
| `dbtinoy-/quadkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichaelYao88/blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProfeLionel/cyberwatch-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eu-waliston/SENTINEL-NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Metercedes/soc-triage-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ovo-coder/pcap-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soldiers222/quant-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theinternal-secops-projs/Attackify-Beta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zapraweb250/blocklist_al_el` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shittz/ThreatForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CrudeSalt38/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dthurber88/wow-forever-blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kurosms/Video-Game-Hacks-Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyryy/ssh-bruteforce-detector` | GITHUB | Overlap zu gering: 0.0% |
| `Skull4721/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chen-gjy/abusech-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anudhali/prohori-threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BBBBBBBBBBBBBBQ/rss-sec-stix-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krystianjwpp/palo-edl-ip` | GITHUB | Sammel-Kopie: nur 0.5% eigene IPs (min. 2%) |
| `Sugablade/honeypot-cowrie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikhith-ni7/nikhith-ni7.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibby212/phishing-triage-lab` | GITHUB | Größe: 0 IPs |
| `shafa-SHF/cyber-ai-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ar33s08/agent-blackbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `real-raven575/vCGE-Master` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxmed401/ai-lab6-soc-security-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David9551/soc-splunk-cti-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jadesafyra/-medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `isora-cloud-group/stratum-org` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxyproinsight/omeganexus-fresh-proxy-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foulfoxhacks/OpenRadio-Network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ostracn/almnc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safequantcrypto-bot/safequantcrypto-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krampus6339/blue-team-espionage-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lexmediaro/impossible-definitions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aenoshrajora/vulnhive` | GITHUB | Zu alt: 723d |
| `NaveenJc10/Multi-Protocol-Honeypot-with-ML` | GITHUB | Zu alt: 344d |
| `ArkhamKnightGPC/AHA_Challenge_2026` | GITHUB | Zu alt: 214d |
| `nbaliyan260/VeriCTI-RAG` | GITHUB | Zu alt: 201d |
| `microsoft/SecRL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slowfpv/CVNP2646-CourseWork` | GITHUB | Zu alt: 208d |
| `lq1234knATCC/CVNP2646-CourseWork` | GITHUB | Zu alt: 209d |
| `RoisinAylward/ThreatHunterToolkit` | GITHUB | IP-Datei 75d alt |
| `aroaxinping/leaked-key-impact` | GITHUB | Zu alt: 39d |
| `thabosakonta-wq/mitre-attack-detection-mapping-lab` | GITHUB | Zu alt: 155d |
| `seifreed/IOCParser` | GITHUB | Zu alt: 167d |
| `tribixbite/CleverKeys` | GITHUB | Größe: 0 IPs |
| `zenstory-ai/zenstory` | GITHUB | Größe: 0 IPs |
| `Lore-Hex/quill-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BachoSeven/dotfiles` | GITHUB | IP-Datei 1884d alt |
| `nanogenomic/NERFAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wesmar/wsa-next` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hu553in/yandex-station-root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonpetriz730-byte/avira-antivirus-pro-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nageshbhaskar2941-boop/shadow-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pabelkamalq8/windows-office-activation-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dankharavishal/meanp-remap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `speed47/qpxtool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secretsifter/secretsifter-burp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pullboxapp/pullbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ohdearapp/ohdear-php-sdk` | GITHUB | IP-Datei 485d alt |
| `SiaFoundation/renterd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wesmar/kvc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bidhata/Hiby-R1-Mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunil-gumatimath/credsclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ullaakut/cameradar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `testssl/testssl.sh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ilias1988/Hacking-Cheatsheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `au-ts/sddf` | GITHUB | IP-Datei 513d alt |
| `esmero/archipelago-deployment` | GITHUB | IP-Datei 1836d alt |
| `socfortress/CoPilot` | GITHUB | IP-Datei 292d alt |
| `agent-substrate/substrate` | GITHUB | IP-Datei 31d alt |
| `najeed/ai-agent-eval-harness` | GITHUB | IP-Datei 230d alt |
| `Correia-jpv/fucking-the-book-of-secret-knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blazejkustra/uncut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khyretos/3dco-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliyun/aliyun-openapi-meta` | GITHUB | IP-Datei 34d alt |
| `omacom/owe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ysamouhos/brew-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `l3a0/claude-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LemonMantis5571/Bifrost-RO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PeepSick/usbplus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramonloganjr/abakada-main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EightFence/Microsoft-Sentinel` | GITHUB | IP-Datei 1088d alt |
| `Dushnilin/tachyon-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LU-AI-Club/ai-club-skywatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poyrazK/faas` | GITHUB | Größe: 0 IPs |
| `murchie85/murchie85.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NavajyotiBayan/Nobi_Integrity_Fix` | GITHUB | Größe: 0 IPs |
| `hqorgs/statushq` | GITHUB | IP-Datei 22d alt |
| `NotAFlightRisk/portainer-templates-extras` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TESOBE/Senti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricW9888/Prophet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iam-py-test/cloudflare-usage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mvp2o-ai/cuttingfloor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `namann5/Packet_analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ritapossible/Tare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArthurS357/BetterSteamTools-Amethyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeiterConsulting/splunk-version-value-explorer` | GITHUB | IP-Datei 22d alt |
| `seanrobertwright/Quay-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Glyndor/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jojowaldi/pipewire-recorder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7enlabs/gesta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NavyL/tv-sub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `invizen/pulsemon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cpyeoman-crypto/project-25-26-seravo-0-sapor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AvPa1212/live-tech-internships` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ClearNetSky/C.N.S-Clear.Net.Sky-S.O.W.A` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenHeroDev/OpenHero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FerretMedia/linker-edit` | GITHUB | Größe: 0 IPs |
| `koushik2024-code/SIH-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taninvova/ai-sdlc` | GITHUB | IP-Datei 39d alt |
| `joaopaulopresa/kaggle_ufg` | GITHUB | IP-Datei 2628d alt |
| `PlayDay-iOS/repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrandyt/AndySDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agamlatiff/merantalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alurn/BlocklP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amit-varde/env` | GITHUB | Größe: 0 IPs |
| `muellerjo/OpenCylinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3tea-1heart/resource-grabber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taenyang/AlvarezGUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrew10n1/german-c1-mastery` | GITHUB | Größe: 0 IPs |
| `BogiLoco/qajitsu` | GITHUB | IP-Datei 63d alt |
| `The28AWG/ProbablyWorks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ky13r13/glass-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kombuchelada/glowbar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ginutgeorge-Aus/parishcrm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdelrhman-Mohamedd/Anti-Drone-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Landfall-ST/landfall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonwindley/election-booth-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FerroHEALTH/FerroFED` | GITHUB | Größe: 0 IPs |
| `BlackAndWhiteFan/CyberSec-NewsDigest-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thetillhoff/webscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cihan-atas/Hacking-Cheatsheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siakhooi/fileutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Canyon-Lake-Labs/software` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `L337-org/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tannerap/WatchlistCleanarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dvnkln/hdtracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uwent/wisp3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoyaAdivi/LeakLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DCRalph/crate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XxSmack003xX/MEDIARR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laureteumah5-ctrl/Nouveau-TENZA-HOVER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morganlowe/BenchBear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aaron-Sauter/tenet-netpanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SvenBalje/flu-smtp-for-m365` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dormeto/cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radithnyahaniphanip/Aryanzz-donwloader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jameson13B/Virtual-World` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhupi888/claude-skills` | GITHUB | Größe: 0 IPs |
| `mrprogrammingx/agentack-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sylborg/subnet` | GITHUB | Größe: 0 IPs |
| `makers-ev/myverein-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolf-mika/DragonPrintStudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyanAutomation/somaris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxchu2020/ipm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `txtsamu/homelab-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ianrmurphy/WS2811_LED_Christmas_Tree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZaynabNrbdddd/gsb-applifrais-final` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riki1200/hardware-specs-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fibtecltd/fibtec-docugen-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakhsas/jobs-search-usa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamrt47-hue/iot-protocol-exploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `singhdeepaks2293/molecule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `propadiene-1/summer2027-weapons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legitkarma69-ship-it/Minima` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donadams1969/valoraiplus-contextcon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahmoudSamour/souq-commerce-swarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikecastrodemaria/crispz-zimage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EERON36/homelab-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diabillic/sonarr-health-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diabillic/radarr-health-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jordan123456789097654/prismlab` | GITHUB | Größe: 0 IPs |
| `EriusCalrissian/eriuscalrissian.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evsiu/evsiu-cinema` | GITHUB | IP-Datei 40d alt |
| `AMR70234/PayFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NADDAPRO/vhs4all` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dream9175/projet-python-moteur-analyse-log` | GITHUB | Größe: 0 IPs |
| `generalwrex/Tradekeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gab-architech/exsu500-clinical-nlp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `como-cuando-que/POCO-X7-Pro-HyperOS4-Debloat-Optimize` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjunger/ham-operator-toolbox` | GITHUB | Größe: 0 IPs |
| `asmraflaar8520-dotcom/maqass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jrddunbr/trainmod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SisvanthkumarS/group-travel-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oameye/omakeybr` | GITHUB | Größe: 0 IPs |
| `esora512/line-of-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheStranjer/wired-be` | GITHUB | IP-Datei 56d alt |
| `ThePhaseless/barber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roshhegde/cod-risk-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siarheisinelnikau/ez-6-apk-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WsprOM/TDXHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Snerksss/Kochbuch-Backend-Web-Frontend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sberex/DeFiMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohamed-Elthaer/BRP-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VIPIERUS/russian-white-bolt_fix` | GITHUB | Größe: 0 IPs |
| `Keshav833/TicketFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abduraximov-Xumoyunmirzo/CyberSafeBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mischa-thisness/native-dark-selector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamintonjair/ethical-security-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lieranderl/seedpipe` | GITHUB | Größe: 0 IPs |
| `ULTRAAAA3000/vaneapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fhemmho/Fhemmho` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarkProjec1/parse_siem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Niharikaneha20/Network-Traffic-Analysis-using-Wireshark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `francproductmanager/glastonbury-registration-quick-copy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joseph-Iz/opportunity-board` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsdyer/feedharbour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xUnknowns/Crafters-Development` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masarali/BoB-Bank-of-Banks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bony0-madrasa/KVLT-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liberals-alga-164610/DDoD-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `definite-gazpacho66/Gears-of-War-E-Day-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wireroomapp/wireroom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chrischall/warapp-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mischa-thisness/game-mode-extreme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arindamdas77/hackingtools` | GITHUB | Größe: 0 IPs |
| `wadeck-app/machine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enigm-llc/enigm-scan` | GITHUB | Größe: 0 IPs |
| `s-actom/arcanex-crm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guillaumemeyer/efface` | GITHUB | Größe: 0 IPs |
| `ywu321-neuro/fly-connectome-robot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NightGx/n8n-local-mail-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guibalestrin/WinGlass-by-Guibalestrin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TLableigne/n8n-local-mail-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davdxpx/ExponetDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wangyucheng1234/clue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chrisrobison/cineparse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bradlinder/RTVS3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaulinoTech1/Ramen-Showtime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Code5linger/Marstark---Huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasd933d/queryflow-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techcentercr/fundacion-chibuzu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `medikalshop9-cell/wizard-Page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youssefabdelmaksoud59-prog/alsmun-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdelmounim-rb/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vongotha/gouv-man-dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nughair/sift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuelzezza-lab/dueconti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samib40/Solvera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arturaskucejevas-ops/denero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nialthony/tailguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tayrone54/links-para-figurinhas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frankllonch/prototype2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Princio18/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulllahel/micflow-whisper-survey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coacharnold1/wavemedia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cekuhnen/sketch-proto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samia-moslih/responsive-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmedbsd/Cost-Aware-Execution-Mode-Routing-in-MCP-A2A-Multi-Agent-Systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mah-shamim/hitscam-wc-theme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eric9435/wortweg-370` | GITHUB | IP-Datei 34d alt |
| `mendunes/micromouse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shakaibarsalan/n8n-client-hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lkurcak/t-lang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devteapot/Sparkles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahmoudfahmy616572/kalimny` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikanorcun/Finebulary` | GITHUB | IP-Datei 30d alt |
| `itsaname/bluray-geometry-calibration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josuedelgadonieto/ControlAccesoMovil-Equipo4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Koushik-Katkam/Koushik-Katkam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eclipse-Intelligence/orbit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aka363840-cell/Never-mind-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `curantes/nix-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgore/decaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seran-shan/dotfiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jhcreative/podcast-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `relux-works/seallink-spec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cat-arch-tech/winMemer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eltobsjr/secondbrain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArmaghanAlvi/ML-Hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JCVERSA/p` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GermanClaude/Selbst-lernende-KI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brownyash/arb-qi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rbond/skywave-sdr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lewis82823-max/undertone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikatsento/bugbounty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saunters7prune/Hard-Days-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmptyFishTank-JB/Space-Wanderer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenlclarke/meridian` | GITHUB | IP-Datei 10d alt |
| `maybeswayam/PenTest_Custom-Scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silvanalig95-cmd/Rimworld-Helper` | GITHUB | Größe: 0 IPs |
| `delimited/artisia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OMNISAVALON/kpf432-pqc-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ojr-projects/weft-scalefree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lukstafi/ludics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeonSutliffe/VLP_LIDAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MithunSidhaarth/sie-ticket2pr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `florianwillms0/fact_config_audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferroxdev/ferrox-2` | GITHUB | Größe: 0 IPs |
| `Selahattinozdmr/skill-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tacplus-dev/cloud` | GITHUB | Größe: 0 IPs |
| `boaworm/boa-codex` | GITHUB | Größe: 0 IPs |
| `tyevco/herdr-cluster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulierco/librenms-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aguiller31/GestionImmobiler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FelixATR/Lilygo_p4display_SDR-LP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HabibaSherif107/IT-help-desk-vercel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thejackwar/signal-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CircuitCamel/reboot01-passport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreafaccina/duplikat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guardicore/monkey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tenzir/threatbus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisco/mercury` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palantir/osquery-configuration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osquery/osquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austin-taylor/flare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielbohannon/Revoke-Obfuscation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sysinternals/SysmonForLinux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahoo/rdfp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olafhartong/ThreatHunting` | GITHUB | IP-Datei 1521d alt |
| `endgameinc/varna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khadinxc/Sigma2KQL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trustedsec/ptf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lanmaster53/recon-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jnv/lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fingerprintjs/fingerprintjs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ironbee/ironbee` | GITHUB | IP-Datei 5021d alt |
| `skylot/jadx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mozilla/sops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `starkandwayne/safe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedTeamPentesting/monsoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/redoctober` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kurolabs/stegcloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kai5263499/osx-security-awesome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpectralOps/keyscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v8blink/Chromium-based-XSS-Taint-Tracking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `51j0/Android-Storage-Extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `docbleach/DocBleach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RustScan/RustScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaproxy/zap-api-nodejs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dogoncouch/LogESP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pompelmi/pompelmi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliceX-15/The-Invisible-War` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thekrishnalabs/showwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jackhoder1/9---5-Rugby` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DN89-lab/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReignnRule11/AevumPay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Seanfrvr/Alice-Workstation-Compromise-DFIR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `midnightcomms/app-brief` | GITHUB | Größe: 0 IPs |
| `itzebe/blackheart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trendyzima/blogger-and-GitHub-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QonaqEt/qonaqet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kpussim/Cybersecurity-Lab-Writeups-Pace-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `choism4/gouri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andydchoo/ITAI-4154-Final-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `postquantumbtc/swap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BilelBilelBilelBilel/DS2_SOA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlphaOscarFR/skills-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khaledmahmoudabozaid/AI-Network-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tobfal/cc-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hempy420/mercabridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georrrgess-jpg/What-Lies-Ahead` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucaram/agentme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `girianshiido/the-glass-below` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmed-Ibrahim99/printer-link` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdopp/laib` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adetosoyesamuel-analyst/Customer-Marketing-Response-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aviafy/fourLine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aaryan2R/DeadWood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valen-xx/pwouve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberCrime-Stoppers/CyberCrime-Stoppers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jremick/anti-slop` | GITHUB | Größe: 0 IPs |
| `ibehmunachimsomcollins-droid/Orbit-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxmed401/ai-lab2-antivirus-expert-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anshug/pqc-migration-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dimmonn/dag_trajectory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgrugan/agenticweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Foxxed909/hydro-genesis` | GITHUB | Größe: 0 IPs |
| `omarmkamal/AutoHunt-Sysmon-Persistence-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RubenChirino/financial-coach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirilkikani/conflict-news-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smshagor-dev/smshagor-dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vantacorehq/vantacorehq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r-rcl/sentinel-edge-deterrence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beer-sakthai/Sak` | GITHUB | Größe: 0 IPs |
| `Samstatix/CyberBreach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prophet-C/fossic-version-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreajoa/concurso-audibook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alperenaslan1/agvebilgihafta11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mischa-thisness/warpkm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `herreriasjose/proteus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mischa-thisness/physproof-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mischa-thisness/physproof-live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fhemmho/Elastic-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M-Kermani/loglens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krekno/flow-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `preetb1199/MetaAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clanker25/anything-llm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninja-minecraft/ai-minecraft-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninja-minecraft/ai-minecraft-world` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riddhi743/Multi-agent-AI-financial-analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beeb1e/recruiting-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tigertoo/gwphones` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hzsherlock/exit-alarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edsongalvao/painel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sifen-Tech/GBV-Hackathon-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ant-ciuffreda/homework-5-Lucene` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KancellKe2/judol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowskeleton/snowdoku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ommar3022-ux/ommar3022-ux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamrt47-hue/ai-infra-pentest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffreylynch42/okanagan-ai-radio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AS76/SiteAssistant` | GITHUB | Größe: 0 IPs |
| `DevJel/LeadMASTER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0rty/pentest-env` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wozt/ch-tv-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARYAN852963/systems-engineering-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tonymah2024/us-election-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryannair767/Customer-Churn-Prediction-and-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haddadmassinissa92/pladine-chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ScepticalRabbit/cv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4inzOoalGown/A-Better-Antivirus-Reupload` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oyesanyf/rfchunt` | GITHUB | IP-Datei 54d alt |
| `simonkoszu/liveuamap-osint-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bristinWild/locobrain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kapil4457/DocIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EthanC100/forecast-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garayr/watchfloor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkroepke/release-pkg-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jstsirabor/security-journal` | GITHUB | Größe: 0 IPs |
| `Nicolfo/marvel-watchlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beagle1903/fund-helper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vmvarela/apt-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdullayews/PreStream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ikziriv/ntod-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManiAm/linux-package-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JamesLiu0802/JamesConf` | GITHUB | IP-Datei 997d alt |
| `Meettomb/PlayMe-.Net-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinesoft/watchdog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tegridydev/open-malsec` | GITHUB | Zu alt: 91d |
| `YASSER-MN/ultra-siem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `packetcraft/llm-sec-workbench` | GITHUB | Zu alt: 222d |
| `Hetrajj07/bob-ai-hackathon-FourPointers` | GITHUB | Zu alt: 78d |
| `NOMARJ/sigil` | GITHUB | Zu alt: 58d |
| `Mishthi27/SentrySense2.0` | GITHUB | Zu alt: 513d |
| `Parth101025r/darktrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Engineerrobin7/nlp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SweetD3v/AllVideoDownloaderOld` | GITHUB | Zu alt: 1427d |
| `ia-local/cyber_justitia` | GITHUB | Zu alt: 374d |
| `Prashantmishra22/secure-file-system` | GITHUB | Zu alt: 236d |
| `amiracle/cribl-servicenow-rest-io` | GITHUB | Zu alt: 200d |
| `SamAddington/Agent_Lock_Dashboard` | GITHUB | Zu alt: 286d |
| `security-alliance/frameworks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slilichenko/streaming-dataflow-examples` | GITHUB | Zu alt: 919d |
| `Stefouch/myz-zonemap` | GITHUB | Zu alt: 1585d |
| `AF8E/Cybersecurity_Webscrape` | GITHUB | Zu alt: 601d |
| `TheTrustedAdvisor/copilot-cockpit` | GITHUB | Zu alt: 201d |
| `stfbk/PILLAR-Benchmarking` | GITHUB | Zu alt: 321d |
| `aschafs/sec-arch-skills` | GITHUB | Zu alt: 149d |
| `SavvasMohito/mas-sre` | GITHUB | Zu alt: 146d |
| `agenticmail/agenticmail` | GITHUB | IP-Datei 200d alt |
| `CAST-projects/QRPortal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanika021105/cybersecurity-labs` | GITHUB | Zu alt: 178d |
| `jaybodecode/netsecops.github.io` | GITHUB | Größe: 1 IPs |
| `simonw/help-scraper` | GITHUB | Zu alt: 618d |
| `worldbank/ESG_gaps_research` | GITHUB | Zu alt: 1769d |
| `ericsson-mts/mts` | GITHUB | Zu alt: 1130d |
| `d4l3k/tsml` | GITHUB | Zu alt: 3220d |
| `chaewon-ko/Baseball-Metrics` | GITHUB | Zu alt: 1088d |
| `Ulykbek/AutonomousCyberDefenderAgenticAI` | GITHUB | Zu alt: 71d |
| `CryptoGnome/Profit-Trailer-Settings` | GITHUB | Zu alt: 2771d |
| `IjazKakkodDS/transaction-fraud-intelligence-console` | GITHUB | Zu alt: 117d |
| `CrypToolProject/CrypTool-2` | GITHUB | Zu alt: 34d |
| `zin-min-phyo-kozin/logfinder` | GITHUB | Zu alt: 338d |
| `PrashantPatil-2005/SECURE_SPHERE` | GITHUB | Zu alt: 176d |
| `jeevan25/Hackathon_2025` | GITHUB | Zu alt: 561d |
| `csarven/wb-ti-cor` | GITHUB | Zu alt: 5110d |
| `quanghuy1258/spring-school-on-saml-2025` | GITHUB | Zu alt: 597d |
| `matyunya/smelte` | GITHUB | Zu alt: 657d |
| `tatanus/SPF` | GITHUB | Zu alt: 2677d |
| `ThirteenAG/III.VC.SA.CLEOScripts` | GITHUB | IP-Datei 3428d alt |
| `caiolamego/TrabalhoSBD2` | GITHUB | Zu alt: 375d |
| `Tikam02/TechnicalAnalysis` | GITHUB | Zu alt: 950d |
| `TAMU-CLASS/barnfire` | GITHUB | Zu alt: 3346d |
| `vjeux/redstonepedia` | GITHUB | IP-Datei 24d alt |
| `lavs9/quantwave` | GITHUB | IP-Datei 207d alt |
| `Insikt-Group/Research` | GITHUB | Zu alt: 1173d |
| `oacore/sdg_classification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TorbellinoTech/investment` | GITHUB | Zu alt: 298d |
| `scottgal/lucidrag` | GITHUB | Zu alt: 54d |
| `NozomiNetworks/covid19-indicators` | GITHUB | Zu alt: 2422d |
| `EarthSystemCoG/esgfpy-publish` | GITHUB | Zu alt: 2012d |
| `NIVA-Denmark/ekostat` | GITHUB | Zu alt: 2267d |
| `scottgal/mostlylucidweb` | GITHUB | IP-Datei 41d alt |
| `samdark/yiiframework_ru_cookbook` | GITHUB | Zu alt: 2754d |
| `do-me/long-context-prompting-talk` | GITHUB | Zu alt: 733d |
| `huongtn1112/stock-api` | GITHUB | Zu alt: 396d |
| `AshitakaLax/volatility-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Southclaws/oauthcli` | GITHUB | Zu alt: 84d |
| `CagataySavasli/GeoNarratives-GDELT` | GITHUB | Zu alt: 692d |
| `naveen-ashish/MedicalAbstractsNew` | GITHUB | Zu alt: 4469d |
| `davistanugraha/tf-Financial-Sentiment-Analyzer` | GITHUB | Zu alt: 1459d |
| `joaompfp/prumo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doctorlyline198-hash/ALGO` | GITHUB | Zu alt: 391d |
| `leemikepop/TamperProbe-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahad-s/getting-rich-with-rnn-nlp-stocks` | GITHUB | Zu alt: 3236d |
| `LochLogic/curioclass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stith87/stocks` | GITHUB | Zu alt: 4406d |
| `Mentallyspammed1/worldguide` | GITHUB | IP-Datei 475d alt |
| `ayadassouki/anxiosense-replication` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anish-144/cyberguardAI` | GITHUB | Zu alt: 238d |
| `sagintel/treda` | GITHUB | Zu alt: 142d |
| `bartoszg01/projekt_var` | GITHUB | Zu alt: 257d |
| `lkopf/prism` | GITHUB | Zu alt: 163d |
| `iammafta/trading` | GITHUB | Zu alt: 169d |
| `Ianssmith/UNDP_DataScience` | GITHUB | Zu alt: 3138d |
| `dtonhofer/prolog_notes` | GITHUB | Zu alt: 311d |
| `ReidConor/dissertation` | GITHUB | Zu alt: 3015d |
| `phage-nz/infosec-bazaar` | GITHUB | Zu alt: 795d |
| `qrcodedoesntcode/FYP-Scripts` | GITHUB | Zu alt: 3398d |
| `Irenehere/EconNLI` | GITHUB | Zu alt: 888d |
| `iTrofa/AutoSocDeploy` | GITHUB | Zu alt: 1263d |
| `10yung/Repo_analysis` | GITHUB | Zu alt: 1963d |
| `MarkusJegstrup/HybridHoney` | GITHUB | Zu alt: 663d |
| `maxDepa/YGOllama` | GITHUB | Zu alt: 559d |
| `CragonGame/CasinosClient` | GITHUB | Zu alt: 1264d |
| `rktjmp/hotpot.nvim` | GITHUB | Zu alt: 130d |
| `pietroepis/ml-project-work` | GITHUB | Zu alt: 1508d |
| `canghongjian/beam_retriever` | GITHUB | Zu alt: 969d |
| `cjoakim/data` | GITHUB | Zu alt: 72d |
| `Innixma/autogluon-benchmarking` | GITHUB | Zu alt: 1790d |
| `13carpileup/wikiscraper` | GITHUB | Zu alt: 716d |
| `fayizck/rag-error-diagnosis` | GITHUB | Zu alt: 67d |
| `AndreaCrotti/recipe-search` | GITHUB | Zu alt: 566d |
| `revanofabiansyah/TubesDataMining` | GITHUB | Zu alt: 345d |
| `benpdavies/recipe-search` | GITHUB | Zu alt: 571d |
| `MORO-66t/AI_Master` | GITHUB | Zu alt: 108d |
| `screemix/Wikontic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hankelvin/complex_question_decomposition` | GITHUB | Zu alt: 637d |
| `javedali99/python-data-visualization` | GITHUB | Zu alt: 707d |
| `Data-Science-Eurecat/HoNCAML` | GITHUB | Zu alt: 969d |
| `jchen006/shenanigans` | GITHUB | Zu alt: 1433d |
| `RECONupm/Seg4D` | GITHUB | Zu alt: 51d |
| `OpenDCAI/DataFlow-KG` | GITHUB | Zu alt: 159d |
| `corneliocristina/OAK_MEND` | GITHUB | Zu alt: 194d |
| `AntMur00/LoanStatus` | GITHUB | Zu alt: 567d |
| `amrrashed/Comparative-evaluation-of-automated-machine-learning-techniques-for-breast-cancer-diagnosis` | GITHUB | Zu alt: 662d |
| `danhtranhong/evaluate_ml_models` | GITHUB | Zu alt: 726d |
| `LuisE503/descripciones` | GITHUB | Zu alt: 326d |
| `Gabriellanaro/Social-Graphs-Fall23-FinalProject` | GITHUB | Zu alt: 1095d |
| `YounJun-Seong/WWW` | GITHUB | Zu alt: 46d |
| `yifan-guo01/EvalQA` | GITHUB | Zu alt: 1950d |
| `Yard1/mgr-autopipeline-benchmark` | GITHUB | Zu alt: 1546d |
| `ndhuy05/VibeRAG` | GITHUB | Zu alt: 344d |
| `RicksMLC/RicksMLC_AdHocCmds` | GITHUB | Zu alt: 209d |
| `The-Attorney07/PVZ-fusion-ios` | GITHUB | Zu alt: 141d |
| `shrivastava95/clip-tests` | GITHUB | Zu alt: 1176d |
| `webmobileai/UnityGame` | GITHUB | Zu alt: 1593d |
| `hotcappuccinodev/holdem-texas-project` | GITHUB | Zu alt: 1273d |
| `Trongnhat191/beam_retrieval` | GITHUB | Zu alt: 367d |
| `emgrasmeder/recipe-search` | GITHUB | Zu alt: 1724d |
| `balabanom/wikontic-turkish` | GITHUB | Zu alt: 172d |
| `califio/publications` | GITHUB | Zu alt: 51d |
| `geftimov/hadoop-map-reduce-patterns` | GITHUB | Zu alt: 54d |
| `drjeong/cyse501` | GITHUB | Zu alt: 111d |
| `KTRiles55/RATTLE` | GITHUB | Zu alt: 180d |
| `quanhua92/tutorials` | GITHUB | Zu alt: 149d |
| `Fayza42/AtomicRedTeamOrchestrator` | GITHUB | Zu alt: 472d |
| `nevincoco1/goof` | GITHUB | Zu alt: 295d |
| `bayufedra/Research-NAIST-SE-2024` | GITHUB | Zu alt: 605d |
| `TeeLaReina/Cloud-Native-Detection-and-Response-Pipeline-Jirrix` | GITHUB | Zu alt: 81d |
| `ghazyachmed/cekbao` | GITHUB | Zu alt: 38d |
| `mamont0v/appsec-lowcode-platform` | GITHUB | Zu alt: 645d |
| `DeepSourceCorp/benchmarks` | GITHUB | Zu alt: 229d |
| `ThunderySpoon7/COMP-5700` | GITHUB | Zu alt: 448d |
| `FanetteSaury/dailycti` | GITHUB | Zu alt: 251d |
| `Sectumsempra-1/YearlyReportAgent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dante-t0/pair-implementation` | GITHUB | Zu alt: 731d |
| `isamu-isozaki/AI-Pentest-Benchmark` | GITHUB | Zu alt: 772d |
| `jmhorcas/smoke-research` | GITHUB | Zu alt: 697d |
| `d0w/supplychainattack-research` | GITHUB | Zu alt: 494d |
| `s7ck-Team/exploit-db` | GITHUB | Zu alt: 1796d |
| `KERNlang/agon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yukiCodesStuff/LLM-Code-Vuln-Detection` | GITHUB | Zu alt: 724d |
| `mist941/dclean` | GITHUB | Zu alt: 637d |
| `contractAnalysis/smartExecutor` | GITHUB | Zu alt: 546d |
| `alanshlam/Pentest` | GITHUB | Zu alt: 387d |
| `silvermete0r/distraction-agnostic-bench` | GITHUB | Zu alt: 234d |
| `RahulModak74/working_agents` | GITHUB | Zu alt: 395d |
| `MJavadHzr/netban-task` | GITHUB | Zu alt: 700d |
| `prashantkul/gemini-cli-provenance-armor` | GITHUB | Zu alt: 228d |
| `weberlu88/2022-CCoE` | GITHUB | Zu alt: 1214d |
| `jce0042/COMP-5700-Project` | GITHUB | Zu alt: 226d |
| `kureha-yamaguchi/reasoning-manipulation` | GITHUB | Zu alt: 31d |
| `massmola/sim` | GITHUB | Zu alt: 687d |
| `JoaoGabriel1601/Security-Coding-trabalho-main` | GITHUB | Zu alt: 204d |
| `manishengi/WordFrequencyProblem` | GITHUB | Zu alt: 4149d |
| `AfifuddinM/Caudtitor` | GITHUB | Zu alt: 755d |
| `LanceYing2004/WebScraper` | GITHUB | Zu alt: 683d |
| `fermat-hkrc/Fermat-Review-Board` | GITHUB | Zu alt: 96d |
| `jsadg/CSCE240` | GITHUB | Zu alt: 955d |
| `manodhithyaa-dev/GraphCode` | GITHUB | Zu alt: 113d |
| `AqibTayyab/dependency-guard` | GITHUB | Zu alt: 36d |
| `readloud/Pentest-Tools` | GITHUB | Zu alt: 1509d |
| `eyalmazuz/AttackAttributionDataset` | GITHUB | Zu alt: 2807d |
| `Anuskar123/mantis1` | GITHUB | Zu alt: 80d |
| `Pranavh-2004/DFIR-Lab-Sem6` | GITHUB | Zu alt: 52d |
| `nu11secur1ty/Windows11Exploits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `towhidulahmed/soc-incident-reports` | GITHUB | Zu alt: 218d |
| `ArshvirSk/Threvia` | GITHUB | IP-Datei 49d alt |
| `fanfeng2015/Computer-Networks` | GITHUB | Zu alt: 2769d |
| `GentlemanSpectre/College-projects` | GITHUB | IP-Datei 48d alt |
| `ndmch3w/VirusTotal-API` | GITHUB | Zu alt: 1247d |
| `zhang-xr/FirmLLM` | GITHUB | Zu alt: 613d |
| `sansan777/MalKG` | GITHUB | Zu alt: 2117d |
| `Princecole06/NetGuard` | GITHUB | Zu alt: 226d |
| `nu11secur1ty/CVE-mitre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PolyLiYJ/IDS_AGENT` | GITHUB | Zu alt: 506d |
| `chandan5615/Sentinel_Agent` | GITHUB | Zu alt: 181d |
| `aws-samples/sample-agentic-frameworks-on-aws` | GITHUB | Zu alt: 187d |
| `lukaszbb/apt-analysis` | GITHUB | Zu alt: 4246d |
| `sprblm/dots-website` | GITHUB | Zu alt: 1409d |
| `linwenqi1/ELF_samples` | GITHUB | Zu alt: 306d |
| `john-automates/Tier-1-Investigator-Agents` | GITHUB | Zu alt: 772d |
| `hanklee97121/BEAR_BGP_EVENT_ANALYSIS` | GITHUB | Zu alt: 607d |
| `XecLabs/Mobile` | GITHUB | Zu alt: 2765d |
| `hmcts/cnp-jenkins-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenithVeil/find-evil-agent` | GITHUB | Zu alt: 180d |
| `Endy115/Firmware` | GITHUB | Zu alt: 45d |
| `pedrib/PoC` | GITHUB | Zu alt: 44d |
| `jur1st/EMC-2` | GITHUB | Zu alt: 820d |
| `Mutasem-mk4/kharma-network-radar` | GITHUB | Zu alt: 228d |
| `rddd2006/phishguard` | GITHUB | Zu alt: 203d |
| `alex27riva/soc-cli` | GITHUB | Zu alt: 117d |
| `Aries-Serpent/_codex_` | GITHUB | IP-Datei 139d alt |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,297 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,787 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 985 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,199 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,679 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,595 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,394 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,220 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 367 | 12.8% | 109 | 2026-11-29 |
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
| `pourih_pfs_servers_list` | GITHUB | 1,177 | 4.9% | 10 | 2026-12-06 |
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
| `securitylist1568_fortigate` | GITHUB | 78 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 82 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 343,106 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 314,754 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 65,895 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 158,713 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,363 | 48.5% | 1 | 2026-11-29 |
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
| `cercatrova21_blocklist` | GITHUB | 10,080 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,651 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,932 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,175 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,393 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,105 | 46.9% | 0 | 2026-10-25 |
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
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 541 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,750 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,424 | 8.0% | 0 | 2026-12-06 |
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
| `jmobastos_bug_free_broccoli` | GITHUB | 14,456 | 2.4% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 179,919 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 131 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 856 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,146 | 64.0% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 21:57 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 3.6 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 4.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,355 |
| 3-Vorfilter | 9,643 |
| 4-Pruefplatz | 1,439 |
| 5-Bewertung | 736 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 287 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 224 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 148 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 129 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 94 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 62 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,142 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,326 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 456 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 284 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 156 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 138 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,439 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 407 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 212 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 51 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 47 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 8 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 6 |