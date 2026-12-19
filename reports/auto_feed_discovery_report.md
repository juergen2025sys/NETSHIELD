# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-19 14:12 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 4 |
| Kandidaten gesamt | **11948** |
| davon GitHub (Topics+Code) | **11740** |
| davon GitLab | **208** |
| davon Awesome-Lists | **2362** |
| Tools/Libraries vor Eval gefiltert | **674** |
| davon Hard-Reject (awesome-Liste etc.) | **180** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **5990** |
| Vorfilter: DI-/IoC-Bibliotheken | **5** |
| EVAL-Kandidaten (nach Stratifizierung) | **991** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **970** |
| davon angenommene Repositories | **8** |
| davon abgelehnte Repositories | **962** |
| Neu angenommene Feed-Dateien | **7** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **165** |
| Abgelehnte Repositories (dieser Run) | **962** |
| davon GitLab abgelehnt | **5** |
| Feeds gesamt (aktiv) | **172** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **476595** |
| SQLite-Refresh-Cache-Hits | **155/165** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **805** |
| Falsche Größe (<30 / >2,000,000 IPs) | **83** |
| IP-Datei veraltet (>21d, Proxy >5d) | **48** |
| Repo zu alt (>30d) | **19** |
| Klon-Verdacht (Overlap >95%) | **4** |
| Overlap mit HQ-Feeds zu gering (<20%) | **3** |
| Sonstige | **2** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `error7_ip_lists` | 65,428 | 55 % | 0.0 % | 0 T | 1,375 | – | ❌ Overlap 55 % < 55 % |
| `icdat30s_paloalto_edl` | 9,801 | 11 % | 0.0 % | 0 T | 4,439 | – | ❌ Overlap 11 % < 55 % |
| `s3nm_block_list` | 4,078 | 10 % | 0.0 % | 2 T | 2,542 | – | ❌ Overlap 10 % < 55 % |
| `nethub_tech_10_nor_malicious_blockips` | 2,129 | 8 % | 0.0 % | 1 T | 1,084 | – | ❌ Overlap 8 % < 55 % |
| `shofu_ipfeeds_ipfeeds` | 912 | 24 % | 0.0 % | 1 T | 129 | – | ❌ Overlap 24 % < 55 % |
| `openprx_prx_sd_signatures_url_blocklist` | 484 | 29 % | 0.0 % | 0 T | 0 | – | ❌ Overlap 29 % < 55 %; wirkt wie Kopie (kaum eigene IPs); nur 484 IPs |
| `demonrok_fail2ban_blacklist` | 105 | 55 % | 0.0 % | 0 T | 40 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 105 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `openprx_prx_sd_signatures_url_blocklist` | [openprx/prx-sd-signatures](https://github.com/openprx/prx-sd-signatures) | GITHUB | 484 | 28.7% | 0.0% | 0 | 🆕 NEU |
| `icdat30s_paloalto_edl` | [ICDAT30s/paloalto-edl](https://github.com/ICDAT30s/paloalto-edl) | GITHUB | 9,801 | 11.3% | 0.0% | 0 | 🆕 NEU |
| `demonrok_fail2ban_blacklist` | [DemonRok/fail2ban-blacklist](https://github.com/DemonRok/fail2ban-blacklist) | GITHUB | 105 | 55.2% | 0.0% | 0 | 🆕 NEU |
| `nethub_tech_10_nor_malicious_blockips` | [Nethub-tech-10/nor-malicious-blockips](https://github.com/Nethub-tech-10/nor-malicious-blockips) | GITHUB | 2,129 | 8.1% | 0.0% | 0 | 🆕 NEU |
| `s3nm_block_list` | [S3nm/Block-List](https://github.com/S3nm/Block-List) | GITHUB | 4,078 | 10.1% | 0.0% | 0 | 🆕 NEU |
| `error7_ip_lists` | [ErRoR7/ip-lists](https://github.com/ErRoR7/ip-lists) | GITHUB | 65,428 | 54.7% | 0.0% | 0 | 🆕 NEU |
| `shofu_ipfeeds_ipfeeds` | [shofu-ipfeeds/ipfeeds](https://github.com/shofu-ipfeeds/ipfeeds) | GITHUB | 912 | 24.5% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atomdrift-project/scan` | GITHUB | Größe: 0 IPs |
| `kvx17/kvxputer` | GITHUB | IP-Datei 74d alt |
| `hankrsps/Levincia-Server-MASTER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-modules` | GITHUB | IP-Datei 3582d alt |
| `terrylinooo/shieldon` | GITHUB | Größe: 0 IPs |
| `soprasteria/ardex` | GITHUB | Größe: 0 IPs |
| `Nipunk6/CDC` | GITHUB | IP-Datei 79d alt |
| `paulveillard/cybersecurity-threat-intelligence` | GITHUB | Klon-Verdacht: 100.0% |
| `HahmDY/causal-influence-prompting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VictorHJesusSantiago/PerSourceAntivirus` | GITHUB | IP-Datei 185d alt |
| `ressl/mcp-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adamrpah/CSSMA` | GITHUB | IP-Datei 431d alt |
| `charlietech255/cscaner` | GITHUB | IP-Datei 211d alt |
| `OSSMalta-Open-Source-Society-Malta/OSS356-DNS-Blacklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hramos08/CC_Project` | GITHUB | Größe: 0 IPs |
| `nmit-1NT23CS267/Generative-AI-for-Automated-Cyber-threat-prediction-and-response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hub99-h/BigDataCloudThreatDetection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mx-huntr/phantom-pentest` | GITHUB | Größe: 0 IPs |
| `7h30th3r0n3/Evil-M5Project` | GITHUB | IP-Datei 864d alt |
| `AbdulAHAD968/EV-Charging-Ecosystem-SOC-OCPP-1.6-J---prototype` | GITHUB | IP-Datei 35d alt |
| `Mahendranath-Porandla/ehcd` | GITHUB | Zu alt: 535d |
| `husain-barot-786/Honeypot-Server-to-Detect-Attack-Patterns` | GITHUB | Zu alt: 521d |
| `DanielAndrade53/MSc-Cybersecurity-LC1` | GITHUB | Zu alt: 174d |
| `z0rs/get` | GITHUB | Zu alt: 212d |
| `Hackershala-Github/RubyWebPot` | GITHUB | Zu alt: 2242d |
| `OneDR/kali-web-hacks` | GITHUB | Zu alt: 3275d |
| `Irora-dev/trailer-stage` | GITHUB | Zu alt: 101d |
| `potherca-blog/find-typos-on-github` | GITHUB | Zu alt: 1100d |
| `Mohamed-dhia-saadi/inteligent-honeypot-` | GITHUB | Zu alt: 180d |
| `rewema/REWEMA` | GITHUB | Zu alt: 2876d |
| `statick88/whoami-labs-writeups` | GITHUB | Zu alt: 48d |
| `bakery/archer` | GITHUB | Zu alt: 3957d |
| `lmacken/lewk.org` | GITHUB | Zu alt: 4394d |
| `oswinoswin/zalnet_analiza` | GITHUB | Zu alt: 93d |
| `refade/Zeus` | GITHUB | Zu alt: 1717d |
| `csirt-its/IOCs` | GITHUB | Zu alt: 1784d |
| `rxu7s/Mirai-Qbot` | GITHUB | Zu alt: 1510d |
| `sudesh0sudesh/GithubIOC_Collector` | GITHUB | Zu alt: 571d |
| `AsokaKrsna/SignatureVault` | GITHUB | Zu alt: 860d |
| `NandaNg314/CF-IP-Pool` | GITHUB | Overlap zu gering: 0.0% |
| `rackyroots/ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryan-rodriguez-mcp/threat-board` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DJX995/firehol-sonicwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/United-States-SDN-List-Websites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psydrmic/Joomla-Plugin-IP-Blacklist` | GITHUB | Größe: 0 IPs |
| `BlockList-Lab/Blocklist-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DXC-0/malicious-robots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FlashFennec22/Phoswire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bobroberts2639/Pangolin-AI-Threat-Detection-Program` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alomarim78/vip-license-blocklist` | GITHUB | Größe: 0 IPs |
| `RezzagYoussouf/data_valeur_ajoutee_lycees_idf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `10sense/10sense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yushui2022/Moltskin-Browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `issaking4629-droid/rising-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chingchog/dr-web-security-space-windows-setup-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `illusionsec/DDOS-archive` | GITHUB | IP-Datei 627d alt |
| `ujjwalv01/releaseproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AuxXxilium/ignis-hv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ul0gic/fail2zig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exactml/marginal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kraloveckey/waldo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duggytuxy/netwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyou0x/decoy` | GITHUB | Größe: 0 IPs |
| `Khaja-syed-786/soc-range` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GMSSH/gm-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BUGJI/beat_data_generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `softileo/wp-security-pack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kinomakino/artex-intelligence` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `sujayadkesar/LateralTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opportify/opportify-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8uggy-sec/mal-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmilcarGit/Yui-Bails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miroslavbaudys/leatos` | GITHUB | Größe: 0 IPs |
| `safenow-ai/flytrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doctena/octorules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rapidflood/Cloudflare-Bypass-DDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `74lg0/BARRACUDA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaximeMRF/adonisjs-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sazima/wsocks-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JackChoo-JC/PortChecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madriztra/Asta-Scanner-V1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DejavuMoe/tgseek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shorekeeper-blackshore/luci-app-hlimit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `L33t33L/nemesiis-autohunt` | GITHUB | Größe: 10 IPs |
| `dzek69/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dev0psKing/Astute-To-do-list-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matt-ava/WizSSH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eoasmxd/l4tunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lvsun080403/xary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e-1-s-4/szeckbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YASSINEDAHHANI/kerfcut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `udwr1880/browseract-pricing-credits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akshaya-0503/soc-wazuh-ssh-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Udinocraft/CrackLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silenceminds/Signum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `islamSalem78/CloudTraceAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sayanghosh400/malware_detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xkaka/claude-ip-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wizhardhacker1/HIVE-SECURITY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snacks-yummy/attack-ip-intel-report` | GITHUB | Größe: 0 IPs |
| `227x0/soc-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chojuninengu/wazuh-attack-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dealerweb/ipfire-darkmode-theme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yannelli/gl-inet-socks5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shihao-Amber/reelboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossnnyxl/advanced-ip-scanner-download` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lastik9/openwrt-ssclash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MosheHM/gadget-security-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomJ73/Port2FA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arshad-28/multi-cloud-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Funkevi/veilsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enigmuz/HomneypotNotifications` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.SDK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phamhuy-ops/IPI_Scanner_DACN` | GITHUB | Größe: 0 IPs |
| `pseudosu/iisbait-iocs` | GITHUB | Größe: 5 IPs |
| `S18-01/Siddharth-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MertAlii/ToolLens-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jemilsson/bunker-mode` | GITHUB | Größe: 1 IPs |
| `alan-griswold/Wazuh-SOC-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolfgangschrieder/vk_bot_guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrrmoh/phishing-intelligence-pipeline` | GITHUB | Größe: 0 IPs |
| `idioma/txguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XDiaoXiFangX/BlackList-MT` | GITHUB | Größe: 0 IPs |
| `joe-p/model-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dandrews2930/MQ2Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psydrmic/BLACKLIST-SSH-2` | GITHUB | Klon-Verdacht: 100.0% |
| `RJ-Bond/js-mail` | GITHUB | Größe: 0 IPs |
| `flosolcher/terracore-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greenjacketcoder/iris` | GITHUB | Klon-Verdacht: 100.0% |
| `saeedkazemi-prod/NetWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cuong-VnC/automated-threat-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dusanjovanovich/kotor-relight` | GITHUB | Größe: 0 IPs |
| `danielworktechbr-bot/dexx-agente-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sam08-cell/LogSentry-Cybersecurity-Capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamiljan11/video-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realzephaniahjohnson/mothlight-honeypot-data` | GITHUB | Größe: 0 IPs |
| `Mabilam23/Honeypot-com-defesa-ativa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `randalvance/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanoi96international-gif/Trading-bot-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mayador1231/Snitch` | GITHUB | Größe: 0 IPs |
| `hdslave/hdslave-Echelon-Synth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/tsi-visitor-blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davisnet-it/xray-openbsd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CherMet90/ipset-reputation-blocking` | GITHUB | Größe: 0 IPs |
| `kintoon-eg/kin-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nohaa3mr/AI-Phishing-Triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashwini0805/rampart-llm-security-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naporin0624/bot-2ch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xsabry/soc-triage-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/haveibeenartexed-sentinel` | GITHUB | Sammel-Kopie: nur 1.5% eigene IPs (min. 2%) |
| `CraftedSignal/threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prettydeath/drainer-watch` | GITHUB | Größe: 12 IPs |
| `jusso-dev/gantry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdoh80/threat-intel-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pbump/ct-news-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Streamline-Analytics/streamline-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xjghnxhlh/Vigie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Victormatheus819/kali_bruteforce_homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aentrepreneur/pentesting-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jguilhermemsouza/dio-bruteforce-medusa-kali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arthurevaristo/lab-bruteforce-medusa-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cagri-yalcin/logsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enzooliveiira11/dio-bruteforce-medusa-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farez998/posturelens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `studennikov-serg/smartloader-lure-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `becem69/Breaking-the-Capsule-Detecting-Malicious-Behavior-at-the-WebAssembly-Capability-Boundary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulHasib-IRE/dp-iot-botnet-decomposition-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Niniblbl/honeypot-ssh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Senk0i/honeypot-globe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SairajJadhav18/honeypot_cybersec_proj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MopMeep/defillama-attack-surface` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OCMira/blue-team-security-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dakogre90-blip/Phishing-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momenhossam648-cloud/mailguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarterCole/carterlitics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sohail-defends/Modular-threat-detection-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeohanDev/Global-Cyber-Threat-Radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pd-a11y/CrowdTrust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munenesimon/PhishTriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyb3rkan/mirage-of-code` | GITHUB | Größe: 0 IPs |
| `stimulantsec/honeypot` | GITHUB | Größe: 0 IPs |
| `daviddwlee84/kartsim-gym` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NURJAKS/sentra-ai-mobile` | GITHUB | Größe: 0 IPs |
| `reindrops86/Daily-Cyber-Threat-Intelligence-Briefing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phoenixxx224/soc-analyst-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afosumanu/llm-attack-mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FlexEbat/bb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benthepythondev00/starter-dshield-top-attackers-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piormorte/ioc-enricher` | GITHUB | Größe: 0 IPs |
| `socks5ip/socks5ip.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenYeager1836/orkskit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S3curity-info/VeilleCyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Charles6439/wazuh-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davron2004/clinic-net-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahoahmed/analyst-over-the-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahoahmed/clickfix-detection-portability-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarthi8bits/flexicred-defence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmour/elastic-threat-intel-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taha123618/CyberProjects` | GITHUB | Größe: 0 IPs |
| `markusjupe/lxtools-dependency-graph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markusjupe/lxtools-object-renamer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markusjupe/lxtools-template-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saeedzarbi/waf-steward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rmuk655/Routing-and-Messaging-Systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anthonybuhnerkemper/azure-network-security-powershell-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tiennm99/blocklist` | GITHUB | Größe: 0 IPs |
| `eddyflores100-lang/uta-shield` | GITHUB | IP-Datei 59d alt |
| `arifbazli/AI-Agent-Guardrails-Hub` | GITHUB | IP-Datei 156d alt |
| `mnheia/mikrotik-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arslancyber/sophos-firewall-vmware-installation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `favoranu/pfsense` | GITHUB | Größe: 0 IPs |
| `benthepythondev00/tor-exit-nodes-scraper-n8n-workflow` | GITHUB | Größe: 0 IPs |
| `aleff-github/my-onion-family` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NabileHamouchi/honeypot-threat-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crenspire/laravel-go-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YasuoBey32/AlperBekci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R00t-Pi/akira-ransomware-threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LucaManfrin/blueteamzone.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adefelashittu/Malware-Simulation-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chikha-tasnim/veeam-ransomware-secure-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Propeller-Crew/vuln-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `displacement/emsignG3scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s1gm4h4ck3r/vps-bootstrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lilduck6/soc-wazuh` | GITHUB | Größe: 0 IPs |
| `gok9746/suricata-elk-security-monitoring-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SlvBz-sys/zabbix-corp-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darryl3390/home-lab-physical-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `me-AMM/p25-mirage-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samtech-Network/SamTech-Wireshark-Traffic-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roshtheone/linux-stateful-firewall-and-container-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jan3czki/homelab-network-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artfudpro/log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxmint/proxmint-hs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/csharphttp3viasocks5udp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipdaili147/windows-v2rayn-double-proxy-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arkregiel/RansomReport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ger1e/personal-site-lp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahoahmed/soc-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icaresani/email-header-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devairfernandes/SentinelDNS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brainfish-ai/edge-decoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berkaslan7988/Caki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fitra-ng/inovaphish-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedhaIWNL/smart-firewall-lab` | GITHUB | Größe: 0 IPs |
| `D24-Fintech-Group/ironwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RSMN574/antiVirs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunnyhp/azure-honeypot` | GITHUB | Größe: 0 IPs |
| `mreduwu25-bit/aws-tpot-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raphaelguterres/velar-honeypot-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anaremore/veneer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `digucodes/canarymesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wcvjk8tnz8-create/Noxc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `immortalwrt/packages` | GITHUB | IP-Datei 982d alt |
| `basecompute/sfd` | GITHUB | Größe: 0 IPs |
| `BeestoXd/UltimateDonutSMP-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misakano7545/workbuddy2api-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qaqmin/TiebaLite` | GITHUB | Größe: 0 IPs |
| `wuyoscar/AISafetyHot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevin-2023-code/New-Grad-2027-Tech-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adraenor/arcanum-modern` | GITHUB | IP-Datei 41d alt |
| `DismalWraps/VIctory-Launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kajisho5/ffmpeg-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eater-altria/Jellume` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nefelibatic/dsh-armor-supreme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `venkatrice-tech/oringo-client-skyblock-dungeons-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boxaccount/webroot-secureanywhere-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Orbit-xyz/Orbit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biolend83/tubehaus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flashportaltower/Defender-Control-Toggle-Tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ebony-Vinyl/ofm-extensions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devstaff-crete/DevStaff-Heraklion` | GITHUB | IP-Datei 3992d alt |
| `paulveillard/cybersecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SWRT-dev/bluecave-asuswrt` | GITHUB | IP-Datei 3178d alt |
| `zejazefugob456-ctrl/lingyu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the-house-of-black-and-white/morghulis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juju35/ha-system-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shipkeepdev/shipkeep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshuaodoh122-hub/stellarflow-checkout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WARR-eV/TeamCraft` | GITHUB | IP-Datei 31d alt |
| `Theater-ahyeon/hermes-purge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Echiiiro453/muse-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SliverFold/LLM-Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `steanlab/ZBee154` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduardogalbiati/craftorio` | GITHUB | Größe: 0 IPs |
| `dhy0302/AutoLyrics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blackwellboy/hf-vanished` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gvatsal60/Linux-All-In-One-Update-Script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Slopapalooza/it-kajigger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nic034/worldheroesperfectR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuvatejasainadh/cfic-for-voice-shield-hwa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TriTue2011/assist-phicom-R1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mresyzz/SnipFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gravion-ux/secret-sniper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btkostner/infrastructure` | GITHUB | Größe: 0 IPs |
| `Fumlop/EDRhinoSpotterTeamServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdslave/DriftOS` | GITHUB | IP-Datei 27d alt |
| `adegokeisrael/cirrusRAG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grulicht/terraform-provider-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adminazhar/Summer-2027-Internships` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GT-IoTEdu/attackzoo-sbseg26` | GITHUB | IP-Datei 6d alt |
| `5115qwq/magpie-raccoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syphon161/abwaegen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aditya-coder-ai/DRISTHI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bahadirbalci0/AgentMarketing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pete-hayes/Netskope-Client-Parameter-Wizard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiyadhAlotaibi/Hisn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lufi735/monad-blitz-kayseri2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blakestone-x/math` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a-lafon/postgres-steward-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pixels-Software/pixels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasW2005/tuwien-auto-login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devil120442-creator/ascent-cx10-f401-fpvos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rishsadh/world-model-registry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kh4nh709/AI_Support_SOC_1_2` | GITHUB | IP-Datei 32d alt |
| `ProdMask/ProdMask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JebetrexxMC/wagu` | GITHUB | IP-Datei 30d alt |
| `rahat4528/prohori-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elieroc/argus-alerter` | GITHUB | IP-Datei 56d alt |
| `sreejith19931/SRFlasher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badrinath696/AutoCut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mars-ice-cream/secincident` | GITHUB | IP-Datei 59d alt |
| `shinnamu/aside-cockpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lunaai-lab/code-picture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bwattendorf/ShackBox` | GITHUB | Größe: 0 IPs |
| `rubivssingh281-lab/Edrath_baseArchi` | GITHUB | IP-Datei 29d alt |
| `cheap-web-hosting/cwhpanel` | GITHUB | IP-Datei 22d alt |
| `justin06lee/ambrosia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BZcreativ/bzdium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Inkesk-Dozing/Resume-and-Thread` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diptodeepb/EasyFinePrint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/HPE-iLO-Fan-Watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Acture/homebrew-ac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mjaksn/nettail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chinaneedM/stoneage-rebuild` | GITHUB | IP-Datei 70d alt |
| `muji29-coder/Own` | GITHUB | Größe: 0 IPs |
| `meshersh/mesher-connectors` | GITHUB | Größe: 0 IPs |
| `mansur54321/LarpKernel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uprez-net/assessor-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrownSplifff/deadwood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forlig85/agent-universe-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quincytrader12/Orderflow-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smaran7577/H3-spatialindex-engine-team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Demiladepy/long-tail-city` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Charan-19DB/DiodeGuard` | GITHUB | Größe: 0 IPs |
| `kex1tu/music_service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvenNormally/Planet_Harvest` | GITHUB | Größe: 0 IPs |
| `shazeb-s-a-k/SHAVIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qqeasonchen/distributed-core-banking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infolabs/edw-publisher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chengtaoxu23-prog/pink-christmas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utkarsh5026/math-me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taksyon/criticality-shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r4dpersonalstuff/quack-discord` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alve33/Radium-Download-Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casufi/github-actions-ci-course` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JuanenRac/EH3D-PHOENIX-3DP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1Xray12/ShotSet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JuanenRac/EH3D-PHOENIX-PNP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sharifulcodes-tech/Sharifulcodes-tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bestoko/RG-DDS-Root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HelloWin10-19045/DeepReboot` | GITHUB | Größe: 0 IPs |
| `Victorious93/fleet-manifest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kandilmh/Unoffical-Y702-tb320fc-global-romlunaris-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saungram/ComtradeAnalyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leostera/ultralang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `body-cmd/campus-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x2v-co/aeeis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alijaipuri/tessera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanhargreaves733-ops/Z-FLIX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alireza-4c/cyber-security-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loubafritz/biliba` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitoxo/starr` | GITHUB | Größe: 0 IPs |
| `Panagiotis-INS/CADMUS-MARE07-PurpleTeam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghazy2001/ghazy2001` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KSchUTS/Roam-Router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaredsia-svg/psycheai-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AAH20/agentic-iot-command` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xX-VyrnCore-Xx/JARVIS-AGENT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naikspoorthi6-cloud/FAUNEXIS_AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Priya-Ranjan-0201/Priya-Ranjan-0201` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kds1729/novae-linguae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashu307003-hub/upi-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StovBuilds/whatisgeo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrightSec/fuzzer-dist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madhavannairrajeevan/madhavan-nair-rajeevan-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmetcigsar/ubio-blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `student-SouravPatra/animated-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudo-charan/Developer-Portfolio` | GITHUB | Größe: 0 IPs |
| `palamudin/Resident3d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adkosdev/adkos` | GITHUB | Größe: 0 IPs |
| `becoolme/opencounter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedramamini/ThreatIngestor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedramamini/iocextract` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h2hconference/2017` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `docker/docker-bench-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drduh/YubiKey-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eloston/ungoogled-chromium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3xpl01tc0d3r/ProcessInjection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `calebmadrigal/trackerjacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prefiks/u2f4moz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ionescu007/r0ak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmikos/setools-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S1ckB0y1337/Active-Directory-Exploitation-Cheat-Sheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nbs-system/snuffleupagus` | GITHUB | IP-Datei 3214d alt |
| `andrew-d/static-binaries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekoparty/ekolabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tyranid/DeviceGuardBypasses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZephrFish/DockerAttack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0rtem/CloudFail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redaelli/imago-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nezza/SDQAnalyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/google-ctf` | GITHUB | IP-Datei 1531d alt |
| `pr0xylife/IcedID` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gen0cide/gscript` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:acidvegas/jupiter` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:owlsecx/OInbox` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:owlsecx/ODigest` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:mayse55/installation-crowdsec-nginx` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:owlsecx/OIdsCfg` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanishIzzKhan/Application-Development-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kofxteam/kofxteam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaohongxuan/obsidian-weread-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shujiCiallo/electricity-meter-detection-module` | GITHUB | Größe: 0 IPs |
| `true-line/inside-the-context-window` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohansanjeevk/4PL-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jihoon416/obsidian-bitjang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ccdwyer/Anduril` | GITHUB | IP-Datei 45d alt |
| `oliviera9/oliviera9.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FujoJTOP/G-FORT-Sigma-ProjectT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManniManfred/Buero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanjdmartin/riftgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avtak/penjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saucylemons7703/nfl-game-predictor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadrashid4587/pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beaugrand/BibleChat-voice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbiederman18-ops/TKSim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flow-drifter/t78022e17` | GITHUB | Größe: 0 IPs |
| `AgainBuilds/TG-CON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saimkhoja/cosmetic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OPlyons/Navigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `areebsyed11/sentinelai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SyanCode/Mas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v3rse/gram` | GITHUB | Größe: 0 IPs |
| `vantacorehq/NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Smit2052/phonsawan-firecheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prathap247/quickpos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lag-acr/nemesiis-hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UXMichael/persuader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webique-technology/nashik-simhastha-kumbh-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhavesh052/healAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SreyaThota/pipeline-medic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danmarc247/collex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sidalit/stalwart-snap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robsiefken/sightline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ay23-byte/Ai-earn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OptimumAF/LocalLore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geostor/osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `websolutespa/scanboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sidbhaumik/parity-migration-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f3nixhack/ojo-f3nix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techsavvymohan/Strata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WA0RC/rfwatch` | GITHUB | Größe: 0 IPs |
| `veritahire/jobs-with-pay-us` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Basiln7/AI-Accounting-LandingPage-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjay-sk-99/sql-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xkr4t0s/Heimdall` | GITHUB | Größe: 0 IPs |
| `Mrothyr/Hestia` | GITHUB | Größe: 0 IPs |
| `High-Risk-Org-Space/playertwo` | GITHUB | Größe: 0 IPs |
| `LexFTW/demo-racing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahmanmostafavi/mcp-assurance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ali-Abdullah-103/Emergency-Dispatch-System` | GITHUB | Größe: 0 IPs |
| `Sadeeptha-B/mono` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GH2023005131/internship-application-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blvcksyxx/FckMI` | GITHUB | Größe: 0 IPs |
| `synthesis496/FTF-BH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sagar-aryal/Sagar-aryal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahtab123/server-guard` | GITHUB | IP-Datei 56d alt |
| `amritaa72/nexus-city` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Techcatchers/supreme-lead` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stolid58605spring/Neo-Junk-City-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vlaktaks/dotfiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a50petr-cmd/Alekseev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aeesam382-eng/Mt-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JavierCervilla/relief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bojanakovacic1401/drs-tim09` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siva457/habitat-landing-page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `princeshahgithub/Secure-Agent-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sam-aydlette/aydlette-vdr-aws-tap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamza-yameen/go-accelovate-technical-assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `likejesus3399/likej.hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikalolo/secure-digital-evidence-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robzilla1738/prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seetaramasreshta-kommaraju/wall-art` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bkone/hermes-strata-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsmeshruti1/surplus-plate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BankyPP/doc-script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhiram35/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crookiepoo-jpg/SecMonClean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevenyu113228/litellm-read-admin-key-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhjmaas/ArtWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Priyanka4070/Priyanka_Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grenas405/aac-cf-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrabDEV-NET/GrabSEC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aarception/Mo-information-security-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RandyNorthrup/ryujinx-rust` | GITHUB | Größe: 0 IPs |
| `agnarez/dapp-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ateekshaykh/stride` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maneyashh/interactup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WH1TE-SHAD0W/tournaments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SolimanAnas/Testers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmineBenbachir/nlp-adversarial-robustness` | GITHUB | Größe: 0 IPs |
| `Softboss63/VOLTRON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piyyy314/aegis-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jahmann82/velo-trainer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ladvaurvashi/tokentrim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lonsty/diffwalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `protocodus/virtual-instrument-keyra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nachobh/generic-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HalloTheEngineer/WhyFi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CEODRIF/ausbildung-hunter-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadrashid4587/cinder-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyrolt/HANDOVER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momojdy/tiss-admin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iwanintertek/intertek-petro-inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turkerinal/bellek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jleveq94/church-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momojdy/tiss_tiss_beta` | GITHUB | Größe: 0 IPs |
| `AmarSwarnkar/Banking-Analytics-Distributed-ML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaguBN/tn-seq-label` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ubaidhabib0/shield-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nathancamo/technitium` | GITHUB | Größe: 0 IPs |
| `artemidius/Insteadly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hadi-yousef/buerohengst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smartcampus-org/SmartCampus_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frzwarman/forma-attendance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skenderidis/bigip_audit_v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yungalgo/screen-redact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yusef159/Shekel-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flatoupix/flatoupix.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enrique26805/sentinelx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prince12sam/agentsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadrashid4587/agent-evals` | GITHUB | IP-Datei 26d alt |
| `SowmithDurusoju/Legion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdgolam2327/Paytm-shahayak-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevinkakekk-cloud/linux-compromised-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nekonic/fsl-project-mvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raphaeleckert123/omnidesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munisp/openhealthOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamtusharnagar/All-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jlcatonjr/agentteams` | GITHUB | IP-Datei 30d alt |
| `pedroMPMartins/SSLE_proj2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadrashid4587/incident-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARJUN59052/ARJUN59052` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Suhesh-Kasti/Equilux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sicco0803/siccora-launcher` | GITHUB | Größe: 0 IPs |
| `PagadalaVenkateswarlu/medicine-application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheNeofite/AzusSecretVault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CauePrad0/iap-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oussama-zs/WireGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charan-gn/circuloop` | GITHUB | Größe: 0 IPs |
| `azlanabyssal-cloud/relief-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shariatissh/Kiosk-MAV` | GITHUB | Größe: 0 IPs |
| `codesbysaravana/theharness` | GITHUB | Größe: 0 IPs |
| `elena18794/quantum-max-cube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thevincel01/TheVincel-Panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JozkoAndroid/jezodrive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akhil1845/careerpilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frank-lynam/duskfm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashaskn8/OpsBlaze` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sealldeveloper/martyrdom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airclimber3312/workfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `businessfaustas/APP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BakulBd/ludo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gobikom/chela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shrek1802/SignalHunter-SDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julienfroidefond/alldebrid-downloader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riishi-01/semantic-change-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balrogbob/Andopy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mantukumar84140926-sys/leadhunt-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajaeelkamili/detection-bruit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khushi1310-nayak/guardpay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zauberstern/GYM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilanelkayam-create/cyber-genesis-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syndgo-byte/Security_AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i56032212/tableau-migration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lskadflk3t4/zanimavkavka` | GITHUB | Größe: 0 IPs |
| `AmmaarZaki/portfolio_ammaar_zaki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nayan12439/TruthEngine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elvisgraho/dune-spice-wars-ai-mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YardQuit/bootc-image-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sundries-634galling/Mirage-Rebellion-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandeep-kumar-270904/Heart-Disease-Risk-Prediction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xdogtrekking/website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CJY5011/cjy-studios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clickbytes/clickbytes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nirwangeeth/CVE-Detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nzmpi/Aigent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hellommi/agent-done-buddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willa-profile/kynthara-fembot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyrolite/automated-job-applier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sybir6502/skimmer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mycyi1994-hash/STELLAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlderGitHub/dijkstra-logistik-tangsel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TRASHNEVERDIE/trash-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muzub/nurali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ananya-singh-23/banking-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanm-sys/dfirkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `free-autonomy-harness/fah-manage-settings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andlil2023/cFactory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Celtic-Bytes/landing-page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `climin-ai/mothership-vibe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaemart/huacompanion-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yurykurouski/revamp-dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JaccoWerneman/HackWijzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `namandhakad712/Subterra-SAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jayzoou/WebProbe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Toshinori2004/vigia-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aadithyeah/distributed-systems-not-boring-anymore-trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Qussai-BME/Human-Motor-Intelligence-Programme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbsoluTho/airmanship-procedure-trainer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kuettai/offline-games` | GITHUB | Größe: 0 IPs |
| `nourhanshaaban233-hub/sharepoint-m365-business-apps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregorwolf1973/ha-addons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esteexbt/zeello` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlosbasile19/dispensario-santisima-trinidad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x7-sec/SOC-BlueTeam-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01rabbit/Azazel-Nexus` | GITHUB | IP-Datei 61d alt |
| `weslleysans/ryzentosh-nvidia-driver-optimization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilakli/personalised-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alonreich/FreeEDR` | GITHUB | IP-Datei 22d alt |
| `TeoAmpatzis/PioFthina-Images` | GITHUB | IP-Datei 79d alt |
| `dilarasmnc/planmi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dsik-dev/bia-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcopw/customer_360` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PainPorsche/RustRed` | GITHUB | Größe: 0 IPs |
| `13240137000/nice-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sam-aydlette/aydlette-vdr-tap` | GITHUB | IP-Datei 26d alt |
| `LukeEvansTech/prwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeEvansTech/okimono` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeEvansTech/sakuga` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahfuz0712/xmrLabLandingPage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanoul823/sky-limit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brendankowitz/quorix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rozel369/e-invite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vinvin00/missile_guidance_sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bbwbshyr510-droid/axiomflow-cyprus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4ss3mbl3rV/dcs-chef` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HP-jh/breach-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pepuri/ExNemesIISChecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rikunss/myuserbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamkabeer01/iamkabeer01` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joffgetalada-v2/Ivory-Oak-Dental` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdslave/hdslave-Machine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kielzzzz0802/CYBERINTEL-ID` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaykumarjp/ASLE-learnapp-assesment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramildavid13/Merchant-Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhavanipm/Network-Packet-Sniffer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jerryhuang-j-y/S-P-500-Pairs-Trading-Statistical-Arbitrage-Research` | GITHUB | IP-Datei 82d alt |
| `Sherwin91/AEGIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `protocodus/virtual-instrument-electry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbhishekShriwas/website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karaine-rgb/SHARP-KARAINE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crudeamericana/concept` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rockymountainmusicman/TheWorkshop-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psibot/raspberrypi-picos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitty93-lang/TheRiversEra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Crazymoralfreak/BoardIt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdehaynin/WikiDecks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buksharchie5-collab/jarvis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaduvercosa/tidal-dl-ultra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeSciRahul/rahul.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vldvslv/galaxy-morphology-classification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chiuta/GERMEN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kunal9608/Kunal9608` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `derlon2090-cpu/Advanced-Pro-All-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeEvansTech/sleeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KaanUlusoytxt/Blackwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phucvo-nino-nvd/safeguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdslave/hdslave-Anvil-Synth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdslave/hdslave-MoonBass-Synth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atha636/Nexora-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CS16-DATA-MINING/Network-Intrusion-Detection-System` | GITHUB | Größe: 0 IPs |
| `runningshark/04-quant-failure-archive` | GITHUB | Größe: 0 IPs |
| `ArhamAkhtarAlam/kindle-dash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdslave/hdslave-Slink-Synth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vidhathri114/Signal-Hunters` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eduvelto/eduvelto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Everton913/-dio-lab-defesa-ransomware-keylogger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leonardo-goliatt/paper_water_quality_jalisco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sysctrladm/mailane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejasnasre/Spare-Setu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phuoclh123/idea-marketplace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CatoPaus/northern-lights-co2-terminal-oygarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CatoPaus/bryggen-bergen-kulturminne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CatoPaus/eu-ai-act-oss-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nexora-gt/Nexora-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgtlchika/rootdiag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumith16/Firewalll` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cloudisoft/LucidHealth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeEvansTech/curator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eugenennamdi/Opal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rm3dev/DevSecOps-in-10days-GitLab-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DebopamParam/agent-relay` | GITHUB | IP-Datei 27d alt |
| `showmerob/district-cybersecurity-tabletop-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gladiatorsarius/mc-afk-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amiriteorg/bonk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hilinkjob/2026-Tech-Interview-Questions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `learnerarchitecture-debug/tela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rumaisa-Malik/DevOpsLab_Project_MalwareDetection` | GITHUB | Größe: 0 IPs |
| `ArpitBavankule1/Campus-360` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nurswizz/zingo-pc-zcashme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjanaallappanavar/log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vermapiyush18/veyra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `22joeuni/forsa-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koulaxizis/oros-usb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actions-marketplace-validations/codepulse-oss_CodePulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vignesh-m-git/Infeara_website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sean5446/plantpi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faisalhosen2000d-afk/Faylium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Izeraa/GrifoSandbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyoubBoukyoud/otopo-project-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qrsteward/qr-code-mcp-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malikrajat/kestrel-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Comprehensive-Jason/voucher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gonolab/ping.bb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozimstudioua/sova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebastiankraska/mitarbeiter-shop-text` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyzBence/pve-wireguard-twin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aditya-Sharma-24/airtel-care-retention-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakubchoc/mirage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techybc/SCB-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usif-404/mini-siem` | GITHUB | Overlap zu gering: 0.2% |
| `raiden6767/FinOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `floar77/Sec-LLM-4.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hariharagangabusiness/venkateshwara-erp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcsventures/magento2-payflow-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdelbari698/nids-cic-ids2017` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankur4777/team-collaboration-saas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giriaryan694-a11y/giriaryan694-a11y` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivanna-tchinda/music-room` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdulqaharmaghdid/kii-csms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alettablur/Minitwit-App-DevOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Firoz671/ResolveX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gbur79/Sys-Health` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikichat/sni-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Intrepid-Rhino-Labs/terraform-aws-devopsfoundry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teaphile/mcpaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liamlharris/coregauge-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `W3stchester/Sql-AiStudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tirion-tools/graphein-tests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Boardsweep/new-grad-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ming6203/BILIBAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r0w4n/central-ai-workflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nexstrides/aochat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nehkee/agenticmatch-starknet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paytonbilodeau/vibe-feedback` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itchywonton558-del/Zencoryx1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vamnan/ARME` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sinimus/renovate-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chouyuan710-dotcom/trenches-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lishengwei67/MHTalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ylee9017-dotcom/Steadfast-Towing-Recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `se4filod2121-pixel/nexus-ai-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akoredealameen4-create/AL-AMEEN-AKOREDE-SOCIAL-ENGINEERING-ATTACKS-RESEARCH-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SyncYourSite/sys-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rizwannshaik/Enterprise-SOC-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ammarb132/tide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anttiluode/Genealogy` | GITHUB | Größe: 0 IPs |
| `Siddiqui-Hammad/ScrapSetu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nirav-Growlity/nova-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XingyuZhang2018/3d-ising-arithmetic-complexity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uwarring82/earth-twin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kario-os/kario-bsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredland/rahlwes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andizaynury/lacitoko` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HarshB04/airtel-care-retention` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bx1mdhz/ftp-server-security-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fredy09rizky/ujianku-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vincladef/Prospection-95` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnmolRattan638/Marketing-1346` | GITHUB | IP-Datei 48d alt |
| `akoredealameen4-create/AL-AMEEN-AKOREDE-COMMON-NETWORK-SECURITY-THREATS-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Secure-Sensed/smtp-selfhost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesprider/screentime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flisk-sh/mail-score` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dakogre90-blip/PHISHINGs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TaylorONeal/surface-metro-retro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `traql/usdt-freeze-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsjusttu/potkit-portaldot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santugt/auteur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `super617/lelinux-debian` | GITHUB | Größe: 0 IPs |
| `itaimagdasi/pg-guard-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ventus34/FastCut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vecfonds/ai-engineering-from-scratch` | GITHUB | IP-Datei 71d alt |
| `UtileBread32046/JetAuto-VLN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gliutkus/seimoteka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vmzzt/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Timothy01-hub/xvii-trading-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qxodsr0/nifty-flat-rate-pricing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arnold-RG/Arnold-RG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sulinetz/sulinetz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pratham-1171/Deutsch-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajangotech/mymeid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aliahasan399/ChangeImpact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phantomterminal/offensive-security-and-ai-grc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faiqnbhan-alt/onion-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uiopfish/fishys-field-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `debugactiveprocess/debugactiveprocess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devranj/DNS-DRIFT-DETECTION` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `al-fahad-bd/telegram-data-extraction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `john4IK-Oleksij/wine_craft_club` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayush1899/Arthalens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamyCodes/SentinelNLP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reactst/domene` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dvotionlabs/solution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nckrdgrs/flight-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sharanyasharma8/MARKETING-MIX-MODELLING-BUDGET-ALLOCATION` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aymen472/Sentinel-AI-FYP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mfurkanturan/lingorise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trimblemitch796-cell/SYNTH_SHAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoudaChairi/Darkly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ferret86/Citygame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anusanil25-arch/FLIPKART-SALES-ANALYSIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bubble-droid/iqoo-vivo-fastboot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YESUBLunlock/ace5p-fakelock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sarfrajsodha/Sarfrajsodha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leesihyeon1/security_news` | GITHUB | IP-Datei 100d alt |
| `ymchominzzo/choreo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skmuneeb/google-secops-detection-pack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jounih/crystal-xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oddjob23/clipper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jistriane/MUXEDPAY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohabisgood12-del/idk-what` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimiaCryptus/tartlet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmadx-devhub/CampusOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavan6499/qr-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsoumya-d/llm-control-plane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mucit23/STM32F7-Edge-AI-climate-chamber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherOcto/craftkit` | GITHUB | IP-Datei 55d alt |
| `actions-marketplace-validations/dextermos-dev_genesis-bounty-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guidocauli/morrigan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trishulservice68-svg/trishul-verify-webpage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `durvaptl012/sentinel-mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanukhandev/sanu-khan-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `segmentSK9/LLM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MihirPatel20/CodeSync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nathanokello/Maven-Fuzzy-Factory-E-commerce-Performance-and-Customer-Behaviour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mastermind1632/agritech-end-to-end` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rongez/ChuaJaiPass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyas-codes/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanhnhan1311/receipt8004` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberssn3/SNWebShield` | GITHUB | IP-Datei 23d alt |
| `boaz205-lab/netiris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrKudryavtsev/python_projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reha-an/masai-capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ppp2048/ppp2048` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chka/tarpit.pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niranjanbachhav25/AegisFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krushnakorde/osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhinavbibek/netsec-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omni-devel/esp-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregmolnar/sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huster-chen23/agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raspberryrippl3/pingwell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `levong1803/ai-soc-idps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alexandru2984/firmwareScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `na-real/na-real` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `I-nayan7061/nay-utp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shubhamkapase07/empyBugHunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshaygadadharan/ai-soc-triage-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FlakEP/mentis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahidfoy/TheOpenSpace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wal8y/symbiote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agher12/SMART-SOC` | GITHUB | IP-Datei 43d alt |
| `LESAINT225/facemeet-vercel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eloshviliv/FerroGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SADIYAVERSE/enterprise-soc-monitoring-ir-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rayenbm04/phishguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Briancybersecurity17/Practicas_Analista_SOC` | GITHUB | Größe: 0 IPs |
| `shadowcorp-1/taxonomy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siokas/netsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Onnalin-dee/ids-project` | GITHUB | Größe: 0 IPs |
| `sohagkazi/piecorn-it-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexandregomes3112/DIO-desafio_bootcamp_cloud_AWS` | GITHUB | Größe: 0 IPs |
| `Gouravsachdevaa/SOC_Analyst_Portfolio` | GITHUB | Größe: 0 IPs |
| `justcompile/ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhartmann1979/FlipperZeroESP32Port` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sawaira000/FYP-CS-18-ADAPT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PsydoV2/Grimix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WLDEUS/Parabellum` | GITHUB | IP-Datei 30d alt |
| `Beamwelly-technologies/RealEstate_CRM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityawagh1710/ai-sdlc-opencode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabucewicz/domwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Morepp461/Kunam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anisur2805/event-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grisuno/anna` | GITHUB | Größe: 0 IPs |
| `DatPhanNexor/Nhom02_SDNFlowGuard` | GITHUB | IP-Datei 42d alt |
| `markchitoanteja/markchitoanteja.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SkrtSlothy69/pentest-agent-ollama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DakshGulia475/LinkGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neothesdony/NEO-P2P` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ketchiamennelson-netizen/solana-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitsaini2025/bansal_lawyers_latest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `richie-rich90454/nudglet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeldaim/soc-detection-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keketrial/kesal-findarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ugase20000/My-Coursework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wasiqashfaq23/RedirectX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boiastro17/ban-v3-2026-by-boiastro17` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notyogi/FixMyCity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarush323/arcus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Swansaung0072025/CEIT-Agentic-Systems-Lab-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelvictorino04/soc-detection-lab` | GITHUB | Größe: 0 IPs |
| `leojohnson5115/aliases-2024` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tensozanghetzu-hub/horde-studio-apk` | GITHUB | IP-Datei 62d alt |
| `jsrasheduzzaman/webfydev-botsentry-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChutiponTri/keysong` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socteam-sdt/AI_Banned_Words` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3447nazmul/flowverdict` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aidoku-Community/sources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GROUP4-F26-COMP313/COMP313-Capstone-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beartester34/free-cloud-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anduin2017/ShameList-HackersIPs` | GITHUB | Overlap zu gering: 0.5% |
| `Nostraxiten/LookTheShark` | GITHUB | Klon-Verdacht: 100.0% |
| `Hirsya/MIMSE-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NirDine/CommanderLog` | GITHUB | Größe: 0 IPs |
| `davidggjg/Rocky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjnz2023/stalwart-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nattybear/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nare5-cu/sdn-routing-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehabmahmoudramadan-crypto/logsentinel` | GITHUB | Größe: 0 IPs |
| `SWORDIntel/CELLBLOCK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amqx/sources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `havora-it/havora-vm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NenadBalaneskovic/ExternalProjects` | GITHUB | IP-Datei 50d alt |
| `zmour/elastic-data-protection-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmour/elastic-infrastructure-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmour/elastic-identity-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmour/elastic-endpoint-email-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmour/elastic-devsecops-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmour/elastic-cloud-saas-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaikmohammedshoaib666/TrustLend-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdrFelipeB/Brute-force-medusa` | GITHUB | Größe: 0 IPs |
| `RomanRetsen/velastic` | GITHUB | Größe: 0 IPs |
| `wjacobf0/EngagementManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexDBdevops/ominous-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rtoroh/pantum-bp5200dw-metricas-usb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yoyanrv/wazuh-docker-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frenchm7-creator/secure-hybrid-platform` | GITHUB | Größe: 0 IPs |
| `kranthikumarkvs/communication-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kabalvlad/gl-goodpass-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kapoorvedant18/Benchmarking-KAN-Against-Modern-Sequential-models-in-NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mrgintamago/Squad_3_IOT` | GITHUB | IP-Datei 52d alt |
| `MazinAliBayounes88/Hybrid-rule-installation-and-layered-mitigation-for-energy-aware-SDN-fog-IoT-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `putbullet/witness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siddhartha39/Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alijvhr/ControlNow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rawtechusa-sys/jkbstats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `terravic/nebraska-medicaid-pdl-redline-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roOtsWR/Controle-Suporte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/terraform-msgraph-xdr-custom-detection-rules` | GITHUB | Größe: 0 IPs |
| `amirrezasoleimani007/atieh-investment-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,794 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,615 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 1,907 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,460 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,223 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 225,689 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 5,306 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 8,330 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,645 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 6,462 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,802 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,134 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 213 | 12.8% | 109 | 2026-11-29 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,800 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 560 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,521 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 116,671 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 114,874 | 0.2% | 36 | 2026-07-05 |
| `proofsoc_iocs` | GITHUB | 2,554 | 55.5% | 8 | 2026-12-08 |
| `cbuijs_accomplist` | GITHUB | 110,840 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 7,844 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 495,869 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 169,981 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 74,477 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 360,295 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 258,789 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 278,561 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 33,840 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 18,785 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 17,075 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 37,057 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 2,759 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 176,942 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | GITHUB | 15,647 | 0.4% | 10 | 2026-12-08 |
| `pourih_pfs_servers_list` | GITHUB | 3,425 | 4.9% | 10 | 2026-12-06 |
| `ian_lusule_proxies` | GITHUB | 3,449 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 406,110 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 237,705 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 320,783 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 779 | 14.1% | 5 | 2026-11-29 |
| `bgrimm_github_cybersec_ioc` | GITHUB | 26,421 | 48.5% | 3 | 2026-12-08 |
| `blu_teams_bloqueos` | GITHUB | 9,258 | 24.9% | 1 | 2026-12-09 |
| `aptwatcher_aptwatch` | GITHUB | 597,807 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,936 | 1.1% | 5 | 2026-11-29 |
| `mehdi_hexing_http_proxy` | GITHUB | 12,743 | 94.6% | 3 | 2026-12-10 |
| `mehdi_hexing_http_proxy_raw_http_tls` | GITHUB | 8,606 | 23.8% | 3 | 2026-12-10 |
| `turntuptechnologies_iocs` | GITHUB | 22 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,478 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 77 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 72 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,139 | 34.4% | 1 | 2026-12-06 |
| `lokadns_tik` | GITHUB | 362,645 | 16.5% | 1 | 2026-12-09 |
| `risaro_checkrkn` | GITHUB | 490,622 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 446,972 | 14.0% | 2 | 2026-12-06 |
| `fauzan_ship_it_brengsek_ip` | GITHUB | 511 | 54.8% | 2 | 2026-12-14 |
| `secopsovl_ioc` | GITHUB | 16,859 | 13.9% | 0 | 2026-12-09 |
| `infosecuniversity_block_list` | GITHUB | 1,473 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 99,479 | 1.4% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 195,103 | 28.5% | 1 | 2026-11-29 |
| `dhrinkino_honeysec` | GITHUB | 59,707 | 31.8% | 1 | 2026-12-08 |
| `teohumble1_teohumble` | GITHUB | 51 | 72.5% | 1 | 2026-12-13 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 9,025 | 34.0% | 1 | 2026-12-18 |
| `openprx_prx_sd_signatures` | GITHUB | 150,874 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,167 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,238 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 5,357 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,123 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 406 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 346 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 408 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 312 | 13.1% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 11,168 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 4,144 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 19,442 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,378 | 9.3% | 0 | 2026-09-13 |
| `claudiusdecimius_threatfox` | GITHUB | 60,878 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 8,467 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 5,627 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 249 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,854 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 270 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 15,609 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 682 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 21,843 | 0.9% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 6,401 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 426 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 53,046 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 58,311 | 37.4% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,274 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 419,137 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,904 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 12,890 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 479 | 34.8% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,885 | 2.0% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 59 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,076 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 15,499 | 2.4% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 220 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 1,044 | 55.0% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 5,109 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,785 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,739 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 2,130 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 182 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 7,750 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 43,638 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 594 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 643 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,747 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 49,887 | 39.6% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 890 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 268 | 58.1% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,818 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,792 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 733 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 238 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 6,550 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 1,011,810 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 11,189 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 8,158 | 26.7% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,457 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,171 | 48.0% | 0 | 2026-12-08 |
| `redblue232_threat_feed_publisher` | GITHUB | 125 | 83.9% | 0 | 2026-12-08 |
| `malwareontap_malwareontap_iocs` | GITHUB | 3,160 | 63.6% | 0 | 2026-12-08 |
| `lffdll_mikrotik` | GITHUB | 341 | 77.3% | 0 | 2026-12-08 |
| `carebigon_threat_feeds_iocs` | GITHUB | 32 | 74.1% | 0 | 2026-12-08 |
| `goredhell_blacklisted_ips` | GITHUB | 4,323 | 72.5% | 0 | 2026-12-08 |
| `agp_inf_rst_public` | GITHUB | 23,051 | 49.8% | 0 | 2026-12-08 |
| `proshiba_research_bench` | GITHUB | 8,145 | 2.7% | 0 | 2026-12-09 |
| `si_infra_blocklist` | GITHUB | 8,812 | 4.5% | 0 | 2026-12-09 |
| `infra_infinetworks_badip` | GITHUB | 765 | 21.1% | 0 | 2026-12-09 |
| `monitorapp_aicc_feed_attacker_ip` | GITHUB | 200 | 36.0% | 0 | 2026-12-09 |
| `tkolaski_ans_blocked` | GITHUB | 1,389 | 41.7% | 0 | 2026-12-09 |
| `globus_intr_lists` | GITHUB | 4,590 | 5.1% | 0 | 2026-12-10 |
| `ozuedu_blacklist_txt` | GITHUB | 5,888 | 20.8% | 0 | 2026-12-10 |
| `bnlktm_ipblock` | GITHUB | 1 | 7.6% | 0 | 2026-12-10 |
| `enapor_fortigate_feeds` | GITHUB | 12,696 | 25.8% | 0 | 2026-12-11 |
| `redinheaven_ssh_tarpit_blocklist` | GITHUB | 11,531 | 49.3% | 0 | 2026-12-13 |
| `chezokid44_ip_block_list` | GITHUB | 2 | 93.5% | 0 | 2026-12-13 |
| `ps1985sw_blocklists` | GITHUB | 215 | 24.2% | 0 | 2026-12-13 |
| `lithographic_communications_pfsense_blocklist` | GITHUB | 5,977 | 24.1% | 0 | 2026-12-13 |
| `itsecops_groms_external_blocklist_feeds` | GITHUB | 5,062 | 4.2% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list` | GITHUB | 46,950 | 64.4% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list_argus_ips_threat` | GITHUB | 43,485 | 54.8% | 0 | 2026-12-13 |
| `kubehive_net_blocklists` | GITHUB | 453 | 85.3% | 0 | 2026-12-13 |
| `felixforsman_honeynet_threat_hunting` | GITHUB | 7,334 | 66.7% | 0 | 2026-12-13 |
| `cybersecuritymsip_threat_intelligence` | GITHUB | 9,767 | 2.4% | 0 | 2026-12-14 |
| `auss_knf_ioc_blocklist` | GITHUB | 11,840 | 1.7% | 0 | 2026-12-14 |
| `webcor_wb_ti_repo` | GITHUB | 3,116 | 19.3% | 0 | 2026-12-19 |
| `openprx_prx_sd_signatures_url_blocklist` | GITHUB | 484 | 28.7% | 0 | 2026-12-19 |
| `icdat30s_paloalto_edl` | GITHUB | 9,801 | 11.3% | 0 | 2026-12-19 |
| `demonrok_fail2ban_blacklist` | GITHUB | 105 | 55.2% | 0 | 2026-12-19 |
| `nethub_tech_10_nor_malicious_blockips` | GITHUB | 2,129 | 8.1% | 0 | 2026-12-19 |
| `s3nm_block_list` | GITHUB | 4,078 | 10.1% | 0 | 2026-12-19 |
| `error7_ip_lists` | GITHUB | 65,428 | 54.7% | 0 | 2026-12-19 |
| `shofu_ipfeeds_ipfeeds` | GITHUB | 912 | 24.5% | 0 | 2026-12-19 |

---
*Generiert: 2026-12-19 14:12 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.0 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 3.3 min |
| Code-/Commit-Suche | 2.8 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 5.1 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,401 |
| 2-Kandidat | 94 |
| 3-Vorfilter | 9,634 |
| 4-Pruefplatz | 1,216 |
| 5-Bewertung | 997 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 359 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 275 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 171 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 89 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 58 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 52 |
| 2-Kandidat | - | 94 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 5,983 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,301 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 494 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 321 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 178 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 147 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,216 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 805 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 83 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 48 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 19 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 18 |
| 5-Bewertung | ANGENOMMEN | 7 |