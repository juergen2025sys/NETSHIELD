# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-07 20:53 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **11123** |
| davon GitHub (Topics+Code) | **10924** |
| davon GitLab | **199** |
| davon Awesome-Lists | **2424** |
| Tools/Libraries vor Eval gefiltert | **1000** |
| davon Hard-Reject (awesome-Liste etc.) | **160** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3341** |
| Vorfilter: DI-/IoC-Bibliotheken | **3** |
| EVAL-Kandidaten (nach Stratifizierung) | **1030** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1000** |
| davon angenommene Repositories | **10** |
| davon abgelehnte Repositories | **990** |
| Neu angenommene Feed-Dateien | **3** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **133** |
| Abgelehnte Repositories (dieser Run) | **990** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **136** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **185086** |
| SQLite-Refresh-Cache-Hits | **103/133** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **770** |
| Falsche Größe (<30 / >2,000,000 IPs) | **91** |
| IP-Datei veraltet (>21d, Proxy >5d) | **90** |
| Repo zu alt (>30d) | **31** |
| Sonstige | **9** |
| Overlap mit HQ-Feeds zu gering (<20%) | **3** |
| Klon-Verdacht (Overlap >95%) | **2** |
| Download fehlgeschlagen | **2** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `raphael_attias_clubcyber` | 465,863 | 30 % | 0.0 % | 0 T | 105,309 | – | ❌ Overlap 30 % < 55 % |
| `webgenium_blacklist` | 50,264 | 40 % | 0.0 % | 0 T | 17,567 | – | ❌ Overlap 40 % < 55 % |
| `ssgsir_ssgs_zararl__ips` | 1,586 | 54 % | 0.0 % | 0 T | 251 | – | ❌ Overlap 54 % < 55 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `ssgsir_ssgs_zararl__ips` | [SSGSir/SSGS-zararl--IPs](https://github.com/SSGSir/SSGS-zararl--IPs) | GITHUB | 1,586 | 54.5% | 0.0% | 0 | 🆕 NEU |
| `webgenium_blacklist` | [webgenium/blacklist](https://github.com/webgenium/blacklist) | GITHUB | 50,264 | 39.6% | 0.0% | 0 | 🆕 NEU |
| `raphael_attias_clubcyber` | [raphael-attias/clubcyber](https://github.com/raphael-attias/clubcyber) | GITHUB | 465,863 | 30.3% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burakbasal/burakbasal.github.io` | GITHUB | Größe: 0 IPs |
| `Malone-Global-University/MU` | GITHUB | IP-Datei 86d alt |
| `berk-kucuk/Maze-Security` | GITHUB | Größe: 0 IPs |
| `ITRoasters/Web-Filter-Categories` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ADWMC/helm-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `starmtp/IOCs` | GITHUB | IP-Datei 619d alt |
| `corydave/FLCC-CourseContent` | GITHUB | IP-Datei 41d alt |
| `BlackVenom7405/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reisonr/BLOCK_PFSENSE` | GITHUB | IP-Datei 686d alt |
| `stevehenderson/firehol-ipsets-update-docker` | GITHUB | Zu alt: 1601d |
| `theiren46/blocklist-ipsets` | GITHUB | Zu alt: 4098d |
| `codepete/blacklisted-ips` | GITHUB | Zu alt: 1988d |
| `KC135Q/fluent-public` | GITHUB | Zu alt: 2029d |
| `mehmetali011/Senior-Design-Project` | GITHUB | Zu alt: 214d |
| `scriptzteam/IP-BlockList-v2` | GITHUB | Zu alt: 3340d |
| `deepeshdm/Phishr-API` | GITHUB | Zu alt: 1266d |
| `d4rk-d4nph3/ThreatStack` | GITHUB | Zu alt: 1847d |
| `arssite/catchPhish` | GITHUB | Zu alt: 858d |
| `Finaris/6857-malware-analysis` | GITHUB | Zu alt: 2408d |
| `moimran/blacklist-IP` | GITHUB | Zu alt: 4053d |
| `ankush37/phishing-website-detection` | GITHUB | Zu alt: 1185d |
| `bogdanticu88/ApexHunter` | GITHUB | Zu alt: 278d |
| `LETHAL-FORENSICS/Microsoft-Analyzer-Suite` | GITHUB | Größe: 0 IPs |
| `meimeitou/bgo` | GITHUB | Zu alt: 327d |
| `shervinhariri/telemetry-api` | GITHUB | Zu alt: 455d |
| `bnssaanirudh/TrustGraph` | GITHUB | Zu alt: 175d |
| `Baskar022/honeypot-dashboard` | GITHUB | Zu alt: 529d |
| `ismai1sa/Threat_Detection` | GITHUB | Zu alt: 527d |
| `MISP/pCraft` | GITHUB | Zu alt: 831d |
| `gundimeda-jaita-shri/soc-threat-triage-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnandBinuArjun/AI-Cyber-Threat-Advisor` | GITHUB | Zu alt: 263d |
| `Adamminiaoui/CYBERIA` | GITHUB | Zu alt: 225d |
| `pannaAwesome/ai-threat-model-evaluation` | GITHUB | Zu alt: 550d |
| `jeanimal/LogGenie` | GITHUB | Zu alt: 513d |
| `saraedum/spacealert` | GITHUB | Zu alt: 1226d |
| `Rozzay22/cyber-risk-assessment` | GITHUB | Zu alt: 556d |
| `BranLang/worm-sign` | GITHUB | Zu alt: 168d |
| `BAKROOT/leo-mlat-threat-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lmacuisdean/mitre-mcp-cti-explorer` | GITHUB | Zu alt: 35d |
| `avulaapreethi-cyber/threat-scraper` | GITHUB | Zu alt: 218d |
| `Viru1998/csf-sme-coverage` | GITHUB | Zu alt: 44d |
| `MasterRohitPatil/sentinel-grid` | GITHUB | IP-Datei 36d alt |
| `Sankarsh100/LLM-Threat-Fusion-Risk-Analysis-for-Large-Language-Models` | GITHUB | Zu alt: 403d |
| `jasonachkar/crm-threat-model` | GITHUB | Zu alt: 331d |
| `walking-wisely/holy-blocker` | GITHUB | IP-Datei 67d alt |
| `ahmadmhdnabilalzain-bot/project.management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `horridhenry228/RWG-Ban-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tiny-owl-kit/tiny-owl-npm-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gurudarshan25/patchpilot` | GITHUB | Größe: 3 IPs |
| `TWFGRick/FG-blacklist-public` | GITHUB | Größe: 0 IPs |
| `navyask911/VibeSync-SafeMobile-Antivirus` | GITHUB | IP-Datei 26d alt |
| `its-tujo/Blocklist-for-Far-Right-and-Anti-Semitic-Websites` | GITHUB | IP-Datei 164d alt |
| `jaguarmayan8/OpenIOCCollector` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `0xSteph/patient-zero` | GITHUB | Größe: 0 IPs |
| `Soc-E-global/central-blocklist` | GITHUB | Sammel-Kopie: nur 0.5% eigene IPs (min. 2%) |
| `shamah82-code/atlas-ioc-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratham-1002-adg/fmhy-blocklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pls-chris/threat-intel-block` | GITHUB | Sammel-Kopie: nur 2.0% eigene IPs (min. 2%) |
| `EpicVN/UmaIndex-Discord-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InfoSEC-TR/usom-ioc-sync` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `InfoSEC-TR/usom-ioc-sync` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `Matthew-Hensley-CCS/Block_List` | GITHUB | Größe: 0 IPs |
| `Mead-Informatica/IOC-Networking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmussini/IOC_test_SOC` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `hzzmonetvn/blacklist` | GITHUB | Overlap zu gering: 0.0% |
| `KennethHelmuth/threat-intelligence` | GITHUB | Sammel-Kopie: nur 0.3% eigene IPs (min. 2%) |
| `B1l0/Threat-Sec` | GITHUB | IP-Datei 282d alt |
| `NaiWuPu/honeypot-blocklist` | GITHUB | Format: 15.9% |
| `webgenium/blacklist` | GITHUB | Identischer Inhalt wie webgenium_blacklist |
| `facialwash/abuseipdb-fortigate` | GITHUB | Klon-Verdacht: 100.0% |
| `OktayAlver/siberkapan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lordbasex/LordOS` | GITHUB | Größe: 0 IPs |
| `n5za/osint-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daha1216/ClaudeGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JayHoltslander/jays-wp-htaccess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aboutcode-org/vulnerablecode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bb1nfosec/Information-Security-Tasks` | GITHUB | IP-Datei 199d alt |
| `cyb3rmik3/Hunting-Lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shiperoid/YT-DPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Libre-Diagnosctic/libre-automotive-diagnostic` | GITHUB | IP-Datei 70d alt |
| `2dust/v2rayN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lintsinghua/DeepAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erkamyaman/safe-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anchore/harbor-scanner-adapter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hknutzen/Netspoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yourworstnightmare1/proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARCANGEL0/Mitsu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dboudreau00/BruceEDR-Framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surfboardv2ray/TGParse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChiefGyk3D/pfsense-siem-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/secure-proxy-manager` | GITHUB | IP-Datei 127d alt |
| `vflame6/sharefinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Myskiv-Ivan/SecTools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dubblebyte/free-mtproto-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaximeWewer/os-sso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DerKezorm/nexpaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eulogik/OpenTrustBench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iblamemateus/basedrecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adudley78/credenzo` | GITHUB | Größe: 0 IPs |
| `yuzeguitarist/ParallaX` | GITHUB | Größe: 0 IPs |
| `rahilanw4r/universal-media-downloader-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahvatsalofficial/archsutra-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bb1nfosec/bheeshma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ioc-project/ce-radar` | GITHUB | Größe: 0 IPs |
| `tigase/tigase-socks5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aris1009/pySigma-backend-victorialogs` | GITHUB | IP-Datei 208d alt |
| `youssefismail-dev/limnex-uie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noxred-research/proxyx` | GITHUB | IP-Datei 15d alt |
| `pduggusa/dugganusa-edge-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HandyPlugins/simply-disable-comments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lyss-project/lyss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dev9269/Dev9269` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rezg1o/mirror-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pashadolf/Eternal-Sub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtg007/rcbot2-empires` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikhil-0123/Trust-Governed-Adaptive-Multi-Agent-SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepward-oss/deepward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulkader-alrezej0/sy-traffic-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rios0rios0/routeros-samples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ITConnectGE/netfleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zalvs/Bluephish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Security-Validation-LLC/Outbound_Blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahadbhuiya/xdp-guard` | GITHUB | IP-Datei 50d alt |
| `terraform-az-modules/terraform-azurerm-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aatman004/AI-Safety-Incident-Data-Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noahv10fox-byte/beacon-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hodlhart/weirvern` | GITHUB | IP-Datei 26d alt |
| `safetycatch/safetycatch-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fir3n0x/edgeshot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josephevenson08/Benchmarking-Defenses-against-Webscrapers-local-test` | GITHUB | Größe: 0 IPs |
| `mohitxhkr/content-creator-multiagent-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ibert-Iam/threat-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zanex-dev/kiss-shot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `137985990/aapanel-gpt-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hex/claude-bloodhounds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-mansoor-987/AttackGraphX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umbrasec-labs/umbrasec.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dillartechs/FiveM-External-Cheat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AI-Blockchain-Ventures/agentverify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davicjc/telemetry-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koenigr/wifi-airwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JamieP-205/log-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanhunt/scansnipswift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Drizzy-ul/honeyguard-mcp-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Transcendenceia/obelisk-hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KuRo0x/SOC-Lab-Blue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ph4ntom-rev/ph4ntom-vitrum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umbrasec-labs/umbra-blue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wsch481/blocklists` | GITHUB | Größe: 0 IPs |
| `aol-/seerr-discord-approver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goldbergtucker-bot/Camp-BB-Big-Brother-21` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ujxamnjzidyr/splinter-cell-blacklist-trainer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aniket224g/PhishGuard` | GITHUB | Größe: 0 IPs |
| `HideonOcean/SCB_CHT2CHS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xAnbu/AI-Gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shernawaz-khattak/dns-resolver-forward-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indianaBerney/phishing-url-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sharmachethan/AI-Based-Network-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Waheed-Nasiri/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chiaraberti13/BITERADAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anivi600/threat_hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theotrosman/chess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amr-lounis/edl-ng-GUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amr-lounis/fh_loader-GUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaldPanther/media-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amr-lounis/qedl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elisa0608/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hound-from-the-underground/one-visitor-that-explored` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jimidorcas/soc-analyst-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maazi11/auth-log-attack-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salman-cybersec/IPVerity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sravankumar63/Threat-Intelligence-Aggregator-Non-AI-` | GITHUB | Größe: 0 IPs |
| `PeterLinccl/Threat-enriched-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Madmaccode/90-Days-SOC-Analyst-Journey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jessepike/sec-threat-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonathan1010/CVE-2026-56291` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qshiftlabs/qshift` | GITHUB | Größe: 0 IPs |
| `Saivignesh-1177/azure-iam-zero-trust-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpslab/workspace-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eyals10/Automated-Log-Analyzer-Threat-Alerter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S18-01/Adversarial-Nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rlcbraga/kali-medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prathyusha-sai/Security-Log-Threat-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DugWheel/SOC-Lab-IaC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeraphSheriff/spam-avenger-thunderbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aiswaryapalla/threat-model-notes-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sigmaBaraa/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghadeb/artex-detection-rules` | GITHUB | Größe: 0 IPs |
| `ukaeke-stack/uceno-social` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbanday808/apt-threat-hunting-public` | GITHUB | Größe: 0 IPs |
| `nikhi20-900/phishing-url-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `K0stka/Proxy` | GITHUB | IP-Datei 51d alt |
| `navyask911/safemobile-Antivirus-Trained-ML-Data-of-Android-malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansh-tandon/job-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xray-0xFF/Multi-Agent-System-for-Intelligent-Phishing-E-mail-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commandctrl/nyavs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teyo1/greynoise-swarm-archiver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashutoshsingh9606/ai-cybersecurity-threat-investigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/cortex-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaTliX/guardian-ia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umbrasec-labs/BlueTeamMapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kvvinay30102000/soc-automation-lab` | GITHUB | Größe: 0 IPs |
| `benoitmonnin/Windows-DLL-Injection-Security-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedri77/edr-visual-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duranruizsantiago-lang/cybersecurity-daily-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i12gocaj/hash-busting-study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lynnnagel/FinalProject2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zoel-Manchon/pyscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eldarttyy/FirewallPolicyAsCode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eldarttyy/ndr-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leading-AI-IO/enterprise-security-in-the-ai-era` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silentsift/silentsift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owen23-ux/TryHackMe-SOC-Level-1-Investigation-Triage-Write-Ups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamcybher808/lab-blog-walkthroughs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aadelmubarak/ai-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Decipline/SOC-Blue-Team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vcc-sh/unifi-operator` | GITHUB | Größe: 0 IPs |
| `vooon/my-openwrt-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zs350235495-ui/loutizhijia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spydisec/spydisec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.httpclients` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `useripx/velapdfv1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ozemtec/txcz-projector-cleanup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adielrak/hookline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trustsniffer/kitprint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isitfishy/isitfishy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umbrasec-labs/detections` | GITHUB | IP-Datei 43d alt |
| `KevinAndrey96/python-turning-grille-fleissner-cipher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sowoi/check-opencloud-security` | GITHUB | IP-Datei 108d alt |
| `voytec-dev/mikrotik-netops-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirazamidev/khaneh-khalagh-proxmox-lowram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexandra2404/lab-infraestructura-segura` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surfboardv2ray/phoenix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumantir/lumantir-bots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonphilippe7/tq-to-octi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Salvadel/Salvadel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mengxiangsama/middleware-component-lab` | GITHUB | Größe: 0 IPs |
| `mateusseiboth/android_device_pc_x86_64` | GITHUB | IP-Datei 6d alt |
| `Carter54git/Greates-Games-Decompilations-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mamcjr/BOTWRecompAndroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lefttosolve2/open-math-agents` | GITHUB | Download-Fehler |
| `linux-analysis/cvehound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opencve/opencve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lockgraph/yarn-audit-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ringmast4r/OUI-Master-Database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `batfish/batfish` | GITHUB | IP-Datei 181d alt |
| `amirfish1/claude-command-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rovellipaolo/NinjaDroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leaderxin/quant-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `postfinance/topf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axeII/home-ops` | GITHUB | IP-Datei 29d alt |
| `tyriis/home-ops` | GITHUB | IP-Datei 43d alt |
| `wwoast/redpanda-lineage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zylc369/OpenSecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KallistoX/mcp-unifi-applications` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rvben/unifi-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prostoy23rus/zapret2wizard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opendevicedb/opendevicedb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenIoTHub/gateway-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xautlx/doti-kids-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaosenlin12-creator/MotionSites` | GITHUB | Größe: 0 IPs |
| `zynthian/zynthian-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `themanaworld/tmwa-server-data` | GITHUB | IP-Datei 3860d alt |
| `CWE-CAPEC/CWE-Content-Development-Repository` | GITHUB | IP-Datei 350d alt |
| `molior-dbs/molior` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shell-ninja/hyprconf-install` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `htrgouvea/spellbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Exploit-Garbage/0day-Rubbish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NanoTurtle1145/root-my-s24` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ihebski/DefaultCreds-cheat-sheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cedricbonhomme/pyHIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aels/wso-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zuxu4n/Rosint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scalytics/kafSIEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IBM/dsce-sample-apps` | GITHUB | IP-Datei 66d alt |
| `mongodb/docs` | GITHUB | IP-Datei 278d alt |
| `Cherry-CIC/MVP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `funky-station/funky-station` | GITHUB | IP-Datei 508d alt |
| `projectdiscovery/public-bugbounty-programs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/urlfinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-modsecurity/ModSecurity-nginx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwisp/ansible-openwisp2` | GITHUB | IP-Datei 208d alt |
| `openwisp/openwisp-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/httpx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jordigilh/kubernaut` | GITHUB | IP-Datei 452d alt |
| `brucevsked/vskeddemolist` | GITHUB | IP-Datei 2425d alt |
| `tikoci/fat-chr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mozilla/fxa` | GITHUB | IP-Datei 579d alt |
| `blake-hamm/bhamm-lab` | GITHUB | IP-Datei 622d alt |
| `storytold/artcraft-services` | GITHUB | IP-Datei 317d alt |
| `tenzir/tenzir` | GITHUB | Größe: 0 IPs |
| `wallarm/product-documentation` | GITHUB | IP-Datei 13d alt |
| `google/agentmesh` | GITHUB | IP-Datei 59d alt |
| `ringcentral/rc-unified-crm-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blackleets/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mike-Crowley/Public-Scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreeNativeHQ/threenative-engine` | GITHUB | IP-Datei 88d alt |
| `mgz0227/OpenWrt_x86` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwr-git/dewiar-server-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SysAdminDoc/CoolSites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sidallocation/sidallocation.org` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArtemioPadilla/watchboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Playback71/homelab-dashboard-starter-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nimbus-agent/Nimbus` | GITHUB | Größe: 0 IPs |
| `eallion/openwrt` | GITHUB | Größe: 0 IPs |
| `UniqueDroid/ShareOS` | GITHUB | IP-Datei 52d alt |
| `ans-ibrahim/Memento` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6Morpheus6/Agent_Smith-Reloaded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cvhariharan/checkpost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seuros/upkg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JawadZaheer365/OBA-Core-Horquva-OCOS-DEVELOPE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AiursoftWeb/AnduinOS-Packages` | GITHUB | IP-Datei 123d alt |
| `roib20/homelab-as-code` | GITHUB | IP-Datei 278d alt |
| `Deathxknight/wine-quarantine` | GITHUB | Größe: 0 IPs |
| `CampusTech/fleet-plan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrinaalr/CaseLinker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grisuno/CVE-2022-22077` | GITHUB | Größe: 0 IPs |
| `aioue/ansible-unifi-inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robbeverhelst/unifi-reactor` | GITHUB | IP-Datei 115d alt |
| `LalatinaHub/LatinaSub` | GITHUB | Größe: 0 IPs |
| `evolutionstorm/krineon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RawTrail/RawTrail` | GITHUB | IP-Datei 80d alt |
| `CoMPaTech/python-airos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeonggyukim/pyathena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grosserknallkopf/OmniPkg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `competemath/tengoku` | GITHUB | IP-Datei 24d alt |
| `RogoLabs/CNAScoreCard` | GITHUB | IP-Datei 192d alt |
| `rblaine95/docker_monero_xmrig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sayan9168/Kernel-X-Unlocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icardei/gensec-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Symbifox/odoo-modules` | GITHUB | Größe: 0 IPs |
| `baskingspot/tls` | GITHUB | Größe: 0 IPs |
| `linhut/dsh-stock-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claytono/go-unifi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c8dhjp4tyv-bit/ps5-lineageos` | GITHUB | Größe: 0 IPs |
| `forgust-dev/forgust` | GITHUB | Größe: 0 IPs |
| `skopax/skopax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hackman/kernel-livepatches` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahuisme/w1700k-immortalwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `existyay/AutoBuild-H5000M-Openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahuisme/mx4200-immortalwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shidg/note` | GITHUB | IP-Datei 103d alt |
| `tchellomello/guardbee` | GITHUB | IP-Datei 54d alt |
| `smbonn2005/HomeOps` | GITHUB | IP-Datei 52d alt |
| `opensource-hisense/SmartTV-SeriesVidaaU7_NT` | GITHUB | IP-Datei 1157d alt |
| `scarlettzhangxh/exitliq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fuad1502/samble` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KH-Danial/my.vtoray.con` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wu4f/cs475-src` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SphericalFlower52811/endpointscanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LARPFX-ori/neoveg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexscotti/symphony-coreelec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Beso1227/Deltempo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankita06nandy/NirbhayMind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OktayAlver/ai-uygulama-guvenlik-kontrol-listesi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InfoSecUniversity/SentinelPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Exikle/home-infra` | GITHUB | Größe: 0 IPs |
| `DrOlu/SuperAgent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebastianspicker/fm350-usb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrdkap/Amber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mayur710/nids-app` | GITHUB | IP-Datei 191d alt |
| `robertsonc/jwicket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turenlabs/secpapers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kelchm/home-lab` | GITHUB | IP-Datei 64d alt |
| `oldengremlin/AS12593-BLOCK` | GITHUB | IP-Datei 152d alt |
| `StickyHashTr33/tx-surveillance-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KC9oXP/wfview-tci-digi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hydrogenfluoride233/Essence-Odyssey` | GITHUB | IP-Datei 38d alt |
| `smaurice101/raspberrypitss` | GITHUB | IP-Datei 203d alt |
| `yemlihaenestuten/dicom-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wetsand24/Browser_Privacy_Test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newlocalmedia/wordpress-runbook-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FinnPL/Homelab-Setup` | GITHUB | IP-Datei 22d alt |
| `yucatan/VectorSigma` | GITHUB | IP-Datei 2840d alt |
| `Dkanil/ITMO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruraam/debup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oreo2137/Oreo-s-Biome-Sniper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chaoqi31/starwave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/AbdelmonemAwad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ultratestbro/pi-swap-interface` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aibestfriend3-ops/Oinbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `autonomous-loop-studio/Autonomous` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdultyFlix/NJAVTV-Pornstars` | GITHUB | IP-Datei 222d alt |
| `Lucas-Cardoso-Gomes/ProtechTech` | GITHUB | Größe: 0 IPs |
| `adoroszlai/uaz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CryptoChefA/pomofocus-mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Storyyeller/enjarify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cider-security-research/cicd-goat` | GITHUB | IP-Datei 1701d alt |
| `kai5263499/container-security-awesome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gamelinux/passivedns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tfsec/tfsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zigrin-Security/CakeFuzzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp/nodegoat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepfence/PacketStreamer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fugue/credstash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rspamd/rspamd` | GITHUB | Größe: 0 IPs |
| `karimhabush/cyberowl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty-ferris-club/recon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConradIrwin/dotgpg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iBotPeaches/Apktool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pry0cc/axiom` | GITHUB | IP-Datei 1185d alt |
| `spectralops/netz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoVanguard/legion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/google-authenticator` | GITHUB | IP-Datei 5765d alt |
| `apache/incubator-metron` | GITHUB | IP-Datei 2663d alt |
| `UDcide/udcide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ir193/AMExtractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aboul3la/Sublist3r` | GITHUB | IP-Datei 2528d alt |
| `nil0x42/phpsploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossf/allstar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opensourcesec/CIRTKit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lokadns/nux` | GITHUB | Größe: 0 IPs |
| `Rikkicmd/Hot_Aisle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FabianP95/videoflix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khalloukibrahim03-rgb/FAMILY-CARE-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedpandey3/fraud-detection-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vansh-1/QA-Tester` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NottoSkr/sell-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arung56-dev/Finsheild-Ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `welles/notes-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Old-GenS/pi-vm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifmt-danilosantos/rsl-racismo-algoritmico-llm-ept` | GITHUB | Größe: 0 IPs |
| `proxme-ai/mcp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcorrea1407/clinic-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgtrabulsi-cell/FOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `panxcz-dev/uBlock-X-Panxcz-Full` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fahed-Alhammadi/Cloudy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amine-AO/DualTube` | GITHUB | IP-Datei 298d alt |
| `CampusPulse-ro/api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpranauv-cloud/tradeintel-aiV2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguelnavarrosc/sp-version-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheDarkLightX/LitePulse` | GITHUB | Größe: 0 IPs |
| `JesseBearden/games-drawer` | GITHUB | Größe: 0 IPs |
| `YYN192/german` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `feliper272812/fulltime-node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Old-GenS/dsh-vm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maci0/zine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Natsume911/Azeroth-Capital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btcperksia-crypto/before-i-shill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timothy914/ipennedit-press-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skenlefack/recallPharma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cikwom/find-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priyanshu-bellum/cixciplatform` | GITHUB | IP-Datei 128d alt |
| `vminh21/Lextrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youngtoaster/MONOLITH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IamChivic/billfold-ig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dslsdzc/ow-mod-db` | GITHUB | IP-Datei 95d alt |
| `simoncao2000/FORGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sigmaBaraa/sigmaBaraa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devdownin/myarchitect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cookiemp/b2b-lead-triage-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stormofshadowss/stormofshadowss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gabriel-Kahen/eshkol-transformer` | GITHUB | IP-Datei 69d alt |
| `JoranSlingerland/Packetwalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vynnieverto/CSC413-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `senhorbento/sanguinho-survives` | GITHUB | Größe: 0 IPs |
| `andrey19032005ok-spec/solguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saivignesh-1177/aws-secure-landing-zone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01-Mosharraf/Netflix-DevSecOps-Project` | GITHUB | Größe: 0 IPs |
| `ArivuBuilds/ArivuBuilds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ezeaHenry/LAW-TRACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `funferall/Plinthy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nacmonad/AgenticMemoryBenchmarkLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `votronghieu25042004/nhaxekientruc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arrigonfr/nihongo-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedrohenriquezanella/BootcampSantanderCyberseguranca-BruteForceComMedusaNoKaliLinux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Filfar42/Agentic-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JihuiTanUchicago/math-research` | GITHUB | Größe: 0 IPs |
| `jurkonstudio/boombastis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberZirkus/CyberZirkus` | GITHUB | Größe: 0 IPs |
| `solboki/callbridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeiserX/search-by-surname` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicowher/AppGate-Multi-Collective-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `remora-lang/fcs-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brunovncs/opendoo` | GITHUB | Größe: 0 IPs |
| `adambernier/aegis-ci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mangalrohan05/final_year_BE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Philiox67/philioxaxiomaddon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trixzyy/mangdroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NeolnaX/CampusWRT-CI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valargroup/pq-fuzz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infinite8looper/rook-meridian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rickdastardly/Wrecklog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeiserX/gha-deadman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Truvis/AIP-LinuxControlPanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikhaelf/mikhaelf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZAODEVZ/zaowire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shairena/room-context-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xx1132/dallopay-bittensor-orchestrator` | GITHUB | Größe: 0 IPs |
| `nekonaru/kalkulasa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pace551/aspec` | GITHUB | IP-Datei 39d alt |
| `azdak919/unira` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bmajor1997/Relish` | GITHUB | IP-Datei 20d alt |
| `rvdwal1991/argox-label-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aoibhekutka/ct-rate-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waywardtech/ej-xR-HUD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timokotte12-collab/schul-tombola` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johan-droid/Zenkai-Desktop-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veeresh-bikkaneti/antigravity-local` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dedomorozoff/dmed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `royfu1231/netsec-lean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedantnimbarte/osprey-linux` | GITHUB | Größe: 0 IPs |
| `librewolfsigma/stockfish-teacher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jud-e/F26_4495_S1_JudeE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zzigo/syno-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulbadcock/cve-toller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhruv2223/FastLane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AkiraStayley/Cyber_Caffeine` | GITHUB | Größe: 0 IPs |
| `RajatThakral01/PortPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `knbarka-beep/phantom-payee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alimzen/relayo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrSavage009/Logic-and-Mathematics-of-Foundations-of-Conditional-Truth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lakshmijakkula497-svg/Misc1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boy-who-codes/zmail-mta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Santanacool121/contain-the-unknown` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmg-arts/9thirtyone-staging` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loikein/stars` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jessplayz2021/js-spec-support-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joysriramsarkar/onuronOS` | GITHUB | IP-Datei 44d alt |
| `akrios-d/dev-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `regents-ai/uplift-factory` | GITHUB | IP-Datei 23d alt |
| `barrven/barrven.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Drizzy-ul/Drizzy-ul` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoanDuarte/lc-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vijabei/elgato-4k60pro-mk1-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charlesmdp/magicmillfair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eshan06/stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StanleyLl0yd/trivzor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoaoVitorHz/newton-teste` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caobaohua/insurance-evaluator-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hannabckp-sys/gamescope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georgiosdalia-sys/superchain-interop-observatory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AngryWarthog3MG/site-diary` | GITHUB | IP-Datei 35d alt |
| `Teycir/mcphub-desktop-cve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `No1dSwap/No1dSwap.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YouthRealistic/AgentBrakes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SubtleWizart/openfang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `katiale902/katiale902` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kae432721-coder/opening-gym` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadkaleem74/ilmvanta-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getscriptkitty/scriptkitty-source` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibby212/iso27001-ebios-risk-assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skt3623/rit-emailverify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RajK158/agentic-financial-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliceTeoh16/Android-Smart-Grocery-Management-Application` | GITHUB | Größe: 0 IPs |
| `mdjayedgazi/HelpDesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ziffr/ziffr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aeacb-1227/countercurrent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natrajexplore/Utilitylens_cloudxJet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `visionxma/ciberatlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-fleettools/fleettools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizandevx/personal-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcproudmhondiwa-hash/networkwalks-BO84-Week4--Cybersecurity-Pentesting-assignment-mediroza-hospital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `max-ramas/lexicon-neo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ron11233/peekaboo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allyjunio/agentic-sdlc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `affanibnazad/Kestrel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `V1702/hw-zerotrust-iot` | GITHUB | IP-Datei 161d alt |
| `pulkitchoudhary1602/docuvault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NguyenTris/RunTrack` | GITHUB | Größe: 0 IPs |
| `pete-builds/claude-code-statusline-pill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kalikant2008-netizen/ScrollSafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `profindecom-alt/go-france-landing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phalgunsharma-design/cybersentinel-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhilippKuhlmann/dokuvault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeronneai/PREMIERMEDICALSUPPLY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S18-01/S18-01` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S18-01/RedForge-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ervivekumrao/Agentic-inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sntran/tailwind.com` | GITHUB | IP-Datei 24d alt |
| `solidcarbon/Aphrodite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phytometrics/phenopaper-colab-notebooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Godlygalligan/SysDesign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RohanKhatua/pit-wall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArivuBuilds/java-distributed-systems-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helmutkemper/kemper.com.br` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willianDotNet/python-product-search-evaluation-rag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thesamrostami/is-it-quantum-safe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Formula-400/local-web-services` | GITHUB | Größe: 0 IPs |
| `PrathikGopal/Bescom-Electricity-HomeAssistant-Integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MayankNarang0605/ncu-admission-rag-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elouafidev/lcms-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FSLART/T28_Acquisition_1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `29052004songtu/tcga-pancancer-systemds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krajcara/InfraLoom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hrkDev1/kite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alxdfm/ass-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrt3d-sim/assets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `babylonrocker-76/battlesim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RyanKung/writingwell-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmmarBasha2011/apl-bc_detect_secrets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aol-/seerr-watch-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mubashir1255/societyos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `engkhkh/IDE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mpfilms/pamina.best` | GITHUB | Größe: 0 IPs |
| `TheTractorHacker/openfamily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Navilastro/Web-Lab_11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoshR011/Last-Light` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gotigues-sys/cs7050-fraud-warehouse-guesgo-sankara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavanseshukumar/mithi-atelier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChalulaBottle/ChalulaBottle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Holdapimplode/rimworld-anomaly-entity-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmoneyUK/three-kingdoms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamza533/ai-lead-qualifier-n8n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jamal-Akhras/fennas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VanditKenia/MatchMind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nkovaturient/agentrust-libp2p` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lngphgthao/moe-vihsd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dorflex-DD/TCPDesk-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dnnnvx/infra` | GITHUB | IP-Datei 49d alt |
| `madad-rashid/AgentJury` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OFTGNOV/Computer-Security-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ties-IT-advies/portfolio-mgt-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codemax737/coreboot_elite_x2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dansnyzzz/Synapsez` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rudranarayan666/Privilege-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndyRBrett/DnD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ascension-association/FLTR-appliance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zainn09/amani-claude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ewlusky/fingerpaint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joolbyte/sound-crimes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adnanwahab/digital_pensieve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmedAli-06/marketmate-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OwO-Workshop/owo-mux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jiten76/pramana` | GITHUB | Größe: 0 IPs |
| `Deyan86/Deyan86` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akshatha-security-labs/Akshatha-security-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `overshard/orchard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShareMyWebStuff/doodlefleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ocrlfevyaucx/into-the-breach-offline-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smurffucking1/Altdeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wzpswcavyfjw/bayonetta-3-offline-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MCShotty/W1700KNPU` | GITHUB | IP-Datei 76d alt |
| `diabillic/unraid-health-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `promano7/slack-update` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hjvhorlick/test-ai-agent2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rovinos-AI/rovinos-ai-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josephtanihana4-arch/Chime-134` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zviad-Hub/ai-command-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aldxynnn/DroidPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sqhil/localAI-spaceRunner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cynthiazhao0411/folio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zayn-tech-info/sabi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahbazimasoud/Net-Management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NohTaeHo1/seoul-signal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dougefresher/artex` | GITHUB | Größe: 0 IPs |
| `jacekkulis/sorcerers-stone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erSitzt/inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kayaniu-xD/parz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schl410-hub/dk-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `htchamblee/MDATK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ParongUs/iPod-Nano-5G-Rockbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flesymeb/Aelor-Evolution-UE5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monopausetech/MONOPANEL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksr/meter-clock-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msakirc/gizli-kalsin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `will-budy/inviteLander-prototype-v0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yurisa69/OwenFX-Blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akankshamishra2105-ship-it/mahakal-healthcare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serge-mesh/b34f5e993d80` | GITHUB | Größe: 0 IPs |
| `MeshCoreVitalize/qualcomm-usb-driver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaronRectify/magisk-manager-download` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maiznadeem/FaultFinder` | GITHUB | Größe: 0 IPs |
| `nishantsharma57057/web-grow-india` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aasulvva/MRVS---Modular-Retro-Video-Simulator` | GITHUB | Größe: 0 IPs |
| `paulcaron16k/Zamboni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaryanshrivastav/incedoproject6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clanker25/ffmpeg-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clarion-app/plaid-integration-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DonutDan1/reconx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuradxPulsar/lurelens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afluem/afluem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PKirk-Development/ZzOpenMail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thecodewarrior2/spruce-google-service_main` | GITHUB | Größe: 0 IPs |
| `firestoned/theatre` | GITHUB | Größe: 0 IPs |
| `mh-mansouri/data-broker-removal-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stravag/younix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nakama-world/nakama-streaming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pentaenix/breadmaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Haseo97/bellwise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i212567-sabeeh/FYP_Footlytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevNiru2704/chaos-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priyajeyakishore-del/App-User-Behavior-Segmentation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prestonnbuilds/prestonnbuilds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisincrespo/dotfiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vbenji23/autopsie-ctf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anass-nadeem/ovelah-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XTxiaoting14332/stick-llm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatemahb3aj/assignment9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phlogistique/katahex-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harshit-Vi/NetSense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dnasty0525/techrx-rmm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sam-0701/refund-review-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jswyhart/photos.jpeg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cfjhynan/v-a-d-w-g-2017` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CeejayGreen/CeejayGreen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stillgbx/genealogie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilyashkaa/promotarget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wu-Wu/pve-real-memory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbolen/deathsaves-music-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `htryban/moto-pip-resize` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaTliX/campus-network-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiaobaifly7/dsh-codex-conductor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OjusSinghal/learn-music` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Randec123/smart-money-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wldfatima9990-boop/ATlAS_Knightbot-MD` | GITHUB | Größe: 0 IPs |
| `yaswanth5426/sentinelpath-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MPlanetarian/MPMixManager_v0.5-x64` | GITHUB | Größe: 0 IPs |
| `vishalhabib99/vishalhabib99` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gawgua/minimate-esp32s3-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jamesjiwei19981027/sub2api-runway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bazilinskyy/coupled-carla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NDIAYE-baoussou/isc-reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliaydemir/nfa-src` | GITHUB | Größe: 0 IPs |
| `Sam17meh/Hecate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gnanreddy13/multimodal-rag-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juriruegger/outer-loop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BENDER35/sc_repara-apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allenguarnes/droiduin` | GITHUB | Größe: 0 IPs |
| `g3stavo73/HacingHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nkartem/PacketPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uuidna/qpu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deliciousmonster/developercrew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deliciousmonster/employmentcrew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HristoManov91/education` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s4njee/gpumodem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `funboy1337/Schnittpult` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nagesh0205patil/kubernetes-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meetportal/skillrepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudravirodhin/easy-red-2-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensai-0x0/sensai-0x0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Swordlash/wiki` | GITHUB | IP-Datei 42d alt |
| `angelalara1219/usdt-token-group-g-trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/thehive-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mazeduladmin/solinsys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrzegorzCiapa/EQRNG-Protocol-on-IQM-spark-Odra-5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tshapedconsultant/rag-security-validator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openasocket/TinFoil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kubainter/botex-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-authn/oidc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gecko-of-shadow/adgecko` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rob531/zo-sentinel` | GITHUB | IP-Datei 107d alt |
| `novacaliphexalt/monero-miner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scenebiscuit-cell/support-desk-repo-1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shadow-optic/vision` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Myszyniak/claimspan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harrsh777/NotchAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shbhmprdhi/MiCAMGo2rtc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radoslavirha/homelab` | GITHUB | IP-Datei 101d alt |
| `brogrizzly/archon-llm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `F-e-n-y-x/WoA-Redmi-Pad-Pro-5G` | GITHUB | Größe: 0 IPs |
| `jsiaut/claude_code_test2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klppl/filmkvall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dk9mbs/llm-wiki` | GITHUB | Größe: 0 IPs |
| `enak223/project-autopsy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karimi-p/flowstack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HexSh1n/devicebound-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arifbillahcse/personal-portfolio-website-for-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zardixhq/zardix-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `falsetrailhq/mcp-cve-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pars519-Tur/astronautics-atlas` | GITHUB | IP-Datei 40d alt |
| `Aditya-Singh-Chandel/AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fysfqyl/ShellCrash-UserYaml-Tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaiuto/aci-iot-id` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alesierraalta/tsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ceane/n-apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KaalaAadmi/homelab-new` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sikunaniket1234/arthadesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeremiahandrew033/jeremiahandrew033` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ADVANCED-SOFTWARE-122/ADVANCED-SOFTWARE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chandl/tmpmail.fyi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChristophKomenda/ChristophKomenda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kgalaszewski/LuminoSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daniell22-dot/bulwark` | GITHUB | Größe: 0 IPs |
| `Hirly-Me/Tech-Internships-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Meiyonice/iCare-Mini-Capstone-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexandra2404/soc-analisis-logs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chili-chips/eduBOS5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `distvan/invoice-triage-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhakshi03/yara-triage-engine` | GITHUB | Größe: 0 IPs |
| `indicaindependent/indicaindependent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafael-labs-dev/terminal-elite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enoshkumar17/AutoReach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gianlucameloni/flacflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fastagent-sh/ai-agent-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wmetcalf/argon-matrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarakhnianskyifitm23/netdefense-lab` | GITHUB | Größe: 0 IPs |
| `akhileshkutal-jpg/ai-cybershield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anujkashyapmsw-code/black-friday-sales-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ATIK455/tailscale-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tryph0n/hybrid-tracker` | GITHUB | Größe: 0 IPs |
| `itsmejeeban/LiteCP` | GITHUB | Größe: 0 IPs |
| `ChefBobby/fragility-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanutomay/terraform-aws-ha-webapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maxime-BRIN/win10-cve-observatory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wh1t3w1s4/nexrecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veldra-opensource/veldra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrew2346280/MathGame-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alejousaky-maker/Video-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PythonLive7104/borderless` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usmanmughal96/analog-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Affan009/orderbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nasir-CY/Nasir-CY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aprax14/trustmeter` | GITHUB | Größe: 0 IPs |
| `ysy-888/mioumuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infoaicyro/Aicyro-pro-closedesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lc-camdengoff/Tally` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vonmuff/spotyboty` | GITHUB | IP-Datei 16d alt |
| `Riteshkumar1205/Riteshkumar1205` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erenakkus412-lang/NoxRay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gtkcyber/ai_cyber_bootcamp_hca` | GITHUB | Overlap zu gering: 0.0% |
| `deepakshe/apify-b2b-super-actors` | GITHUB | IP-Datei 51d alt |
| `Demonlord5556/hybrid-quantum-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pranju67/cyberprint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ap371-cloud/sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirx011/infinit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `martindetorcy-sound/screening-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swipax/bbCTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iruvo/iruvo` | GITHUB | Größe: 0 IPs |
| `Jadino27/KungFuMaster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NemasisBrowser/Nemasisscanner` | GITHUB | Download-Fehler |
| `Debartha-Saha-coder/Threxis2.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kozhev/sherlog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LaamiriOuail/qfront-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wdx9413/craft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodingJETT/Packet_analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alessio-Pecilli/IDD-5` | GITHUB | Größe: 0 IPs |
| `PadaliaIsha/web3-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lurkaee/PICO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TCCS-tech/Atrium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sreeragstarload/PROJECT-E-Commerce-Sales-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepith-18/Web-Client-Scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sruthikaishu/marketing-campaign-prediction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EliteLevelSoftware/EliteLevelGameAssetStudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riteshkumar1205/Profile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cassinimeow/ParoKonek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gresa-Hasani/aa_Gresa_Hasani_26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Etipufhu/pr-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RykerWilder/hop-by-hop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shehroz410/shieldmail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NehemiahK/podcast-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yeabsol/routed-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6espw/enterprise-network-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vrixxy/AerOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasleenk8999/Ethical_Hacking_EDI` | GITHUB | Klon-Verdacht: 99.9% |
| `aarontaybernstein/family-activity-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlonsoLP/HUDnopy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ganadzikri24/TEK1314-2026-Kel14-Kelas-B` | GITHUB | Größe: 0 IPs |
| `thancau04/HCProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PolarizedSystems/Security-Operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grezoo/AI_delta-p42` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Grin-Sky/Bellabeat-Wellness-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notify-careers/off-season-2027-internships-international` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s31teg/Bindex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blaze505050/aasi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notify-careers/off-season-2027-internships-us` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TimoLeDozo/MoltBot-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbambosiphiwamandla-prog/mbambosiphiwamandla-prog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Divya15566/my-job-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ghaniaali/ML-Preprocessing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plan2001-kernel/plan2001` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bent1925/databoarder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikhi20-900/CrisisLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FueledByChai/fueledbychai-rs` | GITHUB | IP-Datei 64d alt |
| `armorion/networking_experiments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ming80302/AR_CA_PROJ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nahmedpsu/OTP-DDOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RubenDelgadoPareja/threatfeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanithrshetty15/edlab-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warrenfrias13/mmint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bheus/guiltyspark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomocve/nullcve-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jvribeiro98/zimaos-dokploy-store` | GITHUB | Größe: 0 IPs |
| `MuhammadArham27/MuhammadArham27` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishupandey852/Hawkeye-SOC-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ben-slates/ben-slates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `generalwax2018/Luretrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reasonk/TB323FU_skyward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antoniopaya22/proteus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Laukikrathod2007/build2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumantir/badges` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antonvikstrom/detection-as-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoreUpdate-com/Uniform-Software-Identifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolorisitano82/DuePassiQui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ammonly/ammonly-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adhamqodirov/monster-rush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farouq7assan0o/ChainHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumantir/claude-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juhanimerilehto/scadawatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Start9-Community/chama-startos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Axe1592-code/SPECTREv3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohammedSufiyanAhmed/Elevate-Labs-password-strength-analyzer-with-Custom-Wordlist-Generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rios0rios0/octo-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teycir/hyper-mcp-path-traversal-cve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Salamaboussaid/Tabletop_Incident_Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodingJETT/Your-OWN-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jagritvats/watchstander` | GITHUB | Größe: 0 IPs |
| `codecoradev/tole` | GITHUB | Größe: 0 IPs |
| `shesa1435/Sentrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firaselkheshen/hikari-2021-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qatada16/linuxguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahliweb/awshortlink-laravel` | GITHUB | Größe: 0 IPs |
| `kunallrathod/GearBoxAuto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `surajm2021/guardduty-auto-triage` | GITHUB | Größe: 0 IPs |
| `vinayakbhat19/AMACTi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `resanul/Nulvix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dot-groovy/SOC-Triage-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuiC1ntra/brute-force-medusa-kali-lab` | GITHUB | Größe: 0 IPs |
| `chuongminhofficial/cmsso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DharunS360/cybersec-portfolio` | GITHUB | Größe: 5 IPs |
| `beizhangnina/skeletonkey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pagvac/php2shell-trends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itzlucifa/itzlucifa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `domi7602/deep-uninstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshdurbin/surge-configs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a2rp/cybersecurity-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madebyzeimoto/zeimoto-contact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abinayafranciscaep/AI-Powered-live-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaximeLEAL/tool_DC-arsenal` | GITHUB | IP-Datei 22d alt |
| `azsupport/deb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SOURABHKANDAGAL/SOURABHKANDAGAL.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eahiya/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iauryn/Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kwissss/krisernetes` | GITHUB | IP-Datei 46d alt |
| `Adalberto069/Adalberto069` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anywaye/identity` | GITHUB | IP-Datei 33d alt |
| `JihoStarting/iris-desktop-companion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austinwilcox/ansible` | GITHUB | Größe: 0 IPs |
| `noelbennettz/actions-openwrt-x86` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `workizon/veqsio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Proximateprime/agentconfig-converter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Proximateprime/print-quote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keo-sudo/ShadowAudit.API` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `othmanehousni/Sunbar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HenryHST/minilab` | GITHUB | IP-Datei 71d alt |
| `blaz3010/Emailtonic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `groupe-edf/Jenny` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coredev-uk/home-ops` | GITHUB | Größe: 0 IPs |
| `loveliveao/immortalwrt-widora-m28c-v1.6.1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strimpel1/guardian-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chetan-Biranje/Security-Recon-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizi-cybsec/ShiftSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `10eputzen/stockdeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HuyHoangTran05/TRACE-IR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaxRzepkowski/VideTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phpList/core` | GITHUB | IP-Datei 559d alt |
| `zzmzm/zzmzm.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hafij-DEU/Application-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `full-bars/urnetwork-3.23-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NewGraphEnvironment/fresh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XxSinglexX/aute-wifi-openwrt-autologin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boluwajioadepojuw/SOCAtelier` | GITHUB | IP-Datei 67d alt |
| `gsehnen/cpanel-roundcube-force-password-change` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kographh2/NEARGUARD-DNS` | GITHUB | Größe: 0 IPs |
| `xzion35/lab-soc-wazuh-eveng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radar-asm/radar-worker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rapaglaz/uptools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NiceLikeTryce/Serra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wobqqq/ubuntu-apps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bmmiller/VibeProxyUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Miro195/watchlist-labeler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LatticeNet/lattice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dito94/ditto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hjotha/lg-bh9520tw-rop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sahilnikam2410/monitoring-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xdevelop/apt-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linus2002/onemail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webbie003/github-logs-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `I2PPlus/i2pplus` | GITHUB | Identischer Inhalt wie vituperative_i2pplus |
| `yahyaeddhissa/debscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caophihung94/tizentube` | GITHUB | Größe: 0 IPs |
| `luberan/cloudflare-waf-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zxc742695138-pixel/valorant` | GITHUB | IP-Datei 29d alt |
| `SoleneAnceret/Poc-Ansible-Compose-Gitea` | GITHUB | Größe: 0 IPs |
| `mancheakankshitha/intrusion-detection-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `disafronov/ansible_role-essential` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nearbycoder/couch-potato` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naragorn/OblivionWalkers` | GITHUB | IP-Datei 40d alt |
| `phd/.phdconf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vikaxe001/VKBlock` | GITHUB | Größe: 0 IPs |
| `gaius-codius/omarchy-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tomo000000/minimal-redline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `weyhall/anime-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harish761/thehgtech` | GITHUB | Größe: 0 IPs |
| `mklarsen/homerouter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `impoetmoe/jamboel-nsetod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maithienson999/QiBlock1` | GITHUB | Größe: 0 IPs |
| `haizzdungnay/local-ai-siem-analyzer` | GITHUB | IP-Datei 125d alt |
| `Gabi-comm/CLOUDPLUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Override92/AiSList` | GITHUB | Größe: 0 IPs |
| `grenudi/osctrl-arch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priyansupattanaik/aegis-node` | GITHUB | Größe: 0 IPs |
| `j0sh3rs/bollard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maithienson999/BLOCKADG` | GITHUB | Größe: 0 IPs |
| `liaojack8/Adobe-Ultimate-Blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Misty93/website` | GITHUB | Overlap zu gering: 0.2% |
| `zeybekserdar/ad-blocker-score` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,791 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,917 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,722 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 988 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,980 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,194 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,716 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,079 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,430 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,185 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 344 | 12.8% | 109 | 2026-11-29 |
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
| `securitylist1568_fortigate` | GITHUB | 71 | 28.1% | 2 | 2026-08-02 |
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
| `cercatrova21_blocklist` | GITHUB | 9,998 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,673 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,718 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,951 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,467 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,133 | 46.9% | 0 | 2026-10-25 |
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
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 611 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,815 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 349 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 40,144 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,843 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,237 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,056 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 391,290 | 46.5% | 0 | 2026-12-06 |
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
| `devil6_badips` | GITHUB | 4,146 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,772 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,726 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 1,935 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 11,009 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 42,057 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 393 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 630 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,586 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 50,264 | 39.6% | 0 | 2026-12-07 |
| `raphael_attias_clubcyber` | GITHUB | 465,863 | 30.3% | 0 | 2026-12-07 |

---
*Generiert: 2026-12-07 20:53 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.5 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.1 min |
| Code-/Commit-Suche | 1.2 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 7.9 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,432 |
| 2-Kandidat | 39 |
| 3-Vorfilter | 8,539 |
| 4-Pruefplatz | 1,505 |
| 5-Bewertung | 1,030 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 350 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 290 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 138 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 95 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 84 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 71 |
| 2-Kandidat | - | 39 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,337 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 3,298 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 840 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 444 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 282 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 158 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,505 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 770 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 91 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 90 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 31 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 17 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 13 |