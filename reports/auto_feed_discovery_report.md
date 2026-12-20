# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-20 15:23 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 10 |
| Kandidaten gesamt | **11041** |
| davon GitHub (Topics+Code) | **10832** |
| davon GitLab | **209** |
| davon Awesome-Lists | **2355** |
| Tools/Libraries vor Eval gefiltert | **1033** |
| davon Hard-Reject (awesome-Liste etc.) | **182** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3185** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **974** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **956** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **954** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **179** |
| Abgelehnte Repositories (dieser Run) | **954** |
| davon GitLab abgelehnt | **10** |
| Feeds gesamt (aktiv) | **181** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **481014** |
| SQLite-Refresh-Cache-Hits | **116/181** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **812** |
| IP-Datei veraltet (>21d, Proxy >5d) | **68** |
| Falsche Größe (<30 / >2,000,000 IPs) | **65** |
| Sonstige | **6** |
| Overlap mit HQ-Feeds zu gering (<20%) | **4** |
| Klon-Verdacht (Overlap >95%) | **1** |
| Download fehlgeschlagen | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `kyos0109_bad_bad_ips` | 60,485 | 79 % | 0.0 % | 0 T | 1,948 | 13/14 | 🏅 **HQ-Kandidat** |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8,481 | 74 % | 0.0 % | 20 T | 0 | – | ❌ wirkt wie Kopie (kaum eigene IPs); Datei 20 Tage alt |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `beartester34_bearbuilds_honeynet_blocklist_7d` | [beartester34/bearbuilds-honeynet](https://github.com/beartester34/bearbuilds-honeynet) | GITHUB | 8,481 | 73.8% | 0.0% | 0 | 🆕 NEU |
| `kyos0109_bad_bad_ips` | [kyos0109/bad-bad-ips](https://github.com/kyos0109/bad-bad-ips) | GITHUB | 60,485 | 79.4% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Braedach/spiderfoot` | GITHUB | IP-Datei 542d alt |
| `borestad/firehol-mirror` | GITHUB | Größe: 2815997 IPs |
| `krishlodha12/cyber-intel-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blitzwaresolutions/BlitzThreat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firehol/blocklist-ipsets` | GITHUB | Größe: 2814674 IPs |
| `tinect/general-ip-blocklist` | GITHUB | Klon-Verdacht: 97.3% |
| `SHAdd0WTAka/Zen-Ai-Pentest` | GITHUB | IP-Datei 288d alt |
| `intelguys/daily-intel-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Netdoodle/HomeXDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolffcatskyy/crowdsec-unifi-bouncer` | GITHUB | IP-Datei 86d alt |
| `cokovali10-sketch/AegisX-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frangelbarrera/OSINT-BIBLE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17somh1/ThreatDigest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/ip_list_fetch` | GITHUB | IP-Datei 115d alt |
| `dancharlton9/gambling-blocklist` | GITHUB | Größe: 0 IPs |
| `Cludes/botnet-live-maps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cantue35/adobe-blocklist` | GITHUB | IP-Datei 492d alt |
| `bitcomet-post-bar/BTN-IP-LIST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zachlagden/Pi-hole-Optimized-Blocklists` | GITHUB | Größe: 0 IPs |
| `stamparm/maltrail` | GITHUB | IP-Datei 46d alt |
| `firehol/iprange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/SpamhausIPLists` | GITHUB | Größe: 0 IPs |
| `kraloveckey/venom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samrasmail681-sys/solana-pump-fun-sniper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hslatman/caddy-crowdsec-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kzolotarev95/luci-app-owrt-remote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibehren1/fw-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LandDuck/merlin-box` | GITHUB | IP-Datei 121d alt |
| `trick77/nftables-blacklist` | GITHUB | Größe: 0 IPs |
| `JasonLovesDoggo/caddy-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwemuorg/mwemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ne0nd0g/merlin` | GITHUB | IP-Datei 2402d alt |
| `BishopFox/sliver` | GITHUB | IP-Datei 325d alt |
| `activecm/rita` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `steffenfritz/mxcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giovannirco/platen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xXDaYtOoNaMeNXx/samsung-android-mtp-tft-unlock-tool-2026-ranoven` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm-linux/qcom-ptool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfBlockerNG/pfBlockerNG` | GITHUB | IP-Datei 31d alt |
| `bee-san/pyWhat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AeonDave/malskill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r3bo0tbx1/tor-guard-relay` | GITHUB | IP-Datei 72d alt |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalx06/TornadoC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuelhbne/proxy-xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxlerebourg/crowdsec-bouncer-traefik-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Csontikka/ha-mikrotik-extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dredozubov/hazmat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfpcom/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyScraper/ProxyScraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `maximilianfeix/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3proxy/3proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orion-belt-dev/orion-belt` | GITHUB | IP-Datei 162d alt |
| `thalha-a9/helix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corvus-gateway/corvus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yeti-platform/yeti` | GITHUB | IP-Datei 773d alt |
| `kizubenda/NjRAT-ShadowEdge-Controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realchendahuang/feedsieve` | GITHUB | Größe: 0 IPs |
| `fareedfauzi/MANTIS` | GITHUB | IP-Datei 52d alt |
| `romainmarcoux/malicious-hash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `horsicq/Detect-It-Easy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sec-labs/foxguard` | GITHUB | Größe: 0 IPs |
| `mirceanton/mikrotik-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruzickap/malware-cryptominer-container` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheHive-Project/Cortex-Analyzers` | GITHUB | IP-Datei 200d alt |
| `SecOps-Institute/TwitterIPLists` | GITHUB | Größe: 0 IPs |
| `SecOps-Institute/FacebookIPLists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/Akamai-ASN-and-IPs-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mazzy-Stars/lain_c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whykusanagi/nikke_malware` | GITHUB | IP-Datei 46d alt |
| `sefinek/Cloudflare-WAF-To-AbuseIPDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/UFW-AbuseIPDB-Reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acidvegas/proxytools` | GITHUB | IP-Datei 877d alt |
| `njuj/unmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emmanuelgjr/genai_incidents` | GITHUB | IP-Datei 170d alt |
| `bunkerity/bunkerweb` | GITHUB | IP-Datei 55d alt |
| `MISP/MISP` | GITHUB | IP-Datei 3789d alt |
| `MISP/misp-galaxy` | GITHUB | Größe: 0 IPs |
| `MISP/misp-taxonomies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/Artemis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/PyMISP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/mwdb-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ziyadnz/threat-intel-ip-feeds` | GITHUB | Sammel-Kopie: nur 0.5% eigene IPs (min. 2%) |
| `ziyadnz/threat-intel-ip-feeds` | GITHUB | Sammel-Kopie: nur 0.5% eigene IPs (min. 2%) |
| `ziyadnz/threat-intel-ip-feeds` | GITHUB | Sammel-Kopie: nur 0.5% eigene IPs (min. 2%) |
| `Ostorlab/agent_asteroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cnaize/meds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vasmarfas/networkhelm` | GITHUB | IP-Datei 30d alt |
| `scriptzteam/Tor-Bridges-Collector-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silverwind/dnsbl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BullsEye0/anon-eye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ta0ing/Honeynet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phpbbmodders/stopforumspam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gnacho/netpulse-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parseword/nolovia` | GITHUB | IP-Datei 3144d alt |
| `webxtekstudio/hestiacp-toolkit` | GITHUB | IP-Datei 249d alt |
| `cbuijs/airelle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiecang/node-quality` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmarzzz/shade-tree-node` | GITHUB | Größe: 0 IPs |
| `HexagonMessengerFire/Nmap-GUI-Zenmap-Portable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Infinitum-IT/IOAs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MADEVAL/free-proxy-list` | GITHUB | Proxy-Rohscan: 9.0% Cloudflare-IPs (max. 3%) |
| `ShadowHorn-io/ShadowHorn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ClaudiusDecimius/IOCs` | GITHUB | IP-Datei 382d alt |
| `nicokempe/secscore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eifelcode/pdfmt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chenzhihan1751-cyber/node-sub-zixf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/karton-yaramatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sametcn99/tg-bot-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sambaram/kfuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenzok8/openwrt-usque` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crypt0rr/EdgeWatch` | GITHUB | IP-Datei 65d alt |
| `leancoderkavy/avid-media-composer-mcp` | GITHUB | IP-Datei 148d alt |
| `sefinek/Blacklisted-Emails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jazeredz/DLL-Hijacking-Vulnerability-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gravion-ux/jwt-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenjiTrapp/RaccoonsDen` | GITHUB | Download-Fehler |
| `skytalelabs/skytale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TensuuAI/TensuuManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krutoo/utils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkerai1/DMARC-WallOfShame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frangelbarrera/DidILeak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the-furry-hubofeverything/vps-ranges` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/aws-ipranges-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juju35/ha-router-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Serp07/updater_list_for_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stsaz/netmill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tyabus/banned_ips` | GITHUB | Größe: 0 IPs |
| `BenjaminIheukumere/Sophos-XGS-Live-Log-Viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-fanctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gbiagomba/Terminus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DQIX/BattleEmulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `z3a4/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `carbon-evolution/llm-firewall` | GITHUB | Größe: 0 IPs |
| `azmolhaque/secretnode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psaintelligence/docker-sshamble` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/Tiny-Tor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmetem55/Prytinq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `compscidr/kanonproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProWoos-Devs/bot-storm-radar` | GITHUB | IP-Datei 81d alt |
| `jelmervdm/sophos-firewall-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefanDeveloper/heiLLMpot` | GITHUB | Größe: 0 IPs |
| `gagankarthik/farrier` | GITHUB | IP-Datei 37d alt |
| `Luno-pr/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firewallvitals/firewallvitals-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nebugodanesser/pgcrypto-rs` | GITHUB | Größe: 0 IPs |
| `heyang1743/ZeroWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaddogWarner/defender-xdr-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manuelveronesi/netblur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PotFasterFiji/ZyGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NicoMSH-plugins/keyhelp-kernel-ipset-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M45-Science/FactBanSync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-trafficpriority` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Revengesuzuki/rsGuard` | GITHUB | Größe: 0 IPs |
| `PlantDefence/plant-defence-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phpbbmodders/sfscompanion` | GITHUB | IP-Datei 74d alt |
| `antiyoon1234-dot/Aegis-L7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evangress/wazuh-unifi-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jssrom/kashif` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TMHSDigital/Am-I-Hacked` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalSoltysikSOC/Cybersecurity-content-videos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrei-exe/Honeypot-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Milanche7/my-cybersecurity-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AryanChauhanDev/orbit-mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pqyne/ai-hulud-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misraX/ammit` | GITHUB | Größe: 0 IPs |
| `abhishekpyakurel08/c-programming-malware-analysis-roadmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZeroSOC/zerosoc-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CloudVeteran/AWS-Zero-Trust-Terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjiivsingh/azure-enterprise-landing-zone-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `real21c/cloudflare-admin-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taggedzi/netset2p2p` | GITHUB | IP-Datei 265d alt |
| `thelimacosta/BRIDGEUP-SEG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cipherandcounsel/ioc-enrichment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PixelIndieDev/Feedscrubber-extension` | GITHUB | Größe: 0 IPs |
| `theSiegs/aislist-channel-ids` | GITHUB | Größe: 0 IPs |
| `North-web-dev/ja4-threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shang-en-yee/documentary-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberblob/SpamBayes_Rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pasupathy188/devsecops-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jblukach/feedwalla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaeil-park/minerhunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JPFerraZzz/ZeroBirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angeline-infosec/SOC-Analyst-Lab-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayushkp930/Sentriq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wilhelmwang/cronowl` | GITHUB | Größe: 0 IPs |
| `realsandeep1271-ui/ThreatPulse-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devshrivastav401-alt/SOC-Analyst-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tenthlook/panel-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lupaxa-sre-toolbox/dns-blacklist-checker` | GITHUB | IP-Datei 89d alt |
| `Medenor/secret-preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedorigawa001/PersonalDeviceScanner-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atharva-acharya/AD-SOC-Detection-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/cleverbot-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reallysec/RST-AI-Copilot-for-Elastic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Komalbaman09/Modern-Network-Threats-and-Countermeasures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/logpulse-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VSandhiya19/Windows-Network-Monitoring-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `notiamalfred/nightwatch-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benalifathia08-source/Network-Threat-Detection-Packet-Capture-Investigations` | GITHUB | IP-Datei 52d alt |
| `paradigm-threat/relay-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukrejaagirish/jarvis-soc-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zuber0708/canarygrid-ai-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jd0e1337/cs2-serverbrowser-ip-blocklist` | GITHUB | Overlap zu gering: 0.0% |
| `SuccessfulUser/python-threat-monitor` | GITHUB | Größe: 2 IPs |
| `xiaoyang111222/phone-agent-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wangjiahong678-hash/worst-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquavin47-cell/pump-alert-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AthiganeshM/SafeClick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mariam899776/url-shortener-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BRK15/cyber-triage-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sreepedia7733-del/Cyber-Threat-Intelligence-Automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Julien-soulard/generateur-EDL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krystianjwpp/pa-edl-urlhaus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jennafrank/poisoned-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GorillaBrain/sentinel-honeypot-lab` | GITHUB | Größe: 0 IPs |
| `pelisasu/Quantitative-Multi-Asset-Signal-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benalifathia08-source/AI-Phishing-Triage-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sriramdhanwada/SOC-Incident-Investigation-and-Response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roxanatera/soc-simulator-phishing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kylebegeman/conduit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lispking/gitbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MIT-NC/guard-denylist` | GITHUB | Größe: 0 IPs |
| `vikashagarwal/exposure_audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rique19/medusa-bruteforce-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LlvallVeiz/hmm-from-scratch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benalifathia08-source/Wazuh-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArunaRishi/Dummy-Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnkitSingh76/Beyond-IP-Octets-Behavioural-Profiling-and-Ensemble-Anomaly-Detection-of-Honeypot-Attackers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guimba0/Simulando_Ataque_BruteForce-DIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DuaFatimaM/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fsocietyopscenter-bot/WIFI-spy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhijeetbadadhe5-lgtm/ot-ics-threat-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `detachedsoul/telegram-download-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VSandhiya19/Windows-Endpoint-Threat-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lawswit/egressproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h4dh3s/clickfix-framextv-legionloader-case-study` | GITHUB | Größe: 1 IPs |
| `Protocol-X-01/citadel` | GITHUB | Größe: 0 IPs |
| `tiennood/tool-graph` | GITHUB | Größe: 0 IPs |
| `cmhg/remcos-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LucasCritelli/Malware-Traffic-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phoenixseo/b2b-besucherradar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SHari058/phishing-engine-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Charithardha61/phishing-url-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devarshshah1547/MailSentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tien-bap/url-safety-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaCodah/djinn-microverse-openbsd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sudhakar-reddy20/Mini-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shingie19/Splunk-and-Atomic-Red-Team-on-Active-Directory-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoamBinyamin/MailShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anyash8s53f63d-collab/SOC-Analyst-Home-Lab-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishaadave/onboarding-funnel-case-study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `T145/chess-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitwire-it/provider-safe-ip` | GITHUB | Overlap zu gering: 0.0% |
| `ddrimus/bookmark-separator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Tor-Directory-Authorities-Health` | GITHUB | IP-Datei 25d alt |
| `scriptzteam/TorBridgeWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/TorRelayWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/BogonWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/Tor-Relay-Lists` | GITHUB | IP-Datei 25d alt |
| `sefinek/Suricata-To-AbuseIPDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/is-discord-invitation-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m4ary/switchbridge` | GITHUB | Größe: 0 IPs |
| `jpe-cribl/cc-stream-ubiquiti-firewall-splunk-io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getlarkwright/netops-field-notes-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shorekeeper-blackshore/openwrt-ai-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dekobon/tree-sitter-irules` | GITHUB | IP-Datei 210d alt |
| `hauptem/Big-IP-Reach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanhpt1708/firmware-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luballe/flint2-openwrt-att-fiber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2TimesMeta/koolcenter_loginshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mciver87/aws-waf-wcu-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Merlin-Studio/AWS-PCI-EUCS-Bank-Example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pereiraaa-Lucas/aws-network-firewall-malware-protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gcampbell-O/cloud-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sujeetkumar122/corp-azure-secure-hubspoke-landingzone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aparnaa19/Secure-SafeAPI-Web-Application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mimukit/flarealoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lesnak1/crypto-ai-search-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Canada/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-UK/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-France/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Italia/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Mexico/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Brasil/cloudflare-waf-hardening-ruleset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `calmfoxpl/neos-ip-blocklist-package` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fontaine-Cloud/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/caddy-feeds` | GITHUB | IP-Datei 688d alt |
| `Pranith-Jain/daily-threat-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherCortex/dprk-iocs` | GITHUB | Overlap zu gering: 2.3% |
| `CSOAI-ORG/mitre-attack-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadmudasir-gif/ip-reputation-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohankanna/india-threat-tracker` | GITHUB | IP-Datei 46d alt |
| `xyzzklk/amplifilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suryakumar-ravi/sigilcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArinMn/clamav-simple-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OJSpro/canon-pixma-g2010-mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zzzz9527-pro/intel-nexus-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `addpokpola-ship-it/abuse-shield-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomcat1984/ipwhois-threat-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Endika/banlist` | GITHUB | IP-Datei 706d alt |
| `jeffersongoncalves/laravel-go-scanner-guard-aws-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ravishankerchaturvedi/artifact-claim-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a2a402-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joelstephen97/scamshield-feed` | GITHUB | IP-Datei 112d alt |
| `jturazzi/edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/mecfeedmcp` | GITHUB | IP-Datei 29d alt |
| `tj-nova-labs/roughcut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/firewallintentconverter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BitJacker/Shiftwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abemin/editor-rs` | GITHUB | IP-Datei 31d alt |
| `lpizziniacofortinet/fortigate-ai-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/fmc-ftd-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DepthNekobit/AbyssPeek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chiraleo2000/Cyber-Defense-Knowledge-to-Student` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imarkic-fsre/podatkovna-znanost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erendemirel/password-security-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaadarsh1337/threat-harbour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VSandhiya19/Windows-Event-Log-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukrejaagirish/sentinel-x-api-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myaiagenticos-stack/binary-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukrejaagirish/warmachine-ddos-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/hive-drop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/alpc-drop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-go-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-ruby` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-react` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-ruby-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-node-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-next-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `advprobe/advanced-ip-scanner-download` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reaverinvoke/gg-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benalifathia08-source/Adversarial-ML-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-network-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `professor3333/PatchSight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fromearth03/guardpolicy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arkessiah/Basalt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Noroxi-LLC/noroxi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `francisanto/Backend-PromptShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinasheshoko509-sudo/Dependency-Vulnerability-Monitor-SCA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salvatorecorvaglia/orizzonte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omuchan-dev/digital-checkup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heechan2003/flowcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vkdg/ansible-linux-bootstrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sammyboy7800/ot-modbus-detection-lab` | GITHUB | Größe: 0 IPs |
| `AZ7cy/IDPS` | GITHUB | IP-Datei 32d alt |
| `gxx20/zabbix-infrastructure-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dieci-Faust/Moon-Fwcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antoine-olivier/wallproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cocodedk/portguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kim-rookie/fw-policy-cleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-PY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PARTSI14/cyberstrikeai-isp-intrusion-detections` | GITHUB | Größe: 2 IPs |
| `zionaube512-sudo/live-vps-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersparks/Threat-Intel-Feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benalifathia08-source/AD-Identity-Detection-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-security-lake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yumaitau/gantry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivling-jangam/Wazuh-Host-Security-Operations-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ian684/memmap-lint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejaspatil1936/Curator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivling-jangam/Endpoint-Detection-Engineering-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneForAllHub/daily-cve-security-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/agari-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pintu544/agent-mail-firewall-genhacks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amakata/sekimore-gw` | GITHUB | Größe: 0 IPs |
| `GnomeMan4201/GnomeMan4201` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naslouby-salahe/fedcueguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/amazon-firewall-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregale-dev/edge-waf-rate-limit-starter` | GITHUB | IP-Datei 24d alt |
| `Coinetic-AI-Security/Coinetic-AI-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CanOruckahya/Mini-Pinger-System-Tray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-WASM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azin799/abuse-response-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JPK-praveen/email-age-oracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amigatronic/abuse-reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usausa/raccoon-dns-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rangarajusaivivek/bruteproof` | GITHUB | Größe: 0 IPs |
| `jclee941/blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guymolnar/spider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datf/app-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swjturay/cfnb-ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernvenue/github-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omkarcloud/wildberries-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unfantasmaenelsistema/ThreatWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsIS-02/TrafficLens` | GITHUB | IP-Datei 46d alt |
| `socks5ip/socks5ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5ip/proxy-ip-qa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5ip/proxy-ip-pricing-cn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `killingisfun/proxy-egress-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alkern-Security/Alkern-NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `googlesky/CVE-2026-121971` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `googlesky/CVE-2023-23397` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnshumanAtrey/betterleaks-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnshumanAtrey/gitleaks-github-secret-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pradhan77/ai-powered-soar-wazuh-n8n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OrangeBox-Labs/Wazuh` | GITHUB | IP-Datei 46d alt |
| `mandiant/ioc_writer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yelp/threat_intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exp0se/bro-intel-generator` | GITHUB | IP-Datei 4031d alt |
| `davidonzo/Threat-Intel` | GITHUB | IP-Datei 793d alt |
| `uppusaikiran/malware-organiser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RPISEC/Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HynekPetrak/javascript-malware-collection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/iocs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karneades/malware-persistence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxifly/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdaullahAG/Threat_Intel_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaifcodec/user-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbousseaden/EVTX-ATTACK-SAMPLES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bad-antics/nullsec-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defpoint/threat_note` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bad-antics/nullsec-logreaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre-attack/attack-navigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/attack_data` | GITHUB | IP-Datei 22d alt |
| `splunk/attack_range` | GITHUB | IP-Datei 592d alt |
| `center-for-threat-informed-defense/adversary_emulation_library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre-attack/bzar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlueTeamLabs/sentinel-attack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbousseaden/PCAP-ATTACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tijme/angularjs-csti-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxgn-kd01/shai-hulud-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `padok-team/cognito-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxgn-kd01/react2shell-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uptimejp/sql_firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KishanBagaria/padding-oracle-attacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eset/malware-ioc` | GITHUB | IP-Datei 3512d alt |
| `x0rz/phishing_catcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikeperry-tor/vanguards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/tsunami-security-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `volexity/threat-intel` | GITHUB | Größe: 6 IPs |
| `PaloAltoNetworks/Unit42-Threat-Intelligence-Article-Information` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `advanced-threat-research/Yara-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cisco-Talos/IOCs` | GITHUB | IP-Datei 1305d alt |
| `gitlab:phishdestroy/phishdestroy` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:phishdestroy/DestroyScammers` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:phishdestroy/ScamIntelLogs` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/partner-program` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:darkradarcom/threat-intelligence` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:wrtxtend/wrtxtend-packages` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:smart-home-monitoring/traefik-unifi-dns` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:frankper/mudimodem` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:frankper/mudi7-battery-limit` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:halczy/lede-docker-builder` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ER723/soc-investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sliang951753/lvgl-java-binding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `okemal/sirkaf` | GITHUB | Größe: 0 IPs |
| `kevinfinalboss/npadvisor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mondoohq/mql` | GITHUB | Größe: 0 IPs |
| `Quantum-Electronic-Devices/Kraken-WebUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liusmycroft/grimsel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `outlander420/guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoreleiAurora/steam-organizer` | GITHUB | Größe: 0 IPs |
| `projectuncover/cerno` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theflavoroflife/boom-squad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SDAIAAcademy/fn-106` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shorterloop/CovationCMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guitarrapc/cs-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MSC1900/Institute360` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jay-Void-BA/pixel10-gos-2b-kernel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `compact-orb/potential-memory` | GITHUB | Größe: 0 IPs |
| `nutritrack-testing/nutritrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gizlet/opend3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mokto/paikata` | GITHUB | Größe: 0 IPs |
| `Rentsu/RenzyConnectFourEngine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `code4mk/mcp-apps-suku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dargits/websec-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eelcoh/punk` | GITHUB | Größe: 0 IPs |
| `NikFanton/casefold-landing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amit503591-ui/pulse-score` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chenliren9527/karat-interview-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amazingsoul2/imx415-lubancat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nattiini45/pawstack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgcosenza/harbor-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asfawazanaw3-star/WingsTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nawaf-Nava/Hotel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5hizuku/carpet-29-addition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gate33-agency/gate33-agency.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YuLab-SMU/ggtreeClonal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tahircengiz/delixcrew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markuzzi/learn-piano` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gkdigitaluniverse/gk-ai-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `import-punt-42853/ILL-Optimized-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anjana-Parepalli/frost-and-foundry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nnachevvv/brewery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Szymon120000/0x1Break` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Agentic-System-Lab/harness-relay` | GITHUB | IP-Datei 37d alt |
| `SanFlash/S_Inj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanya-ok/health-harbor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zystem/talplate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5hizuku/carpet-29-addition-1.21.4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leylabuyuk/fr0stb1rd-aur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toldxls/AutoOPTICS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aakhoonrashiq/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VibeCoderClone/jailbrek-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dodi-smart/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ribeiro-MD/DMRemote-OpenSource` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZYNIQ-SOLUTIONS/Tchiko-Assistant-Sysadmin-companion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michelep/Nidan-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serginator/jellyPi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dominique-boerner/consider-it-done` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keithknott26/nexal-connector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashthakor00/KAVACH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rifanasad/earnapp-rs` | GITHUB | Größe: 0 IPs |
| `adibamba/adaptive-edge-vision-thesis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BobTHJ/FantasyQuest` | GITHUB | Größe: 0 IPs |
| `FaizAwan/codeaibc-zehra-aibc-charlie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaybenot/multi-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pongsakorn-h-fusion/Agentic-SDLC-Agent-Skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `annazka/ScrapLab-ArbiterV1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DPWonder/new-grad-developer-jobs-and-internships` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aret-app/aret-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SDAIAAcademy/ds-404` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codewithtama/muse-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mattoddie/unifi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `triple6xseven/highway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roohi147/ProveIt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IanRD-neil/Quadruped-Robot-Design` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kollkilian-arch/squawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mattoddie/starling-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ojaschaubeyonline/Integrated-Resource-Management-System-IRMS-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goldnead/statamic-payments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThousandLabs/ThousandLabs.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahesh-labs/polygot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murongg/trackdock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Manideep2k4/video-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmperorProtects/zhost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ammar030905/E-Catalogue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SDAIAAcademy/ds-310` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teejay614/AutoPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SDAIAAcademy/ds-309` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `knowledge-base-rag/kb-rag-agent` | GITHUB | Größe: 0 IPs |
| `fakeppa/ThreatIntel-Live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spider8/parsers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brishab7/card-sathi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rongalivineetha/COSMOSENSE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hugloss/Hashmarks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mysthrala-Kurogane-Defense-Labs/Noka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skyluxrealestate1-cpu/skylux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Serubin/overseer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HasnainAli-12/DeployHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jarvis2f/netqmon` | GITHUB | IP-Datei 97d alt |
| `lawrnsfeng/arbiter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikolalysenko/ratnes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sorcerers-Curse/LocalSquad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tuanpep/agent-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sayyamjain1301/uptimeguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nejcm/surveysmith` | GITHUB | Größe: 0 IPs |
| `yaketemaguita15-web/netguard-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prasad-anandappa/java-daily-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlloslluzjr-lang/CalcuLar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hacker-194/IshAstra` | GITHUB | Größe: 0 IPs |
| `M0LTE/ninotnc-mhi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/PCMan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `host39/infraflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `conz20/Brightdesk-Pages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roshanvyas72/ppl2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarnsJalone/crest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `borestad/static-binaries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fusedshaped3d/fusedshapedklipper_os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrew-chung-au/prompt-injection-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewbmoss/tss-sim` | GITHUB | Größe: 0 IPs |
| `openctemio/openctem-ansible` | GITHUB | Größe: 0 IPs |
| `driftwork-dev/telegraph-eval-pool-s2p2` | GITHUB | Größe: 0 IPs |
| `joshcalvert47/netlock` | GITHUB | Größe: 0 IPs |
| `OpenVibers/OpenVibe.Deals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davnozdu/noiseand-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TFIS-07/trust-factor-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `statswire/modelpulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinlabssav/sixhighchess` | GITHUB | Größe: 0 IPs |
| `VSandhiya19/Wazuh-SIEM-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Feruz-Nasriddinov/veelcode-back` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fzrilsh/apa-maumu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoiHoRyan/TDO-CUT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neffez/pr0game-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `max92fr/Retrotheque` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VizzleTF/homelab` | GITHUB | IP-Datei 53d alt |
| `mluthfiich/ship-feature` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sherifps5/14.04` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `servantech/servantech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `C2QSolutions/PolicyDecisionEngine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imdevanshrajesh/buildkre-ai-dev-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhmdeve/vfs495-driver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spider8/learn-things` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xnoasis/seclepton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `holdTheDoorHoid/wiresight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelwahab-mohamed-eg/it-helpdesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owoevan-dev/music-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mariusb03/ka-hviss-esports` | GITHUB | Größe: 0 IPs |
| `akramoo/LookThemUp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joezzy-web3/Setae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chongyangzhang92-hub/codex-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pill-tech/pill-link` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dleecefft/eventmill_v03` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bylderdotcom/circularmattresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaronkyung-a11y/chunhado` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AntOne147C/YokaiWatch1-Archipelago` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.Help` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anhembedded/Youtube-Plan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momo000013/exploitwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ValdemirJunior2020/My-Trading-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RayRRT/AIDversary-Engineer` | GITHUB | Größe: 0 IPs |
| `sintezo/nestra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wenzler/tiny-tickets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shinession/MailLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kokizzu/multifx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zx97/yet6956wfr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliasifmir09-droid/shelffseo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aznbil/aziznabil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zachturner017/irsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `limnium/limnium` | GITHUB | Größe: 0 IPs |
| `lukasjarmara/iracing-coach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LucasSantiagoMartins/payflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CankayaUniversity/ceng-407-408-2026-2027-Behavioral-Biometrics-and-E-Signature-Enabled-Smart-Password-Vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `houhailin2235-design/JK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wiratmoko1708/BejoTex` | GITHUB | IP-Datei 26d alt |
| `3tternp/VMSA-2026-0012-VMware-Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.Chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niklas-h1y/GitCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BarisBayraktar/aursentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JuanenRac/ARMOR-NODE-SOLAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmedRafique/ORRALI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RGlabs84/GhostHost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xposed-Modules-Repo/io.github.reminminguard.app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kamranfaroz/Netcollapse` | GITHUB | Größe: 0 IPs |
| `why-aditi/Skill-Issue` | GITHUB | Overlap zu gering: 0.0% |
| `mohamedatr1/Document-Intelligence-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuallymentor/babysit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LSPosed/LSPrivilege` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `althnv1/Clashmng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subhadrabiswal/Safe_Scroll` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theT3Moon/gouul` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usernamehaze/bank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bobsilvio/OpenCCA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NicolasKheirallah/hermes-365` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arystan217/BlindPost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SGgda/Pact-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moulin1024/JOREK-DEBUG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lahlan-h/celestial-melody` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tejaswini-2006/My_portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanyucrocks/kavach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonlinearsugar/MatrixCalmonical` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salmonsalmonboi/VCExtras` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CHERIFIRAYANE/movie-catalog-devsecops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naito12/Cineris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JonathonPunc/TheMatrix-AC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrei-Danilin/bebebe-game` | GITHUB | IP-Datei 20d alt |
| `tawanagbosha-a11y/showbiz-studioss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NebulaVoltage/CNNP-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FluxShell/fluxshell-repository` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahmanabuzed-onepice/netsentinel-command` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MischaCodes/CS_003.03_SystemMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xixiaobei-bei/skyward-mha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alemamr/hermsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thonicdev/kubetower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karnhh/Gomoku-Five-In-A-Row` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `On-Ree/CloudGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhouchong741/Gleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SelYio666/mcbridge1201` | GITHUB | IP-Datei 61d alt |
| `atanu-root502/chashir-khata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtippett/marionettedb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/WindscribeWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vehagn/thyra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KANT-2/security-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arjunmurti/super-spiked-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ed1thub/the-kk-factor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `N01l4n/rplace-online` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amira-ferchichi-9/Amira-ferchichi-9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qybaihe/bla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgautier/dotfiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshay-rajkumar/File-organizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pandayoh31/pysec-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saphlous/ai-architectural-design-project-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhatFlix/hum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TinkerStacks/traefik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-tgo-collective/do-not-sense-mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clbaithpttenloman/chamyeuthuong` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHC32/kontwa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stigmerig-project/stigmerig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madeeha-noor/cybersecurity-incident-reasoning-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pyxorium/raku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhiteRails/PRISM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oklahoma-Mesh/meshcore-mqtt-broker-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mz1856088-sys/Mini-SIEM-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaiTejBarla/NeuralMTI-FineTuning-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sid2baker/aldercove` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haomingwen/eai-hw3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cforqol/noteroot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josh-p-dev/Fractalpus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paipiange2/FuckClaude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yonneh0/MS-R1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gradetwo/yanshi` | GITHUB | Größe: 0 IPs |
| `lokesh144/SmileWorks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ygk-awa1225/godot-ezfp-table` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liyu1981/my-videostation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wonceylan-cmd/WishGhost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omar-m-h18/scrapline-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxfzs/windows-server-ad-ds-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bmilot/omni360-sovereign-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gunmin20/git-timeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rushang2005/urbanpulse1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Diven10/Evorique` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arzurlab/kunlong-browser-webpage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MDDude11/GLC27` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fleetdm/fleet` | GITHUB | IP-Datei 151d alt |
| `dg821/okapi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `revocx35/telerouter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PallySaiDeekshith/cooldown-rate-limiter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balestar/personascan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JohnsonCSKoo/pg_safeside` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `billyhargroveofficial/cinebokeh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kenono2000/quality-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NahidDavoudi/famoapi_ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AustTP/ai-think-tank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhungTNT/viphish-m1-tracker` | GITHUB | Größe: 15 IPs |
| `shaik7438/the-luxe-clinique` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charan29-lab/bloodme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RafaelLaertAlvaresSilva/apoyaclub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Forcky/fireindex` | GITHUB | Größe: 0 IPs |
| `ILOVEYOU0824/cloud9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodin00/lazyarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/CVElk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ulp1an/openwrt-cm5-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nurdanabdyganiev-bit/AuthGuard_P8` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fahrezimahifa-ui/AI-ResearchOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lewisjohnvillamor/Sinkmire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanguyenbinh/moviq-seats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teeohbee/static-tide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiuxianjs/xiuxian-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SrNe0/alcor-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olicy666/Nuxel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fearless96/Control-your-company` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eogrdmin-ops/stellar-triguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `studioBischof/KLANG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zero-drift-ops/quadletward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Puma7/DB2WORM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isaacmateosv/woodshed` | GITHUB | Größe: 0 IPs |
| `rauseoj89/SkillBrain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1Eymen-Baki1/mcp-poison-lint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kamori-app/kamori` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jahin-7/netshield` | GITHUB | IP-Datei 24d alt |
| `Likithaswini05/LogSentry-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karthikm-ux/ZeroTray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glinko/FinCopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anup98/trackarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azizziadi2005-lgtm/ids-machine-learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `air17/anden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirallah313/Enc-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KernelGhost-gif/dependency-trust-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EdgarEldy/nuxtjs-tutorial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bodapatisaikrishna/bodapatisaikrishna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apaarkohli380-ui/Techxpocketpay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `menj/TBE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saintogu/nexusbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kduyxqlc/rootguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leveragetoy-creator/miray-store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kirongoskii/farm-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aerunti/seed-press` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TVATDCI/pi-E` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deedee-ops/home-ops` | GITHUB | IP-Datei 70d alt |
| `Mia-Julienne/My-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Avinash130212/Understanidng_check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fauyds/QuickSettings` | GITHUB | IP-Datei 73d alt |
| `smokeep/CyberLiteToolkitPy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ITSCHANITY/Secret-santa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `braydenm32/Mtg-deck-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `titan-engine/titan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KolosovV/docker-backup-s3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wii-me/ImmortalWrt-AX6600` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emasoft/jev-auto-allow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `weiyangzen/zenpi` | GITHUB | IP-Datei 67d alt |
| `Eisenherz00/german-essay-scoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myonathanlinkedin/ruby-algorithms-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kirin-110/kirinsgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KirubelGTX/Admin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.validators.request` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DALEOSyn/validion-kyberhra` | GITHUB | Größe: 0 IPs |
| `espolo/cyber-info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saicharan-bhuthkuri/MedPhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sownix21/SUI-Node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nono0325/Nono-switch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orrery-node/orrery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Melligine/ics-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.Coupons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acebear17/Shellglow` | GITHUB | Größe: 0 IPs |
| `hongvietdoan-byte/hau-ky-video-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `torhunter43/nwp_latency_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D-I-R-M/wintersoldier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CysTing/Financial-Crisis-Time-Machine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zigorminsk-debug/dashboard-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkCloudDev/soc-triage-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bachhungcb/RE_toolskit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lambdawalker/physical-modeling.pulso.scrapers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codzz/HauntOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RetroViking/research-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parththakkarpn/elnor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `40120332/skyward-haydn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Suchitha0703/jobguard-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deeddy/openwrt-device-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bodobraegger/cmo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CHUMENII/COM-UACBypass-Privilege-Escalation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sign3labs/sign3_flutter_sdk_guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rinatostudio/rinato-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `md-ismaeel/PixelCart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heyaryansingh/exec-job-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AxT-Team/ACAgent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LightwaveLibrary/Koha-plugin-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShanawazS-bit/RaahatSetu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neziriltd/construction-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WebToStep/disk-duplicator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenniskayy2k4/CVE-2026-79724` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DSeahYS/Sovrelt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rsyncOSX/RawBrowse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yesh-jinwoo/AranAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xqe-bkflda/charlotte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telagod/safeguard` | GITHUB | IP-Datei 26d alt |
| `home-still/convodump` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kampisellis/nixos-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenHandheldCollective/OpenABL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tozapid/terraform-aws-hide-my-email` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sehar2376/netsafe-vercel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlackPool25/Soma-Fitness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giienew/9router-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/BitTorrent-Tracker-List` | GITHUB | IP-Datei 84d alt |
| `MicCyber/Wazuh-ssh-failed-login-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charming-byte/homelab` | GITHUB | Größe: 0 IPs |
| `sujanyd/personal_AI-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikhilboyanapalli/Audience-iq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BSOD-MEMZ/iLock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RudraSharma587/claimsiq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevedat/nidooffice-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patrickotim680-byte/Wisp-App` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getcairnos/apps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blugger77/leitstand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Slemen/Fedora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `primalCam/orbitech-clear-screen-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abiristiak156-commits/abiristiak156-commits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zichenzzhao/zichenzzhao` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llywelyncolemanhill-collab/Mods` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeepCyber-info/KAVACH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gyozo-cloud/mail-password` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maciejbielecki/ilios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `konstruktoid/agent-config-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mioku50/miorail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f8fvwgzc/argus` | GITHUB | Größe: 0 IPs |
| `jalatodeguerra/mora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aayushratra2306-a11y/Firstppt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Junepo9/DSDOU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miamibrat666-rgb/aegis-ai-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minghangfeng-maker/y700g5-macos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `falagutera/mastodon-bolha-aprova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awaisqarni2/careerlyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rutuja-Ab/Codebase-Aware-Onboarding-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AryaShakya1/english-tutor-be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David9006/ask_dr_martin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gopalreddy984838-code/travel-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mashfikuzzaman-2023415968-cell/TESAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgermade/intergate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Aethereal/filtered-vector-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saurav526/ShopMind-AI---RAG-Based-Intelligent-Shopping-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `home-operations/tuppr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `weirdlylikeable/CS-Group-Project-SecuroServ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A-Deshan148/KAIROS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sidkidd64/RiscPC_MiSTer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/namespace-shuttle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alexandru2984/trying_SubQ-Savant-1.4-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/dbg-handle-launder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parmarkm/aurvenik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benalifathia08-source/Secure-Cloud-Native-Application-Delivery` | GITHUB | IP-Datei 58d alt |
| `y637F9QQ2x/snap-exec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `menj/bestofislam` | GITHUB | Größe: 0 IPs |
| `FantasticCode2019/cutflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/ktm-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamessmhong-droid/caprun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HamidYaraliOfficial/HamidYaraliOfficial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krisdrozdowski281/aws-soar-lab` | GITHUB | Größe: 0 IPs |
| `ferreralfredo-web/ethereum-mainnet-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/sk-stash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afoltin/loewenfutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cobalt-otter/chapter-cut-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pyvvo/funcd-rauthy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/freeze-pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aydineymen22/beacon-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashmita1206/Portfolio-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/pool-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/alpc-smuggle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mcibk32/reallogs-mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/alpc-exec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshugupta2077/pact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anztdree/db-apk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `upendher5G1/Whatsapp_QR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Danaemisdan/AI-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulnwatch/sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3vr1j/Customer-Segmentation-KMeans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s0undy/home-ops` | GITHUB | IP-Datei 112d alt |
| `Furrell-Meas/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ur8us/lionel-firmware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x-krizn/minuteman-v-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukrejaagirish/veronica-ransomware-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parveenengg/Orbit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukrejaagirish/vision-zero-trust-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenDKG/IronShroud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliyeen/elliyeen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmokveld/rust-edlib` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/f5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vardgo-com/sql-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airanpaku-commits/main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazeeh111/Second-Shadow` | GITHUB | Größe: 0 IPs |
| `Genius-Society/rogsoft_cloudreve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Radz-04/Cybersecurity-survival-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARMANA06FR/chiffrage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skytchup/weddingz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mopan-ai/ai-game-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rineeverma2006/Medi-Sense-Final` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c00lca75/zbond` | GITHUB | Größe: 0 IPs |
| `pratikjeware/sigma-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freeosintmaper/osint-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `genegr/vsphere-rke` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SrimathiS2007/Frost-trap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Code-With-Bitwizards-20/palse-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pranavbalajipa/soc-investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhuvadharsh2005/bhuvadharsh2005` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotskills-team/dotskills-panel-frontend1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AOMINHTAM/customer-rfm-segmentation-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ciaphuscain/blip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nobara256/msm8916-debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainbishop/democut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `richywisdom3-debug/Zeus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mobil3801/dfs-camera-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baguettte/SOC-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dauletbaevernar-hash/kadr-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adampetrovic/home-ops` | GITHUB | IP-Datei 37d alt |
| `TXSRP/RedFCU.web` | GITHUB | Größe: 0 IPs |
| `Genius-Society/rogsoft_openlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeveloperPuneet/Crowdwide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivanleedorillo-ops/BIZMIND` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizan-manazir/HyShield-Development` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ammu1348/ammu1348` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wojnarowicz-dev/odd-one-out` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Auenchanters/FireDrill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adavesh19/APEX-RoleLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `david-engelmann/chronicle-lob` | GITHUB | IP-Datei 23d alt |
| `northsh/detection.studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keaizuizui/AI-DesktopResearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ICTLAB1/vertex-infosolutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lager-538408indicted/Clockwork-Revolution-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sans-creator/nightshift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adrianckc/SOC-Investigation-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baongocdz/phishguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tserieskinda/Composite-Parts-Dependency-Mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vibe-agi/mirage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chamomilo/wurm-hud-remastered` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,781 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,298 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 2,507 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,337 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,243 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 226,457 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,646 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 8,794 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 6,548 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,802 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,260 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 305 | 12.8% | 109 | 2026-11-29 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,828 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 564 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,645 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 116,862 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 115,066 | 0.2% | 36 | 2026-07-05 |
| `proofsoc_iocs` | GITHUB | 2,556 | 55.5% | 8 | 2026-12-08 |
| `cbuijs_accomplist` | GITHUB | 110,900 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,359 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `darzanebor_mikroblack` | GITHUB | 44,211 | 50.9% | 13 | 2026-12-20 |
| `ankaboot_source_email_open_data` | GITHUB | 496,046 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 170,120 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 73,780 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 363,723 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 259,845 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 278,647 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 33,995 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 18,844 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 17,140 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 37,248 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 2,715 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 178,285 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `pourih_pfs_servers_list` | GITHUB | 3,906 | 4.9% | 10 | 2026-12-06 |
| `ian_lusule_proxies` | GITHUB | 3,528 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 373,858 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 238,101 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 321,179 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 779 | 14.1% | 5 | 2026-11-29 |
| `bgrimm_github_cybersec_ioc` | GITHUB | 26,603 | 48.5% | 3 | 2026-12-08 |
| `blu_teams_bloqueos` | GITHUB | 9,258 | 24.9% | 1 | 2026-12-09 |
| `aptwatcher_aptwatch` | GITHUB | 598,194 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,936 | 1.1% | 5 | 2026-11-29 |
| `mehdi_hexing_http_proxy` | GITHUB | 12,744 | 94.6% | 3 | 2026-12-10 |
| `mehdi_hexing_http_proxy_raw_http_tls` | GITHUB | 8,413 | 23.8% | 3 | 2026-12-10 |
| `turntuptechnologies_iocs` | GITHUB | 22 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,479 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 123 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,139 | 34.4% | 1 | 2026-12-06 |
| `lokadns_tik` | GITHUB | 363,484 | 16.5% | 1 | 2026-12-09 |
| `risaro_checkrkn` | GITHUB | 503,552 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 458,222 | 14.0% | 2 | 2026-12-06 |
| `fauzan_ship_it_brengsek_ip` | GITHUB | 529 | 54.8% | 2 | 2026-12-14 |
| `sykt_org_threat_ip_list` | GITHUB | 30,503 | 2.6% | 2 | 2026-12-20 |
| `secopsovl_ioc` | GITHUB | 16,859 | 13.9% | 0 | 2026-12-09 |
| `infosecuniversity_block_list` | GITHUB | 1,473 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 100,719 | 1.4% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 198,715 | 28.5% | 1 | 2026-11-29 |
| `dhrinkino_honeysec` | GITHUB | 59,821 | 31.8% | 1 | 2026-12-08 |
| `teohumble1_teohumble` | GITHUB | 51 | 72.5% | 1 | 2026-12-13 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 9,025 | 34.0% | 1 | 2026-12-18 |
| `7r3y_hup_abusers_ip_blocklist` | GITHUB | 347 | 65.1% | 1 | 2026-12-20 |
| `openprx_prx_sd_signatures` | GITHUB | 154,125 | 64.5% | 0 | 2026-05-30 |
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
| `cercatrova21_blocklist` | GITHUB | 11,229 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 4,224 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 19,613 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,412 | 9.3% | 0 | 2026-09-13 |
| `claudiusdecimius_threatfox` | GITHUB | 61,407 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 8,627 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 5,640 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 251 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,858 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 224 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 15,767 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 689 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 22,966 | 0.9% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 6,580 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 438 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 53,720 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 56,747 | 37.4% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,283 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 423,555 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,904 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 12,974 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 479 | 34.8% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,885 | 2.0% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 59 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,076 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 15,527 | 2.4% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 248 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 1,049 | 55.0% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 5,181 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,785 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,739 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 2,130 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 182 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 7,562 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 43,662 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 594 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 637 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,747 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 50,243 | 39.6% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 926 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 251 | 58.1% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,818 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,792 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 733 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 253 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 6,592 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 1,015,278 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 11,244 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 8,206 | 26.7% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,457 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,171 | 48.0% | 0 | 2026-12-08 |
| `redblue232_threat_feed_publisher` | GITHUB | 142 | 83.9% | 0 | 2026-12-08 |
| `malwareontap_malwareontap_iocs` | GITHUB | 3,160 | 63.6% | 0 | 2026-12-08 |
| `lffdll_mikrotik` | GITHUB | 353 | 77.3% | 0 | 2026-12-08 |
| `carebigon_threat_feeds_iocs` | GITHUB | 32 | 74.1% | 0 | 2026-12-08 |
| `goredhell_blacklisted_ips` | GITHUB | 4,323 | 72.5% | 0 | 2026-12-08 |
| `agp_inf_rst_public` | GITHUB | 23,086 | 49.8% | 0 | 2026-12-08 |
| `proshiba_research_bench` | GITHUB | 8,158 | 2.7% | 0 | 2026-12-09 |
| `si_infra_blocklist` | GITHUB | 8,813 | 4.5% | 0 | 2026-12-09 |
| `infra_infinetworks_badip` | GITHUB | 765 | 21.1% | 0 | 2026-12-09 |
| `monitorapp_aicc_feed_attacker_ip` | GITHUB | 200 | 36.0% | 0 | 2026-12-09 |
| `tkolaski_ans_blocked` | GITHUB | 1,389 | 41.7% | 0 | 2026-12-09 |
| `globus_intr_lists` | GITHUB | 4,590 | 5.1% | 0 | 2026-12-10 |
| `ozuedu_blacklist_txt` | GITHUB | 5,893 | 20.8% | 0 | 2026-12-10 |
| `bnlktm_ipblock` | GITHUB | 1 | 7.6% | 0 | 2026-12-10 |
| `enapor_fortigate_feeds` | GITHUB | 12,696 | 25.8% | 0 | 2026-12-11 |
| `redinheaven_ssh_tarpit_blocklist` | GITHUB | 11,567 | 49.3% | 0 | 2026-12-13 |
| `chezokid44_ip_block_list` | GITHUB | 183 | 93.5% | 0 | 2026-12-13 |
| `ps1985sw_blocklists` | GITHUB | 215 | 24.2% | 0 | 2026-12-13 |
| `lithographic_communications_pfsense_blocklist` | GITHUB | 5,977 | 24.1% | 0 | 2026-12-13 |
| `itsecops_groms_external_blocklist_feeds` | GITHUB | 5,062 | 4.2% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list` | GITHUB | 46,950 | 64.4% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list_argus_ips_threat` | GITHUB | 43,485 | 54.8% | 0 | 2026-12-13 |
| `kubehive_net_blocklists` | GITHUB | 492 | 85.3% | 0 | 2026-12-13 |
| `felixforsman_honeynet_threat_hunting` | GITHUB | 7,334 | 66.7% | 0 | 2026-12-13 |
| `cybersecuritymsip_threat_intelligence` | GITHUB | 9,767 | 2.4% | 0 | 2026-12-14 |
| `auss_knf_ioc_blocklist` | GITHUB | 11,840 | 1.7% | 0 | 2026-12-14 |
| `webcor_wb_ti_repo` | GITHUB | 3,116 | 19.3% | 0 | 2026-12-19 |
| `openprx_prx_sd_signatures_url_blocklist` | GITHUB | 635 | 28.7% | 0 | 2026-12-19 |
| `icdat30s_paloalto_edl` | GITHUB | 9,801 | 11.3% | 0 | 2026-12-19 |
| `demonrok_fail2ban_blacklist` | GITHUB | 134 | 55.2% | 0 | 2026-12-19 |
| `nethub_tech_10_nor_malicious_blockips` | GITHUB | 2,129 | 8.1% | 0 | 2026-12-19 |
| `s3nm_block_list` | GITHUB | 4,078 | 10.1% | 0 | 2026-12-19 |
| `error7_ip_lists` | GITHUB | 67,879 | 54.7% | 0 | 2026-12-19 |
| `shofu_ipfeeds_ipfeeds` | GITHUB | 912 | 24.5% | 0 | 2026-12-19 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 78,641 | 37.1% | 0 | 2026-12-20 |
| `csms750_debug_fortigate_ip_blacklist` | GITHUB | 4,090 | 6.8% | 0 | 2026-12-20 |
| `safe_decision_blocked_ips` | GITHUB | 48,462 | 20.7% | 0 | 2026-12-20 |
| `heinsen_it_blocklist` | GITHUB | 10,498 | 83.6% | 0 | 2026-12-20 |
| `bobcom2_hestia_trap_catches` | GITHUB | 1,828 | 76.6% | 0 | 2026-12-20 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | GITHUB | 8,481 | 73.8% | 0 | 2026-12-20 |
| `kyos0109_bad_bad_ips` | GITHUB | 60,485 | 79.4% | 0 | 2026-12-20 |

---
*Generiert: 2026-12-20 15:23 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.1 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 3.5 min |
| Code-/Commit-Suche | 2.6 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 6.1 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,484 |
| 2-Kandidat | 122 |
| 3-Vorfilter | 7,693 |
| 4-Pruefplatz | 2,240 |
| 5-Bewertung | 985 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 335 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 267 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 170 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 97 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 85 |
| 1-Suche | Ausschluss-Stichwort 'dns-blocklist' | 64 |
| 2-Kandidat | - | 122 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,181 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,654 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 850 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 357 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 239 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 180 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,240 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 812 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 68 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 65 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 11 |
| 5-Bewertung | nicht bewertet (Zeit abgelaufen oder bekannt) | 10 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 7 |