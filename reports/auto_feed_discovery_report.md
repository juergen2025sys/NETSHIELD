# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-07 17:24 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **10749** |
| davon GitHub (Topics+Code) | **10554** |
| davon GitLab | **195** |
| davon Awesome-Lists | **2417** |
| Tools/Libraries vor Eval gefiltert | **987** |
| davon Hard-Reject (awesome-Liste etc.) | **179** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3265** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **964** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **941** |
| davon angenommene Repositories | **10** |
| davon abgelehnte Repositories | **931** |
| Neu angenommene Feed-Dateien | **6** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **124** |
| Abgelehnte Repositories (dieser Run) | **931** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **130** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **184873** |
| SQLite-Refresh-Cache-Hits | **29/127** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **766** |
| Falsche Größe (<30 / >2,000,000 IPs) | **97** |
| IP-Datei veraltet (>21d, Proxy >5d) | **65** |
| Sonstige | **4** |
| Overlap mit HQ-Feeds zu gering (<20%) | **3** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `zcsoc_az_zal_blocklist` | 4,772 | 4 % | 0.0 % | 0 T | 2,925 | – | ❌ Overlap 4 % < 55 % |
| `cristianmvper_forti_blacklists` | 1,935 | 24 % | 0.5 % | 0 T | 763 | – | ❌ Overlap 24 % < 55 %; FP 0.5 % |
| `antanagit_antana_blacklist_ip` | 1,726 | 4 % | 0.0 % | 0 T | 1,150 | – | ❌ Overlap 4 % < 55 % |
| `chawkr_iocs` | 378 | 18 % | 0.0 % | 0 T | 291 | – | ❌ Overlap 18 % < 55 %; nur 378 IPs |
| `universalsewingsupply_ip_blocklist` | 147 | 63 % | 0.0 % | 0 T | 22 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 147 IPs |
| `zabbixsti_ips` | 124 | 68 % | 0.0 % | 0 T | 16 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 124 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `zcsoc_az_zal_blocklist` | [ZCSOC/az_zal_blocklist](https://github.com/ZCSOC/az_zal_blocklist) | GITHUB | 4,772 | 4.4% | 0.0% | 0 | 🆕 NEU |
| `antanagit_antana_blacklist_ip` | [antanagit/ANTANA-Blacklist-IP](https://github.com/antanagit/ANTANA-Blacklist-IP) | GITHUB | 1,726 | 3.8% | 0.0% | 0 | 🆕 NEU |
| `zabbixsti_ips` | [zabbixsti/ips](https://github.com/zabbixsti/ips) | GITHUB | 124 | 67.7% | 0.0% | 0 | 🆕 NEU |
| `cristianmvper_forti_blacklists` | [cristianmvper/forti-blacklists](https://github.com/cristianmvper/forti-blacklists) | GITHUB | 1,935 | 24.5% | 0.5% | 0 | 🆕 NEU |
| `universalsewingsupply_ip_blocklist` | [UniversalSewingSupply/ip-blocklist](https://github.com/UniversalSewingSupply/ip-blocklist) | GITHUB | 147 | 63.3% | 0.0% | 0 | 🆕 NEU |
| `chawkr_iocs` | [chawkr/iocs](https://github.com/chawkr/iocs) | GITHUB | 378 | 17.7% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moqioujun/yx-ip` | GITHUB | IP-Datei 49d alt |
| `leorsomekh-netizen/FortiGate-Feeds` | GITHUB | Overlap zu gering: 0.0% |
| `wanghuayu666/cf-ips-txt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CompEtcSteve/BlockList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudraverma/disposable-email-blocklist` | GITHUB | Größe: 0 IPs |
| `ChillBill77/dns-blacklist` | GITHUB | Größe: 0 IPs |
| `elliotwutingfeng/Ukrainian-EMA-blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Intertel-be/mikrotik-blacklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `cristianmvper/forti-blacklistsFQDN` | GITHUB | Größe: 0 IPs |
| `opensourcesecurity-inc/OSS-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `kyriakosxn/.github-workflows-build-blacklist.yml` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `malamputih/malamputih-dns` | GITHUB | Größe: 0 IPs |
| `tbardsley347/blocklist` | GITHUB | Größe: 0 IPs |
| `K4N3CO/Lab-RATS` | GITHUB | IP-Datei 84d alt |
| `williamnobresousa/threat-intelligence-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `interplains/Zero-Breach-Toolkit` | GITHUB | IP-Datei 40d alt |
| `testcompupa-sketch/avast-premium-security-fadalan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threathunterX/underground-slang-lexicon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `midwayjs/midway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IOCoin/DIONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dry-rb/dry-auto_inject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/C2TeamServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `topscoder/nuclei-wordfence-cve` | GITHUB | IP-Datei 234d alt |
| `aquasecurity/aqua-helm` | GITHUB | IP-Datei 347d alt |
| `Samsung/CredSweeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RetireJS/retire.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prometheus-community/fortigate_exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `argus-code-scanning/argus-codescan-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdvDebug/Brovan` | GITHUB | IP-Datei 22d alt |
| `toborrm9/malicious_extension_sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phylum-dev/cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajilach/clamav-rest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch0pin/medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pengsaff/phpmyadmin-authentication-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agenticslabs-xyz/lurensic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kunai-project/kunai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SlimKQL/Detections.AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SIA-IOTechnology/Kittysploit-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonPointer/uBlacklist-Subscription` | GITHUB | Größe: 1 IPs |
| `shenaba/2s-ui` | GITHUB | IP-Datei 97d alt |
| `MahanKenway/Freedom-V2Ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Barabama/FreeNodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-web-security/open-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ASCIT31/Dark-Moon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aryma-f4/gulpsuite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiabai2008/ruoyi-scan` | GITHUB | Größe: 0 IPs |
| `403errors/repomind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aldaviva/Fail2Ban4Win` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rulezet/rulezet-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teguhrianto/Responsive-Mikrotik-Template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cacti/plugin_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eworm-de/routeros-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilBit-Labs/opnDossier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nftables-rs/nftables-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliKarami/MikroMCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lvq410/Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sauravrao637/oproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `networking-incubator/coraza-kubernetes-operator` | GITHUB | IP-Datei 74d alt |
| `owasp-modsecurity/ModSecurity` | GITHUB | IP-Datei 765d alt |
| `t21dev/porter-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmap/zmap` | GITHUB | IP-Datei 2342d alt |
| `badhope/workbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipinfo/sample-database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marven11/Fenjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aqr325/BaiZe` | GITHUB | Größe: 0 IPs |
| `TheDuffman85/crowdsec-web-ui` | GITHUB | IP-Datei 139d alt |
| `tikoci/restraml` | GITHUB | Größe: 1 IPs |
| `DXC-0/soc-resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `center-for-threat-informed-defense/top-attack-techniques` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mandiant/flare-floss` | GITHUB | IP-Datei 62d alt |
| `sous-chefs/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praetorian-inc/nerva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efij/AgentDFIR` | GITHUB | Overlap zu gering: 1.8% |
| `aniketlab/DriverHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/php-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fleetpilot-dev/FleetPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PoTuStoronu222/DNS-Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shablin/mtproto-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmrplens/cs-routeros-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsasoft/nsauditor-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/wordpress-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zerdon-me/CyberCensus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheRealNightmare/nightloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyntarvo/EVILGINX-Control-Panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_nmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goksenpasli/GpScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r74tech/virga` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohammadaz2/v2rayConfigsForYou` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadaBurns/bv-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `weisshorn-cyd/gocti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peterhanily/threatcaddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `al4n4n/achilles-heel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivankovic/stop-bots` | GITHUB | IP-Datei 54d alt |
| `23R0534ZXT/kogarasu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Danube-Labs/javv` | GITHUB | Größe: 0 IPs |
| `astukestarr/tikmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samiahmedsiddiqui/http-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeyrb/hass_mikrotik_sms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `middelink/mikrotik-dns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericcornelissen/js-regex-security-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintario/osintario.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alvipan/mikuman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foster-oss/foster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrgluek/passage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IGELHARINE/CDPM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krisiasty/netdev-ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hashgraph-online/hol-codex-plugin-scanner-action` | GITHUB | IP-Datei 14d alt |
| `dennislee928/firmware-research-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevenboyd78/sdsctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulngraph/vulngraph` | GITHUB | Größe: 0 IPs |
| `helmi1987/guest-portal-helminet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohzzn/spambot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Choffolo/spikes402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szzxli/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenzok8/HonkLoom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozerozdas/bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awei-robot/SwiftBan-Community` | GITHUB | Größe: 0 IPs |
| `GeiserX/statix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wangsirco/wharf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isreadyai/isreadyai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `depsilo/depsilo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roqueribeiro/roqueos-shield` | GITHUB | Größe: 0 IPs |
| `VibeWarden/vibewarden` | GITHUB | IP-Datei 241d alt |
| `XD06/proxy-pool-manager` | GITHUB | IP-Datei 183d alt |
| `spellwarden-ai/spellwarden` | GITHUB | IP-Datei 49d alt |
| `yuanshi233/Linux-Printer-SCX-4521F` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `askgina/cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erreur32/LogviewR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zhengyuuuui/Pharos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamed-12-tarek/SentinelAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `do1gmt/hesperos-dx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huxynsys/BruteForceGuard` | GITHUB | IP-Datei 92d alt |
| `BAder82t/CyberMesh` | GITHUB | Größe: 0 IPs |
| `apoorvdarshan/coincide` | GITHUB | Größe: 0 IPs |
| `vesact/mikrotik-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leo-proger/tg-proxy-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `offsetsecurity/cipherhorizon` | GITHUB | IP-Datei 58d alt |
| `240103149-lgtm/sdu_hub_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BKLockly/ShallowEnd-Plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wujiit/qilnmp` | GITHUB | IP-Datei 256d alt |
| `xev777/TrafficBar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nothrovo/Arbiter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xd88dx/afree-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aakui111/UFI001C-Gateway-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaiBowie/bowies-assistant` | GITHUB | IP-Datei 27d alt |
| `Erreur32/BanviewR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fraudlens-io/fraudlens-examples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhisekl2000/IoT_Botnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vishalkhare123/bot-or-not` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FatAstronaut/honey-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulchandra2004/ArcP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshatinnovate-png/Sutradhar-BFSI` | GITHUB | Größe: 0 IPs |
| `yousefrabiee0-oss/intel-nexus-enricher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SOSTRAX/NetScanNotebook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozayyyy/Jargon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedabdellnaser/qabl-ma-tedghat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreaskasper/http-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeremiahandrew033/Honeynet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `logtriage-cyber/logtriage-detection-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amdumdee-labs/global-threat-intel` | GITHUB | IP-Datei 320d alt |
| `DAV0H/threat-actor-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anc29769-collab/local-mirror-dl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Diegoggfd/dio-medusa-brute-force` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subnetsmith/sshfails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkzWilliamzhou/depmend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qwc/tulli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hetaireia/janissary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sidon/vulnerwise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sl4de0day/wide-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fusionAIze/faigrid` | GITHUB | IP-Datei 75d alt |
| `NedualV/lbw-wizard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kcayboen/zero-trust-lab-ztna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tiamaz-Md/zero-trust-private-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Okami111/ZimaBlade-homelab-status-screen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xk11z/xkstyx` | GITHUB | Größe: 0 IPs |
| `rikaaa0928/rog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `longlinecode/russo-ukrainian-front-daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arixstoo/insurance-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szzxli/soc-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svfear/NetProbe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kazuki-0731/tech_news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DAV0H/phishing-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sixbloq/phish-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BayramSanat/portscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rhyru9/Waffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axonwall/axonwall` | GITHUB | Größe: 0 IPs |
| `RedaKarrach/keyleak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmiland/csf-custom-regex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hafizahmadhusnain-tech/iot_vuln_scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KaranParelkar/IoT-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dawensly/aws-honeypot` | GITHUB | Größe: 0 IPs |
| `gaganamg16/SentinelGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aidan-ire/ssh-log-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lysari/bluehat-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `navaneethkrishnan1-TW/threatfox-iocs` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `KevinLGoh/network-intrusion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DHANUSH-PRO11/Phishing-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Moustafa-Abdelmaksoud/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmedHamedShehab/Threat-Intelligence-and-Response-Using-MISP-and-MITRE-ATT-CK` | GITHUB | Größe: 0 IPs |
| `kumudtech/HuntVision-Rebrand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TaiViet1912/SOC-L1-Incident-Investigation-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Crypto90/NovaShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bermudd95/blackridge-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CYBERMED1C/Daily-Bad-Known-Hashes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FreieGestalterischeRepublik/fgr-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dlacksgud11111-tech/news-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wakhidpangestu/vantage-subnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trustsniffer/trustsniffer-security-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonathan1010/CVE-2026-133335` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prettydeath/usdt-freeze-alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `denwilliams/seneschal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harmeetsinha2006/phishing-url-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `missly55/mydfir-email-investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eyals10/PhishLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mattronix7200/MalwardVPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WatchmanHQ/feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonathan1010/CVE-2026-125812` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamhithaKeshireddy/sentinel-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobdillgenger/ai-news-2026-12-07` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simsue-labs/simsue-tank-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vecchiotom/otiosharp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gracefitz83-dotcom/cpp-honeypot-tarpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedelzeaky85/ja-videos-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josam999/EngForge` | GITHUB | Größe: 0 IPs |
| `J-Dudek/ip-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shinx719/IP-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esthernatufe-tech/phishing-email-analysis-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vishalsingh332001-lang/windows-rdp-bruteforce-splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shanova0522/proxy-443-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zzackllack/Ingress-Abuse-Reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Clevis22/cowrie-honeypot-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arxan99/phishing-url-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KshitizNaik2005/Explaniable-AI-for-Malware-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leehourr/Interlock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `b4rtosh/malware-analysis-in-computer-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `synthaea-lab/rules` | GITHUB | IP-Datei 56d alt |
| `bellja96/housecat-zd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangglnuo-art/allswap-crypto-ioc-feed` | GITHUB | Größe: 0 IPs |
| `SARTHAKx07/threat-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashin-06/vibeaudit` | GITHUB | Größe: 0 IPs |
| `mwendajames030-wq/ultimate-flipper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonathan1010/CVE-2026-100397` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anandsekar-404/legal-scope-threat-model` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedzop/usdt-lyd-scanner` | GITHUB | Größe: 0 IPs |
| `NoelLucasIO/ansible-homelab` | GITHUB | Größe: 0 IPs |
| `Amirjam000/TehranCrimesUnity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gustavotome63/desafio1-bruteforce-DIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heyjiya/BruteForceDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarlosHNB/bruteforce` | GITHUB | Größe: 0 IPs |
| `DuyPhuc-hust/Project-IP` | GITHUB | Größe: 0 IPs |
| `vidigaljr/Bruteforce-kali-medusa-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehmetaksy/soc-lab` | GITHUB | Größe: 0 IPs |
| `bury7/Network_Programming_Coursework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ANKIT-LAHIRI/aegis-ndr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samu6392/splunk-ssh-bruteforce-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RohithJoginpelly/soc-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeFexNN/REDLINE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sneharsha001/ccpf-cloud-identity-path-feasibility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `G-amaro/SR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaghaf-404/Pandemonium` | GITHUB | Größe: 0 IPs |
| `christian-posta/aws-credential-broker-agw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dyzdy00-prog/agent-spend-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonathan1010/CVE-2026-104286` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonathan1010/CVE-2026-86218` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mattjgalloway/openclaw-whatsapp-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VioZeroZahar/firewall-for-industrial-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Celegans12/hy450-unchained` | GITHUB | Größe: 0 IPs |
| `subbulakshmit/learn-malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luigiderosa2299-gif/python-keylogger-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `richardokonicha/polinrider-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmirhanEm1r/IoT-ve-u-cihaz-g-venli-i` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeBBell/Modelling-Threat-Landscape-of-Botnets-in-the-Era-of-AI-Simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rewindinity/ditchddos` | GITHUB | IP-Datei 22d alt |
| `ellebeamazing/crawler-agent-signatures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunil-a/ML-Based-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibr3himkhaled/MalGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BoggyMan101/Machine-Learning-Guide-NOOB-MASTERY-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t6971034/safe_browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vasu10-chowdary/Automated-threat-investigation-and-reporting-using-SIEM-assistant` | GITHUB | Größe: 0 IPs |
| `lakhanimanav96/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luigiderosa2299-gif/honeypot-incident-response-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaksimGalatin/longtail-truth-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rasul27/BruteForce-Detection` | GITHUB | Overlap zu gering: 0.0% |
| `W-M-R/rankings-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DahmanCode/AI4CS-Phishing-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jest-Test-Team/ide-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Terryyyds/ssid-for-clash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icedsg/osec-guard` | GITHUB | Größe: 0 IPs |
| `opensource-agent-007/open-source-contributions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redwan-cse/cybersecurity-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gkambl/home-soc-lab` | GITHUB | Größe: 0 IPs |
| `EnasAlnaseri111/Phishing-attack-response-analysis-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unofficialanci/phishing-cl` | GITHUB | Größe: 22 IPs |
| `Enas-787/Phishing-attack-response-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sahilnikam2410/protocol-cinema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/anduril` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RemusRigo/NetScan-VB.NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaoxinghua09-cell/skillgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jrtrpx/envy6000-scanner-internals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Auxxed/omarchy-printer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.clamav.openapiclientutil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MAJIIDMN/agent-economy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trustscoreagent/trustscoreagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlungisi707/fortigate-multi-zone-firewall-utm-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yyyyyyynw/IERG4220Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Altzombie72/grandguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mycodedoesnotcompile2/web3isgoinggreat-csv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kazisohan-cyber/opsvantage-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chartmann1590/ScamRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `savez/nonAbbocco` | GITHUB | IP-Datei 87d alt |
| `vexo-wallet/address-poisoning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valenty-dejar/Identifying_Phishing_Emails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdur4430/baitline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedaKarrach/URLPhishingDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiteQ8/KWTCyberWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `betulaydurmuss/lurelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedaKarrach/mcpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aldofebrian-af/digimasi-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jungmingi-lab/ghost-dependency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedaKarrach/trailhound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `selap-official/selq-selfcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GarciaVillenaLuis/threat-intel-watcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sodejm/cops` | GITHUB | Größe: 0 IPs |
| `Medina-Telemetry-Systems/threat-intel-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rafael-TOZATO/lab-malware-python-ransomware-keylogger-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aetheria-research/kevlar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thekingziga/Update-Center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blkmonday/virtual-soc-ddos-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OOPSpam/oopspam.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romeq/netmore` | GITHUB | Größe: 0 IPs |
| `Ruthvik-Bandari/ArtificialIntelligence-for-Cybersecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imwyvern/agent-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sangeeth-Talluri/honeysnare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Life-Experimentalist/zipCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkzWilliamzhou/withedge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkzWilliamzhou/veilscan-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkzWilliamzhou/taint-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkzWilliamzhou/ghostkey-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secrypta/drain-scan` | GITHUB | Größe: 0 IPs |
| `AlisaBel1/Vulnreport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ntavakol/OSS-Intake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHKDAMSARA/Deb-sec-audit-CLI-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JakubIvacek/vulnerability-report-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nuanu-ai/immunity-core` | GITHUB | IP-Datei 25d alt |
| `Ravexium/linus-ssh-safeswitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plnl/shell` | GITHUB | IP-Datei 33d alt |
| `jomrr/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomvps/server-install-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `milterbilge90-alt/vps-first-hour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rRon1n/vulcan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fulany-xerox/suricata-ips-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StefanKnol/mikrotik-adlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RMDonesa/rmdonesa-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gminos/NucleoISP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peterhagelhof7-cmd/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RMDonesa/LazyPortalThemes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RMDonesa/Lazy-Portal-v7-RMTheme-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RMDonesa/JuanfiMessengerChat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pingomni/radiusone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JNP101/kku-dorm-autologin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netdefense-io/NDCLI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netdefense-io/scoop-bucket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netdefense-io/repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netdefense-io/NDAgent` | GITHUB | IP-Datei 79d alt |
| `MVulcansTrace/VulcansTrace_Linux_Edition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maksym-Ototiuk/ansible-role-nft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NorthenCedar/pi-campus-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PabloIan92/mcp-isp-network-auditor` | GITHUB | Größe: 0 IPs |
| `rafaeldevnetwork/multivendor-network-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LokiProxy/proxy-provider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t-403/ddcti-2-json` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidRamPari/centinela` | GITHUB | IP-Datei 42d alt |
| `sahilnikam2410/detection-rules` | GITHUB | IP-Datei 70d alt |
| `mpea3/security-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sahilnikam2410/silent-operator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fuysaal/fuysaal.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flynn-panhavan/cve-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mattiapertusati/active-directory-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kibet-Cleo/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XmirloX/phish-header-dissector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsarihan/reconharness-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsarihan/reconharness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mariamiwant-stack/servscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohamed-elgypaly/auto-nmap-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirillastashin/email-auth-checklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ALAIN-NG/go-portscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `88kbleirad/GoShiSen-Enforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vraxxadefenses/vraxxa-defenses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wh1teHatUn1c0rn/ScanMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashkaevala/bounded-pscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mp-dc/pscan-bounded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandroleid/RedScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ring3labs/procray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hgoci/bounded-port-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `betulaydurmuss/portscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datouy/netmon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreynovikov/nmap-static` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iobica/pscan-bounded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vdspb/pscan-bounded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mr-dieggo/PICIR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jayveervasava/CP-DFIR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lead788/korean-ip-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/ETFs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipdaili147/chained-proxy-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FilippPod/cti-rmas` | GITHUB | Größe: 0 IPs |
| `sahilnikam2410/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frida/frida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firezone/firezone` | GITHUB | Größe: 0 IPs |
| `ptswarm/reFlutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baalmor/cve-ape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `retracedhq/retraced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `99designs/aws-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquasecurity/trivy` | GITHUB | IP-Datei 420d alt |
| `codeyourweb/fastfinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `selefra/selefra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaproxy/zaproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/owasp-mstg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bridgecrewio/checkov` | GITHUB | IP-Datei 1097d alt |
| `marshyski/sshwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khadinxc/Sigma2SPL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baidu/openrasp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lunasec-io/lunasec` | GITHUB | IP-Datei 1420d alt |
| `zeroq/amun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty-ferris-club/shellclear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenSOC/opensoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrapheneOS/hardened_malloc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepfence/SecretScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudsecurelab/security-acronyms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simsong/tcpflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtpereyda/boofuzz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `USArmyResearchLab/Dshell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepfence/ThreatMapper` | GITHUB | IP-Datei 896d alt |
| `nbs-system/naxsi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evilsocket/opensnitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TefaMSL/devops-homelab-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedaKarrach/distributed-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fenrir717/sentinel-ha-soc-lab` | GITHUB | Größe: 0 IPs |
| `vedant-rajput-dev/wazuh-soc-threat-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LemonSmile1988/sg-license` | GITHUB | Größe: 0 IPs |
| `inverse-inc/packetfence` | GITHUB | IP-Datei 174d alt |
| `Giedel/latentspace-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brianoflondon/v4vapp-backend-v2` | GITHUB | IP-Datei 665d alt |
| `Develata/AI-Barking` | GITHUB | Größe: 0 IPs |
| `CTSRD-CHERI/cheribsd` | GITHUB | IP-Datei 3656d alt |
| `OneUptime/oneuptime` | GITHUB | Größe: 0 IPs |
| `TracecatHQ/tracecat` | GITHUB | IP-Datei 63d alt |
| `solanyn/home-ops` | GITHUB | IP-Datei 413d alt |
| `cozystack/cozystack` | GITHUB | IP-Datei 94d alt |
| `Voccccc/NeoBlue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enjammark/biznexa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0thernes/0thernes-research-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RishabhPande/GNN-fraud-ring-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gofur12/nebula` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chili1444tonsils/Pastebin-Scraper-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sarthak09Badola/soc-incident-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kamilmohsinn/QuickPOS-1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shreyashhingane/Customer_Segmentation_Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smyrna-pergamum/web-design-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plxnetarium/plxnetarium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Under-Research-Labs/SNAGLINE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xaleh/gumgumfight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `purplesectools/ModelX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viztabviz-lab/rescene-now` | GITHUB | IP-Datei 50d alt |
| `ASCoding11/ASCoding11.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MustardSeedNetworks/seed` | GITHUB | IP-Datei 64d alt |
| `iahmadezzat/sfdesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oozila-official/Oozila` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `immodi/chess-trainer-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MRSIAVASSHIRBOT/MR_SIAVASH_HUB_AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `majorcontext/tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaacenter/G` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ech2corrosionrrd/w3ir-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iannini25/open-security-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkozik/weewxrtlsdr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mylxsw/flutter-agent-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tahtah2020/science-island` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmethox/Morphing-Rovers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohelreal/Caller-ID-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reinathanajah/SaveMyMusic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jarvimix/toothfairy3-registration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asutorufa/oort` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yskew-research/redzaap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RatuleBin/asia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `memeosu/FutMorning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mikale4/overlord-new-world` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `briannguyen86/antigravity-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `starmoor/FaceRotate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phosphorhouse/wiretok` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fedemedinilla/applied-ai-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `otomatty/stella` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obligate-8-deader/Honeycomb-Community-Edition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `martinvibes/Shroud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vfx-compositor/no-more-manual-retime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CircleAround/arata` | GITHUB | Größe: 0 IPs |
| `ZodandSons/northwind-maintenance-with-user-session-login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bkbatchelor/skills` | GITHUB | Größe: 0 IPs |
| `kiranss7/Portfolio-Kiran_SS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klar-run/klar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ritik125V/Putman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehboii/Orion-THE-IDE--` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StoveCode/Deckfux_OpenTCG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `partha2234/partha-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonameolsson/nightjar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cghelp/containerwatch-sbom-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trillion-X/trillion-workshop` | GITHUB | Größe: 0 IPs |
| `yusufjohn-shaik/AEGIX` | GITHUB | Größe: 0 IPs |
| `bryansgue/moving-deck-landing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mfsaglam/mindrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rualens/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r06u3-004/soc-yuva-internship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vibeshmourya/vibeshmourya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DACdigital/Estimate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gokhankelebek/opdown-fc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksn199ms/SkillGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tranhl/helio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChonaCio/Thoth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Meenakshy121/wazuh-grafana-soc-operations-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sheran-Randika/UtilitySense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netleader/stereotype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonasbader7/Portfoliopage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aterfax/Vibe-sneaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tarundeep1357/repolens` | GITHUB | Größe: 0 IPs |
| `andygargol2010-afk/tradesim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zevo-community-teams/zevo-community-teams` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slvrch/customer-churn-risk-prediction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Graphrt/graphrt-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vlang/zed.v` | GITHUB | Größe: 0 IPs |
| `Roboparty/Robo-OS-imager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takJohn/street-fighter-battle-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saransh-Jainbu/nestnas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinkerologie/ha-unifi-insights` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Perpetuator-LLC/flow-wow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Supa-Media/context` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raoatifshad/cmssw-aiassistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zollo/certainly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prezmc/webphoto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anuragtiwari-agt/Nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Savi-Swar/exchange-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeywoodGeblomi/fbs-gyro-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maximiliano-olmos-developer/maximiliano-olmos-developer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arsyad0711/seminar-TNI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bintafeln/bintafeln` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markeljan/anonl-chat` | GITHUB | Größe: 0 IPs |
| `SwollenUvula/bulwark` | GITHUB | Größe: 0 IPs |
| `JackStar6677-1/Axiom` | GITHUB | Größe: 0 IPs |
| `kashaff-codes/apollo-m` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishioni/homelab-ops` | GITHUB | IP-Datei 1090d alt |
| `Zubair-hussain/Sightline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utkarshkhasgiwale/EmbedScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sireadell/telegraph-adapters` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dreamkinRU/drmAIcu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albayrakemre-cloud/reading-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArcheniSk/codebolt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adithyanalla-ai/asavv2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parijat007/parijat007.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heimdallfund/Heimdall` | GITHUB | Größe: 0 IPs |
| `niranjanamarapu/CloudGraphAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlicanKaya192/Skeptic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EnzoT454/OptiMeal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Huckcity/cuerunner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SEKOIA-IO/automation-library` | GITHUB | IP-Datei 236d alt |
| `BlackPhoenixSlo/leakscan-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `udaysharmadev/Gravitas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agenticDraft/json-to-accessible-pdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rualens/rualens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `delimits84698tingling/Skyclimbers-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grg914/Far-Cry-4-Enhanced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tff27/LaneFight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apeters1971/cephfs-tiering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chengyu-guo/Family-sharing-usage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usteph1234/immich-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolcady/Memobot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IT-Space-ltd/SpaceNetMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saimskywalker/lumenparty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuhammadAsharKhan/CRM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foosint/road-alerts-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `designanywhere-llc/designanywhere` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `purrieie/troocro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yo-le-zz/ruwrite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yavuzhan-kilic/kapikulu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `missaouiomar/ai-incident-response-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mizan-corp/Mizan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `funkysys-org/permesso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `payaswini126/noori-clone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kris1027/BeStats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deimos2002/face-adv-robustness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GHLists/new-npm-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevinelong/harness-lab` | GITHUB | Größe: 0 IPs |
| `rORrEtboLt/MyFiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotFibonacci/crosbyconfigurations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Perfect-29/Partha-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberSarvesh/Munshi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dasdadassadwt/geileraddons-26.2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lalithyaraavi/hostilehost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salgueroreymond2-tech/Engrain-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joel0701/trade-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pocketagent98-ai/Game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MidknightLN/BDO-Solare-Overlay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kartiksharmaofficial29-create/Yonko` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yigitcemakbas/Handback` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umutluberra-7/assignment9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iTzEmany/FreeKmusic` | GITHUB | Größe: 0 IPs |
| `votecoffee/Studio5000Emulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KaySenior/Solins-RAG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `northgraindata/dsui-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vishnuvd45/codereview-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JasXTD/Rocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaetimeBot/grid-runner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vertex-pan/ironhearth-raid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliNazar-111/BIM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NaMax66/jungle-chess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drilemoz/UaiSentinela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WrenchSploit/WrenchSploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngkmsn/PRJ3_LogisticPlatform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gesugao-san/scoop-bucket` | GITHUB | Größe: 0 IPs |
| `Minato95-ayu/Noteer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dimfall/dimfall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arxan99/log-anomaly-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JuliaLang/SecurityAdvisories.jl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `404SecNotFound/Keymaker-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Darkiee12/effecord` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asanorok4650-netizen/FFBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nando00/juan-realtor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wellsey001/Rudder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tel9980/stocknote-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gspeier/vbhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mithril-lang/mithril-lang` | GITHUB | Größe: 0 IPs |
| `St1viG/BoothBait` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socwexler/plataforma-soc-Alertas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxygen-pure/TB522FU-UEFI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kavymakhesana07-droid/kavymakhesana07-droid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Artex09/poc-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dabajephthah1-svg/Rep-counter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikarys/Basile` | GITHUB | IP-Datei 27d alt |
| `synthaea-lab/agent` | GITHUB | Größe: 0 IPs |
| `patrickreidy6/opencode-defaults` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gunasaikrishna/GSRTechnoCraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mxrtins04/soroban-authscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruichina/dsh-stock-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mertgoevse-wq/TegraNova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KUNDURUHIMANEESHREDDY/composer` | GITHUB | Größe: 0 IPs |
| `Towfienes/Rustle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dry-Earth/ace5PRO-Kernel-Autobuild` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RozoAI/rozo-checkout-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sushanth-Jakkani/tata-play-subscriber-retention-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Meetostikku/pyite` | GITHUB | Größe: 0 IPs |
| `karterisg/CryptLock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevinarussell/foss-accountability` | GITHUB | Größe: 0 IPs |
| `nih-niddk-mbs/r-elegans` | GITHUB | IP-Datei 28d alt |
| `bernardovazm/urletc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merimenjason/dora-enzo-arcade` | GITHUB | Größe: 0 IPs |
| `LeiGaoRobot/iron-vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omerdogan16/qml-pretraining-diagnostics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LouaySaidani/aws-cicd-security-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scoplen/proto` | GITHUB | Größe: 0 IPs |
| `monislabs/coordinator` | GITHUB | Größe: 0 IPs |
| `1823774778/wifiroam-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/spectre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedmorgan86/gymeg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dikeckaan/mu300-linux` | GITHUB | IP-Datei 40d alt |
| `Ma7moud-Mansour/VoiceLink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratitdedhia/PadhaDo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hope2333/NekoOLMR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jlthompson96/ATLAS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oscarosk/haq-claim-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hass-nation/Polymarket-CLOB-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhanuskarthi/Hydramind` | GITHUB | Größe: 0 IPs |
| `rabefabi/grocy-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juaanmgg/hawksift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Henrique1601/SkiilsToIAs` | GITHUB | IP-Datei 9d alt |
| `Rachit-P/llm-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DefNotALemon/tracklayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vuhuudo/virtual-paradise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Graylog2/graylog2-server` | GITHUB | IP-Datei 1358d alt |
| `MiloszPiekarski/crypto_inteligence_app` | GITHUB | Größe: 0 IPs |
| `ArhaanB24/gpu-collab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielrss139-commits/aegobarber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webtools-dotcom/Saavdhan-Campus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UCSLabs/mailcraft` | GITHUB | Größe: 0 IPs |
| `sven353/mulfinger.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowrulesentertainment-oss/podcasting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minhllk24/SAP-to-Vietnam-Traceability-Bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `systemslibrarian/crypto-lab-hidden-bit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheParasCoder/Auto-Jobs-Application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djuka6/negalink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Senkiro/chie-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mofifoluwa-ade/Bridle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amatarieh/server-stats-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kurokai-kun/caelaris-linux` | GITHUB | IP-Datei 68d alt |
| `aidynbagatema/test_project_abt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbraveyoung/openstage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KTKAW/rank4-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grumby42/dfir-trainers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luanagvncalves/lucrescente` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Roshan9618/restaurant-pro-advance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aex-3-14/QALQON-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ApexStudiosOfficial/Apex99` | GITHUB | Größe: 0 IPs |
| `dbykadorov/morrowind-ue5` | GITHUB | Größe: 0 IPs |
| `Yokatali/Web-Lab9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M45732/roblox-garbage-man` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NBILITY-HOME/TELIOS_RELEASES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaxxchen003/muse-use-cases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxlestage/VYRON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jammyfu/reverse-engineering-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ainatechnologies/relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hndx07/Rutusmaps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadhamoud/zyenos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blandest-liner22392/Curious-Sorceress-Grimoire-Of-Sex-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priyanshipanja/StreamPulse-Anomaly-Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prathamg007/SPCUP2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jguillevic/brumeval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatoCrazy2/LazUs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azzinder/Erevos` | GITHUB | IP-Datei 37d alt |
| `igevin/mHost-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevSagar007/marstark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/headwind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wkangg/link-shortener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cristiangirlea/jobpilot-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebbycorp/agent-summary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bromenie2026-commits/Cointracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s4chin-coder/vendorguard-ai` | GITHUB | Größe: 0 IPs |
| `KomalDeep355/Bhoomi-Bandu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adolfogonzalez/ardoq-evergreen-aac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmyoTyyy/folio-pages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NgGuanZhe/FileGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aimerhuang/Jogeoai.Api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yotashibrunner/blackswampfablab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mike10010100/elections-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bluecollardev/comfy-workflow` | GITHUB | Größe: 0 IPs |
| `ZaneL1u/share-your-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rishab830/TextSecure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AI4Collaboration/SwarmCyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frostbyrne/grokking-stability-replication` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RECTOR-LABS/lpverdict` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShwetaDKokate/Customer_Segmentation_Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pumpyy38-gif/jobino` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alchemist-Aloha/tb322fc-archlinux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMartynov/mcp-vulnerabilities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityakaldhone09/adityakaldhone09` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `citie114514/xaga-windows-arm64-kvm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksco92/my-dev-team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdatdo0601/fleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clickbytes/RELIVE` | GITHUB | Größe: 0 IPs |
| `gcorreale/bizplan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MStrick1/ringlink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Steuten-IT-Solutions/project-cockpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0gsy/hydromart-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `destrylord-code/Mtaa-Fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makov-dev/Repository-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdul-Rafe8311/inNout-detection` | GITHUB | Größe: 0 IPs |
| `deliciousmonster/crewkit` | GITHUB | Größe: 0 IPs |
| `ArthurS357/LuaTools_Amethyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Volatella/antColony-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/verdict` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natalivm/design-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RyouDYFZ/RecognizeMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kapil4457/DocuSama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leobrqz/argos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trooperthorn/ha_Int_soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huuducbkb/game-hong-duc-lam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotime1/claude_todo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mosessatriyo23/vteki-customer-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `princekxshyap/princekxshyap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justinkworkman/structured-exchange-language` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miiiereDev/real-night-terrors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patrykorwat/typed-decision-spec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DHard4114/depok-thermal-3d-webgis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `croissantsam/bipbip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xi3ju/SecureNet-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guacsec/trustify` | GITHUB | IP-Datei 356d alt |
| `exynos5420-legacy/5420Xnu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tereno-xyz/nami` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelLHuber/dszig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GravityyStudio/Gravityy.Studio` | GITHUB | IP-Datei 55d alt |
| `Kausty005/ZTNA-sentinal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `protocodus/virtual-instrument-respira` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wh2ty/NekoWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alishahid003-droid/gem-alert-s1c` | GITHUB | IP-Datei 37d alt |
| `Andrea-lyz/dolby-pjz110-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justin-small/Relay` | GITHUB | Größe: 0 IPs |
| `pdez90/methane_AMMBEC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samizdatproject/chequebook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legroomshieing40687/Midnight-Channel-Revival` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sakinmia93/botmatrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nightloom-dev/Cordon` | GITHUB | Größe: 0 IPs |
| `thekiller778/my-first-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `protocodus/virtual-instrument-reboot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ariskyr/ariskyr.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chid617209-diviner/Away-From-Home-VN-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Astyrix/kalshi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxwolf360/leonof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DustyStudy/aws-org-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exynos5420-legacy/lk2nd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abut93390-jaundice/Online-404-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohan2pt0/ai-cloud-cyber-range` | GITHUB | IP-Datei 55d alt |
| `socialreins/brain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mingmingzhichu/hotdogb-mainline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salma1804/fedTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `levin1337/java-25-on-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LetramChi/kofxi-port` | GITHUB | Größe: 0 IPs |
| `0xincainsider/dorktool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devesh-Prasad-Tiwari/Intelligent-Video-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zerwiz/ymir` | GITHUB | Größe: 0 IPs |
| `MLTQ/Squidling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaniloDalessandro/quizzical-brain-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobbenWijanathan/atlus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartrumb/edgefetch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GraderGamer2/GG2-s-1.12.2-Minecraft-Celeritas-Specifically-For-My-Hardware` | GITHUB | Größe: 0 IPs |
| `nickconway/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minibike522wilds/EXODUS-Leaked-Dev-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dafeiyu-muse/SonicRoute-Changelog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dumaTd/tp-link-tl-wn722n-v2-v3-kali-driver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peej11/homelab` | GITHUB | IP-Datei 149d alt |
| `ncd03-nb/NTFlashTool_Public_Realease` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gccodesai/cve-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moonetix/rewards-site-starter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mannyabreu92-hub/Abremo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `macdadyj/lojo-mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssahilkhan/q-guadrail-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tivrin/global-remote-jobs-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedLnx-dev/redlnx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pondsi/FWArmy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Na6our/adjustable-dc-power-supply` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kwinkich/inkcrate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miro93/datashare` | GITHUB | Größe: 0 IPs |
| `5wi5wi/RBU-Rust-Bulk-Uninstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `briandfoy/cpan-security-advisory` | GITHUB | IP-Datei 1024d alt |
| `AlDroid007/agent-crash-test-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Niraj21-star/guardrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josam999/cvforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootlyhq/terraform-provider-rootly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clobber171188choicer/As-One-We-Survive-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angesh3/from-my-desk-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmbarcOS/embarcos-base` | GITHUB | Größe: 0 IPs |
| `beer/moltfi-track-record` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skyphusion-labs/common-thread` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparxy0001/TataPlay-Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ankita-Gajera/tokenlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `felixbrandt63/dev-Projects-playground` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colonels7juncoes/WTF-Waifu-Tactical-Force-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freebsd/freebsd-src` | GITHUB | Größe: 0 IPs |
| `konradkolodzj/iron-arsenal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jinllllll/ask-peter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DIYgod/pinky` | GITHUB | IP-Datei 28d alt |
| `kooks-arraign783/Belmonts-Curse-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rayyanz/CS5005_G14_E4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohi-s/orbit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `govindmaddala2107/microservices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruzickap/container-image-scans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrew201456/remoteconnect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EpicKitten/git-reflector` | GITHUB | Größe: 0 IPs |
| `samsec02/tile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harismawan/axle` | GITHUB | Größe: 0 IPs |
| `Meito-ai/katana-sdlc-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmedHamedShehab/Zeus-Banking-Trojan-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmarc-analyzer-net/dmarc-analyzer-net.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markisrt4/forge-ci` | GITHUB | Größe: 0 IPs |
| `mrmahbubur/MRS-IPTV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threatwatch0x/threatwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirtanbhatt10/kirtanbhatt10` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cuihairu/cockpit` | GITHUB | Größe: 0 IPs |
| `Shaadalam9/display-properties` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legabgob/nixos-config-vibe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mappings-copings-1145/Void-Diver-Escape-From-The-Abyss-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vector897/A2R-PaymentPolicy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timescale/rsigma` | GITHUB | IP-Datei 125d alt |
| `powerdeblack/paper-trail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryunae/engram` | GITHUB | Größe: 0 IPs |
| `glazeenjoy65170/Tempus-Triad-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wh1teHatUn1c0rn/Email-Scrapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Babar/dail-scrub-back` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oplp-L/ai-shuiyun-poetry` | GITHUB | Größe: 0 IPs |
| `ammaarquadri/PTR-HR-Showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wh1teHatUn1c0rn/WinPrivAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jkvzin/Solar-Automata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vis6473/Comptia-Study-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pushkar0997/PravahaQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazirovzafarjon/hr-resume-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csvkse/LWT` | GITHUB | IP-Datei 35d alt |
| `guidocauli/datapipe` | GITHUB | Größe: 0 IPs |
| `pragathispattar-ctrl/Customer-Churn-Prediction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdministratorEX/no-flag-secure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai-on-gke/agent-infra-benchmarking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oaatiq/FluxTV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m5agent/agent-work-logs` | GITHUB | Größe: 0 IPs |
| `GiovanySantos/og-lab-be` | GITHUB | Größe: 0 IPs |
| `febriosein/premieoro-uno` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeisureLinux/lore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tackel0/affentrader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QuantoChat/quanto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzk/MeetingAlert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oblien/openship` | GITHUB | IP-Datei 33d alt |
| `Fusing14/RemoteControler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boutetnico/ansible-role-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scottskying917-spec/claude_pixel_mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flatshift/recursa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wahyu516/elang-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `terracenetworks/terrace-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snoopy82481/home-cluster` | GITHUB | Größe: 0 IPs |
| `MikesRuthless12/freally-wavelyne` | GITHUB | Größe: 0 IPs |
| `berkkarahan/review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kezuko/sft-rl-alert-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonare/harrbjorn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blawesom/awsom-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpicyDaemon/OpsMender-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thaynes43/haynes-ops` | GITHUB | Größe: 0 IPs |
| `petikvx/crackme-writeups` | GITHUB | IP-Datei 108d alt |
| `PeshoVurtoleta/lite-utils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yuvika687/cybershield-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhyanrajbangera/digital-trust-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dadge/vaelorn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zisaac2400-hue/Gust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shravani-s-02/chipseq_runx1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santosh-4788/Seekho_English` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zachlatta/intelligence` | GITHUB | Größe: 0 IPs |
| `Carlos17112002/Agenda_Demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TrueRelevance/hephaisto` | GITHUB | IP-Datei 97d alt |
| `takahirox/snes-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maycockwollam-netizen/Kinetic-Sdk-agents-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bowslicegames/SPIRAL-Streamlined-Processing-Interface-for-Runtime-And-Libraries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIark-humans/AIark-humans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bisso92700-star/testporte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vertex-Systems-Network/wpessential` | GITHUB | IP-Datei 47d alt |
| `schaefchens/faith-invaders-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buildwithrishabh/Event-Driven-Payment-Gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhisaxenalko/facility-crag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanJ210/AFK-Raiders-Online` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ionfury/homelab` | GITHUB | Größe: 0 IPs |
| `selahadinosman45-svg/airport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rkcth/NimbleNewt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hackclub/halflife` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AncientMystic/TheHive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `INFOKOM-KI/Wazuh-MCP-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,791 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,034 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,565 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 893 | 6.2% | 60 | 2026-07-04 |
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
| `pourih_pfs_servers_list` | GITHUB | 1,459 | 4.9% | 10 | 2026-12-06 |
| `ian_lusule_proxies` | GITHUB | 2,977 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 392,000 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,887 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 315,002 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 768 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,703 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 11 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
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
| `cercatrova21_blocklist` | GITHUB | 9,814 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,673 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,718 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,946 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,460 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,130 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 215 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,810 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 990 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,281 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 559 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 574 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,789 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 349 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 40,093 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,839 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,237 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,056 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 391,290 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,601 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 224 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 142 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,881 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,105 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,498 | 2.4% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 179,919 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 132 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 858 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,146 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,772 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,726 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 1,935 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |

---
*Generiert: 2026-12-07 17:24 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.5 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 5.7 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 7.9 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,375 |
| 3-Vorfilter | 7,889 |
| 4-Pruefplatz | 1,886 |
| 5-Bewertung | 964 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 349 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 310 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 165 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 82 |
| 1-Suche | Ausschluss-Stichwort 'country' | 68 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 56 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,261 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,885 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 808 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 398 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 216 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 177 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,886 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 766 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 97 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 65 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 12 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 11 |
| 5-Bewertung | ANGENOMMEN | 6 |