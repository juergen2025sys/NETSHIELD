# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 14:12 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 1 |
| Kandidaten gesamt | **13061** |
| davon GitHub (Topics+Code) | **12891** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2222** |
| Tools/Libraries vor Eval gefiltert | **587** |
| davon Hard-Reject (awesome-Liste etc.) | **219** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6917** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **373** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **373** |
| davon angenommene Repositories | **3** |
| davon abgelehnte Repositories | **370** |
| Neu angenommene Feed-Dateien | **10** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **175** |
| Abgelehnte Repositories (dieser Run) | **370** |
| davon GitLab abgelehnt | **1** |
| Feeds gesamt (aktiv) | **185** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **173421** |
| SQLite-Refresh-Cache-Hits | **173/181** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **323** |
| IP-Datei veraltet (>21d, Proxy >5d) | **32** |
| Falsche Größe (<30 / >2,000,000 IPs) | **14** |
| Sonstige | **1** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `kraloveckey_ipsets_blocklist_myip_full` | [kraloveckey/ipsets-blocklist](https://github.com/kraloveckey/ipsets-blocklist) | GITHUB | 198,010 | 2.0% | 0.0% | 0 | 🆕 NEU |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | [kraloveckey/ipsets-blocklist](https://github.com/kraloveckey/ipsets-blocklist) | GITHUB | 144,545 | 0.1% | 0.0% | 0 | 🆕 NEU |
| `kraloveckey_ipsets_blocklist_myip` | [kraloveckey/ipsets-blocklist](https://github.com/kraloveckey/ipsets-blocklist) | GITHUB | 1,099 | 57.6% | 0.0% | 0 | 🆕 NEU |
| `configserverapps_service_blocklists_blacklist_15d` | [ConfigServerApps/service-blocklists](https://github.com/ConfigServerApps/service-blocklists) | GITHUB | 43,203 | 54.2% | 0.0% | 10 | 🆕 NEU |
| `configserverapps_service_blocklists_threat_intelligence` | [ConfigServerApps/service-blocklists](https://github.com/ConfigServerApps/service-blocklists) | GITHUB | 29,161 | 37.3% | 0.0% | 10 | 🆕 NEU |
| `configserverapps_service_blocklists_ssh_1d` | [ConfigServerApps/service-blocklists](https://github.com/ConfigServerApps/service-blocklists) | GITHUB | 5,059 | 77.1% | 0.0% | 10 | 🆕 NEU |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | [ClaudiusDecimius/ioc-ipsets](https://github.com/ClaudiusDecimius/ioc-ipsets) | GITHUB | 12,572 | 60.6% | 0.5% | 0 | 🆕 NEU |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | [ClaudiusDecimius/ioc-ipsets](https://github.com/ClaudiusDecimius/ioc-ipsets) | GITHUB | 3,091 | 10.1% | 0.0% | 0 | 🆕 NEU |
| `criticalpathsecurity_zeek_intelligence_feeds` | [CriticalPathSecurity/Zeek-Intelligence-Feeds](https://github.com/CriticalPathSecurity/Zeek-Intelligence-Feeds) | GITHUB | 509 | 78.4% | 0.0% | 407 | 🆕 NEU |
| `scriptzteam_tor_snowflake_collector` | [scriptzteam/Tor-Snowflake-Collector](https://github.com/scriptzteam/Tor-Snowflake-Collector) | GITHUB | 41,900 | 1.4% | 0.0% | 1 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `cbuijs/hagezi` | GITHUB | Identischer Inhalt wie configserverapps_service_blocklists_blocklist |
| `today-tech/today-infrastructure` | GITHUB | IP-Datei 323d alt |
| `iorate/ublacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruddernation-Designs/Adobe-URL-Block-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipverse/as-ip-blocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djkurlander/knock-knock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirrormode/mirror-softcnkiller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gardenfence/blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greyhat-academy/lists.d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reginald-Gillespie/Spotify-AI-Band-Blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sun-lite/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VibeTensor/attestix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rainbowdashlabs/reputation-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strongtz/edl-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prometheus-community/fortigate_exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheTaylorLee/AdminToolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fortinet/fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dr4gon123/flasi` | GITHUB | IP-Datei 210d alt |
| `40net-cloud/fortinet-azure-solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bl4ko/netbox-ssot` | GITHUB | IP-Datei 15d alt |
| `AsBuiltReport/AsBuiltReport.Fortinet.FortiGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshaymane920/pyFortimanagerAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Reverse-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stamparm/maltrail` | GITHUB | IP-Datei 25d alt |
| `ayoubfaouzi/al-khaser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CalebFenton/simplify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch0pin/medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cecio/USBvalve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strazzere/anti-emulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasThelen/Anti-Debugging` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sadpainy/Stuxnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rf-peixoto/phishing_pot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-dep-scan/blint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0n1cOn3/FluxER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricksonAtHome/blackeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phishingclub/phishingclub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d-Rickyy-b/certstream-server-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t4d/PhishingKit-Yara-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OspreyProject/Osprey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rivetternregard/acid-test-osint-scam-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beelzebub-labs/beelzebub` | GITHUB | IP-Datei 86d alt |
| `markets/invisible_captcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shmakov/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiskyMH/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulnix0x4/a-better-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tcotl/AgentCapture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataDog/HASH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DorianChn/shanchuanzhi-agent-canary` | GITHUB | IP-Datei 50d alt |
| `dynatrace-oss/koney` | GITHUB | IP-Datei 335d alt |
| `diamondrubinny/Norea` | GITHUB | Größe: 0 IPs |
| `hedgerow-dev/coldframe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tracebit-com/turingpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adanalvarez/HoneyTrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lithnet/access-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akari-sora/synology-nas-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f6-dfir/Ransomware` | GITHUB | IP-Datei 6d alt |
| `privtools/ransomposts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyprizel/testcookie-nginx-module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x00ctrl/CyberSec-Books` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lance0/prefixd` | GITHUB | Größe: 0 IPs |
| `MrGoofyDev/ZX-DDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endend2003-cmd/Tactical-Matrix-Console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Art-of-Hacking/h4cker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gallopsled/pwntools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomi-sec/PoC-in-GitHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xairy/linux-kernel-exploitation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwrt-xiaomi/xmir-patcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RootMyTV/RootMyTV.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AabyssZG/SpringBoot-Scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FrizzleM/SideInstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `david942j/one_gadget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pcaversaccio/reentrancy-attacks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ycdxsb/PocOrExp_in_Github` | GITHUB | IP-Datei 1350d alt |
| `DataDog/KubeHound` | GITHUB | IP-Datei 789d alt |
| `throwaway96/slopbro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firefart/stunner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nerdsinspace/nocom-explanation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuator/Android-Security-Exploits-YouTube-Curriculum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SIA-IOTechnology/Kittysploit-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FDlucifer/Proxy-Attackchain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xsscx/fuzz` | GITHUB | IP-Datei 3912d alt |
| `struct/isoalloc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spatie/laravel-honeypot` | GITHUB | IP-Datei 79d alt |
| `rickyfazaa/MySPAMBot-OTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Charcoal-SE/SmokeDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `katlogic/solana-arbitrage-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | IP-Datei 23d alt |
| `CristianHilerio25/spam-mail-detector-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codedByCan/Fast_Sms_Bomber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dra-Ganzz/Premium-Call` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickurt/laravel-akismet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/php-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arabhacking/mo-tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonPointer/uBlacklist-Subscription` | GITHUB | Größe: 1 IPs |
| `Ashif4354/StreamStorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Probesys/agentj` | GITHUB | IP-Datei 446d alt |
| `selimfirat/pysad` | GITHUB | Größe: 0 IPs |
| `ubc-provenance/PIDSMaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pwnzer0tt1/firegex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nextcloud/suspicious_login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Problem99-io/kodeblue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cedricbonhomme/pyHIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m1ndl0ss/DuckyFence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `future-architect/vuls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lintsinghua/DeepAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awarexone/Agentic-Bug-Hunter` | GITHUB | IP-Datei 37d alt |
| `commixproject/commix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zan8in/afrog` | GITHUB | IP-Datei 336d alt |
| `vulnersCom/nmap-vulners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Armur-Ai/Pentest-Swarm-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kritt-ai/open-kritt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MegaManSec/SSH-Snake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xSteph/pentest-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sec-labs/0security` | GITHUB | Größe: 0 IPs |
| `attify/firmware-analysis-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwisiswant0/crlfuzz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xalgorix/xalgorix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artifact-keeper/artifact-keeper` | GITHUB | IP-Datei 6d alt |
| `ASCIT31/Dark-Moon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vigolium/vigolium` | GITHUB | Größe: 0 IPs |
| `erkamyaman/safe-anything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nealbridges/VulnHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hevnsnt/CVEngine` | GITHUB | Größe: 0 IPs |
| `opentrap/opentrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eraser-dev/eraser` | GITHUB | IP-Datei 1402d alt |
| `SHAdd0WTAka/Zen-Ai-Pentest` | GITHUB | IP-Datei 267d alt |
| `nmatt0/moria` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agentgg-dev/agentgg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmatt0/mithril` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sresarehumantoo/ARTEX-CC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanviet12/vbsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sec-labs/foxguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sspsec/Scan-Spring-GO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `403errors/repomind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Corgea/Sighthound` | GITHUB | IP-Datei 36d alt |
| `Amal-David/keyleak-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Secrover/Secrover` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awarexone/public-skills-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akha-security/akca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Agent-Field/sec-af` | GITHUB | IP-Datei 101d alt |
| `mkbhardwas12/pwned-deps` | GITHUB | IP-Datei 208d alt |
| `Fazmin/cve-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootdr-backup/Reconner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lambdasec/frame` | GITHUB | IP-Datei 30d alt |
| `vinceAmstoutz/symfony-security-auditor` | GITHUB | IP-Datei 31d alt |
| `frendysanusi/agent-pentest-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `N45HT/XSSRush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juliensimon/cache-commander` | GITHUB | Größe: 0 IPs |
| `xiabai2008/ruoyi-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaivyy/perseus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ernest-Kosmatko/Netrecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KKloudTarus/synapse-ce` | GITHUB | IP-Datei 65d alt |
| `limbowatch/limbowatch` | GITHUB | IP-Datei 24d alt |
| `solanabr/auditor-skill` | GITHUB | IP-Datei 35d alt |
| `halilkirazkaya/pentester-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duriantaco/ravage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sergiomarotco/Network-segmentation-cheat-sheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baidu/openrasp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-sec/ansible-os-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RustScan/RustScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iBotPeaches/Apktool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty-ferris-club/recon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepfence/SecretScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apache/incubator-spot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kurolabs/stegcloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConradIrwin/dotgpg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cossacklabs/themis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/rekall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UDcide/udcide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Storyyeller/enjarify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxgn-kd01/react2shell-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gamelinux/passivedns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nxgn-kd01/shai-hulud-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `51j0/Android-Storage-Extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `segmentio/chamber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ir193/AMExtractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khast3x/Redcloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rfunix/Pompem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaproxy/zaproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kai5263499/container-security-awesome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v8blink/Chromium-based-XSS-Taint-Tracking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nbs-system/naxsi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dtag-dev-sec/t-pot-autoinstall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `curiefense/curiefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bountyyfi/lonkero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaplanelad/shellfirm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rozgo/anevicon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StackExchange/blackbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/owasp-mstg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trustedsec/ptf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fingerprintjs/fingerprint-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marshyski/sshwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khadinxc/Sigma2KQL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skylot/jadx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfq/PFQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tijme/angularjs-csti-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtpereyda/boofuzz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp/nodegoat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `selefra/selefra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaproxy/zap-api-nodejs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `USArmyResearchLab/Dshell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrapheneOS/hardened_malloc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lirantal/is-website-vulnerable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `99designs/aws-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mozilla/sops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty-ferris-club/shellclear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pompelmi/pompelmi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k4m4/movies-for-hackers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `insidersec/insider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amocrenco/owasp-testing-checklist-v4-markdown` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lyft/confidant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endgameinc/binarypig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jnv/lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `504ensicsLabs/LiME.git` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenSOC/opensoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evilsocket/opensnitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spectralops/teller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uptimejp/sql_firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `undeadlist/trust-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lanmaster53/recon-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedTeamPentesting/monsoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `padok-team/cognito-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khadinxc/Sigma2SPL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fingerprintjs/fingerprintjs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ptswarm/reFlutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fugue/credstash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Checkmarx/kics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JupiterOne/starbase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nccgroup/PMapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muxinc/certificate-expiry-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/tsunami-security-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `certsocietegenerale/NotifySecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NetSPI/SpoofSpotter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `technosophos/helm-gpg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firstlookmedia/gpgsync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `latchset/clevis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hadojae/DATA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apiiro/combobulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtesta/ssh-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yelp/osxcollector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rams3sh/Aaia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opensourcesec/Forager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatResponse/aws_ir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linuz/Sticky-Keys-Slayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pellegre/libcrafter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/gvisor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSLMate/certspotter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securestate/king-phisher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `latchset/tang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PlumHound/PlumHound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `genuinetools/bane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/sunburst_countermeasures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drduh/macOS-Security-and-Privacy-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreos/clair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/red_team_tool_countermeasures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LogRhythm-Labs/PIE` | GITHUB | IP-Datei 3308d alt |
| `censys/censys-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Apr4h/CobaltStrikeScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codeexpress/respounder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/mitmengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tonarino/innernet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikeperry-tor/vanguards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/notruler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkoperator/Posh-VirusTotal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ANSSI-FR/AD-control-paths` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/ruler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cruise-automation/k-rail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snyk-labs/snync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opensourcesec/CIRTKit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossf/allstar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spaceraccoon/manuka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awslabs/git-secrets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisagov/untitledgoosetool` | GITHUB | IP-Datei 47d alt |
| `Infocyte/PSHunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realparisi/WMI_Monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serain/mailspoof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:BigFunnyGiant/ipsum-blocklist` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mansourhashad8-tech/sovereign-fabric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yysik0424/wotr-homebrew-classes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanjdillon/workflows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekmope/BatteryHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usmanmughal96/analog-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Liangpige/Lyricard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fcshen/news-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iSundram/cartwright` | GITHUB | Größe: 0 IPs |
| `MRSIAVASSHIRBOT/MR_SIAVASH_HUB_AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-AMX-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itachizor/cardarena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeisureLinux/lore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `falco81/ZIGMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VENKATASUBBARAO13/AWS-Serverless-Ecommerce-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balakodavati123-ops/Website-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joker2025350/cpp-systems-programming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Imomazin/Vista` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edanick/silverm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0-uddeshya-0/grooming-simulation-training-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrendanJvR-ux/defend-the-heart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PratyushTamrakar0/Port_Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayobami-Hash-AI/Project-Letter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atreyu1968/Dualfp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irnoti/mail-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hurry678/ageval-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01shane89-jpg/AXIOM-APSAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAST-UP-DP-STG/SAST-Test-Repo-4cc62ec3-8ffb-4226-ba78-a6b2c02e32ad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmadan86/waves` | GITHUB | IP-Datei 48d alt |
| `lukaszzychal/lumi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chad-Mitchell/theory-of-adaptive-organization` | GITHUB | Größe: 0 IPs |
| `sharath-gowda-g/chemical-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheStranjer/wired-be` | GITHUB | IP-Datei 49d alt |
| `Djygas/jb-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XXELAJKY/ecccc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mike12806/hdctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `barathikanimozhi/Neythal---Ocean-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ollie1994/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xarantolus/duck-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cosylanguages/COSYmanuals` | GITHUB | Größe: 0 IPs |
| `max-global-chat/global-chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhargavchavitina-bl/Payments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Supa-Media/context` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `issarapong-suya/LP-Sidebar-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SanHsien/ai-inbox` | GITHUB | Größe: 0 IPs |
| `Tanim-Boss/HSC-ALIM-ICT-Question-Bank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khalidhasan4a/CT-Software-Design-and-UML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drewdrewthis/discord-mcp-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dahai80/fusion-memory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `o15david/kc-tech-radio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astraborg/astra-chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vivekyarra/prompt-vs-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aamiruem/AI-Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejadajudith03/Wallet-Risk-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jinesh1717/triagedesk` | GITHUB | Größe: 0 IPs |
| `stumbras/ea-exam-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ketaminecc/Ketaminecc.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KANGSIK-SEO/autonomous_coding_agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VyasJaiswal137/google-cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodie4004-coder/grok-desk-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtklein/expertbook-tweaks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boanergejoe/santo-jarvis211` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahi80/claudeReasoning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rvburov/private-gateway-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `srishav1000-cyber/UpCircuit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fuyuki0/unlimitedpipe-feeds` | GITHUB | Größe: 0 IPs |
| `ihsan-sa/hive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dennyhdyt/cookies-watcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Moezat220/deployontime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prathambhonge01/ThreatScope` | GITHUB | Overlap zu gering: 0.0% |
| `Shashi-kumar21/ResearchInterBridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daygle/daygle-dns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shbhmprdhi/MiCAMGo2rtc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KSAH-42/mvno-platform-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rajani-Salunkhe/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanityvacuum-max/secops-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xarxavier/MaiorDomus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mayanksharma7804/Agent-Gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karany97/destiny` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harperaa/ai-cyber-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maieulgruget/cartes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leosimini/keelokit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/xposedornot-com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foosint/road-alerts-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asam3rana-del/Hanna-fitpro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotKrish019/NotKrish019` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilmar-coder/mydriver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkf0587-lgtm/mint-radar` | GITHUB | IP-Datei 27d alt |
| `sementsul/sementsul-dex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OzcanOrhanDemirci/pc_graphics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anishtavva2002/Aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JLRoper/agent-worktree-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,487 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | GITHUB | 4,172 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,824 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,447 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,873 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_http_anonymous` | GITHUB | 603 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,399 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 826 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_elite` | GITHUB | 610 | 8.5% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl_elite` | GITHUB | 537 | 9.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 292 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,322 | 1.4% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_http` | GITHUB | 6,616 | 1.9% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks4` | GITHUB | 5,194 | 2.0% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks5` | GITHUB | 7,464 | 2.9% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,379 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,501 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,586 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,636 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,207 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 509 | 78.4% | 407 | 2026-11-29 |
| `mohammedcha_proxripper` | GITHUB | 54,201 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,455 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,572 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,249 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,718 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,093 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 138,921 | 0.6% | 20 | 2026-05-28 |
| `bilsectr_sgb_api_bridge` | GITHUB | 16,974 | 5.7% | 9 | 2026-08-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 93,337 | 36.7% | 8 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_emerging_threats` | GITHUB | 577 | 36.7% | 8 | 2026-07-03 |
| `ankaboot_source_email_open_data` | GITHUB | 499,139 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 102,695 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,416 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 155,949 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 81,248 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 94,716 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 326,479 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 67,127 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 241,613 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 26,350 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 16,023 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 13,640 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,157 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_forums` | GITHUB | 14,470 | 5.5% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,789 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 639 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,318 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,242 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 14,999 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,371 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_attacks_bots` | GITHUB | 1,514 | 29.5% | 10 | 2026-07-06 |
| `configserverapps_service_blocklists_attacks_ssh` | GITHUB | 3,903 | 86.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_abusers_1d` | GITHUB | 5,719 | 4.1% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,073 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 485 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_attacks_imap` | GITHUB | 5,053 | 40.8% | 10 | 2026-07-09 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 2,554 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 9,044 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,225 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 151,665 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_attacks_bruteforce` | GITHUB | 788 | 47.1% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,294 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 5,252 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,799 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 6,302 | 64.3% | 10 | 2026-10-11 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,899 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,734 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blacklist_15d` | GITHUB | 43,203 | 54.2% | 10 | 2026-11-29 |
| `configserverapps_service_blocklists_threat_intelligence` | GITHUB | 29,161 | 37.3% | 10 | 2026-11-29 |
| `configserverapps_service_blocklists_ssh_1d` | GITHUB | 5,059 | 77.1% | 10 | 2026-11-29 |
| `ian_lusule_proxies` | GITHUB | 2,858 | 2.4% | 9 | 2026-07-05 |
| `ian_lusule_proxies_socks5` | GITHUB | 1,554 | 3.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 342,368 | 22.0% | 6 | 2026-07-08 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `realizelol_torblocklist` | GITHUB | 1,351 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 112 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,988 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,418 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 102 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 107,830 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,967 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,721 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,119 | 76.5% | 3 | 2026-08-09 |
| `toxyl_ossh_swarm_wordlists` | GITHUB | 32,074 | 68.4% | 1 | 2026-07-14 |
| `infosecuniversity_block_list` | GITHUB | 1,439 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 147,068 | 51.5% | 1 | 2026-10-11 |
| `klonet_it_ip_threat_lists_blocklist_apache` | GITHUB | 9,499 | 9.7% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 41,900 | 1.4% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 51,860 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 77,831 | 13.1% | 0 | 2026-05-24 |
| `kraloveckey_ipsets_blocklist_dm_tor` | GITHUB | 7,077 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 144,995 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,169 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 142,311 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_blocklist_net_ua` | GITHUB | 237,582 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_2` | GITHUB | 39,019 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 494 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 16,889 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_3` | GITHUB | 17,537 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_4` | GITHUB | 8,224 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 7,303 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_yoyo_adservers` | GITHUB | 6,614 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_30d` | GITHUB | 3,750 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_30d` | GITHUB | 3,583 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,117 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_5` | GITHUB | 2,966 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,438 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_bds_atif` | GITHUB | 460 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_c2intel_unverified` | GITHUB | 10,461 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_gpf_comics` | GITHUB | 1,003 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_tor_exits` | GITHUB | 1,255 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 994 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 899 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 1,001 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 742 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 956 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_7d` | GITHUB | 1,336 | 40.9% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_iblocklist_onion_router` | GITHUB | 595 | 41.2% | 0 | 2026-07-05 |
| `kraloveckey_ipsets_blocklist_cleantalk_7d` | GITHUB | 1,975 | 4.9% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,459 | 46.7% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_7d` | GITHUB | 978 | 8.1% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 13,018 | 44.4% | 0 | 2026-08-08 |
| `feezony_feezony_ip_inbound_blocklist_split` | GITHUB | 91,704 | 1.3% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | GITHUB | 90,271 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | GITHUB | 91,964 | 2.5% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | GITHUB | 93,305 | 1.4% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | GITHUB | 88,188 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | GITHUB | 93,528 | 1.4% | 0 | 2026-08-09 |
| `taylored_itmail_blacklists` | GITHUB | 111,145 | 5.9% | 0 | 2026-08-09 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,667 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 38,663 | 49.2% | 0 | 2026-08-09 |
| `hezhidong_scanguard` | GITHUB | 323 | 91.3% | 0 | 2026-08-10 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,753 | 2.7% | 0 | 2026-08-10 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_7d` | GITHUB | 1,000 | 5.7% | 0 | 2026-08-11 |
| `theseuss_usom_siber_edl` | GITHUB | 16,420 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,790 | 23.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_all_feed` | GITHUB | 17,208 | 53.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_honeypot_feed` | GITHUB | 10,851 | 46.6% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_nginx_feed` | GITHUB | 3,011 | 71.1% | 0 | 2026-08-12 |
| `zgzyh_malicious_website_detection` | GITHUB | 33,747 | 3.1% | 0 | 2026-08-15 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,032 | 9.3% | 0 | 2026-09-13 |
| `brandontroidl_blocklist` | GITHUB | 2,846 | 67.4% | 0 | 2026-09-24 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 96,560 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 94,926 | 1.9% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | GITHUB | 92,620 | 2.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | GITHUB | 97,124 | 2.1% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 44,658 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc` | GITHUB | 6,798 | 84.6% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 6,730 | 84.4% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_ai_infra` | GITHUB | 2,374 | 76.9% | 0 | 2026-09-25 |
| `brandontroidl_blocklist_all_90d` | GITHUB | 6,083 | 61.9% | 0 | 2026-10-11 |
| `helio4k_bad_ip` | GITHUB | 1,213 | 43.3% | 0 | 2026-10-25 |
| `verkombr_block_list_firewalls` | GITHUB | 958 | 46.9% | 0 | 2026-10-25 |
| `blawoblowa_blackened` | GITHUB | 1,766 | 56.0% | 0 | 2026-11-01 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,097 | 13.1% | 0 | 2026-11-08 |
| `kraloveckey_ipsets_blocklist_secops_tor_exits` | GITHUB | 1,217 | 69.7% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | GITHUB | 156,052 | 1.6% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | GITHUB | 14,642 | 19.8% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 583 | 32.4% | 0 | 2026-11-22 |
| `1birdo_lyrebird_intel` | GITHUB | 6,924 | 67.1% | 0 | 2026-11-29 |
| `nawabs11_terrarium` | GITHUB | 19,176 | 66.3% | 0 | 2026-11-29 |
| `nawabs11_terrarium_ssh_bruteforce` | GITHUB | 8,609 | 80.7% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip_full` | GITHUB | 198,010 | 2.0% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | GITHUB | 144,545 | 0.1% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip` | GITHUB | 1,099 | 57.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,572 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,091 | 10.1% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 14:12 CET (Europe/Berlin)*