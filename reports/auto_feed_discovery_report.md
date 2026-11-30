# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-30 18:12 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 9 |
| Kandidaten gesamt | **12851** |
| davon GitHub (Topics+Code) | **12681** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2303** |
| Tools/Libraries vor Eval gefiltert | **626** |
| davon Hard-Reject (awesome-Liste etc.) | **206** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6868** |
| Vorfilter: DI-/IoC-Bibliotheken | **1** |
| EVAL-Kandidaten (nach Stratifizierung) | **303** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **303** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **301** |
| Neu angenommene Feed-Dateien | **5** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **203** |
| Abgelehnte Repositories (dieser Run) | **301** |
| davon GitLab abgelehnt | **2** |
| Feeds gesamt (aktiv) | **208** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **175550** |
| SQLite-Refresh-Cache-Hits | **211/215** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **220** |
| IP-Datei veraltet (>21d, Proxy >5d) | **67** |
| Falsche Größe (<30 / >2,000,000 IPs) | **11** |
| Repo zu alt (>30d) | **2** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `brandontroidl_blocklist_all_90d_v2` | [brandontroidl/blocklist](https://github.com/brandontroidl/blocklist) | GITHUB | 5,930 | 46.9% | 0.0% | 0 | 🆕 NEU |
| `brandontroidl_blocklist_all_60d` | [brandontroidl/blocklist](https://github.com/brandontroidl/blocklist) | GITHUB | 2,620 | 55.5% | 0.0% | 0 | 🆕 NEU |
| `blawoblowa_blackened_ip_list` | [blawoblowa/blackened](https://github.com/blawoblowa/blackened) | GITHUB | 1,856 | 39.3% | 0.0% | 0 | 🆕 NEU |
| `mannan_adnan_c2_honeypot` | [Mannan-Adnan/c2-honeypot](https://github.com/Mannan-Adnan/c2-honeypot) | GITHUB | 152 | 67.1% | 0.0% | 0 | 🆕 NEU |
| `yanivil_home_threat_feed` | [yanivil/home-threat-feed](https://github.com/yanivil/home-threat-feed) | GITHUB | 553 | 55.9% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AgriciDaniel/pya` | GITHUB | Zu alt: 38d |
| `gebalamariusz/cloud-audit` | GITHUB | Zu alt: 47d |
| `chadi0x/TheBigBrother` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoblerWorks-HQ/IRONSIGHT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 217d alt |
| `decoderloop/rust-malware-gallery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Securonix/AutonomousThreatSweeper` | GITHUB | IP-Datei 1277d alt |
| `vmkspv/lenspect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7WaySecurity/cloud_osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintph/threatintel-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maurosoria/dirsearch` | GITHUB | IP-Datei 767d alt |
| `shadow1ng/fscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justcallmekoko/ESP32Marauder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cifertech/ESP32-DIV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5rahim/seanime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RetireJS/retire.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramonvermeulen/whosthere` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZupIT/horusec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marven11/Fenjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chuot/rdio-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jflex-de/jflex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakobwilm/slstudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Symph0nia/CyberEdge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohitcoder/hawk-eye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roccomuso/netcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yeti-platform/yeti` | GITHUB | IP-Datei 753d alt |
| `0x783kb/Threat-Analysis-Handbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f-bader/DefenderAndSentinelQueries` | GITHUB | IP-Datei 298d alt |
| `AtlasFO/Atlas-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bannedbook/fanqiang` | GITHUB | IP-Datei 2404d alt |
| `v2rayA/v2rayA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qr243vbi/nekobox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyPanel/ProxyPanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sower-proxy/sower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abao130/xingjiabijichang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `watcherregister/trojan-on-solana-mev-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wobqqq/oc-fortify-smart-ip-blocker-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricDriussi/host-your-own` | GITHUB | IP-Datei 662d alt |
| `Vadims06/topolograph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hknutzen/Netspoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaymzh/iptstate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drsound/polywan` | GITHUB | IP-Datei 58d alt |
| `mintyYuki/antiddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metal-stack/firewall-controller` | GITHUB | IP-Datei 2412d alt |
| `alexhaydock/pinewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwrt/firewall4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salarcode/SmartProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxies` | GITHUB | IP-Datei 24d alt |
| `por-cli/por-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhatsApp-Proxy/whatsapp-proxies-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chenjia404/go-p2ptunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yinqiwen/rsnova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gripebomb/ThreatDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssnkhan/adversarial-threat-modelling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatRecall/zettelforge` | GITHUB | IP-Datei 229d alt |
| `devops-ia/helm-opencti` | GITHUB | IP-Datei 448d alt |
| `stnolting/neorv32-setups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xAnalyst/Sysmon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elsechord/CyberGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M507/AI-SOC-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karim852/Kage-DFIR-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stanislav-web/OpenDoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s41r4j/phomber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hackerest/pwneye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `therealdreg/okhi` | GITHUB | IP-Datei 113d alt |
| `owasp-modsecurity/ModSecurity` | GITHUB | IP-Datei 758d alt |
| `corazawaf/coraza` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ADD-SP/ngx_waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza-caddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TinyActive/nginx-love` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kosty-cloud/kosty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theonemule/docker-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buybitart/cloudflare-security-art` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza-spoa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreruleset/go-ftw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uwaserver/uwas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel` | GITHUB | IP-Datei 286d alt |
| `shuaiZend/PingWAF` | GITHUB | IP-Datei 58d alt |
| `microlinkhq/is-antibot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corvus-gateway/corvus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JayHoltslander/jays-wp-htaccess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rwx-G/Lorica` | GITHUB | IP-Datei 47d alt |
| `GuardianWAF/GuardianWAF` | GITHUB | IP-Datei 115d alt |
| `gojue/ecapture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loxilb-io/loxilb` | GITHUB | IP-Datei 859d alt |
| `emanuele-em/proxelar` | GITHUB | IP-Datei 12d alt |
| `bx33661/Wireshark-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jas-/libnmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biandratti/huginn-net` | GITHUB | IP-Datei 71d alt |
| `Aabyss-Team/Threat-Broadcast-Plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexRosbach/LanLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kookiejarz/Auto_XDP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aleff-github/onion-routing-anatomy` | GITHUB | Größe: 0 IPs |
| `letox4/netpwn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donislawdev/BeanNetworkTester` | GITHUB | IP-Datei 9d alt |
| `thornlegendforce/Avast-One-Ultimate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kizubenda/NjRAT-ShadowEdge-Controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipinfo/sample-database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NetworkCats/OpenProxyDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pyToshka/docker-wazuh-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirkirby/unifi-network-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LandDuck/merlin-box` | GITHUB | IP-Datei 101d alt |
| `r3bo0tbx1/tor-guard-relay` | GITHUB | IP-Datei 52d alt |
| `OpenCTI-Platform/connectors` | GITHUB | IP-Datei 374d alt |
| `D00Movenok/goMalleable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tencent/AI-Infra-Guard` | GITHUB | IP-Datei 350d alt |
| `aquasecurity/trivy-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awslabs/automated-security-helper` | GITHUB | IP-Datei 34d alt |
| `OISF/suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lanjelot/patator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praetorian-inc/brutus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owasp-amass/resolve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OISF/suricata-update` | GITHUB | IP-Datei 3315d alt |
| `mirceanton/external-dns-provider-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drduh/config` | GITHUB | IP-Datei 623d alt |
| `oxylabs/Rotating-Proxies-With-Python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soxoj/telegram-bot-dumper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagga40/LogsTotal` | GITHUB | IP-Datei 64d alt |
| `praetorian-inc/julius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/secure-proxy-manager` | GITHUB | IP-Datei 120d alt |
| `divinelabio/Aegis` | GITHUB | IP-Datei 62d alt |
| `fabriziosalmi/caddy-mib` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KnudsenMorten/SecurityInsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sneakerhax/C2PE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/hash-cracker` | GITHUB | IP-Datei 53d alt |
| `edoardottt/pphack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fareedfauzi/MANTIS` | GITHUB | IP-Datei 32d alt |
| `insanai/sibuna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yinwu01/claude-zhibi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/proxify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NubleX/ID-Spoofer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ResistalProxy/resistal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-warninglists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/mcp-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNIITY-Team/SEDAP-Express` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mountain-beaver/vps-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heindall92/megalodon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/cti-transmute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kihamo/boggart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thejohnd0e/VLESS-to-HTTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qmadev/CrabLoader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BushidoUK/Project-Orbital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VolkanSah/Auto-Proxy-Fetcher` | GITHUB | IP-Datei 23d alt |
| `YudaKusumaID/multi-isp-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RanaKhan77/Exposure-Check-OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bader-Idris/nuxt4-fullstack-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `looomix/Node-Configs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShitWRKS/MikLink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CybersRMUTL/security-audit-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bestbow35/rackward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wyattowalsh/proxywhirl` | GITHUB | IP-Datei 44d alt |
| `dubblebyte/free-mtproto-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-fsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sicuranext/karna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1368129224/Natter-User-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laitoxx/Laitoxx-Multi-Tool` | GITHUB | IP-Datei 102d alt |
| `chsturm/spamfilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webishdev/fail2ban-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shablin/mtproto-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Magpie-Tools/magpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exp0se/bro-intel-generator` | GITHUB | IP-Datei 4011d alt |
| `helospark/tomcat-manager-honeypot` | GITHUB | IP-Datei 3396d alt |
| `droberson/ssh-honeypot` | GITHUB | IP-Datei 3619d alt |
| `csirtgadgets/massive-octo-spice` | GITHUB | IP-Datei 4144d alt |
| `CERT-Polska/n6` | GITHUB | IP-Datei 440d alt |
| `Neo23x0/Fenrir` | GITHUB | IP-Datei 1813d alt |
| `BinaryDefense/artillery` | GITHUB | IP-Datei 3472d alt |
| `skeeto/endlessh` | GITHUB | IP-Datei 2804d alt |
| `joshrendek/hnypots-agent` | GITHUB | IP-Datei 3104d alt |
| `free5ty1e/honeypotpi` | GITHUB | IP-Datei 4370d alt |
| `jusafing/pnaf` | GITHUB | IP-Datei 4392d alt |
| `referefref/SMTPLLMPot` | GITHUB | IP-Datei 1095d alt |
| `DataSoft/Honeyd` | GITHUB | IP-Datei 5351d alt |
| `mushorg/imhoneypot` | GITHUB | IP-Datei 5106d alt |
| `pwnlandia/mhn` | GITHUB | IP-Datei 4570d alt |
| `Cisco-Talos/pyrebox` | GITHUB | IP-Datei 3359d alt |
| `elmasy-com/columbus` | GITHUB | IP-Datei 1152d alt |
| `danielmiessler/SecLists` | GITHUB | IP-Datei 2763d alt |
| `ydkhatri/mac_apt` | GITHUB | IP-Datei 2983d alt |
| `jensvoid/lorg` | GITHUB | IP-Datei 4911d alt |
| `google/grr` | GITHUB | IP-Datei 1028d alt |
| `radareorg/radare2` | GITHUB | IP-Datei 354d alt |
| `vitaly-kamluk/bitscout` | GITHUB | IP-Datei 1455d alt |
| `mazen160/jwt-pwn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagiro/BurpBounty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Micropoor/Micro8` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azure/SimuLand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evilpenguin/NetworkSniffer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jessfraz/dotfiles` | GITHUB | IP-Datei 2512d alt |
| `dnsdb/dnsdbq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nakiami/mellivora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eversinc33/Banshee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ztgrace/red_team_telemetry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ecthros/uncaptcha2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pr0xylife/IcedID` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cdefid/TheHiveIRPlaybook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astryzia/BashScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hathcox/ToorChat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trimstray/the-practical-linux-hardening-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rebootuser/LinEnum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:ericdriussi/host-your-own` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:BigFunnyGiant/ipsum-blocklist-deletion_scheduled-69951574` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ibert-Iam/threat-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aimanmalib/kawal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-ip-search-engines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salman-cybersec/IPVerity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prettydeath/drainer-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedropaulovc/prechips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daniel-Abusah/SOC-Investigation-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adrielted/honeypot-siem-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ourostack/housesitter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabioKoruja00/mikrotik_routeros-security-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llm011/buddy-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KNT048/vedette` | GITHUB | Größe: 0 IPs |
| `BloumeSAS/UHQ-Addon-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahmanoff6/cyber-resilience-authority` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/alsyundawy-Custom-SpamAssassin-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SupraAI/threat-intelligence-rag-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkwall-dev/inkwall` | GITHUB | Größe: 0 IPs |
| `vladfyl-git/dns-proxy` | GITHUB | Größe: 0 IPs |
| `jtmasters3/nfl-news-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgcosenza/fail2ban-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ridaabbas000000-cloud/Account-Takeover-Investigation-with-Microsoft-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olimdjonovashokhsanam25-afk/phishing-website-take-down` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenFolk/OpenFolk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChainK9/bsc-honeypot-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhruva105/SIH26153-SentinelFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kallubi/kallubi-site-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shalabh789/MicrosoftSecurityLatestFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitvijayan/kql-threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrLuigi938/hivornet` | GITHUB | Größe: 0 IPs |
| `CJNG20u/fedoratv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blashkar/portcullis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmmana/sqlguardllm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D3TXL/d3argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaankeet/aws-ec2-incident-response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yusuf-Sanli/-Mobil-QR-and-Phishing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skyfall922xtz/neuro-symbolic-honeypot` | GITHUB | IP-Datei 31d alt |
| `jayasriksenthil/Network-Attack-Detection-and-Attack-Path-Prediction-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JotaQC/fail2ban-ip-observations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raazdarapp/raazdar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitpharswan/endpoint-threat-hunting-ir` | GITHUB | Größe: 0 IPs |
| `relayshield/relayshield-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomroot0x/qradar-manual-offense-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikolozdolidze/mosaic-browser-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SadashivPole/sentinelforge-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriyapt-4/Suspicious-Website-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dongkeyKong/PurplePi` | GITHUB | Größe: 0 IPs |
| `YasuoBey32/alper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashin-06/vibeaudit` | GITHUB | Größe: 0 IPs |
| `vscode228/aegis-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ridaabbas000000-cloud/Phishing-Email-Analysis-A-SOC-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trontech-Inc/cyberspf-blocklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliot581/SOC-Detection-Investigation-Splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/kotivahdit.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Infinitum-IT/IOAs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chisom303/Open-SOC-SIEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-useridentity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gwagwa94/cesium-flight-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-appcontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MolirForge/universal-quant-tournament-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pathtomillions001-bot/Clipperbytaffy-001` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crypt0rr/EdgeWatch` | GITHUB | IP-Datei 45d alt |
| `HappyHackingSpace/ai-security-arsenal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rysti0402/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hzzmonetvn/blacklist` | GITHUB | Overlap zu gering: 0.0% |
| `ipanalytics/ASN-Karma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mindful-AI-Research/3-ai-robotics-intel-agents_cloud-android-rpa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seanpor/JA4proxy` | GITHUB | IP-Datei 230d alt |
| `sharillas/MultiCS-r1000-Sharillas` | GITHUB | IP-Datei 40d alt |
| `AbdelmonemAwad/os-hotspotpolicy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javiyt/autopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadmudasir-gif/security-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadmudasir-gif/ip-reputation-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `critmaths/omav-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nighthawkk/JNISleuth-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CYBERMED1C/CYBERMED1C-Daily-Threat-IOCs` | GITHUB | Größe: 9 IPs |
| `lucasdlg5/ArgusBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-mcp` | GITHUB | Größe: 0 IPs |
| `sparkv2/Phishing-Detection-Chrome-Extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksouissi/Sudoku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fab-ioc/ensemble` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Meruyert5/penumbra` | GITHUB | Größe: 0 IPs |
| `Kenny306120/surge-c2-threat-intel` | GITHUB | IP-Datei 36d alt |
| `MustafaS14/SOC_Automation_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARMANA06FR/EDL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hove-io/m365-edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Abhishek1/XCLOAK-SECURITY-SUITE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chadmark/IoC-Feeds` | GITHUB | IP-Datei 31d alt |
| `peterhanily/threatcaddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `educ8s/azure-ssh-threat-intelligence-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pwimawy/py-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gogowwww/frp-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajay-svce/graph-cyber-attack-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surfboardv2ray/TGProto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAST-UP-DP-STG/SAST-Test-Repo-8fc0bdd6-b178-48f0-97ae-733b386327c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akhilesh-77/blockchain-ml-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,031 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | GITHUB | 4,236 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,804 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,922 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 5,098 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_http_anonymous` | GITHUB | 535 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,257 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 669 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_elite` | GITHUB | 582 | 8.5% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl_elite` | GITHUB | 490 | 9.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 281 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,322 | 1.4% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_http` | GITHUB | 6,616 | 1.9% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks4` | GITHUB | 5,194 | 2.0% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks5` | GITHUB | 7,464 | 2.9% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,500 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,831 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,263 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,639 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,240 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 929 | 78.4% | 407 | 2026-11-29 |
| `mrmarble_proxy_list` | GITHUB | 1,218 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 387 | 12.8% | 109 | 2026-11-29 |
| `mohammedcha_proxripper` | GITHUB | 52,549 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,019 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,203 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,214 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,720 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 7,949 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 137,836 | 0.6% | 20 | 2026-05-28 |
| `bilsectr_sgb_api_bridge` | GITHUB | 16,974 | 5.7% | 9 | 2026-08-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,042 | 36.7% | 8 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_emerging_threats` | GITHUB | 577 | 36.7% | 8 | 2026-07-03 |
| `ankaboot_source_email_open_data` | GITHUB | 499,091 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 102,164 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,038 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,476 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,919 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 116,569 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 327,777 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 68,474 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 242,967 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,616 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 13,589 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 12,671 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,215 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_forums` | GITHUB | 15,409 | 5.5% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,511 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 1,857 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,535 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,348 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,055 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,820 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_attacks_bots` | GITHUB | 1,343 | 29.5% | 10 | 2026-07-06 |
| `configserverapps_service_blocklists_attacks_ssh` | GITHUB | 3,992 | 86.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_abusers_1d` | GITHUB | 3,090 | 4.1% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,108 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 893 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_attacks_imap` | GITHUB | 4,753 | 40.8% | 10 | 2026-07-09 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 3,918 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,929 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 2,963 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 152,996 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_attacks_bruteforce` | GITHUB | 750 | 47.1% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,161 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 4,892 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,857 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 5,946 | 64.3% | 10 | 2026-10-11 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,456 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,332 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,835 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 3,125 | 2.4% | 9 | 2026-07-05 |
| `ian_lusule_proxies_socks5` | GITHUB | 1,786 | 3.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 372,291 | 22.0% | 6 | 2026-07-08 |
| `gazpitchy92_ip_blocklist_blacklist` | GITHUB | 356,172 | 19.6% | 6 | 2026-11-30 |
| `lula73_bot_detector` | GITHUB | 230,564 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_cidr_agg` | GITHUB | 239,313 | 9.4% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_stale_ip_over_90days` | GITHUB | 206,988 | 4.0% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 752 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 591,700 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,514 | 1.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_medium` | GITHUB | 9,847 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,351 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 122 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,335 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,424 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 94 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 106,918 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,814 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,720 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 71 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,162 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 193,832 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,444 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 182,196 | 51.5% | 1 | 2026-10-11 |
| `klonet_it_ip_threat_lists_blocklist_apache` | GITHUB | 9,350 | 9.7% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 47,254 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `aozora_kenzu_threats_collections` | GITHUB | 179,755 | 64.7% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 109,890 | 28.5% | 1 | 2026-11-29 |
| `armor_64_rosenritter_ipv4last30` | GITHUB | 94,919 | 53.4% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,381 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 49,844 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 77,831 | 13.1% | 0 | 2026-05-24 |
| `kraloveckey_ipsets_blocklist_dm_tor` | GITHUB | 7,077 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 179,757 | 64.5% | 0 | 2026-05-30 |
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
| `cercatrova21_blocklist` | GITHUB | 12,376 | 44.4% | 0 | 2026-08-08 |
| `feezony_feezony_ip_inbound_blocklist_split` | GITHUB | 92,749 | 1.3% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | GITHUB | 93,090 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | GITHUB | 92,367 | 2.5% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | GITHUB | 95,930 | 1.4% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | GITHUB | 89,126 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | GITHUB | 93,689 | 1.4% | 0 | 2026-08-09 |
| `taylored_itmail_blacklists` | GITHUB | 111,202 | 5.9% | 0 | 2026-08-09 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,335 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 38,853 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,746 | 2.7% | 0 | 2026-08-10 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_7d` | GITHUB | 1,000 | 5.7% | 0 | 2026-08-11 |
| `theseuss_usom_siber_edl` | GITHUB | 16,380 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,698 | 23.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_all_feed` | GITHUB | 17,221 | 53.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_honeypot_feed` | GITHUB | 10,848 | 46.6% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_nginx_feed` | GITHUB | 3,034 | 71.1% | 0 | 2026-08-12 |
| `zgzyh_malicious_website_detection` | GITHUB | 33,747 | 3.1% | 0 | 2026-08-15 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,045 | 9.3% | 0 | 2026-09-13 |
| `brandontroidl_blocklist` | GITHUB | 2,627 | 67.4% | 0 | 2026-09-24 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 90,712 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 95,858 | 1.9% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | GITHUB | 93,272 | 2.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | GITHUB | 94,598 | 2.1% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 45,154 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 6,902 | 84.4% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_ai_infra` | GITHUB | 2,453 | 76.9% | 0 | 2026-09-25 |
| `brandontroidl_blocklist_all_90d` | GITHUB | 5,939 | 61.9% | 0 | 2026-10-11 |
| `helio4k_bad_ip` | GITHUB | 1,195 | 43.3% | 0 | 2026-10-25 |
| `verkombr_block_list_firewalls` | GITHUB | 3,021 | 46.9% | 0 | 2026-10-25 |
| `blawoblowa_blackened` | GITHUB | 1,855 | 56.0% | 0 | 2026-11-01 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,097 | 13.1% | 0 | 2026-11-08 |
| `kraloveckey_ipsets_blocklist_secops_tor_exits` | GITHUB | 1,217 | 69.7% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | GITHUB | 156,790 | 1.6% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | GITHUB | 13,809 | 19.8% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 586 | 32.4% | 0 | 2026-11-22 |
| `kraloveckey_ipsets_blocklist_myip_full` | GITHUB | 198,010 | 2.0% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | GITHUB | 144,545 | 0.1% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip` | GITHUB | 1,099 | 57.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,755 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,121 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 157 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,765 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,650 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 7,835 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,351 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,813 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 6,351 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,328 | 74.1% | 0 | 2026-11-29 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 5,930 | 46.9% | 0 | 2026-11-30 |
| `brandontroidl_blocklist_all_60d` | GITHUB | 2,620 | 55.5% | 0 | 2026-11-30 |
| `blawoblowa_blackened_ip_list` | GITHUB | 1,856 | 39.3% | 0 | 2026-11-30 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 553 | 55.9% | 0 | 2026-11-30 |

---
*Generiert: 2026-11-30 18:12 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 16.2 min |
| GitHub Fresh Discovery | 5.6 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 1.7 min |
| Kandidaten bewerten | 1.6 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,647 |
| 3-Vorfilter | 9,743 |
| 4-Pruefplatz | 2,784 |
| 5-Bewertung | 306 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 367 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 358 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 150 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 129 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 104 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 81 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,857 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,710 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 420 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 231 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 204 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 198 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,784 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 220 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 67 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 11 |
| 5-Bewertung | ANGENOMMEN | 4 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 2 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 1 |