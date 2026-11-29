# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 15:12 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 1 |
| Kandidaten gesamt | **13125** |
| davon GitHub (Topics+Code) | **12955** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2222** |
| Tools/Libraries vor Eval gefiltert | **585** |
| davon Hard-Reject (awesome-Liste etc.) | **214** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6932** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **350** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **350** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **349** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **185** |
| Abgelehnte Repositories (dieser Run) | **349** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **185** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **173479** |
| SQLite-Refresh-Cache-Hits | **177/185** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **299** |
| IP-Datei veraltet (>21d, Proxy >5d) | **33** |
| Falsche Größe (<30 / >2,000,000 IPs) | **16** |
| Sonstige | **1** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `cbuijs/hagezi` | GITHUB | Identischer Inhalt wie configserverapps_service_blocklists_blocklist |
| `sfr-development/WonderSuite-Ai-Bug-Bounty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bex-co/bex-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tc4dy/CVE-2026-98432-PoC-Exploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xk11z/plutoxAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x7AK7/RedVector` | GITHUB | Größe: 0 IPs |
| `Aryma-f4/gulpsuite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaurakunal/isitsecure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyx-sec/nyx` | GITHUB | IP-Datei 218d alt |
| `votal-ai-hq/ai-red-teaming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anchore/harbor-scanner-adapter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kubewarden/sbomscanner` | GITHUB | IP-Datei 186d alt |
| `hhftechnology/crowdsec_manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hslatman/caddy-crowdsec-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shukiv/jabali-panel` | GITHUB | IP-Datei 99d alt |
| `fankh/vulnerability-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `O-X-L/ansible-opnsense` | GITHUB | IP-Datei 427d alt |
| `AthennaMind/opnsense-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onzack/grafana-dashboards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilBit-Labs/opnDossier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JameZUK/os-kea-unbound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ccpk1/firewalla-local-ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nadoo/glider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dredozubov/hazmat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifritnoises/sara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `annetutil/annet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansible-collections/community.routeros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `napalm-automation-community/napalm-ros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vasilevkirill/pupirka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CallMeR/routeros_configuration_notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyeyefyass/CubeX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloatTech/ZeroBot-Plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Winds-Studio/Leaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quan666/ELF_RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MOHDBILA/minecraft-autowindowsize-mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DreamVoid/MiraiMC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YunYouJun/el-bot` | GITHUB | IP-Datei 17d alt |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaddy43/BrowserSnatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmrig/xmrig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmrig/xmrig-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gupax-io/gupax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhrifandi/nexusswitch-auto-profit-switcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmrig/xmrig-deps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giansalex/monero-miner-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openspug/spug` | GITHUB | IP-Datei 2348d alt |
| `MCSManager/MCSManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MemShellParty/MemShellParty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dromara/orion-visor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trzsz/trzsz.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Darin755/browser-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReaJason/No-One` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zaeem20/FREE_PROXIES_LIST` | GITHUB | IP-Datei 15d alt |
| `koala73/worldmonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mvanhorn/last30days-skill` | GITHUB | Größe: 0 IPs |
| `bilawalsidhu/gods-eye-view` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gildas-lormeau/SingleFile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `instaloader/instaloader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lockfale/OSINT-Framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antoniaci/blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cipher387/osint_stuff_tool_collection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DedSecInside/TorBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samugit83/redamon` | GITHUB | Größe: 0 IPs |
| `opsdisk/pagodo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alfredredbird/tookie-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WebBreacher/WhatsMyName` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintbrazuca/osint-brazuca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Osint-Toolbox/Telegram-OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninoseki/mitaka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fsociety-team/fsociety` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasperan/whatsapp-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Te-k/harpoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Osint-Toolbox/Social-Media-OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ythx-101/x-tweet-fetcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kennbroorg/iKy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netlas-io/netlas-cookbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Graylog2/graylog2-server` | GITHUB | IP-Datei 1350d alt |
| `outflanknl/RedELK` | GITHUB | IP-Datei 1351d alt |
| `VictoriaMetrics/VictoriaLogs` | GITHUB | IP-Datei 345d alt |
| `sherifabdlnaby/elastdocker` | GITHUB | IP-Datei 330d alt |
| `jaegeral/security-apis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threathunters-io/laurel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turbot/tailpipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karib0u/rustinel` | GITHUB | Größe: 0 IPs |
| `panther-labs/panther-analysis` | GITHUB | IP-Datei 971d alt |
| `logtide-dev/logtide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defenxor/dsiem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gebruder/wirken` | GITHUB | Größe: 0 IPs |
| `timescale/rsigma` | GITHUB | IP-Datei 117d alt |
| `wp-labs/warp-parse` | GITHUB | IP-Datei 326d alt |
| `scalytics/kafSIEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheSecuredAnalyst/security-suite` | GITHUB | IP-Datei 64d alt |
| `northsh/detection.studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nano-rs/nano` | GITHUB | Größe: 0 IPs |
| `ByteRay-Labs/Query-Hub` | GITHUB | IP-Datei 291d alt |
| `call518/LogSentinelAI` | GITHUB | IP-Datei 505d alt |
| `grafana/pySigma-backend-loki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `summved/log-generator` | GITHUB | IP-Datei 62d alt |
| `blitzcrieg1/agentmetry` | GITHUB | Größe: 0 IPs |
| `akamai/uls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theSecHunter/Hades-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `backbay-labs/clawdstrike` | GITHUB | IP-Datei 97d alt |
| `ShadowStrike-Labs/ShadowStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ap3x/Panoptes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leo4j/Invoke-SMBRemoting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisbgreen/hunting-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jupyterj0nes/masstin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n3rada/MSSQLand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infobyte/faraday` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opencve/opencve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cve-search/cve-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssh-mitm/ssh-mitm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nix-community/vulnix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aboutcode-org/vulnerablecode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulnerability-lookup/vulnerability-lookup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sourcentis/mercator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Continuum-AI-Corp/Orca-AI-Incident-Archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `macadmins/sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sari3l/Poc-Monitor` | GITHUB | IP-Datei 1371d alt |
| `EXP-Tools/threat-broadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Galeax/CVE2CAPEC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reconmap/pentest-reports` | GITHUB | IP-Datei 80d alt |
| `devploit/php2shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aw-junaid/bug-bounty` | GITHUB | IP-Datei 227d alt |
| `ARPSyndicate/cve-scores` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabric8-analytics/fabric8-analytics-vscode-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vulnogram/Vulnogram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ares-X/VulWiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `l3montree-dev/devguard` | GITHUB | IP-Datei 138d alt |
| `yorkeccak/globalhackmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CVEProject/automation-working-group` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sazabi/cve.now` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AppThreat/vulnerability-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarsaputra/php2shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kianuni/WQGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeemok/better-npm-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linux-analysis/cvehound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olbat/nvdcve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XtrComSu/xt-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ra1nb0rn/search_vulns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmarcguardhq/parse-dmarc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deeztek/Hermes-Secure-Email-Gateway` | GITHUB | IP-Datei 162d alt |
| `lilusyon/f-secure-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marsilid/suveren` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HerbiusYang/Vigilyx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmap/nmap` | GITHUB | IP-Datei 977d alt |
| `BornToBeRoot/NETworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zmap/zmap` | GITHUB | IP-Datei 2334d alt |
| `vdjagilev/nmap-formatter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddddddO/packemon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usamaiqb/network-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t21dev/porter-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dsgnr/portchecker.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mennylevinski/net_scanner_core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SinaXhpm/Echoes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osociety/network_tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silverwind/tcpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badhope/workbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pranshuparmar/witr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonatype-nexus-community/repo-diff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/santa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theupdateframework/notary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `containers/bubblewrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alichtman/stronghold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `facebook/osquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CrowdStrike/automactc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsacyber/Windows-Secure-Host-Baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/ukip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkbitio/mkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slackhq/nebula` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VirusTotal/yara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keikoproj/kube-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securitywithoutborders/hardentools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apple/password-manager-resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `certsocietegenerale/swordphish-awareness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opsgenie/kubernetes-event-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `botherder/targetedthreats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaloAltoNetworks/Unit42-Threat-Intelligence-Article-Information` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x64dbg/yarasigs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `intezer/yara-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-rfc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `advanced-threat-research/Yara-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reversinglabs/reversinglabs-yara-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trilwu/apttrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cystack/stealer-fingerprints` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xR0/shellver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haccer/subjack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schollz/find3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fox-it/mkyara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ly4k/Certipy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcoin/bitcoin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CCob/SylantStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/restler-fuzzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootm0s/WinPwnage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cnotin/m365_groups_enum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CravateRouge/bloodyAD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csirtunicamp/flowsscripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xgalz/Virtuailor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `felixweyne/imaginaryC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomnomnom/assetfinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xlabssecurity/WAF-Hook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k-vitali/Malware-Misc-RE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libkeepass/libkeepass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tihmstar/jelbrekTime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SoloKeysSec/solo-hw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `payloadbox/rfi-lfi-payload-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwrlabs/3d-accelerated-exploitation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secmob/TiYunZong-An-Exploit-Chain-to-Remotely-Root-Modern-Android-Devices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CurtisLusmore/ghp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endgameinc/xori` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gdbinit/EFISwissKnife` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diego-treitos/linux-smart-enumeration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Un1k0d3r/DKMC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CIRCL/yara-validator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ianhan/BitmapFonts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EdOverflow/can-i-take-over-xyz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OmerYa/Invisi-Shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mobdk/Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nccgroup/azucar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dutchosintguy/OSINT-Discord-resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dsopas/MindAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoolHandSquid/TireFire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s0lst1c3/eaphammer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redacted/XKCD-password-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwisiswant0/galer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allyomalley/dnsobserver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grimm-co/NotQuite0DayFriday` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fox-it/BloodHound.py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/CyberBattleSim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ptrkrysik/gr-gsm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thelinuxchoice/shellphish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssteo/hitbsecconf2021ams-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fuzzitdev/javafuzz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gaasedelen/tenet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yggdrasil-network/yggdrasil-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noraj/OSCP-Exam-Report-Template-Markdown` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuthGnz/SpyScrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nccgroup/phantap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chuckfw/owaspbwa` | GITHUB | IP-Datei 5864d alt |
| `hackerschoice/gs-transfer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WerWolv/ImHex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codewhitesec/HandleKatz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carbonblack/carbon-black-cloud-sdk-python` | GITHUB | IP-Datei 254d alt |
| `bazad/x18-leak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `P1sec/QCSuper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arialdomartini/morris-worm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pnp/cli-microsoft365` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tasox/LogRM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harleo/knockknock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `P0cL4bs/wifipumpkin3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p0dalirius/LDAPmonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eugenekolo/sec-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shadowsocks/v2ray-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secrary/findLoop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ail-project/ail-framework` | GITHUB | IP-Datei 674d alt |
| `scrt/avcleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msuhanov/dfir_ntfs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pan-unit42/iocs` | GITHUB | IP-Datei 1875d alt |
| `appsecco/dvna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AandersonL/WinError` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasherezade/pe-bear-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guardicore/labs_campaigns` | GITHUB | IP-Datei 1749d alt |
| `hvqzao/report-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jigsaw-Code/outline-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liyasthomas/postwoman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kahunalu/pwnbin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `github/secure_headers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joesecurity/joesandboxcloudapi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedSection/OffensivePH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goliate/hidden-tear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sophos-ai/SOREL-20M` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iknowjason/AriaCloud` | GITHUB | IP-Datei 2335d alt |
| `woj-ciech/Kamerka-GUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectsend/projectsend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/wstg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kkamagui/shadow-box-for-x86` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `byt3bl33d3r/CrackMapExec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nakov/practical-cryptography-for-developers-book` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psecio/canary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glade90/aidm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slemfisk/UsernameIntelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michal-bowanko/container-security-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slotsandclots/The-World-As-It-Should-Be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kerollosmm/church-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-claude-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhixdi/farewellparty-himaria` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshbhx/probate` | GITHUB | Größe: 0 IPs |
| `Timotee-dev/nexspace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-elisp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kashvitak/ResearchDataSharing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JACTech001/cropptech-lead-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UkohEmmanuel1/devstate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AMG555/VoxForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhi478jeetur-rgb/env-saaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deepak-Patil18/cybersecurity` | GITHUB | IP-Datei 60d alt |
| `prabeshx12/clanpulse-coc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `medici-finance/assay-pr-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZenoWangzy/zenoforge` | GITHUB | Größe: 0 IPs |
| `gedeyandi123/traceq` | GITHUB | Größe: 0 IPs |
| `zevo-community-teams/zevo-community-teams` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhanushcs32-pixel/Flagship-shader-optim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dogukandireksiz/iotshield-sdn-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sda2003/farming-app-agri-lanka` | GITHUB | Größe: 0 IPs |
| `AUQIB92/loadhold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newtonpaul-hunting/Phish_Sight_IOCs` | GITHUB | Overlap zu gering: 0.5% |
| `reginaldcoronado22/reginaldcoronado22.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bshadmehr98/outpost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blackwood416/A770-Kernel-Optimization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wtnb75/mysqldance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `renantmagalhaes/qr-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bilibiliUID1480494301/relay-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hexharsh/hexharsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `made-foryou/made-cms-package` | GITHUB | Größe: 0 IPs |
| `hartj77-blip/CardPuter-OS.4ME-U` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tazvera/tazvera-wallet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsmarcusduong/uav-airspace-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hartj77-blip/CardPuter-Apps.4ME-U` | GITHUB | Größe: 0 IPs |
| `sagron/philco-radio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakthegr8/repolens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xipzer/blackwell-field-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhatia12/omnigrowhrms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `privatehosting-xyz/fleetd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c4k3ss/GTA-VI-RPC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-api-keys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burakbasal/burakbasal.github.io` | GITHUB | Größe: 0 IPs |
| `thaylin/soarin-timesheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lowendaff/lowendaff_bench` | GITHUB | Größe: 0 IPs |
| `techy-ops/AgentGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onthehousesoftware/kuro-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flkconsulting/claude-software-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `henryk86/whisky-collection-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pri-2025/TrustLens-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `futuresearchapi/Mcraft-mods` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GForceIndustries/mikrotik-zscaler-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luen-eth/project-lore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EONSGlobalFirm/EONS-Token-Standard-1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tasnimrakib/Malicious-Website-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilramdhan/fam-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamblerohit0508-web/venuevista` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliuda/visCreative` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bintafeln/bintafeln` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-image-registration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itouchdennis/scbl-nx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshu007-creator/ruko` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arth-Singh/agent-honeypot-draft` | GITHUB | Größe: 0 IPs |
| `tomonchain/dexlane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gsoultan/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fedmed-FA26AI28/FedMed_20K` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bli1-95CHIB/juice-shop-api-exploits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `scriptzteam_tor_snowflake_collector` | GITHUB | 42,105 | 1.4% | 1 | 2026-11-29 |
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
*Generiert: 2026-11-29 15:12 CET (Europe/Berlin)*