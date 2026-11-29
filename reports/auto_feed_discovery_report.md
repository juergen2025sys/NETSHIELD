# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 17:49 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **12892** |
| davon GitHub (Topics+Code) | **12722** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2408** |
| Tools/Libraries vor Eval gefiltert | **1311** |
| davon Hard-Reject (awesome-Liste etc.) | **189** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **4312** |
| Vorfilter: DI-/IoC-Bibliotheken | **15** |
| EVAL-Kandidaten (nach Stratifizierung) | **360** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **360** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **358** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **185** |
| Abgelehnte Repositories (dieser Run) | **358** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **187** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **173994** |
| SQLite-Refresh-Cache-Hits | **183/185** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **315** |
| IP-Datei veraltet (>21d, Proxy >5d) | **27** |
| Falsche Größe (<30 / >2,000,000 IPs) | **14** |
| Sonstige | **2** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `edanwong_ip_list` | [EdanWong/ip_list](https://github.com/EdanWong/ip_list) | GITHUB | 137 | 93.4% | 0.0% | 0 | 🆕 NEU |
| `lula73_bot_detector` | [lula73/bot-detector](https://github.com/lula73/bot-detector) | GITHUB | 230,459 | 1.9% | 0.0% | 7 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lula73/bot-detector` | GITHUB | Identischer Inhalt wie lula73_bot_detector |
| `lula73/bot-detector` | GITHUB | Identischer Inhalt wie lula73_bot_detector |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `IOCoin/DIONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyb3rmik3/Hunting-Lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirillskultan-art/Zemana-Threat-Defense-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toborrm9/malicious_extension_sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malwaredb/malwaredb-rs` | GITHUB | IP-Datei 123d alt |
| `NPMscan/npmscan-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cocomelonc/meow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seifreed/r2morph` | GITHUB | Größe: 1 IPs |
| `Am0rphous/Malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defended-net/malwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pankoza2-pl/Malware2.0Database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jm33-m0/emp3r0r` | GITHUB | IP-Datei 56d alt |
| `AeonDave/malskill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phylum-dev/cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zidhuxdev/WhaleRAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eschultze/phishstats-api-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urlquery/urlquery-api-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kawaiipantsu/spamassassin-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GregaVrbancic/phishing-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangjiayang6835-cyber/ai-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirazbakis/AltLoad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `selim5414/process-orchestrator-win32` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrew-dll/galberik-userland` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trickest/cve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlungisiduiker-cloud/rbx-console-lite-shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Razikatefo/Roobet-Crash-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jedharveycambel18-arch/gecko-tcp-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nadun2009/Roblox-Cinematic-Orbit-Camera-Studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luizlfcm2017-hue/xaerodeck-map-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irfanaw/nightfall-cpvp-enhancements` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubblegum247/Blaze-Spectra-Automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brendanraoult/external-process-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joyboy3d2y/Blaze-Signal-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akilkhan24-netizen/Crossy-Road-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhostTroops/TOP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureWithUmer/Exploit-Index` | GITHUB | IP-Datei 144d alt |
| `Kn0tzer/iOS-Shortcuts-Exploits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luminger/balatro-switch-rce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NanoTurtle1145/root-my-s24` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitsadmin/wesng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aluminum-Depot/Tinf0il` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laluka/skillarch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Exploit-Garbage/0day-Rubbish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesusprubio/bluebox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanbir/evm-hack-registry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `htrgouvea/spellbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `V33RU/bluesploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarkLee131/PoC-Research-Papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EolnMsuk/AntiDarkSword` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanbir/evm-hack-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scmanjarrez/CVEScannerV2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikow/java4shell-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scottsturrock/open-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootsiemen/loophole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheDuffman85/crowdsec-web-ui` | GITHUB | IP-Datei 131d alt |
| `sous-chefs/snort` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/hass-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RAJANAGORI/Nightingale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenCTI-Platform/opencti` | GITHUB | IP-Datei 382d alt |
| `bb1nfosec/Information-Security-Tasks` | GITHUB | IP-Datei 191d alt |
| `lucianosrp/open-source-aviation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whos-zycher/opsec-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyterat/deepstate-map-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xXLoneWolf589Xx/snoop-recon-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SEKOIA-IO/documentation` | GITHUB | Größe: 0 IPs |
| `SecOpsNews/news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SKVLENT/iOS27-Research-Exploits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneUptime/oneuptime` | GITHUB | Größe: 0 IPs |
| `jmpsec/osctrl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uptimepage/uptimepage` | GITHUB | Größe: 0 IPs |
| `oxynote/oxynote` | GITHUB | Größe: 0 IPs |
| `HolmesGPT/holmesgpt` | GITHUB | IP-Datei 367d alt |
| `snowops-oss/snowopslabs` | GITHUB | IP-Datei 89d alt |
| `Hexastrike/PyrsistenceSniper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unixfreaxjp/malwaremustdie` | GITHUB | Overlap zu gering: 2.2% |
| `amirfish1/claude-command-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dobzabolotskikh598-cloud/roblox-session-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roxy-wi/IncidentRelay` | GITHUB | IP-Datei 49d alt |
| `calebevans/mulder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swapnildahiphale/OpenSRE` | GITHUB | IP-Datei 101d alt |
| `monarc-project/MOSP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cerebrate-project/cerebrate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D4-project/BGP-Ranking` | GITHUB | IP-Datei 1795d alt |
| `CERTCC/VINCE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utopia-php/abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobbsLuo/Coding2API` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deminimis/minimalfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wokhan/WFN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roflcoopter/viseron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frgfm/holocron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dasmehdix/drone-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gaur-avvv/XGPT-WormGPT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teal33t/osint-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hank-ai/darknet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dirtyfilthy/freshonions-torscraper` | GITHUB | IP-Datei 3584d alt |
| `stephanecharette/DarkMark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LdDl/rust-road-traffic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NexvisionLab/Darkweb-search-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernvenue/telegram-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernvenue/chn-cidr-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonsruggi/StockDock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vette1123/movies-streaming-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehsaanullah0/ehsaanplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leaderxin/quant-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RogoLabs/VulnRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamcalli/Pulsarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yanstu/FilmTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hikka-io/hikka-next` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Laksh-star/screenward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dividebysandwich/sdroxide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishkhinchi/leaked-key-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/txt2stix` | GITHUB | IP-Datei 763d alt |
| `secutils-dev/secutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasunise/argus` | GITHUB | IP-Datei 27d alt |
| `s4ntrx/Cybersecurity-Threats-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZishanAdThandar/hackify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaravshah1311/Agent-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/ossec` | GITHUB | IP-Datei 3814d alt |
| `chainguard-dev/osquery-defense-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noodlemctwoodle/Sentinel-As-Code` | GITHUB | Größe: 0 IPs |
| `carverauto/serviceradar` | GITHUB | IP-Datei 110d alt |
| `willswire/unifi-ddns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhiskeyTang0F0xtr0t/unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unpoller/unpoller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kchristensen/udm-le` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cardouken/homeassistant-unifi-unas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KallistoX/mcp-unifi-applications` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rvben/unifi-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `petergeneric/unifi-protect-remux` | GITHUB | IP-Datei 56d alt |
| `etiennecollin/unifi-voucher-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evie-lau/Unifi-gateway-wpa-supplicant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyperb1iss/unifly` | GITHUB | IP-Datei 177d alt |
| `bluenazgul/unifi-device-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thib3113/unifi-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priiduonu/uvcfwlinks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `woodjme/unifi-hotspot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aethersailor/Custom_OpenClash_Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenzok8/small-package` | GITHUB | IP-Datei 183d alt |
| `ophub/luci-app-amlogic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ophub/flippy-openwrt-actions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ophub/amlogic-s9xxx-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bol-van/zapret2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maizil41/Mutiara-Wrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fantastic-packages/packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwisp/openwisp-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splify2/steer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liudf0716/xkcptun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vernesong/OpenClash` | GITHUB | IP-Datei 201d alt |
| `ones20250/Openwrt-AX6600` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wjz304/OpenWrt_Build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuanranran/OpenWRT-X86_64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astro/nix-openwrt-imagebuilder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `admonstrator/glinet-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikkinikki-org/OpenWrt-nikki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timofey-maykov/be7000-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moetayuko/openwrt-passwall-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skylink9119/DaeStudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VIKINGYFY/OpenWRT-CI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwrt/procd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yamato-Security/hayabusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codeyourweb/fastfinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeroq/amun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nil0x42/phpsploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dogoncouch/LogESP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepfence/PacketStreamer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `APIs-guru/graphql-voyager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmikos/setools-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arno0x/ShellcodeWrapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honoki/bbrf-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/cloudflare-blog` | GITHUB | IP-Datei 976d alt |
| `akacastor/oobin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wish-i-was/femida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agnivesh/endgame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nettitude/PoshC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R0X4R/Garud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzfr/liffy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERTCC-Vulnerability-Analysis/trommel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benso-io/posta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romanzaikin/BurpExtension-WhatsApp-Decryption-CheckPoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `countercept/ModuleStomping` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ernw/ss7MAPer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/vxsig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caioluders/PII-Identifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Viralmaniar/MurMurHash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Immersive-Labs-Sec/msrc-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `globocom/huskyCI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gdbinit/evilquest_deobfuscator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djhohnstein/macos_shell_memory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlospolop/MalwareWorld` | GITHUB | IP-Datei 338d alt |
| `SpiderLabs/BlackByteDecryptor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidprowe/BadBlood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrphrazer/msynth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chronic-Dev/libirecovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedDrip7/APT_Digital_Weapon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evilsocket/bettercap-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudlinux/kcare-uchecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `V33RU/IoTSecurity101` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/DefendTheFlag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boku7/Ninja_UUID_Runner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hardik05/Conferences` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carstein/rfuss2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zeyad-Azima/Huawei_Thief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unprovable/PentestHardware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataDog/yubikey` | GITHUB | IP-Datei 1586d alt |
| `tempestsecurity/Wifi-Ducky-ESPUSB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shramos/polymorph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ail-project/ail-feeder-telegram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StefanoDeVuono/steghide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaganisildak/malwarescarecrow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebastianbiallas/ht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swam-htet-a/Admin-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DidierStevens/Beta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `calaylin/bda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arno0x/PowerShellScripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `almandin/fuxploider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trustedsec/unicorn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasherezade/pe-sieve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tim-scythe/conference-materials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teemu-l/execution-trace-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reider-roque/linpostexp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cedowens/Mythic-Macro-Generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S1ckB0y1337/PatternAnalyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evilsocket/bleah` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spring-epfl/lightnion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oddcod3/Phantom-Evasion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enkomio/shed` | GITHUB | IP-Datei 3322d alt |
| `googleprojectzero/Jackalope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rottytooth/rot8000` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xZDH/o365spray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x64dbg/Scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaximeBeasse/KeyDecoder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cryptogenic/Exploit-Writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zerobyte-id/NetAss2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirnsahmad/smuggler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commjoen/wrongsecrets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hannob/tls-what-can-go-wrong` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azonenberg/starshipraider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s1egesystems/C-S1lentProcess1njector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xntrik/hcltm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hackplayers/4nonimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/httpx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeropwn/spyse.py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tc39/security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lcq2/riscv-ida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CboeSecurity/password_pwncheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TechRahul20/TelegramScraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eloston/ungoogled-chromium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZephrFish/DockerAttack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e-m-b-a/embark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mosesrenegade/nc-chat-ctf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `last-byte/HppDLL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bagder/http2-explained` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ExeinfoASL/ASL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/bochspwn-reloaded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `distributedweaknessfiling/dwflist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d35ha/CallObfuscator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securitytxt/security-txt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kudelskisecurity/cryptochallenge18` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `outflanknl/SharpHide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leecher1337/ntvdmx64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sevagas/swap_digger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lakiw/pcfg_cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FuzzySecurity/PowerShell-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ernw/hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malwaredllc/byob` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noperator/panos-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarkFlippers/unleashed-firmware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wetw0rk/AWAE-PREP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `copperhead/linux-hardened` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ps1337/reinschauer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D4Vinci/Cr3dOv3r` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realoriginal/reflectivepotato` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bagder/http3-explained` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BankSecurity/Red_Team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikroskeem/tosh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gnxbr/Fully-Undetectable-Techniques` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imthenachoman/How-To-Secure-A-Linux-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trimstray/the-book-of-secret-knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbourdeau/cyphersolver` | GITHUB | Größe: 0 IPs |
| `XTM-One-Platform/xtm-one` | GITHUB | Größe: 0 IPs |
| `studymode1112-cyber/Multimodal_AI_Phishing_Detection_Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bapendabjb-ui/presensi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Steuten-IT-Solutions/project-cockpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MonodeepMukherjee/gromov_filling_area` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dashaun-tanzu/recent-cve-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alizadyx/pitchside` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khangtran94/datadriven-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xanshcs/labworks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikiblasco/Nicholas-Wariso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Johny355/cti-desktop-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amira-nasfi/rad_ihe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/railrailrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AustTP/ai-think-tank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vedantnimbarte/apex-linux` | GITHUB | Größe: 0 IPs |
| `aryangupta1811/business-software` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiahaoc040-ai/veriflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIStackInnovation/Mail_Trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JstexKU/dccag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bookchaowalit/platform-security-signals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `musetee/seg2med-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjeev0276/SailPoint-IIQ-IGA-Fundamentals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seolith-llc/mirror-house` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuanz3/Daidalos-Network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FluffyHorizon1/chimera` | GITHUB | Größe: 0 IPs |
| `Raman0925/ngo-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joaoe3/k8s-argocd-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subrat243/Wazuh-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aimanharith19-oss/GroveGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Salanto/BlockOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VadyaLegolas/bet-stats` | GITHUB | Größe: 0 IPs |
| `Rust-Post/rustpost-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishna3163/best-root-apps-for-android` | GITHUB | IP-Datei 37d alt |
| `rtg-engineering/sdr-shark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SzymonZaw/TestD2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Danielcosta78/Fly-aviao` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nguyentrancaotri40-cmd/TW-PU-TGNN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArpanMaheshwari144/Prep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `factorysemantics/factorysemantics-mes` | GITHUB | Größe: 0 IPs |
| `meteoriskitalia-netizen/MeteoRisk-Light-v2` | GITHUB | Größe: 0 IPs |
| `Ch-israr/tiktok-downloader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MorphIQ-Labs/morphiq-numerics` | GITHUB | IP-Datei 55d alt |
| `choccoops/neoncombatmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhosThatDeveloper/TinkerTokens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akksshatt-2005/ResumeIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joyas11/5174x-rce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankit0598/saaf_din` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theocyx/clip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tadellsworth/RoboticPlanet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-static-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `overcatbe/millerx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Collanteslu/hono-prisma-production-starter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohonarahman112-cloud/Elaka-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shettysanket06/CodeAlpha_NetworkIntrusionDetectionSystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TejaswiniSajja/JobPilot-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabichuuuuu/Platter-DJ` | GITHUB | Größe: 0 IPs |
| `Soujanya-20-create/codesage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanhaovn/ScamShieldAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santoshshinde2012/kg-neo4j-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hryundeel/heston-calibration-constrained-learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awdawmip/enterprise-math` | GITHUB | IP-Datei 44d alt |
| `llm011/buddy-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ochsyp/portable-vm-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ceduardorodrig/STENIO-SENTINEL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshuabke/nextcloud-deliver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urntt/nojumpdelay-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoHuy1503/NT334_CryptoMinerDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JOE56-bot/Detection-as-Code-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayminovitch/annexa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kiokouwhite/crossfight-uhc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnityNimit/shardmaster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GINGER-CPU/ssh-honeypot-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EdJ/wsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mosTavassoli/streamjack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arbys27/skalinga1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `gazpitchy92_ip_blocklist` | GITHUB | 356,172 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 230,459 | 1.9% | 7 | 2026-11-29 |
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
| `edanwong_ip_list` | GITHUB | 137 | 93.4% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 17:49 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 14.5 min |
| GitHub Fresh Discovery | 4.8 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 2.8 min |
| Kandidaten bewerten | 2.3 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,696 |
| 3-Vorfilter | 7,361 |
| 4-Pruefplatz | 5,158 |
| 5-Bewertung | 360 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 367 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 271 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 231 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 180 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 120 |
| 1-Suche | Ausschluss-Stichwort 'country' | 91 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 4,308 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,248 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 1,121 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 204 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 187 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 165 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 5,158 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 315 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 27 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 14 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 2 |
| 5-Bewertung | ANGENOMMEN | 1 |
| 5-Bewertung | abgelehnt: Identischer Inhalt wie lulaN_bot_detector | 1 |