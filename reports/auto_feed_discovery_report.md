# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-07 21:25 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **12004** |
| davon GitHub (Topics+Code) | **11805** |
| davon GitLab | **199** |
| davon Awesome-Lists | **2433** |
| Tools/Libraries vor Eval gefiltert | **609** |
| davon Hard-Reject (awesome-Liste etc.) | **156** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6079** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **379** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **360** |
| davon angenommene Repositories | **3** |
| davon abgelehnte Repositories | **357** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **135** |
| Abgelehnte Repositories (dieser Run) | **357** |
| davon GitLab abgelehnt | **1** |
| Feeds gesamt (aktiv) | **137** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **185189** |
| SQLite-Refresh-Cache-Hits | **114/136** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **300** |
| Falsche Größe (<30 / >2,000,000 IPs) | **35** |
| IP-Datei veraltet (>21d, Proxy >5d) | **22** |
| Sonstige | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `duesky_blocklist` | 830 | 81 % | 0.0 % | 0 T | 87 | – | ❌ wirkt wie Kopie (kaum eigene IPs) |
| `pebblehost_hunter` | 384 | 58 % | 0.0 % | 0 T | 83 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 384 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `duesky_blocklist` | [DueSky/blocklist](https://github.com/DueSky/blocklist) | GITHUB | 830 | 81.3% | 0.0% | 0 | 🆕 NEU |
| `pebblehost_hunter` | [pebblehost/hunter](https://github.com/pebblehost/hunter) | GITHUB | 384 | 58.1% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hoffi-Flex/IPLists` | GITHUB | Größe: 0 IPs |
| `Armur-Ai/Pentest-Swarm-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lappy000/lockfile-lint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ordo-systems/keen-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashif4354/StreamStorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alva-natsu242/dentsu-cia-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ccclosed/Pagh-OS` | GITHUB | IP-Datei 93d alt |
| `bedhev-spec/whowho-addon-official` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `egorlepa/netshunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `APTIKDEBNATH/DIODE-SHIELD-SIH26145` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `butdoge33/Penzeli-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `byoungwpark/threat-to-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tr4ube/peekfeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneKingAz/bsc-honeypot-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parrotsmpbot-wq/Parrot-Smp-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lokeshkumarpuvvada/hanvikaits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shalabh789/MicrosoftSecurityLatestFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CreatorXperience/Wazuh-Malware-Detection-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EnioAguiar/llmpvp-adversarial-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sachethm07/AI-EMAIL-THREAT-DETECTION` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afluem/reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CherrugDeveloper/omniroute-bandit-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scoope3/groundwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umzcio/rsa-scan-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Matttgic/valedge-fr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idanhaitner/secure-support-bot` | GITHUB | Größe: 0 IPs |
| `notivain-bot/Notiva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theluckydraco-stack/financial-sector-threat-landscape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KhayalKoch/NetSpectra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zeroday-AK/Threat-Detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ffolorunsho30/breachpoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bharat-goel/OnBoard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhamalalaxman/spam-email-detection-nlp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csy-11/N.E.K.O.-Auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Clouduxe/fivem-ddos-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `on-my-machine-works/kali-on-cardputerzero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dicklesworthstone/dwarf_fortress_mcp` | GITHUB | IP-Datei 72d alt |
| `foressssst/ioquakezero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opscrew-hub/opscrew` | GITHUB | IP-Datei 23d alt |
| `Dicklesworthstone/franken_alignment` | GITHUB | IP-Datei 54d alt |
| `jrsamsanchez/Signalith` | GITHUB | IP-Datei 54d alt |
| `enleak/detection-engineering-reading-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dexifried/cnf-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stjude/MyGPT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pbuzdin/velta` | GITHUB | IP-Datei 28d alt |
| `tetherto/wdk-wallet-aptos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tilas01/veilvoice` | GITHUB | Größe: 0 IPs |
| `edseabolt/turnstile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bahuckel/EDEXO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clavierhaus/clavier-tuner-foss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgantlett/nomos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gke-labs/env-rl` | GITHUB | IP-Datei 39d alt |
| `gjermundgaraba/clankerbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anubisdarkwatch/RayScout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PostPin-io/postpin` | GITHUB | IP-Datei 24d alt |
| `Oposum01/wlanscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PickaxeHit/linux-zhiyu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `canerapis/Persona-Skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcmerg/urfd-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umpio/umpio` | GITHUB | IP-Datei 33d alt |
| `pichu2707/lazarobox-shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jorg3L3on/plania` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jammyfu/github-risers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IGNF/isard` | GITHUB | Größe: 0 IPs |
| `OpenDKG/Axiom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheNinoDev/Baka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toiroakr/chisel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4uJIuH/umbrella-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnEntrypoint/bevy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f-bader/threatintelaggro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J0ll1er/Nftables-Script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v1p3r4llbl4ck-86/viper-pq-chain` | GITHUB | Größe: 0 IPs |
| `higekibaka/cot-lang-bench` | GITHUB | Größe: 0 IPs |
| `efops/capsule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lukspie/Depot5.0` | GITHUB | IP-Datei 30d alt |
| `NikolayVerty/reels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `state-vector/bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GroepOnline/chefgroep-commander` | GITHUB | IP-Datei 37d alt |
| `anderskavcic/MacBook-Retina-12-fixes-for-Omarchy-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcvmcv/Juango` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `X4yii/Automata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pathways-Omics/scOPE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Solarity-AI/system-stats-widget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MDGrey33/crypto-readiness-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quakfoolee-dotcom/chmltech-website` | GITHUB | Größe: 0 IPs |
| `Uygarkilic53/TraceLineWeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MounibAhmedAggoun/HoneyTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HipolitoB/HipolitoB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YThibos/EDI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tjsanzen/Health-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tug-benson/omarchy-security-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kanexxxxx/Kanex-Snowball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Araxeus/vendorfiles-rs` | GITHUB | Größe: 0 IPs |
| `prog2-perassiferrara/backend-catalogo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Med-Nouaoury/apksentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OfficialDLLusion/PWM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DJMbenga1/Stratego` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caraxes-labs/caraxes-privatezk-verifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliyousefex/ACL-9th-Paladin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitflora/hash-finding` | GITHUB | Größe: 0 IPs |
| `vothalvino/vigabss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BetterCallDzuks/kovanica-l1` | GITHUB | Größe: 0 IPs |
| `Mouleesan03/vehiq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chezokid44/network-print-scaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rithvik-code/Event-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Airtons18/python-appsec-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AragakiCH/websocket_psi_top` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vivien22/seedbox_manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexhawat/my-ci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arya123224/zerotrustai-by-codewizz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TiQHUB/infosec-deals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pat95st/eventrentmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhruwvaviya999/stocker-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badgammer/Utility_Appliance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lauradlzz/TD1_BigData` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrhasibuldev/ai-breand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `betennispadel/mithril` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pimentelleo/band9-custom-watchfaces` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rithvik-code/FocusShield` | GITHUB | Größe: 0 IPs |
| `brandonoscar/equity` | GITHUB | Größe: 0 IPs |
| `Kislatina/OpenBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `o15david/kc-tech-radio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prompolu/MOUSEGUIDE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AppuccinoHub/wordle-italiano` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuanlongdong/DexLaunchpad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mpfilms/manuka_swiss_posting` | GITHUB | Größe: 0 IPs |
| `Vixalt-Yalt/all-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mpfilms/MPFilms.bodas` | GITHUB | Größe: 0 IPs |
| `l19mxb/platelog` | GITHUB | Größe: 0 IPs |
| `mpfilms/MPFilms.studio` | GITHUB | Größe: 0 IPs |
| `Add-Interactive/Super-Nexus-Brothers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mach0p/flop-testnet-miners-gridnode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davmunrey/anti-slop-index` | GITHUB | Größe: 0 IPs |
| `manjeet7370/RootLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lycraon/walltaker-node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WahyudiS10/Jurnal-Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quantapay/quantapay` | GITHUB | Größe: 0 IPs |
| `nmaster2042/OpenSpyServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghazniali95/nosh-tax-package` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chuanwudi46-ops/Big-A` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krotname/AdbSshTunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codemods88/Moonlight-CRM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bibhuti-parida/QR-Kavach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samBot02/deskpulse-phone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dlroqa/Super` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YogeshHadiya33/d3-google-generative-ai-leader-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anthonymerx/mcplint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibby212/ibby212` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `czxb7r/win-admin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dzejkop/atch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrasadBant/SmellScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicobm/apm3-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YannickSaiegh/YannickSaiegh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hirly-Me/Cybersecurity-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GabrielDeAssisCordeiro/Materiais-Obsidian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobonicBaluta/rogue-mercenaries` | GITHUB | IP-Datei 36d alt |
| `Kigenka/shokai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eitch/intruvia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frombarmars/post-quantum-meta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devIykee/flick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awne8886/chessvis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtrthehax/manifold-schema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ouchtaken2/Thingamajiggy4444` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zionsky0/NovaStudio-Pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsubodev/25demarco-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arsh2134/infiniteppf-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AkiraRyukyuu/gecko-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sailenceresw/steward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vikash-mn/sunnybhai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyoubMoussaoui/printlab-website2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramonsillviha-cpu/onx-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nithish2102-stark/spendwise_web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbhafner/hsre_website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoaoVM11/crm-for-sales-forklin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Landing-Pages-Websites/bdc-promotions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdorashed9494/al-rashed-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aum-site/AUM-Site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cruciblelabsbuild-max/slabsupplyco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NurmuhammadTukhtayev/oscar-talim-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rinati392-cmd/rinat-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chilldavid/memedashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thefivegym/live-scoreboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sushanthns05/awssbg-sjbit` | GITHUB | Größe: 0 IPs |
| `md99999/wp-event-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chezokid44/predicitonfootball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsegazeab86/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rbarakhvostov/rbarakhvostov-cv-vue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Syrongodx/saucex-calls-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NikitaMotiejatis/aigm-detection` | GITHUB | Größe: 0 IPs |
| `mblindsey/taperTools` | GITHUB | Größe: 0 IPs |
| `PNW-Eco-Marathon/motor-controller-fw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IACBI/tinvo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gauravm0909/deepfake-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `singhalkapil/freight-reroute-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bsw0610/gemma4-swe-harness-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gauravm0909/DeepFakeShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkstalkermap-prog/Giantborne-Age-of-Titans` | GITHUB | IP-Datei 26d alt |
| `algorithm-apprentice/modern-sqlite` | GITHUB | IP-Datei 65d alt |
| `sivabenepoivediamo/reaper-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omiidam/Fluentify` | GITHUB | Größe: 0 IPs |
| `arcadiy-magomedov/open-reachy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krausjm7/google-cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fpasquet/mobile-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sigchain-dev/sigseek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `intintpink/openinboxer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BerkeSengezer/assignment9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iT3E/tnwks-git-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dimidroll06/social-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `discordia-g12/Auth-User-Service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `basejump-ai/sql-ground` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jagreehal/live-feature-flags-sse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XerflyzDev/AlphesBoots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iT3E/github-workflows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Just-In-N-Out/claude-setup` | GITHUB | Größe: 0 IPs |
| `seeb83ai/task_queue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nealhardesty/wallpapers` | GITHUB | IP-Datei 34d alt |
| `bicycle-brakes/monotrope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zojajiali4-cpu/ANTIVIRUS-AL-Ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIOADAA/skill-audit-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ianirinatwe-glitch/Ian-Reeves` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NikolayUvarov/gcu_undocumented_func` | GITHUB | IP-Datei 42d alt |
| `ruesato/agent-skill-revue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mudbungie/thrall` | GITHUB | Größe: 0 IPs |
| `Medal-Social/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fastliffe-glitch/fastliffe-glitch.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codyroycg/hostpilot-rmm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonathanhuston/upto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anthonymerx/stutterscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajrisi/field532` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haexmas/haex-crdt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pkws100/CopyBridge` | GITHUB | Größe: 0 IPs |
| `Piuushuhh/RepoGaurd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pruthvi-HK/BuildTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarrenMcG1/sysadmin_assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `This-Old-Farm/slaughter-measurements` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RcadeStation/rcadestation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `navikt/melosys-muninn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GHLists/new-pypi-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdslave/hdslaveOS-SP16` | GITHUB | Größe: 0 IPs |
| `voonet-cmyk/partajoie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hgisuruudara/pos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sapalacioso/HyVC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tangzer5635/tlprice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hawkode/identity-assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openasocket/EdgeLord` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apiraces-hiberuscom/penflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChinJY/IT_Cyber_Range_Document` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trickstertrick/bnpl-ato-graph-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ckdylon/VumBora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s2000591/kirjasto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hazembea/multi-tool-ai-agent` | GITHUB | Größe: 0 IPs |
| `SMarzia/DNS-Tunnelling-Detection-Network-Forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `backmeupplz/plaintext` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kitlabcode/log-tap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Franciskid/jellyfin-plugin-keycloak-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doonoo/exam-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Uriel-SG/UrielChat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hans226/windows-event-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenTechIL/artifact-signer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saumyascse25-beep/SniffQR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SQCU/mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gooamr88-pixel/eventsli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MagicalWig34653/thermoctl-fleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdullah-talib/abdullah-talib` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vaishnavi22Sivakumar/dairy-delivery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RBox-Agent/mexico-docket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `layer8labs8/Hearthstead` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Courtneyezra/handy-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shakillangha/iqamah-prayer-times-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesgober/gateway-io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nathan4142/CIS599-Project---AI-Agent-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loganlewisw1112-create/Age-of-modern-war` | GITHUB | Größe: 0 IPs |
| `LautaroOrellano/cyber-ai-daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hirly-Me/Data-Science-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `highfivelabs/aso-extensions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kunalhonde03/seva_law-order` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aztekk1337/projecy-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `503vincent24-spec/Rest-Assured` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MagicalWig34653/newsletter-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vowelljack01-svg/grok-trading-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KartikeyTech123/tremor-S9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jalqahtani123/Minecraft-AI-reinforcement-learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ethanahtila/DROPFORGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `supriya14300/Financial-Fraud-Detection-Capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arsalantahir0553/sourcebeam-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajibdash/Security-Hub-framework-design-for-5G-CN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tejal-Bhavsar/aegispay-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openasocket/CrewFlashMob` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yrainville/AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atomsforhumanity/linus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yoga-venkata-prasad/Exfil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zuhalsicim/tunnel-taught` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mllombardi/metadata-injection-lab` | GITHUB | Größe: 0 IPs |
| `shengguo2026/FightForPeace` | GITHUB | Größe: 0 IPs |
| `batrarishab14/fixwitness` | GITHUB | Größe: 0 IPs |
| `Liorb014/Colonist-Rush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akshat2gupta/ASTRA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hvutuan2514/SQA-AI-Evaluation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VEDxyz7/CaBo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chakrabartic/Agentic_Spec_Kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apexrajveer-creator/siidekick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebelapetr/sebela.dev` | GITHUB | Größe: 0 IPs |
| `rwang2022/called-it` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mraxu/testdsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stoykovstoyk/RoCE-fabric-tuning-for-DGX-Spark-GB10-clusters` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stoykovstoyk/it-systems.org` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thebigcrafter/Raccoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredpolymath/Block-Docket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaicontext/replay-substrate-z2iqyb` | GITHUB | IP-Datei 123d alt |
| `stuttgart-things/install-requirements` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arnested/apt-ftparchive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brettlockhart/Happy-House-Bills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meshmakers/octo-construction-kit-engine-mongodb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `I2PPlus/i2pplus` | GITHUB | Identischer Inhalt wie vituperative_i2pplus |
| `pikarepo/Testify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urfoundation/meso-miner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boaworm/chrome_extensions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CerealCamera/Immersive-Seasons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomato64/tomato64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OrO-c/pkillFish` | GITHUB | Größe: 0 IPs |
| `valusoft2026/valu-shield-data` | GITHUB | Größe: 0 IPs |
| `0Zane/E.L.B.E.R.R` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishd12/FOC_motor_controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `http-arena/HttpArena` | GITHUB | Größe: 0 IPs |
| `ngsquan-cmyk/MicrolearningPlayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baker4real/unified-env` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karta134033/Arb_Json` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UniversalDemonlist/dlpluuu` | GITHUB | IP-Datei 141d alt |
| `HO33EINSHAHRYARI/mini-racer-flutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahmoud-kosti/ShadowMail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/red_team_tool_countermeasures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toniblyx/prowler` | GITHUB | IP-Datei 95d alt |
| `sonatype-nexus-community/repo-diff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awslabs/git-secrets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PlumHound/PlumHound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alichtman/stronghold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securestate/king-phisher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/onefuzz` | GITHUB | IP-Datei 1334d alt |
| `ANSSI-FR/AD-control-paths` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `latchset/tang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatResponse/aws_ir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AltraMayor/gatekeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opensourcesec/Forager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securitywithoutborders/hardentools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerized-nginx` | GITHUB | IP-Datei 42d alt |
| `technosophos/helm-gpg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `genuinetools/bane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nccgroup/PMapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apiiro/combobulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hadojae/DATA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsacyber/Windows-Secure-Host-Baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codeexpress/respounder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `certsocietegenerale/NotifySecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linuz/Sticky-Keys-Slayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keikoproj/kube-forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:devintheshell/host-your-own` | GITLAB | IP-Datei 669d alt |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,791 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,595 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,164 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 854 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,980 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,194 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,716 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,079 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,430 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,211 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 366 | 12.8% | 109 | 2026-11-29 |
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
| `cercatrova21_blocklist` | GITHUB | 10,051 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,673 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,718 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,962 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,473 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,135 | 46.9% | 0 | 2026-10-25 |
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
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 614 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,842 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 349 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 40,185 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,843 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,237 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,056 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 396,164 | 46.5% | 0 | 2026-12-06 |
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
| `devil6_badips` | GITHUB | 4,287 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,772 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,726 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 1,935 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 11,009 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 42,059 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 393 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 630 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,586 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 50,264 | 39.6% | 0 | 2026-12-07 |
| `raphael_attias_clubcyber` | GITHUB | 465,863 | 30.3% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 830 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 384 | 58.1% | 0 | 2026-12-07 |

---
*Generiert: 2026-12-07 21:25 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.5 min |
| GitLab Discovery | 2.6 min |
| Bestehende Feeds refreshen | 3.8 min |
| Code-/Commit-Suche | 1.2 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 2.8 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,381 |
| 2-Kandidat | 32 |
| 3-Vorfilter | 10,252 |
| 4-Pruefplatz | 1,327 |
| 5-Bewertung | 380 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 359 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 259 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 131 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 107 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 71 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 55 |
| 2-Kandidat | - | 32 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,071 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,618 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 453 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 353 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 229 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 224 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,327 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 300 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 35 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 22 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 15 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 4 |
| 5-Bewertung | ANGENOMMEN | 2 |