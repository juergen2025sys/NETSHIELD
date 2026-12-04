# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-04 14:49 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2765** |
| davon GitHub (Topics+Code) | **2723** |
| davon GitLab | **42** |
| davon Awesome-Lists | **226** |
| Tools/Libraries vor Eval gefiltert | **266** |
| davon Hard-Reject (awesome-Liste etc.) | **24** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1099** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **649** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **649** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **647** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **145** |
| Abgelehnte Repositories (dieser Run) | **647** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **147** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **180737** |
| SQLite-Refresh-Cache-Hits | **17/146** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **580** |
| Falsche Größe (<30 / >2,000,000 IPs) | **39** |
| IP-Datei veraltet (>21d, Proxy >5d) | **25** |
| Repo zu alt (>30d) | **2** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `kyos0109_bad_bad_ips` | 55,012 | 58 % | 0.0 % | 0 T | 1,780 | 12/14 | 🏅 **HQ-Kandidat** |
| `gennadii75_sml_network_v2` | 337 | 62 % | 0.0 % | 0 T | 102 | – | ❌ nur 337 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `kyos0109_bad_bad_ips` | [kyos0109/bad-bad-ips](https://github.com/kyos0109/bad-bad-ips) | GITHUB | 55,012 | 58.3% | 0.0% | 0 | 🆕 NEU |
| `gennadii75_sml_network_v2` | [Gennadii75/sml-network-v2](https://github.com/Gennadii75/sml-network-v2) | GITHUB | 337 | 62.0% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `telekom-security/ewsposter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webxtekstudio/hestiacp-toolkit` | GITHUB | IP-Datei 233d alt |
| `Erikgavs/brutecraber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Add3r/Proxy_Bypass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SagarBiswas-MultiHAT/PassGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TEAMBCS/AUTH-NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vflame6/bruter` | GITHUB | IP-Datei 356d alt |
| `aegoroff/hc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heindall92/Proyecto-Master-Ciberseguridad-Evolve-Yoandy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `castle/castle-react-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `castle/castle-flutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samiahmedsiddiqui/http-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stepan4002/plumbcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yottajunaid/Master-Darknet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GH05T-HUNTER5/ziplips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-wordlist-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proxea/proxea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p32929/PaGeHe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jrafa1607/Cryptography_In_Python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OblivionDH/oblivion-zip-cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misecx/mazetrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pollora/portcullis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregorwolf1973/ha-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rundiz/device-cookies-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jasurbek2208/Rust-password-brute-force` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `555Russich/phones_range` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasuganosoras/rickroll-ssh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sinhsac/brute-force-attack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomka700/Minimal-path` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dincertekin/passdict` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extencil/postinstall` | GITHUB | Größe: 0 IPs |
| `0xmfbk/ShieldCTL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ohugonnot/debian-server-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZoeyJF555/BTCMobile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kur1sulab/ukiyo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gajdziaa/python-mariadb-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p32929/PaGeHa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OblivionDH/oblivion-hash-cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LaikenNaidoo/brute-force-log-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wujiit/qilnmp` | GITHUB | IP-Datei 253d alt |
| `MoYusuf1/server-bootstrap-ansible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darknessvio/honeypot-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grimh3xx/cr4ckreap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Euronymou5/xmlrpcbrute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wyn-cmd/LLM-SSH-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `srwangcr/Guardian_Graph_System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TSK2/HoneyGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oleg-koval/react-honeypot-field` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `catachresis-colloquium/Safe-Brute-Force` | GITHUB | IP-Datei 129d alt |
| `pwnfo/gomap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghostlagado/TBGScript` | GITHUB | IP-Datei 18d alt |
| `n1ghtj4r/bruteforce-script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HanaBouikni/Systeme-Authentification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConfortiAngelo/log-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flavien-Audinet/Password-generator-and-brute-force` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/slogx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsIS-02/zaslon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hvalero2001-commits/ARE` | GITHUB | IP-Datei 10d alt |
| `sahilPadmani/Safe-VPS` | GITHUB | Größe: 0 IPs |
| `renderbit-technologies/WordPress-GCP-VM-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brokensmile2103/initops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sr00t3d/isnulled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meinside/balog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tobias-peine/vps-provisioning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extreme-russian-dsh-fandom/dsh-ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rishehry/ubuntu-server-toolkit` | GITHUB | IP-Datei 22d alt |
| `rebizzz/aur-sentry` | GITHUB | IP-Datei 71d alt |
| `GabrielSoares144/Simulando-um-BruteForce` | GITHUB | Größe: 0 IPs |
| `dedectr/CPoty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louisbelot/mm-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erendemirel/password-security-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xlondra/BasicBruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praveen22goal/DSA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tldr-it-stepankutaj/jwt_inspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naseer-Abbas/Bash-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spliti123/quietly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoC-MS/CoC-MS-ALSO-Microsoft-Security-AttackPrevention` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybagard/cyba-phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hexagonecyber/honeypot-cowrie-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vnral/honeypot-interaction-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harrylem/Federated-RL-WAF` | GITHUB | Größe: 0 IPs |
| `GretelMK4/DarwinSystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/honeypot-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shah2017/snareline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AJTheTechDr/dshield-hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rangarajusaivivek/bruteproof` | GITHUB | Größe: 0 IPs |
| `245866xiaolan/honeypot-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeurisDev/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Json8913/tiny-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnnaBamsey/honeypot-incident-response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snarecyber/snare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dribeiro0/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fallen-leaves089/evidencewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `true402/elizaos-plugin-true402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `true402/agentkit-true402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `true402/langchain-true402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/decoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrebeckwith07/andrebeckwith07` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J9ZB/trapdoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyou0x/decoy` | GITHUB | Größe: 0 IPs |
| `jawaadalah/canaryseal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saizul/form-spam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austinhttps/sshhoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bombebreaks/bombe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shantanusaha108/LeetcodeSolutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0v3rgod/medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `Rafael-TOZATO/lab-brute-force-medusa-kali-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyeshaChughtaiIsMe/PasswordCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3589009-alt/RDPDefender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lohan-ribeiro/lab-force-brute-kali-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehmethirkali/simple-c-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luca-css/soc-automation-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RAKSHITH808/wazuh-soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalidas806/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lvkio7/lockout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crumbs-fish/crumbs-cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ihavenoram/rdp-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `melikealts/Endpoint-Authentication-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wilianne/forca-bruta-ftp-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GabrielCamargocoder/dio-brute-force-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ritub08/failed-login-attempt-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seyifalode-cmd/waf-web-attack-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jooaoleonardi/Forca-Bruta-Hash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wpformation/login-armor-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KevinAndrey96/python-turning-grille-fleissner-cipher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BotBlocker-Security/BotBlocker-Translations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Badr-Ed/wordlist-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ygor-Nassif/Dio-Bruteforce-Medusa-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ofuyuan/svrguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cveForge/CVE-2026-101864` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `googlesky/CVE-2026-135260` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cveForge/CVE-2026-117593` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sabarin18/splunk-smb-bruteforce-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yosyfov/Brute-force-Incident-Reporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BJomo001/Python-Brute-Force-Password-Cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saizul/wp-login-limit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nruizneiman/dictionaries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jamescorino8/closest-pair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yorvoid/throttle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ksnrz/Home-SIEM-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuilhermeRodr1gues/medusa-brute-force-kali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jvch0512/auth-log-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyril-419/Security-Log-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avestaz12/azure-sentinel-threat-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasegense/MD5FixPointSearchGPU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farazali-24/route-planning-optimisation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jameel066/sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dianmaldini/caesar-cipher-bruteforce-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepquest-io/password-reset-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kakshaykumar/wireshark-network-threat-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isaacof/dio-medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kamal0022/wazuh-alert-summarizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `derouicheoussama/loginfennec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Armidge/Wx0rdlists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulmann/Fail2Ban_AbuseIPDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M0RCEGG0/cybersecurity-authentication-auditing-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oputaernestina321-netizen/Brute_Force_Attack_Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nishank-jain-5/CodeForce-Solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tommylaroso-cyber/lab-kql-fuerza-bruta-persistencia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sagarjain0456/Splunk-Project-using-KaliLinux-plus-Metasploitable2-VMs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aprakasa/uservin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2TimesMeta/koolcenter_loginshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VauntlekV/vkit` | GITHUB | Größe: 0 IPs |
| `richardevs/debian13-ansible` | GITHUB | IP-Datei 54d alt |
| `Rickkendall/ha-login-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumiocraft/brutescout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomvps/server-install-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/addon-gf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/addon-cf7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `William-De71/gladys-fail2ban` | GITHUB | IP-Datei 47d alt |
| `tdiprima/Server-Fortress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ar4bnet-MK/interworx-secureworx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s1gm4h4ck3r/vps-bootstrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deathvanos/vpseal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linksysadmin/ansible-linux-baseline` | GITHUB | Größe: 0 IPs |
| `cbotrtx/intrusion-detection-auto-blocking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssarpv/authfy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samirrahman7020/Linux_Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wiltzsu/platform` | GITHUB | Größe: 0 IPs |
| `phantomvps/vps-first-steps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ravexium/linus-ssh-safeswitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeQian233/ssh-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benoitmonnin/linux-server-security-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rasetsukyo/soc-brief` | GITHUB | Größe: 0 IPs |
| `19melek19/aws-cloud-security-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naikm10/laboratorio-ubuntu-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaemoxCP/DaemoxCP-mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agusfar45/hardening-ubuntu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamxorum/cyberFolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmad-SDev/linux-server-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burnersen/xrdp-xfce-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lxzxr00/pi-security-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hassy-gif/linux-server-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafa-el-souza/vmseed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WallisonWS/ai-bot-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abualtaee1-rgb/linux-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hossam2405639-ctrl/ssh-security-monitoring-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sheloab/telegram-vps-status-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Timikana/rootwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DannyRuizB/debian-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenOzgu/asterisk-gcp-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rbelshevitz/bfban` | GITHUB | Größe: 0 IPs |
| `GuilhermeM98/SensorLab-Linux-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiCunha26/SensorLab-Linux-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bharanidharanrangaraj/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zacharychamberland23-eng/Orbite-App` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plnl/shell` | GITHUB | IP-Datei 30d alt |
| `hdwjnky/linux-security-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Guillaume-Sanchez/ssh-fail2ban-discord-alerts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tobias-peine/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radimkulaviak/linux-hardening-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dev-Gyinae/GitLab_SecOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krot3232/honeypot` | GITHUB | Größe: 0 IPs |
| `lawrencewaglejr/omega-source-preview` | GITHUB | IP-Datei 72d alt |
| `kit400/kiban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ACL-Cloud/script-securisation-vps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaub81/fail2ban-dockerized` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FWassim/Self-Hosted-n8n-Infrastructure-for-YouTube-Notion-Automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bunenjan/darkweb-guide-darkweb-anleitung-guide-darkweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomaspricetj-hash/TrueDefense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rezzonance/tuxwall` | GITHUB | Größe: 0 IPs |
| `SaltyCarl/socdesk` | GITHUB | IP-Datei 112d alt |
| `niyavv/NetWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crazyworlds/vindex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David9551/soc-splunk-cti-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jayeshpatil9/splunk-rdp-bruteforce-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orlandopecanha/lab-bruteforce-medusa` | GITHUB | Größe: 0 IPs |
| `Boneman23/Attacking-password-by-Bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-xero/advent-of-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s1lv1ofontes/bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amangxc/bruteforce-lab-medusa-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrielftxraa/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuiyTheNinja/Aegis-Seg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pcaphub/flypaper` | GITHUB | Größe: 0 IPs |
| `whosmitri/ssh-hardening-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheHelmsman/cloudflare-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brigghouse/soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Subhan1794/agent-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasan-Adibara/sigma-detection-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joyunto111/AI-Network-Intrusion-Detection-System` | GITHUB | IP-Datei 88d alt |
| `parthkansal823/honeypot-sim2real` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hstokes-coder/NetworkSecurityMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0Sh4d0w0/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bermudd95/blackridge-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szym47/Enterprise-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JerryS230/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dararahussein/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulpesbase/supamask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biolend83/tubehaus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Koimsurai/Arke` | GITHUB | Größe: 0 IPs |
| `holdmysocks/SixNG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kskr2571-cell/Elden-Ring-Live-Editor-Overlay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JunLin615/os-optics` | GITHUB | Größe: 0 IPs |
| `c8501024/Hertzon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `augenthere/Rea-Android` | GITHUB | Größe: 0 IPs |
| `conbobi/lan-active-response-platform` | GITHUB | Größe: 0 IPs |
| `dkorunic/astro-recommender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dolphlabs/slang` | GITHUB | IP-Datei 100d alt |
| `nullifye/warga-games` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efeorman/Slot17` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohmansyah1228/website-satker-pengadilan-agama` | GITHUB | Größe: 0 IPs |
| `ankit-kumar-khandelwal/tracernest-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `synthaea-lab/agent` | GITHUB | Größe: 0 IPs |
| `wjgoarxiv/litcodex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `werklade/werkterm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jorg3L3on/plania` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soltrix-studios/syferit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tereno-xyz/nami` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vdribeiro/AppBuilder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n64hub/mario-party-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `femifleming/neurosonde` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dolphlabs/zokor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leeway-mcp/Leeway-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vesuri/comanche` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slightlabs/pocketarcade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wjgoarxiv/litopencode` | GITHUB | IP-Datei 42d alt |
| `fyodoriv/dotfiles` | GITHUB | Größe: 0 IPs |
| `Fizzl13/presign-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IMmercato/Anonymous` | GITHUB | IP-Datei 548d alt |
| `kimanicollier44-cmyk/MonQuantum-TraderX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ppissias/SeleneWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wjgoarxiv/lithermes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManuelSqp/nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1579486875/GNH-LocalFixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vladoky/bash-sec-lab-students` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YonaZakkart/merge-and-monsters` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cahya-wirawan/CiteGuard-private` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merimenjason/dora-enzo-arcade` | GITHUB | Größe: 0 IPs |
| `Girinath11/transitvet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MinTike/ZhiDunWAF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pagagne/internet-security-snapshot` | GITHUB | IP-Datei 23d alt |
| `rachidafaf/CYB691-IT691-CapstoneProjectFall2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-Chris06/dev-Chris06.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuckSide/Sistema-de-Saude-Municipal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PeterVinter/omarchy-plugin-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YoonSungHyun-Git/cell-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gesugao-san/scoop-bucket` | GITHUB | IP-Datei 13d alt |
| `DeployCoop/vigilante` | GITHUB | IP-Datei 60d alt |
| `adambarber/crawlutron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takenthatusernameis-collab/Ethical-Hacking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `is-hp-is-mad/fucloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlviAdor/alvi-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lieslovelys/bytes-by-aly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psychspy7/digitalsolution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drtranceypants/hypnomix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DJMbenga1/Stratego` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eugen68/FTDX10_FTX-1_Network_Remote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somrajcode/AttackTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DONK380/PoXiang-AntiFraud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valmirjunior2109-spec/Publishub-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andiministrator/schnapp` | GITHUB | Größe: 0 IPs |
| `Wartets/Relativity-Simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoneyChasey/atHome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kedube/ha-satellite-spotter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louisbelot/cfr-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PedroZappa/strdl-nvim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohansingh333777-png/Ece-study-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `o2-qrz/neural-shorts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rshipp/slipm-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gbrindisi/wordpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoneySat/honeysat-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yunginnanet/HellPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RevengeComing/DemonHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thinkst/canarytokens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `traetox/sshForShits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewmichaelsmith/manuka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magisterquis/sshlowpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morian/blacknet` | GITHUB | IP-Datei 1173d alt |
| `packetflare/amthoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bjeborn/basic-auth-pot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foospidy/HoneyPy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honeynet/phoneyc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r0hi7/HoneySMB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cymmetria/StrutsHoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MalwareTech/CitrixHoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sk4ld/gridpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sec51/honeymail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dtag-dev-sec/tpotce` | GITHUB | IP-Datei 176d alt |
| `f0rw4rd/potsnitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrheinen/lophiid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magisterquis/sshhipot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmalle/honeyalarmg2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `czardoz/hornet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `betheroot/pghoney` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jekil/UDPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skeeto/endlessh` | GITHUB | IP-Datei 2808d alt |
| `sreinhardt/Docker-Honeynet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivre/masscanned` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yvesago/imap-honey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tillmannw/honeytrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayrus/afterglow-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsmfoo/dicompot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `referefref/canarytokendetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomaspatzke/Log4Pot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sa7mon/miniprint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UHH-ISS/honeygrove` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/honeyku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnnykv/heralding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raniabatrisyia/LAB-6-SCANNING` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dzmac23/kairi-genshin-calculator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikesh123-afk/Safecall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quasimondo/mock-theta-census` | GITHUB | Größe: 0 IPs |
| `RaeFormerlyRay/EvoModSyn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edipermadi/esp32p4_sudoku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Grendon32/Smart-Grid-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CentEyee/CentEyee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Miomio989/queens-battleground` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tradegic-death-06/Minecraft-Ultimate-Story-Addon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fg29cw8knf-wq/covenant-war` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daweidie/OpenMaver` | GITHUB | Größe: 0 IPs |
| `corestacktechnologies9/QueryForm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x3EB/gcpaudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zombiecowboyOG/Mega-Arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cahyooo69/Auto-Scaling-Load-Balancing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hengouipui03/macroRepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irvan-putra/kaji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karimov-Akbar/sa-coop-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arshadiqball/atwebtech.us` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CircleAround/arata` | GITHUB | Größe: 0 IPs |
| `kevinharbin/DFLTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SergiiChr/chop_chop_meow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MihajloSremac/claude-desk-buddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramramu8387/Online-Library-Application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaishui/dynasty-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kiraxotelecom/MindStrikeWebApp.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gennadiy0041/greentech-recycling-dispatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garb-pinker590/avatar-legends-the-fighting-game-diagnostics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KlissanHax/keenetic-smart-routing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javierormaechea-create/ofrenda-llibertat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuckjudgment-17/ILL-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `powerfulqa/RaidLootController` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmaggess/dotfiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lselinger/asterielle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `billcccp/Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artstudiouzb-gif/asdr_v3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kassoulet/lintlint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yonkoo11/truechart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabiomrqs/encerramento` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabeperez/quantum-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MasonDarcy/bg3-wow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cwkummer/BVHR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sushanthns05/awssbg-sjbit` | GITHUB | Größe: 0 IPs |
| `moonrockz/moon-lander` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FABRICADO08/secguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chamalkalakshan/desk-widgets-niri` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tahtah2020/science-island` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ABnextC/mist-isle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chinaneedM/stoneage-pet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miteshpant/rewrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `braynedigi/brayne-testimonials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WolfdeerNerd/ensign-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Argus583/logsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xfajarnesr/arbre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `etchitchinadze-coder/Ares-New-Updated-website-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JatinMangla/growDhandha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doppelcode/doppelcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EnableUser-Suryanshu/fe-securities-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamzakayici/solana-token-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bibek1604/cerebellumeducation-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishaan1234/fedtry` | GITHUB | Größe: 0 IPs |
| `johnstonjesse329/slay-my-stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dwivedianuj9118/pqscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lotlinehomes/MHS_Pros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kabeerul-ali/kabeerul-s-Team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdoul54/rampart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabulousteaching/Raetsellabor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airplanestar888/Coincast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vivekchoubey444-del/medorbits-global` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abamakbar07/vcp-leaf-ckr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hind-ismailialaoui/projetFideliteDigitale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mathieuocp/simulateur-chariot-elevateur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RossKU/pqhf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doydrop/gerak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhananjay0719/akbadoni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibrahim-khan12/uav-cybersecurity-soc-px4-wazuh-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shaamak/Shaamak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SophIren/bayes-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jhaytomlinson1-alt/Pottasium.gg-v6-test-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bugdxtexe/obsidra` | GITHUB | Größe: 0 IPs |
| `swimkevin/poker-sparring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasnat8844-source/hasnat-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vlad-kytsia/rateshoplive-wordpress-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fattah-S/PQC-Compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErayKulkizaga/TriageLedger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KaranKanojiya/skillet` | GITHUB | Größe: 0 IPs |
| `emir2571075/nezic-generalbau-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mithukosuri-star/websitecode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gcorreale/bizplan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RoQuKftas/kaithorne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hayckes/landing-page-enllaces` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmitri-daranuta/qelvo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thesamrostami/is-it-quantum-safe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A1B2C3D4E5F6G7H8I9J0164-hack/NetSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Souvik-Mukherjee58/exoplant-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sundramkr0112/G130-Network-Intrusion-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RONI-GHOSH/polinrider-server-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatrickIsong/WK2-PM-FINAL-PENETRATION-TESTING-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sportsfan986/silphscope-pvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smustafa-sadat/msadat.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishnagokul8778-debug/soc-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meozlepetitdev/MixMic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexwest1981/GameShelf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samarth0606/megabar-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sfalite/Fortmodd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeeVilenski/MEMPoker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmuniz570/enterprise-fleet-management-showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `L4FeeR/usbsanity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OdubiyiM/DBD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `au7520384-cell/Ajal-yog-dusi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dylan7474/CyberView` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d41sys/penta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `455-dIAO/claude-code-skills-zh-marketplace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `password162156/sentinelaudit-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rauldev-yoru/hub-work` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pochochi01/nodologistico` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NITHISHKUMAR217/vithack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `72msreal-pixel/NaNTube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nrzulyana4-oss/LAB6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h1neolzr7f/sharp-ball-l1-cotype-lean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parker-brown-family/tech-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoangphuc077/childhood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icem0/StoerDesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jhaytomlinson1-alt/Pottasium.gg-v6-test-1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hndx07/Rutusmaps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahlex2/WK2-PM-FINAL-PENETRATION-TESTING-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timafeiperespumatei/basketball-game-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SofiaLoukisa/house` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elisabhty/nidoo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akashsah2007/aadarshsah` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nigelhorne/Web-VWF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alvinagustus/spillway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dukes0O/the-duel-remake` | GITHUB | IP-Datei 72d alt |
| `Jubstaaa/webgooh-stacks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherNexus-sh/nexus-ctf-workstation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeandroBasilio/hourlane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GustavoChiochetta/laravel-500-debugging` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `felixhollitzer/aws-dt-cf-deployment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KR1-Publishing/kr1publishing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rastraub/goodnews-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `made-foryou/made-cms-package` | GITHUB | Größe: 0 IPs |
| `Ebiroll/nsk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jobithlal/jobithlal-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donorek11/SOC-home-lab-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-api-keys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `engranaabubakar/ftg-net-e` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunbird89629/mysql-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anubis-098/HDC-Ticket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhaffle87/tnl-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DengShunChen/AI-Agent-Defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `odbckrishna/ddf-scan` | GITHUB | Größe: 0 IPs |
| `abdulghaffarcode/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SyanCode/Mas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tkightly/go-magic-links` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdimranabid-eng/madebyimran.org` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astraquantlabs/Mail_Mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teslicek/TxOptimizations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `destillero-wz/big-bang-games` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Caleb-Guyer/sundown-bay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zadvorny-oleksiy/aurora-booking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YassinoMed/TPEmploye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkibrahim193-tech/wifi-homeguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jhaytomlinson1-alt/Pottasium.gg-v6-test-10` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShGlebaev/POLINARIA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sys1own/shbt-swarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nafianobo4545-tech/my-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artegraestudio-beep/nexora-media` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `md99999/wp-event-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Evan01460/emberfall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agentsvc/agentsvc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agentsvc/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rowan-dauria/cheatbench-inspect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffchavez-dev/magical-pets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `php-3-shell/cs301-security-pack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Atharvedake/soc-operations-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeviHQ/MakeAPost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeremiahandrew033/jeremiahandrew033` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gianlawrencelauro-lang/MedReminder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilakkiyasuresh/Off-The-Map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `talcaldeg/fenix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lydion-mcp/lydion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HukumDon/Suman-Bhandari-CV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndersonAndrad/notify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quinoneskiel96/pantheon-fitness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draqo2337-cmd/faultflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imhasin/mail-enum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kantorhorvathambrus-source/ConcenTraining` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `messagefromwudan/giftme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PlumedeParis/KiwiOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexharper24/blessyourpaws-website-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NBochenek21/Monitoring-Anomali-Sieciowych` | GITHUB | Größe: 0 IPs |
| `Wiltonarcelino/BruteForceEstimulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gusharman-a11y/Hoggy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cipherx7/reconflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaresBares/johnson-metric-dimension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhruvlk/workmint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MounibAhmedAggoun/HoneyTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prashant-Kumar001/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferreralfredo-web/ethereum-mainnet-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lazarte3002/Boba-Bliss-Milk-Tea-Shop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luminaforgeph/lumina-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jun-kyu-LEE/coding_test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kartikeywastaken/Rogue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaveloMevaSoavina/api-themiros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uthasuryo/ctutama-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohyat/avelof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benethomas38/agp-motivation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kakrat-bio/Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MlungisiMahlangu/PhazimaProject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesriggs57-ai/driftwood-isle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vineentpanchal06-ui/physio-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aroojzahra566/Tools-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MidManStudio/gindema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChandraJonathanZheng/chandra-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nish478/LSI-Cowrie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dankastudios/danka-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PyAutoLabs/autoreduce_workspace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codebar-ag/feedback.codebar.ch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-outbound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alessio-Pecilli/IDD-5` | GITHUB | Größe: 0 IPs |
| `Ajinkya49/apexinternship-cybersecrity` | GITHUB | Größe: 0 IPs |
| `anonymous-ai-researcher/seqcert` | GITHUB | Größe: 0 IPs |
| `Unskilled0ne/Unskilled0ne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `medkerimjbeli-hue/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Noidea1001/SolarSystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `animeshmallick/AthletiQ_Backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momenemadd/niletech-breach-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasseurmic/cybersec_pf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minahichan/news-image-20261204` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `durk00/risingcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankush-nandagouli/dierp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JakkawarRajesh/bloom-bounce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a32116150-ctrl/verify402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-IR0k-oo1/Blackspider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rayenheni/cm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NahidDavoudi/famoapi_ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darjarihla-prog/darja-rihla-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruteku-jogja/ruteku-jogja.github.io` | GITHUB | Größe: 0 IPs |
| `Tejascodz/pramana` | GITHUB | IP-Datei 29d alt |
| `codeandsolder/rust-review-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adnanbdm555-wq/softnexa-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmadRaza-Khan/ecom_store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JackRoseJr/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jackrose2029/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JORJ1989E/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JORJ1989D/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/pingaura-telemetry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JORJ1989C/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JORJ1989B/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JORJ1989A/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JORJ1989/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mattlaish/mini_siem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madebyzeimoto/zeimoto-contact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drahmadaliweb/drahmadaliweb.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hezhidong/scanguard` | GITHUB | Overlap zu gering: 7.4% |
| `emmataylor3020/dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Griio/tapsu-galerie-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thedhanushkiran/VENOM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heitorhenriquefioco2-oss/desafio-medusa-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patriciawat52/content-2020` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niteshredddy/intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rezzonance/TuxWall-HAOS-Integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foofoodog/RustCockpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ikmal1270/packetlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svmayurkaarthic2005/TraceShield_X_MongoDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chammin00/project-refinement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dihesi8/wattbudget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lokatyyy/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ElBulbol/purple-team-cyber-range-DEPI_project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kapi272/Final-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moyaicloud/sneechbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nitad54448/TE_3D` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishy1n/server-hardening-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamzaelchen/NetStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rizwankarimlam/rizwankarimlam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viacheslav-sotov/xai-ids-explanation-robustness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tangzer5635/tlprice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeurisDev/TeurisDev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zpovsic/My-MeteoCraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SandiaScalpel/WS4Free` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qwdok/AstroHab-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarvar1101/swarmTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quartztester/freenet_ynh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MX1234-c/fnos-tiny-yolov2-cuda8` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ygorsmc/deteccao-animais-yolov4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CCDM-Transentience/CCDM-Transentience-Archive` | GITHUB | Zu alt: 445d |
| `NirNova98/Portswigger_Academy` | GITHUB | Zu alt: 503d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,841 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,800 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,570 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,682 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 956 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 508 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 259 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,745 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,400 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,573 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,153 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,635 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,316 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,191 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 402 | 12.8% | 109 | 2026-11-29 |
| `cbuijs_hagezi` | GITHUB | 29,119 | 36.4% | 133 | 2026-12-01 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 726 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 54,527 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,670 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,985 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,051 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,728 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 6,932 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 143,022 | 0.6% | 20 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,949 | 36.7% | 8 | 2026-05-28 |
| `ankaboot_source_email_open_data` | GITHUB | 498,703 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 104,073 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,402 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,157 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,144 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 120,319 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 329,849 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 70,775 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 246,536 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,789 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 15,193 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 13,806 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,370 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,499 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 3,695 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,936 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,548 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,248 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,514 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,155 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 686 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 2,763 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,540 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,037 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,109 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 28,770 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 5,293 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,868 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,343 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,308 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,475 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,866 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 353,217 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 231,927 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,894 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,374 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 30 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,316 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,427 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 71 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,440 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 70 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 192,964 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 187,292 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 58,224 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 146,392 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,533 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 51,897 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 184,368 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 184,367 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,104 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 15,869 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,332 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,116 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,155 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 576 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 653 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 500 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 798 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,469 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 9,358 | 44.4% | 0 | 2026-08-08 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,378 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 39,305 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,666 | 2.7% | 0 | 2026-08-10 |
| `theseuss_usom_siber_edl` | GITHUB | 16,420 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,588 | 23.4% | 0 | 2026-08-12 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,633 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,103 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 89,612 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 96,950 | 1.9% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 47,751 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,223 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,025 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 631 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,539 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,154 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 193 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,795 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,420 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,124 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,722 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,890 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 8,183 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,895 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 555 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 15,266 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 325 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,619 | 37.2% | 0 | 2026-12-01 |
| `kyos0109_bad_bad_ips` | GITHUB | 55,012 | 58.3% | 0 | 2026-12-04 |
| `gennadii75_sml_network_v2` | GITHUB | 337 | 62.0% | 0 | 2026-12-04 |

---
*Generiert: 2026-12-04 14:49 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 3.8 min |
| GitHub Fresh Discovery | 2.3 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 1.1 min |
| Kandidaten bewerten | 5.0 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 119 |
| 3-Vorfilter | 2,062 |
| 4-Pruefplatz | 51 |
| 5-Bewertung | 649 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 23 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 20 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 17 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 12 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 12 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 10 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,099 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 559 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 240 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 63 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 46 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 24 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 51 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 580 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 39 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 25 |
| 5-Bewertung | ANGENOMMEN | 2 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 2 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 1 |