# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-02 17:44 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **12871** |
| davon GitHub (Topics+Code) | **12700** |
| davon GitLab | **171** |
| davon Awesome-Lists | **2303** |
| Tools/Libraries vor Eval gefiltert | **631** |
| davon Hard-Reject (awesome-Liste etc.) | **195** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **7070** |
| Vorfilter: DI-/IoC-Bibliotheken | **1** |
| EVAL-Kandidaten (nach Stratifizierung) | **104** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **104** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **104** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **145** |
| Abgelehnte Repositories (dieser Run) | **104** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **145** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **179030** |
| SQLite-Refresh-Cache-Hits | **33/147** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **78** |
| IP-Datei veraltet (>21d, Proxy >5d) | **12** |
| Repo zu alt (>30d) | **7** |
| Falsche Größe (<30 / >2,000,000 IPs) | **5** |
| Sonstige | **2** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NDY-A/malware-egress-blocklist` | GITHUB | Größe: 0 IPs |
| `Ganesh030106/LIL_FIREWALL` | GITHUB | IP-Datei 39d alt |
| `MobSF/Mobile-Security-Framework-MobSF` | GITHUB | IP-Datei 4102d alt |
| `kwiecien-rafal/histamine-fighter` | GITHUB | Zu alt: 73d |
| `allenai/dolma` | GITHUB | Zu alt: 100d |
| `steponeerror/ip-radar` | GITHUB | IP-Datei 93d alt |
| `RealCrazyAnonymous/Filter-Lists` | GITHUB | IP-Datei 112d alt |
| `TamGamer97/spellbound` | GITHUB | Zu alt: 241d |
| `pengelana/blocklist` | GITHUB | Größe: 0 IPs |
| `Kilroy1337/ioc_lists` | GITHUB | Zu alt: 1185d |
| `tominarievo/sitechecker` | GITHUB | Größe: 0 IPs |
| `michredteam/RTbookNotes` | GITHUB | Zu alt: 885d |
| `NotaInutilis/Super-SEO-Spam-Suppressor` | GITHUB | Größe: 0 IPs |
| `curtislbyrd/CyberVault` | GITHUB | Zu alt: 264d |
| `JoeSz/Exopite-Anti-Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lxyeternal/IntelliRadar` | GITHUB | Zu alt: 287d |
| `zeek/zeek` | GITHUB | IP-Datei 126d alt |
| `osintbrazuca/osint-brazuca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KatrielMoses/MailAccess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Te-k/harpoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frangelbarrera/OSINT-BIBLE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chadi0x/TheBigBrother` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Continuum-AI-Corp/Orca-AI-Incident-Archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7onez/cti-expert` | GITHUB | Größe: 0 IPs |
| `rf-peixoto/phishing_pot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prodaft/cradle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 219d alt |
| `decoderloop/rust-malware-gallery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandialabs/scot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yorkeccak/globalhackmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vmkspv/lenspect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w0h1v/mcp-shodan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adulau/the-art-of-pivoting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninedter/pcap-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreyNoise-Intelligence/pygreynoise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7WaySecurity/cloud_osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deeztek/Hermes-Secure-Email-Gateway` | GITHUB | IP-Datei 165d alt |
| `epsylon/ufonet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maurosoria/dirsearch` | GITHUB | IP-Datei 769d alt |
| `margelo/react-native-vision-camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogeshojha/rengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonaslejon/malicious-pdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5rahim/seanime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RetireJS/retire.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snooppr/snoop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramonvermeulen/whosthere` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MegaManSec/SSH-Snake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manisandro/gImageReader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZupIT/horusec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marven11/Fenjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `topscoder/nuclei-wordfence-cve` | GITHUB | IP-Datei 229d alt |
| `vdjagilev/nmap-formatter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i18next/i18next-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jflex-de/jflex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakobwilm/slstudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Symph0nia/CyberEdge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohitcoder/hawk-eye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roccomuso/netcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyxgeek/ntlmscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimulPiscator/AirSane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rabbitstack/fibratus` | GITHUB | IP-Datei 481d alt |
| `0x783kb/Threat-Analysis-Handbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doble-2/osint-d2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdg9412/artex-ko-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gensecaihq/Wazuh-MCP-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `okanyildiz/WindowsSecurityAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dandye/adk_runbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AtlasFO/Atlas-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `F0ran9/forang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiddify/Hiddify-Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qr243vbi/nekobox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyPanel/ProxyPanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sower-proxy/sower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abao130/xingjiabijichang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifritnoises/sara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vadims06/topolograph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AthenaNetworks/mymate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaymzh/iptstate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mintyYuki/antiddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metal-stack/firewall-controller` | GITHUB | IP-Datei 2414d alt |
| `alexhaydock/pinewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `black-desk/cgtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwrt/firewall4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salarcode/SmartProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Decodo/Decodo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alpkeskin/rota` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surfboardv2ray/TGParse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyScraper/ProxyScraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skillter/ProxyGather` | GITHUB | IP-Datei 144d alt |
| `por-cli/por-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berkay-digital/Proxy-Scraper` | GITHUB | Proxy-Spiegel: 99.7% schon bekannt (max. 95%) |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WhatsApp-Proxy/whatsapp-proxies-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mauricegift/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `papapapapdelesia/Emilia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yourworstnightmare1/proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erebe/wstunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3proxy/3proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/proxify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sauravrao637/oproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 26,338 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,832 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,506 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 5,383 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,387 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 763 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 230 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,745 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,614 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,610 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 6,948 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,641 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,260 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,257 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 368 | 12.8% | 109 | 2026-11-29 |
| `cbuijs_hagezi` | GITHUB | 29,014 | 36.4% | 133 | 2026-12-01 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 828 | 73.4% | 408 | 2026-12-01 |
| `mohammedcha_proxripper` | GITHUB | 54,634 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,811 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,100 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,071 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,721 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 7,650 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 141,486 | 0.6% | 20 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 93,478 | 36.7% | 8 | 2026-05-28 |
| `ankaboot_source_email_open_data` | GITHUB | 499,767 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 103,927 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,433 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 157,256 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,015 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 119,700 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 328,442 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 71,159 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 244,461 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 26,220 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 17,981 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 16,718 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,257 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,276 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 4,460 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,686 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,417 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,116 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,973 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,122 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 790 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 2,305 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,603 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,247 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 154,165 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,289 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 5,217 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,860 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,916 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,382 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,382 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,887 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 386,252 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 231,417 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 754 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 601,189 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,514 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,369 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 52 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 109,901 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,426 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 81 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,660 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,750 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 72 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,256 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 194,502 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,447 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 187,765 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 52,990 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 116,897 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,445 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 52,101 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,355 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 178,906 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 178,905 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,238 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 16,590 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,341 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,118 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,530 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,224 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 742 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 655 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 737 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 554 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 818 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,474 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 11,151 | 44.4% | 0 | 2026-08-08 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,476 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 42,468 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,735 | 2.7% | 0 | 2026-08-10 |
| `theseuss_usom_siber_edl` | GITHUB | 16,380 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,833 | 23.4% | 0 | 2026-08-12 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,078 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 90,191 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 97,241 | 1.9% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 46,344 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,098 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 972 | 46.9% | 0 | 2026-10-25 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,306 | 13.1% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 619 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,143 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,126 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 183 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,774 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,603 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,334 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,719 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,836 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 6,805 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,637 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 553 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,765 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 15,266 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 115 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,450 | 37.2% | 0 | 2026-12-01 |

---
*Generiert: 2026-12-02 17:44 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 19.2 min |
| GitHub Fresh Discovery | 5.9 min |
| GitLab Discovery | 2.3 min |
| Bestehende Feeds refreshen | 3.2 min |
| Kandidaten bewerten | 1.0 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,648 |
| 3-Vorfilter | 8,396 |
| 4-Pruefplatz | 4,350 |
| 5-Bewertung | 104 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 391 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 275 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 145 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 141 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 131 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 103 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 7,057 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 532 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 436 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 193 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 94 |
| 3-Vorfilter | schon als Feed registriert | 37 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 4,350 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 78 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 12 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 7 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 5 |
| 5-Bewertung | abgelehnt: Proxy-Spiegel: N.N% schon bekannt (max. N%) | 2 |