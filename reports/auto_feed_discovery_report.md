# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-08 21:07 CET (Europe/Berlin)

**Suchmodus:** Angreifer-IPs (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **167** |
| davon GitHub (Topics+Code) | **167** |
| davon GitLab | **0** |
| davon Awesome-Lists | **0** |
| Tools/Libraries vor Eval gefiltert | **0** |
| davon Hard-Reject (awesome-Liste etc.) | **0** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **18** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **35** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **34** |
| davon angenommene Repositories | **10** |
| davon abgelehnte Repositories | **24** |
| Neu angenommene Feed-Dateien | **9** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **143** |
| Abgelehnte Repositories (dieser Run) | **24** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **152** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **469365** |
| SQLite-Refresh-Cache-Hits | **126/143** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Sonstige | **11** |
| Keine IP-Datei im Repo | **10** |
| IP-Datei veraltet (>21d, Proxy >5d) | **7** |
| Klon-Verdacht (Overlap >95%) | **5** |
| Falsche Größe (<30 / >2,000,000 IPs) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `socwexler_iocswexler` | 987,453 | 11 % | 0.0 % | 0 T | 560,493 | – | ❌ Overlap 11 % < 55 % |
| `socwexler_iocswexler_ioc_no_catalogado` | 10,459 | 58 % | 0.0 % | 0 T | 1,360 | 3/14 | ❌ nur an 3 von 14 Tagen geaendert |
| `l4ys0n_my_public_blacklist` | 9,318 | 19 % | 0.0 % | 6 T | 3,967 | – | ❌ Overlap 19 % < 55 %; Datei 6 Tage alt |
| `lycosa9527_mindgraph` | 8,980 | 31 % | 0.0 % | 2 T | 1,008 | – | ❌ Overlap 31 % < 55 % |
| `kpnsec_iplist` | 7,773 | 27 % | 0.0 % | 0 T | 1,380 | – | ❌ Overlap 27 % < 55 % |
| `araskargo_ioas` | 7,421 | 81 % | 0.0 % | 0 T | 530 | 5/14 | ❌ nur an 5 von 14 Tagen geaendert |
| `nasbmss_nasb_ip_blocking_list` | 2,785 | 41 % | 0.0 % | 12 T | 733 | – | ❌ Overlap 41 % < 55 %; Datei 12 Tage alt |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2,171 | 48 % | 0.0 % | 8 T | 463 | – | ❌ Overlap 48 % < 55 %; Datei 8 Tage alt |
| `tonyliving_ip_blacklist` | 1,790 | 20 % | 0.0 % | 0 T | 1,354 | – | ❌ Overlap 20 % < 55 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `araskargo_ioas` | [ArasKargo/IOAs](https://github.com/ArasKargo/IOAs) | GITHUB | 7,421 | 80.6% | 0.0% | 0 | 🆕 NEU |
| `socwexler_iocswexler` | [socwexler/IOCsWEXLER](https://github.com/socwexler/IOCsWEXLER) | GITHUB | 987,453 | 11.1% | 0.0% | 0 | 🆕 NEU |
| `socwexler_iocswexler_ioc_no_catalogado` | [socwexler/IOCsWEXLER](https://github.com/socwexler/IOCsWEXLER) | GITHUB | 10,459 | 58.0% | 0.0% | 0 | 🆕 NEU |
| `kpnsec_iplist` | [kpnsec/iplist](https://github.com/kpnsec/iplist) | GITHUB | 7,773 | 26.7% | 0.0% | 0 | 🆕 NEU |
| `lycosa9527_mindgraph` | [lycosa9527/MindGraph](https://github.com/lycosa9527/MindGraph) | GITHUB | 8,980 | 30.9% | 0.0% | 4 | 🆕 NEU |
| `tonyliving_ip_blacklist` | [tonyliving/ip-blacklist](https://github.com/tonyliving/ip-blacklist) | GITHUB | 1,790 | 19.9% | 0.0% | 0 | 🆕 NEU |
| `l4ys0n_my_public_blacklist` | [l4ys0n/My-Public-Blacklist](https://github.com/l4ys0n/My-Public-Blacklist) | GITHUB | 9,318 | 18.7% | 0.0% | 0 | 🆕 NEU |
| `nasbmss_nasb_ip_blocking_list` | [NASBMSS/NASB-IP-Blocking-List](https://github.com/NASBMSS/NASB-IP-Blocking-List) | GITHUB | 2,785 | 40.9% | 0.0% | 0 | 🆕 NEU |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | [NASBMSS/NASB-IP-Blocking-List](https://github.com/NASBMSS/NASB-IP-Blocking-List) | GITHUB | 2,171 | 48.0% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `juergen2025sys/NETSHIELD` | GITHUB | Feed-Datei zu gross |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TimmiORG/ip-blacklist` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `TimmiORG/ip-blacklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `TimmiORG/ip-blacklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `TimmiORG/ip-blacklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `RomanMishel/Python` | GITHUB | IP-Datei 54d alt |
| `minhvip20956/raw.congminh.ovh` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `minhvip20956/raw.congminh.ovh` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `minhvip20956/raw.congminh.ovh` | GITHUB | Kopie einer vorhandenen Quelle (Klon-Test) |
| `minhvip20956/raw.congminh.ovh` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `minhvip20956/raw.congminh.ovh` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `bryopsida/blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flowd/phirewall-src` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mynameisoat/threatfeeds-blacklist-ip` | GITHUB | Klon-Verdacht: 100.0% |
| `basalisco/BanIP-AbuseDB-ip` | GITHUB | IP-Datei 29d alt |
| `cfc-pretorian/ip-maliciosa` | GITHUB | IP-Datei 288d alt |
| `samuelbaimolplus-beep/petdiatria` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhengkunwang223/1p-resources` | GITHUB | IP-Datei 531d alt |
| `HybridNetworks/BlackListBox` | GITHUB | Größe: 0 IPs |
| `teler-sh/teler-resources` | GITHUB | Klon-Verdacht: 100.0% |
| `yvesyc/USTC-ip-blacklist` | GITHUB | IP-Datei 566d alt |
| `haha209/blackip-list` | GITHUB | Sammel-Kopie: nur 0.6% eigene IPs (min. 2%) |
| `Slacksarenice/unifi-threat-feeds` | GITHUB | Klon-Verdacht: 98.8% |
| `tyd2000/CTFwriteUp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telekom-security/misp-warning-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nextrap-net/IP-threat-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-warninglists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `finnjohan/Layer7_DDOS_blocklist` | GITHUB | IP-Datei 456d alt |
| `0xShun/Threat-Intel-Data-Pipeline` | GITHUB | Klon-Verdacht: 95.2% |
| `Antiratnik/Antirat-Toolkit` | GITHUB | Klon-Verdacht: 100.0% |
| `Korey90/website_expert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cosmic-zip/witchcraft_fex` | GITHUB | IP-Datei 22d alt |
| `nanahhlina/Sistema_Gestion_Clinica` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,805 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,085 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 2,230 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 664 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,535 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,216 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,773 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,108 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,634 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,459 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,216 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 216 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 826 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,465 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 546 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper` | GITHUB | 52,597 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,122 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,461 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,558 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,735 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,314 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,275 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,365 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 77,561 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 332,907 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 249,873 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,618 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,555 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,808 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 16,210 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 34,083 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,099 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 774 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 160,564 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | GITHUB | 15,647 | 0.4% | 10 | 2026-12-08 |
| `pourih_pfs_servers_list` | GITHUB | 1,906 | 4.9% | 10 | 2026-12-06 |
| `lycosa9527_mindgraph` | GITHUB | 8,980 | 30.9% | 4 | 2026-12-08 |
| `ian_lusule_proxies` | GITHUB | 2,915 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 392,000 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 233,146 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 315,535 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 772 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,556 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,896 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 20 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,445 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 57 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 82 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 101 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 365,032 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 335,766 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,456 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 70,955 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 155,806 | 28.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 69,439 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 151,423 | 64.5% | 0 | 2026-05-30 |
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
| `cercatrova21_blocklist` | GITHUB | 10,889 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,678 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 35,261 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,129 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 51,584 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,516 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,156 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 219 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,817 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,091 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,443 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 567 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 699 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 3,389 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 352 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 41,459 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,480 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,345 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,081 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 399,394 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,791 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,683 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 374 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,880 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,088 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,050 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,498 | 2.4% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 182,230 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 137 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 861 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,877 | 1.4% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,415 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,772 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,726 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 1,935 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 11,360 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 42,180 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 394 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 630 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,587 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 52,088 | 39.6% | 0 | 2026-12-07 |
| `raphael_attias_clubcyber` | GITHUB | 470,665 | 30.3% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 830 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 372 | 58.1% | 0 | 2026-12-07 |
| `tazboyz16_unifi_blocklists` | GITHUB | 16,845 | 13.4% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,785 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,069 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 722 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 2,579 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 7,421 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 987,453 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 10,459 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 7,773 | 26.7% | 0 | 2026-12-08 |
| `tonyliving_ip_blacklist` | GITHUB | 1,790 | 19.9% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,318 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list` | GITHUB | 2,785 | 40.9% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,171 | 48.0% | 0 | 2026-12-08 |

---
*Generiert: 2026-12-08 21:07 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Bestehende Feeds refreshen | 1.3 min |
| Code-/Commit-Suche | 2.2 min |
| Kandidaten bewerten | 1.3 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 22 |
| 2-Kandidat | 73 |
| 3-Vorfilter | 59 |
| 5-Bewertung | 35 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | KNOWN_REPOS (direkt eingebunden) | 9 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 4 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 3 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 2 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 2 |
| 1-Suche | Ausschluss-Stichwort 'cdn' | 1 |
| 2-Kandidat | - | 73 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 18 |
| 3-Vorfilter | schon als Feed registriert | 17 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 6 |
| 3-Vorfilter | frueher abgelehnt: Kopie einer vorhandenen Quelle (Klon-Test) (N-N-N) | 5 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 4 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 4 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 10 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 7 |
| 5-Bewertung | ANGENOMMEN | 7 |
| 5-Bewertung | abgelehnt: Klon-Verdacht: N.N% | 5 |
| 5-Bewertung | abgelehnt: Sammel-Kopie: nur N.N% eigene IPs (min. N%) | 3 |
| 5-Bewertung | abgelehnt: Feed-Datei zu gross | 1 |