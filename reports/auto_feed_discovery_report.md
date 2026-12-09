# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-09 20:16 CET (Europe/Berlin)

**Suchmodus:** Angreifer-IPs (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **240** |
| davon GitHub (Topics+Code) | **240** |
| davon GitLab | **0** |
| davon Awesome-Lists | **0** |
| Tools/Libraries vor Eval gefiltert | **0** |
| davon Hard-Reject (awesome-Liste etc.) | **0** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **90** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **22** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **21** |
| davon angenommene Repositories | **4** |
| davon abgelehnte Repositories | **17** |
| Neu angenommene Feed-Dateien | **4** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **161** |
| Abgelehnte Repositories (dieser Run) | **17** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **165** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **473306** |
| SQLite-Refresh-Cache-Hits | **122/161** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **8** |
| IP-Datei veraltet (>21d, Proxy >5d) | **8** |
| Falsche Größe (<30 / >2,000,000 IPs) | **1** |
| Sonstige | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `blu_teams_bloqueos` | 9,203 | 25 % | 1.0 % | 2 T | 3,539 | – | ❌ Overlap 25 % < 55 %; FP 1.0 % |
| `damascenaluiz_blocklists` | 4,212 | 2 % | 0.0 % | 20 T | 3,416 | – | ❌ Overlap 2 % < 55 %; Datei 20 Tage alt |
| `tkolaski_ans_blocked` | 1,175 | 42 % | 0.0 % | 0 T | 470 | – | ❌ Overlap 42 % < 55 % |
| `monitorapp_aicc_feed_attacker_ip` | 200 | 36 % | 0.0 % | 0 T | 102 | – | ❌ Overlap 36 % < 55 %; nur 200 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `monitorapp_aicc_feed_attacker_ip` | [monitorapp-aicc/feed](https://github.com/monitorapp-aicc/feed) | GITHUB | 200 | 36.0% | 0.0% | 0 | 🆕 NEU |
| `tkolaski_ans_blocked` | [tkolaski/ans-blocked](https://github.com/tkolaski/ans-blocked) | GITHUB | 1,175 | 41.7% | 0.0% | 0 | 🆕 NEU |
| `blu_teams_bloqueos` | [Blu-Teams/Bloqueos](https://github.com/Blu-Teams/Bloqueos) | GITHUB | 9,203 | 24.9% | 1.0% | 1 | 🆕 NEU |
| `damascenaluiz_blocklists` | [damascenaluiz/blocklists](https://github.com/damascenaluiz/blocklists) | GITHUB | 4,212 | 2.2% | 0.0% | 1 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `didikw/hashbd` | GITHUB | Größe: 2 IPs |
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monitorapp-aicc/feed` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Davidi792/WF_D` | GITHUB | IP-Datei 41d alt |
| `Github-Aiko/seobot` | GITHUB | IP-Datei 34d alt |
| `BiglySoftware/BiglyBT-plugin-azneti2phelper` | GITHUB | IP-Datei 232d alt |
| `GroupPortalOkta/Monitor_Okta_IP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bukaleyang/zhongkui-waf` | GITHUB | IP-Datei 846d alt |
| `gwannon/1001Ghules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urveesh09/trading-sentinel` | GITHUB | IP-Datei 212d alt |
| `Tokukarin/honeypotData` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hardikghimire/Trinetra` | GITHUB | IP-Datei 32d alt |
| `eshlomo1/CloudSec` | GITHUB | IP-Datei 171d alt |
| `demozoo/demozoo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SuvroMukherjee/doce-backend-dia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elfish-beaker/object-list` | GITHUB | IP-Datei 159d alt |
| `webguyio/dam-spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,800 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 1,573 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 1,735 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 693 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,535 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,076 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,207 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,129 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,640 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,532 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,202 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 147 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 481 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,485 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 547 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,108 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 116,619 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,660 | 0.2% | 36 | 2026-07-05 |
| `proofsoc_iocs` | GITHUB | 2,425 | 55.5% | 8 | 2026-12-08 |
| `cbuijs_accomplist` | GITHUB | 110,737 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,462 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 497,901 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,256 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 76,543 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 333,933 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 250,424 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,701 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,734 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,846 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 16,244 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 34,689 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,070 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 449 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 163,105 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | GITHUB | 15,647 | 0.4% | 10 | 2026-12-08 |
| `pourih_pfs_servers_list` | GITHUB | 2,186 | 4.9% | 10 | 2026-12-06 |
| `lycosa9527_mindgraph` | GITHUB | 8,985 | 30.9% | 4 | 2026-12-08 |
| `ian_lusule_proxies` | GITHUB | 2,730 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 339,770 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 233,630 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 315,717 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 772 | 14.1% | 5 | 2026-11-29 |
| `bgrimm_github_cybersec_ioc` | GITHUB | 24,571 | 48.5% | 3 | 2026-12-08 |
| `blu_teams_bloqueos` | GITHUB | 9,203 | 24.9% | 1 | 2026-12-09 |
| `aptwatcher_aptwatch` | GITHUB | 599,835 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,896 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 13 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,445 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 103 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 75 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 57 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `lokadns_tik` | GITHUB | 349,218 | 16.5% | 1 | 2026-12-09 |
| `damascenaluiz_blocklists` | GITHUB | 4,212 | 2.2% | 1 | 2026-12-09 |
| `risaro_checkrkn` | GITHUB | 375,588 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 343,911 | 14.0% | 2 | 2026-12-06 |
| `secopsovl_ioc` | GITHUB | 16,823 | 13.9% | 0 | 2026-12-09 |
| `infosecuniversity_block_list` | GITHUB | 1,460 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 73,622 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 165,952 | 28.5% | 1 | 2026-11-29 |
| `dhrinkino_honeysec` | GITHUB | 58,531 | 31.8% | 1 | 2026-12-08 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 69,439 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 156,460 | 64.5% | 0 | 2026-05-30 |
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
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 475 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 785 | 6.0% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 10,833 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,680 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 35,324 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,148 | 9.3% | 0 | 2026-09-13 |
| `claudiusdecimius_threatfox` | GITHUB | 52,827 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,587 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,169 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 223 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,823 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 943 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,443 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 578 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 17,765 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 757 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 5,213 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 359 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 42,378 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,700 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,417 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,110 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 401,088 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,794 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,813 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 383 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,879 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,077 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,058 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,498 | 2.4% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 46,540 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 141 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 869 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,877 | 1.4% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,415 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,773 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,726 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 1,935 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 10,614 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 42,288 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 394 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 630 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,587 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 53,759 | 39.6% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 833 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 363 | 58.1% | 0 | 2026-12-07 |
| `tazboyz16_unifi_blocklists` | GITHUB | 16,845 | 13.4% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,785 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,074 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 722 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 2,588 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 6,832 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 989,340 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 10,476 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 7,804 | 26.7% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,350 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list` | GITHUB | 2,785 | 40.9% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,171 | 48.0% | 0 | 2026-12-08 |
| `redblue232_threat_feed_publisher` | GITHUB | 115 | 83.9% | 0 | 2026-12-08 |
| `malwareontap_malwareontap_iocs` | GITHUB | 3,160 | 63.6% | 0 | 2026-12-08 |
| `lffdll_mikrotik` | GITHUB | 652 | 77.3% | 0 | 2026-12-08 |
| `carebigon_threat_feeds_iocs` | GITHUB | 211 | 74.1% | 0 | 2026-12-08 |
| `goredhell_blacklisted_ips` | GITHUB | 4,323 | 72.5% | 0 | 2026-12-08 |
| `agp_inf_rst_public` | GITHUB | 22,406 | 49.8% | 0 | 2026-12-08 |
| `proshiba_research_bench` | GITHUB | 7,967 | 2.7% | 0 | 2026-12-09 |
| `si_infra_blocklist` | GITHUB | 8,805 | 4.5% | 0 | 2026-12-09 |
| `infra_infinetworks_badip` | GITHUB | 729 | 21.1% | 0 | 2026-12-09 |
| `monitorapp_aicc_feed_attacker_ip` | GITHUB | 200 | 36.0% | 0 | 2026-12-09 |
| `tkolaski_ans_blocked` | GITHUB | 1,175 | 41.7% | 0 | 2026-12-09 |

---
*Generiert: 2026-12-09 20:16 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| Bestehende Feeds refreshen | 2.5 min |
| Code-/Commit-Suche | 1.4 min |
| Code-Treffer | 0.1 min |
| Kandidaten bewerten | 0.3 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 30 |
| 2-Kandidat | 34 |
| 3-Vorfilter | 184 |
| 5-Bewertung | 22 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | KNOWN_REPOS (direkt eingebunden) | 10 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 6 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 4 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 2 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 1 |
| 1-Suche | Ausschluss-Stichwort 'datacenter' | 1 |
| 2-Kandidat | - | 34 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 90 |
| 3-Vorfilter | schon als Feed registriert | 22 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 21 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 16 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 9 |
| 3-Vorfilter | frueher abgelehnt: Kopie einer vorhandenen Quelle (Klon-Test) (N-N-N) | 7 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 8 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 8 |
| 5-Bewertung | ANGENOMMEN | 4 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 1 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 1 |