# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-18 10:48 CET (Europe/Berlin)

**Suchmodus:** Angreifer-IPs (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **139** |
| davon GitHub (Topics+Code) | **139** |
| davon GitLab | **0** |
| davon Awesome-Lists | **0** |
| Tools/Libraries vor Eval gefiltert | **0** |
| davon Hard-Reject (awesome-Liste etc.) | **0** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **37** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **8** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **8** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **6** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **165** |
| Abgelehnte Repositories (dieser Run) | **6** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **166** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **474510** |
| SQLite-Refresh-Cache-Hits | **21/170** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| IP-Datei veraltet (>21d, Proxy >5d) | **3** |
| Keine IP-Datei im Repo | **2** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |
| Sonstige | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `mutebefehl_honeypot_blocklist` | 9,025 | 34 % | 0.0 % | 1 T | 748 | – | ❌ Overlap 34 % < 55 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `mutebefehl_honeypot_blocklist` | [MuteBefehl/honeypot-blocklist](https://github.com/MuteBefehl/honeypot-blocklist) | GITHUB | 9,025 | 34.0% | 0.0% | 1 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `Medium1992/MikroTik_IPlist` | GITHUB | Overlap zu gering: 0.0% |
| `tazboyz16/unifi-blocklists` | GITHUB | IP-Datei 11d alt |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GfoGtEz/95783907` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shanehuntdts/testedl` | GITHUB | Sammel-Kopie: nur 1.0% eigene IPs (min. 2%) |
| `HernClerkDevOps/HCCC_Threatfeed` | GITHUB | IP-Datei 46d alt |
| `rohan1252030019-netizen/Ram_AntiVirus` | GITHUB | IP-Datei 22d alt |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,796 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,633 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 2,636 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,008 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,734 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 219,823 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 3,680 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,958 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,628 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 6,318 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,802 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,146 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 189 | 12.8% | 109 | 2026-11-29 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,731 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 557 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,389 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 116,819 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 114,630 | 0.2% | 36 | 2026-07-05 |
| `proofsoc_iocs` | GITHUB | 2,538 | 55.5% | 8 | 2026-12-08 |
| `cbuijs_accomplist` | GITHUB | 110,798 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,036 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 495,928 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 169,623 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 74,991 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 354,309 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 257,559 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 278,434 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 33,561 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 18,663 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 17,013 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 36,892 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 2,856 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 175,445 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | GITHUB | 15,647 | 0.4% | 10 | 2026-12-08 |
| `pourih_pfs_servers_list` | GITHUB | 2,482 | 4.9% | 10 | 2026-12-06 |
| `ian_lusule_proxies` | GITHUB | 3,108 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 385,406 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 236,594 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 320,082 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 778 | 14.1% | 5 | 2026-11-29 |
| `bgrimm_github_cybersec_ioc` | GITHUB | 26,219 | 48.5% | 3 | 2026-12-08 |
| `blu_teams_bloqueos` | GITHUB | 9,258 | 24.9% | 1 | 2026-12-09 |
| `aptwatcher_aptwatch` | GITHUB | 595,173 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,936 | 1.1% | 5 | 2026-11-29 |
| `mehdi_hexing_http_proxy` | GITHUB | 12,910 | 94.6% | 3 | 2026-12-10 |
| `mehdi_hexing_http_proxy_raw_http_tls` | GITHUB | 8,705 | 23.8% | 3 | 2026-12-10 |
| `turntuptechnologies_iocs` | GITHUB | 31 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,478 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 125 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 4 | 71.2% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,139 | 34.4% | 1 | 2026-12-06 |
| `lokadns_tik` | GITHUB | 361,457 | 16.5% | 1 | 2026-12-09 |
| `risaro_checkrkn` | GITHUB | 473,995 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 433,354 | 14.0% | 2 | 2026-12-06 |
| `fauzan_ship_it_brengsek_ip` | GITHUB | 500 | 54.8% | 2 | 2026-12-14 |
| `secopsovl_ioc` | GITHUB | 16,859 | 13.9% | 0 | 2026-12-09 |
| `infosecuniversity_block_list` | GITHUB | 1,471 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 97,056 | 1.4% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 198,155 | 28.5% | 1 | 2026-11-29 |
| `dhrinkino_honeysec` | GITHUB | 59,581 | 31.8% | 1 | 2026-12-08 |
| `teohumble1_teohumble` | GITHUB | 51 | 72.5% | 1 | 2026-12-13 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 9,025 | 34.0% | 1 | 2026-12-18 |
| `openprx_prx_sd_signatures` | GITHUB | 153,065 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,104 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,238 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 494 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 4,881 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,120 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 406 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 346 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 408 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 312 | 13.1% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 10,765 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,964 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 19,117 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,376 | 9.3% | 0 | 2026-09-13 |
| `claudiusdecimius_threatfox` | GITHUB | 60,053 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 8,351 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 5,610 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 244 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,850 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 252 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 15,492 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 675 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 21,843 | 0.9% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 6,373 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 416 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 51,987 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 56,757 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,246 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 416,749 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,860 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 12,717 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 465 | 34.8% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,885 | 2.0% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 59 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,076 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 15,451 | 2.4% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 217 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 1,040 | 55.0% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 5,051 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,785 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,739 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 2,125 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 182 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 8,149 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 43,544 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 464 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 643 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,742 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 53,329 | 39.6% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 888 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 280 | 58.1% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,817 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,792 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 733 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 226 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 5,923 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 1,007,290 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 11,155 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 8,118 | 26.7% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,457 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,171 | 48.0% | 0 | 2026-12-08 |
| `redblue232_threat_feed_publisher` | GITHUB | 134 | 83.9% | 0 | 2026-12-08 |
| `malwareontap_malwareontap_iocs` | GITHUB | 3,160 | 63.6% | 0 | 2026-12-08 |
| `lffdll_mikrotik` | GITHUB | 388 | 77.3% | 0 | 2026-12-08 |
| `carebigon_threat_feeds_iocs` | GITHUB | 32 | 74.1% | 0 | 2026-12-08 |
| `goredhell_blacklisted_ips` | GITHUB | 4,323 | 72.5% | 0 | 2026-12-08 |
| `agp_inf_rst_public` | GITHUB | 22,992 | 49.8% | 0 | 2026-12-08 |
| `proshiba_research_bench` | GITHUB | 8,023 | 2.7% | 0 | 2026-12-09 |
| `si_infra_blocklist` | GITHUB | 8,812 | 4.5% | 0 | 2026-12-09 |
| `infra_infinetworks_badip` | GITHUB | 764 | 21.1% | 0 | 2026-12-09 |
| `monitorapp_aicc_feed_attacker_ip` | GITHUB | 200 | 36.0% | 0 | 2026-12-09 |
| `tkolaski_ans_blocked` | GITHUB | 1,389 | 41.7% | 0 | 2026-12-09 |
| `globus_intr_lists` | GITHUB | 4,590 | 5.1% | 0 | 2026-12-10 |
| `ozuedu_blacklist_txt` | GITHUB | 5,886 | 20.8% | 0 | 2026-12-10 |
| `bnlktm_ipblock` | GITHUB | 1 | 7.6% | 0 | 2026-12-10 |
| `enapor_fortigate_feeds` | GITHUB | 12,696 | 25.8% | 0 | 2026-12-11 |
| `redinheaven_ssh_tarpit_blocklist` | GITHUB | 11,501 | 49.3% | 0 | 2026-12-13 |
| `chezokid44_ip_block_list` | GITHUB | 129 | 93.5% | 0 | 2026-12-13 |
| `ps1985sw_blocklists` | GITHUB | 215 | 24.2% | 0 | 2026-12-13 |
| `lithographic_communications_pfsense_blocklist` | GITHUB | 5,977 | 24.1% | 0 | 2026-12-13 |
| `itsecops_groms_external_blocklist_feeds` | GITHUB | 5,062 | 4.2% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list` | GITHUB | 46,950 | 64.4% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list_argus_ips_threat` | GITHUB | 43,485 | 54.8% | 0 | 2026-12-13 |
| `kubehive_net_blocklists` | GITHUB | 392 | 85.3% | 0 | 2026-12-13 |
| `felixforsman_honeynet_threat_hunting` | GITHUB | 7,334 | 66.7% | 0 | 2026-12-13 |
| `cybersecuritymsip_threat_intelligence` | GITHUB | 9,767 | 2.4% | 0 | 2026-12-14 |
| `auss_knf_ioc_blocklist` | GITHUB | 11,840 | 1.7% | 0 | 2026-12-14 |

---
*Generiert: 2026-12-18 10:48 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| Bestehende Feeds refreshen | 3.4 min |
| Code-/Commit-Suche | 0.5 min |
| Kandidaten bewerten | 0.1 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 24 |
| 2-Kandidat | 14 |
| 3-Vorfilter | 117 |
| 5-Bewertung | 8 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | KNOWN_REPOS (direkt eingebunden) | 9 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 5 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 2 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 2 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 2 |
| 1-Suche | Ausschluss-Stichwort 'cdn' | 1 |
| 2-Kandidat | - | 14 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 37 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 19 |
| 3-Vorfilter | schon als Feed registriert | 16 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 11 |
| 3-Vorfilter | frueher abgelehnt: Klon-Verdacht: N.N% (N-N-N) | 9 |
| 3-Vorfilter | frueher abgelehnt: Kopie einer vorhandenen Quelle (Klon-Test) (N-N-N) | 9 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 3 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 2 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 1 |
| 5-Bewertung | abgelehnt: Sammel-Kopie: nur N.N% eigene IPs (min. N%) | 1 |
| 5-Bewertung | ANGENOMMEN | 1 |