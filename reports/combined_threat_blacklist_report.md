# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-06 23:10 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11382517** IPs
- Stufe 2 (active, 30T + Conf≥60): **503800** IPs | herausgefiltert: 6727312 zu alt, 589997 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **13**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `bitwire_outbound` = `romainmarcoux_outgoing_aa`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `risaro_checkrkn` = `risaro_checkrkn_blocklist`
  - `sky_poppy_fwfeed` = `sky_poppy_recent`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3781126 |
| `firehol_anonymous` ⭐ | 2810918 |
| `honeypot_ips.txt` | 2134532 |
| `magicteamc_bad_ips` | 1574706 |
| `bot_detector_blacklist_ipv4.txt` | 1475408 |
| `aptwatcher_aptwatch` | 594641 |
| `ankaboot_source_email_open_data` | 498782 |
| `isc_webscanner` | 439189 |
| `nerd_bl_scan` | 427523 |
| `arnsec_cti_feed_black_list` | 391475 |
| `gazpitchy92_ip_blocklist` | 379177 |
| `risaro_checkrkn` | 343106 |
| `configserverapps_service_blocklists_http_365d` | 331605 |
| `risaro_checkrkn_blocklist` | 314754 |
| `sky_poppy_fwfeed` | 314516 |
| `romainmarcoux_aa` | 299993 |
| `romainmarcoux_ab` | 299981 |
| `ufukart_blacklist` | 294144 |
| `configserverapps_service_blocklists_ftp_365d` | 277516 |
| `configserverapps_service_blocklists_telnet_365d` | 248904 |
| `sefinek_malicious` | 231364 |
| `threathive_blocklist` | 227206 |
| `stamparm_c2_ips` | 206112 |
| `netapi_compromised` | 192670 |
| `blocklist_net_ua` ⭐ | 192620 |
| `ipsum_master` | 183648 |
| `sjnhawk_ach` | 179911 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 174289 |
| `abuseipdb_s100_30d` ⭐ | 173784 |
| `armor_64_rosenritter` | 158709 |
| `configserverapps_service_blocklists_ssh_365d` | 158682 |
| `nuug_pop3gropers` | 157688 |
| `firehol_level4` | 156191 |
| `honigtopf_2` | 146410 |
| `ultimate_hosts_ips0` | 144542 |
| `bsdly_bruteforcers` | 135683 |
| `abuseipdb_s100_7d` ⭐ | 119767 |
| `voipbl` | 112471 |
| `romainmarcoux_outgoing_aa` | 111687 |
| `cbuijs_accomplist` | 110704 |
| `data_shield_full` | 107745 |
| `bitwire_outbound` ⭐ | 103385 |
| `sky_poppy_recent` | 100708 |
| `nerd_bad_ips_med_conf` | 98265 |
| `abuseipdb_axllent` | 86663 |
| `nerd_bl_login` | 82754 |
| `configserverapps_service_blocklists_blacklist_all` | 78243 |
| `fadouse_malware` | 76766 |
| `shadowwhisperer_threats_uncl` | 76594 |
| `4ip_high_security` | 71516 |
| `shadowwhisperer_scanners` | 69990 |
| `netmountains_blocklist` | 69206 |
| `scriptzteam_tor_snowflake_collector` | 65894 |
| `mead_informatica_ioc` | 54362 |
| `threat_live` ⭐ | 53731 |
| `dataplane_proto41` ⭐ | 50837 |
| `claudiusdecimius_threatfox` | 49160 |
| `dataplane_telnetlogin` ⭐ | 46972 |
| `rtbh_com_tr` ⭐ | 43329 |
| `cve_exploit_ips.txt` | 40959 |
| `romain_marcoux` | 40000 |
| `akedasbt_ioc` | 39421 |
| `shadowwhisperer_probes` | 39141 |
| `threatslist_paloalto_edl` ⭐ | 39031 |
| `knock_knock_month` | 37423 |
| `bancodebogotaint_blacklist` | 35745 |
| `hagezi_tif_cdn` | 35056 |
| `oktayalver_siberkapan_list` | 34932 |
| `configserverapps_service_blocklists_sip_365d` | 33337 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `cypher139_ipblacklist` | 31748 |
| `configserverapps_service_blocklists_rdp_365d` | 31309 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30980 |
| `mwr_cybersec_ai_driven_attack_tracker` | 28356 |
| `zerof_ipextractor` | 25833 |
| `freakuency_threatfeed` | 24489 |
| `blessedrebus_krawl` | 23984 |
| `agent6_6_6_wordpress_login_blocklist` | 23428 |
| `dataplane_sshclient` ⭐ | 23078 |
| `blocklist_de_all` ⭐ | 22796 |
| `blocklist_de_export` ⭐ | 22796 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `nawabs11_terrarium` ⭐ | 20968 |
| `shadowwhisperer_threats` | 19363 |
| `claudiusdecimius_ics_ip` | 19115 |
| `fadouse_c2` | 18708 |
| `configserverapps_service_blocklists_vnc_365d` | 17721 |
| `c2intel_unverified_30d` | 17634 |
| `fadouse_botnet` | 17429 |
| `urlhaus_agh` ⭐ | 17399 |
| `usom_ips` | 17075 |
| `offensiveaihunter_offensiveaihunter_github_io` | 16103 |
| `configserverapps_service_blocklists_smtp_365d` | 15967 |
| `honigtopf_ips.txt` | 15368 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `threatview_high_conf` ⭐ | 14907 |
| `jmobastos_bug_free_broccoli` | 14456 |
| `enendugodwin_threat_intelligence_platform` | 14363 |
| `firehol_level2` ⭐ | 14135 |
| `emth361h_honeypot_iocs` | 14116 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13884 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `firehol_level3` ⭐ | 12781 |
| `dataplane_sshpwauth` ⭐ | 11844 |
| `tuckernet_blocklists_tor_ip` | 11511 |
| `dataplane_dnsrd` ⭐ | 10884 |
| `herrbischoff_ipbl` | 10713 |
| `dataplane_smtpgreet` | 10487 |
| `fontaine_cloud` | 10347 |
| `cercatrova21_blocklist` | 10080 |
| `reputation_blacklist.txt` | 9986 |
| `dataplane_dnsversion` ⭐ | 9388 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9197 |
| `reportedip_reportedip_blacklist` | 9127 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 9054 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `pgl_yoyo_adservers` | 8669 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `crowdsec_ssh` ⭐ | 8495 |
| `viriback_c2` | 8136 |
| `serp07_dude_blacklist` | 7911 |
| `dataplane_sipquery` ⭐ | 7905 |
| `tweetfeed_ips.txt` | 7818 |
| `cbuijs_accomplist_adblock_ip_v2` | 7600 |
| `zikmadol_trapline_ioc` ⭐ | 7469 |
| `zikmadol_trapline_ioc_indicators` | 7397 |
| `ustc_blacklist` | 7285 |
| `cloudlvadmin_alert_cert_il` | 7044 |
| `neo_wabow_security_blocklist` | 6808 |
| `1birdo_lyrebird_intel` ⭐ | 6375 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5725 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `fadouse_rat` | 4956 |
| `dataplane_ntpmode3` | 4911 |
| `ciphercortex_artex_iocs` | 4875 |
| `blocklist_de_ssh` ⭐ | 4573 |
| `devil6_badips` | 4146 |
| `firehol_abusers_1d` ⭐ | 4026 |
| `bsdly_pop3` | 3921 |
| `adriyansyah_mf_threat_intel` | 3882 |
| `interserver` | 3806 |
| `dshield_daily_sources` | 3509 |
| `dataplane_vncrfb` ⭐ | 3123 |
| `f3csystems` | 3003 |
| `tn3w_opendata` ⭐ | 2760 |
| `blawoblowa_blackened_ip_list` | 2750 |
| `ipsum_level5` ⭐ | 2610 |
| `rutgers_drop` ⭐ | 2248 |
| `tsg_netsec_public_fgt_repo` | 2135 |
| `fadouse_stealer` | 1918 |
| `greensnow` ⭐ | 1863 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1810 |
| `lelabtechnique_listes` ⭐ | 1560 |
| `infosecuniversity_block_list` | 1450 |
| `dataplane_dnstcp` ⭐ | 1429 |
| `fadouse_loader` | 1409 |
| `pourih_pfs_servers_list` | 1174 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `verkombr_block_list_firewalls` | 1107 |
| `danger_bruteforce` ⭐ | 1099 |
| `olizimmermann_decoyra_threatfeed` | 1043 |
| `binary_defense` ⭐ | 860 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 860 |
| `secarchferraroby00_kimengine_threat_feeds` | 856 |
| `dataplane_ntpmode7` ⭐ | 825 |
| `configserverapps_service_blocklists_blocklist_v2` | 804 |
| `bsdly_traplist` | 665 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `et_compromised` ⭐ | 630 |
| `dataplane_ntpmode6` ⭐ | 613 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `yanivil_home_threat_feed` | 557 |
| `brandontroidl_blocklist_all_90d_v2` | 546 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `dataplane_dnsrdany` ⭐ | 433 |
| `dataplane_sipregistration` ⭐ | 419 |
| `dataplane_smtpdata` ⭐ | 411 |
| `inversetangent_honeypot_lab` | 404 |
| `fadouse_ransomware` | 357 |
| `gennadii75_sml_network_v2` | 347 |
| `ddrimus_http_threats` | 344 |
| `hezhidong_scanguard` ⭐ | 323 |
| `yuexuan_hfish` | 301 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 300 |
| `naravid19_php2shell_ioc` | 294 |
| `blocklist_de_strongips` ⭐ | 282 |
| `edanwong_ip_list` | 211 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | 199 |
| `fadouse_worm` | 190 |
| `mannan_adnan_c2_honeypot` | 152 |
| `itorizinsumit01_spec_malicious_ip` | 130 |
| `ipsum_level7` ⭐ | 124 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `c2_iplist` ⭐ | 108 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `securitylist1568_fortigate` | 78 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 57 |
| `dataplane_sipinvitation` ⭐ | 52 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 49 |
| `turntuptechnologies_iocs` | 7 |
| `greedybear_recur` ⭐ | 0 |
