# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-06 14:33 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11354175** IPs
- Stufe 2 (active, 30T + Conf≥60): **498968** IPs | herausgefiltert: 6727994 zu alt, 590133 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **13**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `bitwire_outbound` = `romainmarcoux_outgoing_aa`
  - `blocklist_de_all` = `blocklist_de_export`
  - `blocklist_net_ua` = `firehol_level4`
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
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://raw.githubusercontent.com/tn3w/opendata/HEAD/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3780143 |
| `firehol_anonymous` ⭐ | 2810918 |
| `honeypot_ips.txt` | 2132620 |
| `magicteamc_bad_ips` | 1573450 |
| `bot_detector_blacklist_ipv4.txt` | 1475453 |
| `aptwatcher_aptwatch` | 595543 |
| `ankaboot_source_email_open_data` | 498782 |
| `isc_webscanner` | 439917 |
| `nerd_bl_scan` | 426604 |
| `arnsec_cti_feed_black_list` | 389869 |
| `gazpitchy92_ip_blocklist` | 367961 |
| `risaro_checkrkn` | 334449 |
| `configserverapps_service_blocklists_http_365d` | 331252 |
| `sky_poppy_fwfeed` | 314516 |
| `risaro_checkrkn_blocklist` | 307417 |
| `romainmarcoux_aa` | 299993 |
| `romainmarcoux_ab` | 299981 |
| `ufukart_blacklist` | 290913 |
| `configserverapps_service_blocklists_ftp_365d` | 277485 |
| `configserverapps_service_blocklists_telnet_365d` | 248510 |
| `sefinek_malicious` | 231327 |
| `stamparm_c2_ips` | 206103 |
| `threathive_blocklist` | 201582 |
| `netapi_compromised` | 192424 |
| `blocklist_net_ua` ⭐ | 192050 |
| `ipsum_master` | 183648 |
| `sjnhawk_ach` | 177960 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 174305 |
| `abuseipdb_s100_30d` ⭐ | 173220 |
| `configserverapps_service_blocklists_ssh_365d` | 158121 |
| `nuug_pop3gropers` | 157683 |
| `firehol_level4` | 156191 |
| `armor_64_rosenritter` | 155943 |
| `ultimate_hosts_ips0` | 144542 |
| `honigtopf_2` | 144345 |
| `bsdly_bruteforcers` | 135623 |
| `abuseipdb_s100_7d` ⭐ | 119001 |
| `soc_easi_cti_ipblocklist` | 117870 |
| `voipbl` | 112329 |
| `romainmarcoux_outgoing_aa` | 111551 |
| `cbuijs_accomplist` | 110704 |
| `data_shield_full` | 107414 |
| `bitwire_outbound` ⭐ | 103318 |
| `sky_poppy_recent` | 100708 |
| `nerd_bad_ips_med_conf` | 99719 |
| `abuseipdb_axllent` | 86056 |
| `nerd_bl_login` | 82070 |
| `configserverapps_service_blocklists_blacklist_all` | 78243 |
| `fadouse_malware` | 76727 |
| `shadowwhisperer_threats_uncl` | 76423 |
| `shadowwhisperer_scanners` | 69986 |
| `4ip_high_security` | 69838 |
| `netmountains_blocklist` | 68118 |
| `scriptzteam_tor_snowflake_collector` | 64800 |
| `mead_informatica_ioc` | 54358 |
| `threat_live` ⭐ | 53556 |
| `dataplane_proto41` ⭐ | 50870 |
| `claudiusdecimius_threatfox` | 49024 |
| `dataplane_telnetlogin` ⭐ | 47260 |
| `rtbh_com_tr` ⭐ | 43835 |
| `cve_exploit_ips.txt` | 40959 |
| `romain_marcoux` | 40000 |
| `akedasbt_ioc` | 39261 |
| `shadowwhisperer_probes` | 39168 |
| `threatslist_paloalto_edl` ⭐ | 39031 |
| `knock_knock_month` | 37459 |
| `bancodebogotaint_blacklist` | 35745 |
| `hagezi_tif_cdn` | 35056 |
| `oktayalver_siberkapan_list` | 34749 |
| `configserverapps_service_blocklists_sip_365d` | 33166 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `cypher139_ipblacklist` | 31748 |
| `configserverapps_service_blocklists_rdp_365d` | 31223 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30980 |
| `mwr_cybersec_ai_driven_attack_tracker` | 28356 |
| `zerof_ipextractor` | 26349 |
| `freakuency_threatfeed` | 24486 |
| `blessedrebus_krawl` | 23984 |
| `nwiecz_c2intelfeedsfgt` | 23700 |
| `agent6_6_6_wordpress_login_blocklist` | 23428 |
| `dataplane_sshclient` ⭐ | 23206 |
| `blocklist_de_all` ⭐ | 22327 |
| `blocklist_de_export` ⭐ | 22327 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `nawabs11_terrarium` ⭐ | 20968 |
| `shadowwhisperer_threats` | 19117 |
| `claudiusdecimius_ics_ip` | 19115 |
| `fadouse_c2` | 18689 |
| `configserverapps_service_blocklists_vnc_365d` | 17687 |
| `c2intel_unverified_30d` | 17500 |
| `fadouse_botnet` | 17412 |
| `urlhaus_agh` ⭐ | 17399 |
| `usom_ips` | 17075 |
| `offensiveaihunter_offensiveaihunter_github_io` | 16103 |
| `configserverapps_service_blocklists_smtp_365d` | 15592 |
| `honigtopf_ips.txt` | 15184 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `threatview_high_conf` ⭐ | 14907 |
| `enendugodwin_threat_intelligence_platform` | 14511 |
| `jmobastos_bug_free_broccoli` | 14417 |
| `firehol_level2` ⭐ | 14294 |
| `emth361h_honeypot_iocs` | 14116 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13884 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `firehol_level3` ⭐ | 12353 |
| `dataplane_sshpwauth` ⭐ | 11834 |
| `tuckernet_blocklists_tor_ip` | 11511 |
| `dataplane_dnsrd` ⭐ | 10879 |
| `herrbischoff_ipbl` | 10708 |
| `fontaine_cloud` | 10617 |
| `dataplane_smtpgreet` | 10369 |
| `reputation_blacklist.txt` | 9983 |
| `cercatrova21_blocklist` | 9464 |
| `dataplane_dnsversion` ⭐ | 9381 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9197 |
| `reportedip_reportedip_blacklist` | 9127 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 9034 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `pgl_yoyo_adservers` | 8669 |
| `crowdsec_ssh` ⭐ | 8541 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8136 |
| `dataplane_sipquery` ⭐ | 7951 |
| `serp07_dude_blacklist` | 7906 |
| `tweetfeed_ips.txt` | 7818 |
| `cbuijs_accomplist_adblock_ip_v2` | 7600 |
| `zikmadol_trapline_ioc` ⭐ | 7452 |
| `zikmadol_trapline_ioc_indicators` | 7374 |
| `ustc_blacklist` | 7285 |
| `cloudlvadmin_alert_cert_il` | 7044 |
| `neo_wabow_security_blocklist` | 6806 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `1birdo_lyrebird_intel` ⭐ | 6294 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5725 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `fadouse_rat` | 4942 |
| `dataplane_ntpmode3` | 4922 |
| `blocklist_de_ssh` ⭐ | 4389 |
| `interserver` | 4043 |
| `firehol_abusers_1d` ⭐ | 4026 |
| `bsdly_pop3` | 3898 |
| `adriyansyah_mf_threat_intel` | 3882 |
| `dshield_daily_sources` | 3509 |
| `dataplane_vncrfb` ⭐ | 3153 |
| `f3csystems` | 2991 |
| `blawoblowa_blackened_ip_list` | 2744 |
| `ipsum_level5` ⭐ | 2610 |
| `tsg_netsec_public_fgt_repo` | 2135 |
| `fadouse_stealer` | 1912 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1796 |
| `rutgers_drop` ⭐ | 1790 |
| `greensnow` ⭐ | 1735 |
| `lelabtechnique_listes` ⭐ | 1560 |
| `infosecuniversity_block_list` | 1450 |
| `dataplane_dnstcp` ⭐ | 1442 |
| `fadouse_loader` | 1402 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `verkombr_block_list_firewalls` | 1094 |
| `olizimmermann_decoyra_threatfeed` | 990 |
| `danger_bruteforce` ⭐ | 870 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 860 |
| `binary_defense` ⭐ | 860 |
| `dataplane_ntpmode7` ⭐ | 827 |
| `configserverapps_service_blocklists_blocklist_v2` | 804 |
| `bsdly_traplist` | 799 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `et_compromised` ⭐ | 630 |
| `dataplane_ntpmode6` ⭐ | 611 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `yanivil_home_threat_feed` | 557 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `brandontroidl_blocklist_all_90d_v2` | 471 |
| `dataplane_sipregistration` ⭐ | 432 |
| `dataplane_dnsrdany` ⭐ | 430 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 415 |
| `dataplane_smtpdata` ⭐ | 415 |
| `fadouse_ransomware` | 357 |
| `gennadii75_sml_network_v2` | 347 |
| `ddrimus_http_threats` | 344 |
| `hezhidong_scanguard` ⭐ | 323 |
| `yuexuan_hfish` | 299 |
| `naravid19_php2shell_ioc` | 294 |
| `blocklist_de_strongips` ⭐ | 281 |
| `edanwong_ip_list` | 208 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | 199 |
| `fadouse_worm` | 190 |
| `mannan_adnan_c2_honeypot` | 152 |
| `ipsum_level7` ⭐ | 124 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `c2_iplist` ⭐ | 113 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `securitylist1568_fortigate` | 74 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 57 |
| `dataplane_sipinvitation` ⭐ | 56 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 49 |
| `turntuptechnologies_iocs` | 7 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
