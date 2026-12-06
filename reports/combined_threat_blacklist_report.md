# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-06 10:43 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11346209** IPs
- Stufe 2 (active, 30T + Conf≥60): **491073** IPs | herausgefiltert: 6728468 zu alt, 590243 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **12**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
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
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://raw.githubusercontent.com/tn3w/opendata/HEAD/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3781583 |
| `firehol_anonymous` ⭐ | 2813266 |
| `honeypot_ips.txt` | 2133120 |
| `magicteamc_bad_ips` | 1573450 |
| `bot_detector_blacklist_ipv4.txt` | 1475884 |
| `aptwatcher_aptwatch` | 595543 |
| `ankaboot_source_email_open_data` | 498782 |
| `isc_webscanner` | 443631 |
| `nerd_bl_scan` | 440578 |
| `arnsec_cti_feed_black_list` | 389869 |
| `gazpitchy92_ip_blocklist` | 367961 |
| `risaro_checkrkn` | 334449 |
| `configserverapps_service_blocklists_http_365d` | 331252 |
| `sky_poppy_fwfeed` | 314245 |
| `risaro_checkrkn_blocklist` | 307417 |
| `romainmarcoux_aa` | 299993 |
| `romainmarcoux_ab` | 299981 |
| `ufukart_blacklist` | 290913 |
| `configserverapps_service_blocklists_ftp_365d` | 277485 |
| `configserverapps_service_blocklists_telnet_365d` | 248510 |
| `sefinek_malicious` | 231327 |
| `stamparm_c2_ips` | 206095 |
| `threathive_blocklist` | 201075 |
| `netapi_compromised` | 192701 |
| `blocklist_net_ua` ⭐ | 192128 |
| `ipsum_master` | 183648 |
| `sjnhawk_ach` | 177960 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 174305 |
| `abuseipdb_s100_30d` ⭐ | 172865 |
| `configserverapps_service_blocklists_ssh_365d` | 158121 |
| `nuug_pop3gropers` | 157671 |
| `firehol_level4` | 156544 |
| `armor_64_rosenritter` | 155943 |
| `ultimate_hosts_ips0` | 144542 |
| `honigtopf_2` | 144244 |
| `bsdly_bruteforcers` | 135605 |
| `abuseipdb_s100_7d` ⭐ | 118507 |
| `soc_easi_cti_ipblocklist` | 117870 |
| `voipbl` | 112237 |
| `romainmarcoux_outgoing_aa` | 111529 |
| `cbuijs_accomplist` | 110704 |
| `data_shield_full` | 107620 |
| `nerd_bad_ips_med_conf` | 102484 |
| `bitwire_outbound` ⭐ | 101518 |
| `sky_poppy_recent` | 100708 |
| `abuseipdb_axllent` | 85521 |
| `nerd_bl_login` | 81573 |
| `configserverapps_service_blocklists_blacklist_all` | 78243 |
| `fadouse_malware` | 76721 |
| `shadowwhisperer_threats_uncl` | 76373 |
| `shadowwhisperer_scanners` | 69985 |
| `4ip_high_security` | 69036 |
| `netmountains_blocklist` | 67676 |
| `scriptzteam_tor_snowflake_collector` | 63774 |
| `mead_informatica_ioc` | 53806 |
| `threat_live` ⭐ | 53459 |
| `dataplane_proto41` ⭐ | 50801 |
| `claudiusdecimius_threatfox` | 49023 |
| `dataplane_telnetlogin` ⭐ | 47126 |
| `rtbh_com_tr` ⭐ | 43632 |
| `cve_exploit_ips.txt` | 40959 |
| `romain_marcoux` | 40000 |
| `akedasbt_ioc` | 39261 |
| `shadowwhisperer_probes` | 39159 |
| `threatslist_paloalto_edl` ⭐ | 38418 |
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
| `freakuency_threatfeed` | 24485 |
| `blessedrebus_krawl` | 23984 |
| `nwiecz_c2intelfeedsfgt` | 23724 |
| `agent6_6_6_wordpress_login_blocklist` | 23428 |
| `dataplane_sshclient` ⭐ | 23041 |
| `blocklist_de_all` ⭐ | 22406 |
| `blocklist_de_export` ⭐ | 22406 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `nawabs11_terrarium` ⭐ | 20759 |
| `shadowwhisperer_threats` | 19259 |
| `claudiusdecimius_ics_ip` | 19115 |
| `fadouse_c2` | 18684 |
| `configserverapps_service_blocklists_vnc_365d` | 17687 |
| `c2intel_unverified_30d` | 17500 |
| `urlhaus_agh` ⭐ | 17438 |
| `fadouse_botnet` | 17407 |
| `usom_ips` | 17075 |
| `offensiveaihunter_offensiveaihunter_github_io` | 16103 |
| `configserverapps_service_blocklists_smtp_365d` | 15592 |
| `honigtopf_ips.txt` | 15301 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `threatview_high_conf` ⭐ | 14907 |
| `enendugodwin_threat_intelligence_platform` | 14511 |
| `firehol_level2` ⭐ | 14408 |
| `jmobastos_bug_free_broccoli` | 14377 |
| `emth361h_honeypot_iocs` | 14116 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13884 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `firehol_level3` ⭐ | 12173 |
| `dataplane_sshpwauth` ⭐ | 11790 |
| `tuckernet_blocklists_tor_ip` | 11406 |
| `dataplane_dnsrd` ⭐ | 10894 |
| `herrbischoff_ipbl` | 10864 |
| `fontaine_cloud` | 10617 |
| `dataplane_smtpgreet` | 10102 |
| `reputation_blacklist.txt` | 9973 |
| `dataplane_dnsversion` ⭐ | 9400 |
| `cercatrova21_blocklist` | 9305 |
| `reportedip_reportedip_blacklist` | 9127 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9123 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 9034 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `pgl_yoyo_adservers` | 8669 |
| `crowdsec_ssh` ⭐ | 8592 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8136 |
| `dataplane_sipquery` ⭐ | 7951 |
| `serp07_dude_blacklist` | 7900 |
| `tweetfeed_ips.txt` | 7832 |
| `cbuijs_accomplist_adblock_ip_v2` | 7600 |
| `zikmadol_trapline_ioc` ⭐ | 7440 |
| `zikmadol_trapline_ioc_indicators` | 7368 |
| `ustc_blacklist` | 7285 |
| `cloudlvadmin_alert_cert_il` | 7044 |
| `neo_wabow_security_blocklist` | 6807 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `1birdo_lyrebird_intel` ⭐ | 6210 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5725 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `firehol_abusers_1d` ⭐ | 4954 |
| `fadouse_rat` | 4942 |
| `dataplane_ntpmode3` | 4917 |
| `blocklist_de_ssh` ⭐ | 4386 |
| `interserver` | 4045 |
| `adriyansyah_mf_threat_intel` | 3882 |
| `bsdly_pop3` | 3650 |
| `dshield_daily_sources` | 3509 |
| `dataplane_vncrfb` ⭐ | 3124 |
| `f3csystems` | 2989 |
| `blawoblowa_blackened_ip_list` | 2743 |
| `ipsum_level5` ⭐ | 2610 |
| `greensnow` ⭐ | 2181 |
| `tsg_netsec_public_fgt_repo` | 2135 |
| `fadouse_stealer` | 1911 |
| `rutgers_drop` ⭐ | 1882 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1793 |
| `lelabtechnique_listes` ⭐ | 1560 |
| `dataplane_dnstcp` ⭐ | 1453 |
| `infosecuniversity_block_list` | 1450 |
| `fadouse_loader` | 1399 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `verkombr_block_list_firewalls` | 1094 |
| `olizimmermann_decoyra_threatfeed` | 990 |
| `binary_defense` ⭐ | 860 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 860 |
| `bsdly_traplist` | 859 |
| `danger_bruteforce` ⭐ | 843 |
| `dataplane_ntpmode7` ⭐ | 834 |
| `configserverapps_service_blocklists_blocklist_v2` | 804 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `et_compromised` ⭐ | 630 |
| `dataplane_ntpmode6` ⭐ | 613 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `yanivil_home_threat_feed` | 557 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 518 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `brandontroidl_blocklist_all_90d_v2` | 471 |
| `dataplane_sipregistration` ⭐ | 433 |
| `dataplane_dnsrdany` ⭐ | 431 |
| `dataplane_smtpdata` ⭐ | 405 |
| `inversetangent_honeypot_lab` | 404 |
| `fadouse_ransomware` | 357 |
| `gennadii75_sml_network_v2` | 347 |
| `ddrimus_http_threats` | 344 |
| `hezhidong_scanguard` ⭐ | 323 |
| `naravid19_php2shell_ioc` | 294 |
| `yuexuan_hfish` | 290 |
| `blocklist_de_strongips` ⭐ | 281 |
| `edanwong_ip_list` | 206 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | 199 |
| `fadouse_worm` | 190 |
| `mannan_adnan_c2_honeypot` | 152 |
| `ipsum_level7` ⭐ | 124 |
| `c2_iplist` ⭐ | 113 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `securitylist1568_fortigate` | 73 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dataplane_sipinvitation` ⭐ | 57 |
| `dkt69_storage` | 57 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 49 |
| `turntuptechnologies_iocs` | 7 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
