# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-19 22:27 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11434971** IPs
- Stufe 2 (active, 30T + Conf≥60): **689998** IPs | herausgefiltert: 6815705 zu alt, 490053 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `abuseipdb_score100` = `reputation_blacklist.txt`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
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
| `bitwire_ipblocklist` | 3760268 |
| `firehol_anonymous` ⭐ | 2826478 |
| `honeypot_ips.txt` | 2087013 |
| `magicteamc_bad_ips` | 1620756 |
| `bot_detector_blacklist_ipv4.txt` | 1197325 |
| `socwexler_iocswexler` | 1011799 |
| `aptwatcher_aptwatch` | 597807 |
| `ankaboot_source_email_open_data` | 495868 |
| `risaro_checkrkn` | 493146 |
| `honigtopf_2` | 461610 |
| `risaro_checkrkn_blocklist` | 449863 |
| `isc_webscanner` | 435316 |
| `arnsec_cti_feed_black_list` | 421723 |
| `nerd_bl_scan` | 379803 |
| `gazpitchy92_ip_blocklist` | 373850 |
| `configserverapps_service_blocklists_http_365d` | 361639 |
| `sky_poppy_fwfeed` | 320777 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278579 |
| `threathive_blocklist` | 272177 |
| `ufukart_blacklist` | 270768 |
| `configserverapps_service_blocklists_telnet_365d` | 259086 |
| `sefinek_malicious` | 232254 |
| `stamparm_c2_ips` | 213776 |
| `netapi_compromised` | 205613 |
| `blocklist_net_ua` ⭐ | 202458 |
| `armor_64_rosenritter` | 195094 |
| `abuseipdb_s100_30d` ⭐ | 191511 |
| `configserverapps_service_blocklists_ssh_365d` | 177237 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169980 |
| `firehol_level4` | 161950 |
| `nuug_pop3gropers` | 157876 |
| `nerd_bl_login` | 152141 |
| `ipsum_master` | 150874 |
| `ultimate_hosts_ips0` | 144533 |
| `nerd_bad_ips_med_conf` | 139996 |
| `bsdly_bruteforcers` | 139054 |
| `abuseipdb_s100_7d` ⭐ | 127119 |
| `romainmarcoux_outgoing_aa` | 124614 |
| `voipbl` | 118304 |
| `bitwire_outbound` ⭐ | 116757 |
| `cbuijs_accomplist` | 110813 |
| `data_shield_full` | 107776 |
| `scriptzteam_tor_snowflake_collector` | 100175 |
| `shadowwhisperer_threats_uncl` | 98836 |
| `abuseipdb_axllent` | 85790 |
| `sky_poppy_recent` | 85374 |
| `fadouse_malware` | 78951 |
| `configserverapps_service_blocklists_blacklist_all` | 74477 |
| `4ip_high_security` | 74390 |
| `shadowwhisperer_scanners` | 70465 |
| `netmountains_blocklist` | 68929 |
| `claudiusdecimius_threatfox` | 61028 |
| `dhrinkino_honeysec` | 59707 |
| `mead_informatica_ioc` | 58340 |
| `cve_exploit_ips.txt` | 53392 |
| `akedasbt_ioc` | 53259 |
| `webgenium_blacklist` | 49887 |
| `dataplane_proto41` ⭐ | 49819 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 45820 |
| `threatslist_paloalto_edl` ⭐ | 44202 |
| `razorlabs_blacklist` | 43642 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `dataplane_telnetlogin` ⭐ | 42467 |
| `romain_marcoux` | 40000 |
| `hagezi_tif_cdn` | 38673 |
| `knock_knock_month` | 38103 |
| `configserverapps_service_blocklists_sip_365d` | 37092 |
| `shadowwhisperer_probes` | 36172 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 33863 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32311 |
| `threat_live` ⭐ | 30932 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `zerof_ipextractor` | 30412 |
| `bgrimm_github_cybersec_ioc` | 26462 |
| `freakuency_threatfeed` | 26084 |
| `blocklist_de_export` ⭐ | 25532 |
| `blocklist_de_all` ⭐ | 25532 |
| `dataplane_sshclient` ⭐ | 25020 |
| `agent6_6_6_wordpress_login_blocklist` | 23479 |
| `honigtopf_ips.txt` | 23133 |
| `agp_inf_rst_public` | 23051 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22800 |
| `offensiveaihunter_offensiveaihunter_github_io` | 22316 |
| `fadouse_c2` | 20470 |
| `oktayalver_siberkapan_list` | 19519 |
| `claudiusdecimius_ics_ip` | 19367 |
| `usom_ips` | 19170 |
| `shadowwhisperer_threats` | 19094 |
| `fadouse_botnet` | 19037 |
| `configserverapps_service_blocklists_vnc_365d` | 18799 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18799 |
| `urlhaus_agh` ⭐ | 18072 |
| `firehol_level2` ⭐ | 17734 |
| `configserverapps_service_blocklists_smtp_365d` | 17085 |
| `secopsovl_ioc` | 16857 |
| `threatview_high_conf` ⭐ | 16442 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `emth361h_honeypot_iocs` | 15609 |
| `jmobastos_bug_free_broccoli` | 15518 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14125 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12890 |
| `dataplane_smtpgreet` | 12821 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_dnsrd` ⭐ | 12375 |
| `dataplane_sshpwauth` ⭐ | 12153 |
| `auss_knf_ioc_blocklist` | 11840 |
| `cercatrova21_blocklist` | 11605 |
| `redinheaven_ssh_tarpit_blocklist` | 11531 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11195 |
| `herrbischoff_ipbl` | 11150 |
| `dataplane_dnsversion` ⭐ | 10032 |
| `reputation_blacklist.txt` | 9986 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `icdat30s_paloalto_edl` | 9800 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `ustc_blacklist` | 8959 |
| `crowdsec_ssh` ⭐ | 8832 |
| `si_infra_blocklist` | 8812 |
| `fontaine_cloud` | 8800 |
| `abuseipdb_score100` ⭐ | 8792 |
| `zikmadol_trapline_ioc` ⭐ | 8718 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc_indicators` | 8548 |
| `interserver` | 8512 |
| `serp07_dude_blacklist` | 8476 |
| `kpnsec_iplist` | 8174 |
| `proshiba_research_bench` | 8143 |
| `viriback_c2` | 8137 |
| `tweetfeed_ips.txt` | 8021 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7311 |
| `cbuijs_accomplist_adblock_ip_v2` | 7272 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6854 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `araskargo_ioas` | 6612 |
| `blawoblowa_blackened_ip_list` | 6500 |
| `1birdo_lyrebird_intel` ⭐ | 6270 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6216 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5887 |
| `verkombr_block_list_firewalls` | 5629 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5357 |
| `bsdly_pop3` | 5285 |
| `fadouse_rat` | 5210 |
| `devil6_badips` | 5181 |
| `dataplane_ntpmode3` | 5085 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `blocklist_de_ssh` ⭐ | 4708 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4290 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `pourih_pfs_servers_list` | 3593 |
| `dshield_daily_sources` | 3500 |
| `firehol_abusers_1d` ⭐ | 3411 |
| `f3csystems` | 3195 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 3003 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2389 |
| `binary_defense` ⭐ | 2252 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `cristianmvper_forti_blacklists` | 2127 |
| `greensnow` ⭐ | 2122 |
| `fadouse_stealer` | 2034 |
| `danger_bruteforce` ⭐ | 1851 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1818 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `rutgers_drop` ⭐ | 1738 |
| `dataplane_dnsrdany` ⭐ | 1674 |
| `fadouse_loader` | 1589 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1401 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1047 |
| `duesky_blocklist` | 926 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 835 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 682 |
| `vituperative_i2pplus` | 637 |
| `dataplane_ntpmode6` ⭐ | 629 |
| `itsecuser1_bmblocklistioa` | 594 |
| `lelabtechnique_listes` ⭐ | 570 |
| `bsdly_traplist` | 558 |
| `fauzan_ship_it_brengsek_ip` | 514 |
| `kubehive_net_blocklists` | 453 |
| `gennadii75_sml_network_v2` | 430 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 429 |
| `ipsum_level7` ⭐ | 417 |
| `dataplane_smtpdata` ⭐ | 415 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `dataplane_sipregistration` ⭐ | 395 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 364 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 340 |
| `yuexuan_hfish` | 326 |
| `hezhidong_scanguard` ⭐ | 323 |
| `lffdll_mikrotik` | 320 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `olizimmermann_decoyra_threatfeed` | 291 |
| `blocklist_de_strongips` ⭐ | 269 |
| `pebblehost_hunter` | 260 |
| `edanwong_ip_list` | 249 |
| `germanyague_blocklist` | 244 |
| `itorizinsumit01_spec_malicious_ip` | 220 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `chezokid44_ip_block_list` | 180 |
| `redblue232_threat_feed_publisher` | 125 |
| `demonrok_fail2ban_blacklist` | 124 |
| `zabbixsti_ips` | 124 |
| `c2_iplist` ⭐ | 108 |
| `securitylist1568_fortigate` | 77 |
| `dataplane_sipinvitation` ⭐ | 74 |
| `dkt69_storage` | 59 |
| `teohumble1_teohumble` | 51 |
| `carebigon_threat_feeds_iocs` | 32 |
| `turntuptechnologies_iocs` | 22 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
