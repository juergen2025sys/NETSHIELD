# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-23 02:38 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11471567** IPs
- Stufe 2 (active, 30T + Conf≥60): **604705** IPs | herausgefiltert: 6824629 zu alt, 557137 Score<60
- Abgelaufen & entfernt: **120929**
- Spiegel-Familien (zaehlen als 1 Quelle): **9**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `danger_bruteforce` = `et_compromised`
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
| `bitwire_ipblocklist` | 3753649 |
| `firehol_anonymous` ⭐ | 2821061 |
| `honeypot_ips.txt` | 2129222 |
| `magicteamc_bad_ips` | 1645336 |
| `bot_detector_blacklist_ipv4.txt` | 1252443 |
| `socwexler_iocswexler` | 1022190 |
| `aptwatcher_aptwatch` | 602361 |
| `risaro_checkrkn` | 534213 |
| `ankaboot_source_email_open_data` | 496175 |
| `risaro_checkrkn_blocklist` | 482953 |
| `honigtopf_2` | 450406 |
| `arnsec_cti_feed_black_list` | 425638 |
| `gazpitchy92_ip_blocklist` | 395341 |
| `nerd_bl_scan` | 387029 |
| `configserverapps_service_blocklists_http_365d` | 367583 |
| `sky_poppy_fwfeed` | 322387 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299990 |
| `threathive_blocklist` | 298358 |
| `ufukart_blacklist` | 281404 |
| `configserverapps_service_blocklists_ftp_365d` | 278838 |
| `configserverapps_service_blocklists_telnet_365d` | 262164 |
| `sefinek_malicious` | 232697 |
| `stamparm_c2_ips` | 215428 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 211536 |
| `blocklist_net_ua` ⭐ | 208067 |
| `abuseipdb_s100_30d` ⭐ | 194129 |
| `configserverapps_service_blocklists_ssh_365d` | 183511 |
| `configserverapps_service_blocklists_abusers_30d` | 169167 |
| `firehol_level4` | 164597 |
| `nuug_pop3gropers` | 157900 |
| `ipsum_master` | 157130 |
| `nerd_bl_login` | 154218 |
| `nerd_bad_ips_med_conf` | 146126 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 140281 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `abuseipdb_s100_7d` ⭐ | 128644 |
| `voipbl` | 118740 |
| `bitwire_outbound` ⭐ | 115398 |
| `data_shield_full` | 113316 |
| `cbuijs_accomplist` | 110999 |
| `scriptzteam_tor_snowflake_collector` | 103495 |
| `shadowwhisperer_threats_uncl` | 99746 |
| `abuseipdb_axllent` | 87895 |
| `sky_poppy_recent` | 83164 |
| `fadouse_malware` | 79267 |
| `configserverapps_service_blocklists_blacklist_all` | 75991 |
| `4ip_high_security` | 74695 |
| `netmountains_blocklist` | 73947 |
| `shadowwhisperer_scanners` | 70520 |
| `akedasbt_ioc` | 65967 |
| `claudiusdecimius_threatfox` | 62921 |
| `kyos0109_bad_bad_ips` | 60966 |
| `dhrinkino_honeysec` | 60045 |
| `mead_informatica_ioc` | 57162 |
| `cve_exploit_ips.txt` | 55180 |
| `webgenium_blacklist` | 51095 |
| `dataplane_proto41` ⭐ | 49991 |
| `safe_decision_blocked_ips` | 48468 |
| `rtbh_com_tr` ⭐ | 48317 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 45573 |
| `razorlabs_blacklist` | 44033 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 39813 |
| `knock_knock_month` | 38108 |
| `configserverapps_service_blocklists_sip_365d` | 37686 |
| `hagezi_tif_cdn` | 37107 |
| `zerof_ipextractor` | 36445 |
| `shadowwhisperer_probes` | 36175 |
| `bancodebogotaint_blacklist` | 35902 |
| `configserverapps_service_blocklists_rdp_365d` | 34509 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32485 |
| `threat_live` ⭐ | 31462 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30344 |
| `blocklist_de_all` ⭐ | 29114 |
| `blocklist_de_export` ⭐ | 29110 |
| `freakuency_threatfeed` | 27225 |
| `dataplane_sshclient` ⭐ | 27165 |
| `bgrimm_github_cybersec_ioc` | 26943 |
| `interserver` | 24186 |
| `c2intel_unverified_30d` | 23794 |
| `agent6_6_6_wordpress_login_blocklist` | 23484 |
| `agp_inf_rst_public` | 23204 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20607 |
| `firehol_level2` ⭐ | 20500 |
| `oktayalver_siberkapan_list` | 20454 |
| `threatview_high_conf` ⭐ | 19456 |
| `claudiusdecimius_ics_ip` | 19438 |
| `usom_ips` | 19290 |
| `shadowwhisperer_threats` | 19283 |
| `honigtopf_ips.txt` | 19252 |
| `fadouse_botnet` | 19183 |
| `configserverapps_service_blocklists_vnc_365d` | 19036 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18877 |
| `urlhaus_agh` ⭐ | 18460 |
| `configserverapps_service_blocklists_smtp_365d` | 17326 |
| `secopsovl_ioc` | 16864 |
| `emth361h_honeypot_iocs` | 16037 |
| `jmobastos_bug_free_broccoli` | 15613 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14121 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `dataplane_sshpwauth` ⭐ | 13797 |
| `tuckernet_blocklists_tor_ip` | 13152 |
| `dataplane_smtpgreet` | 13111 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_dnsrd` ⭐ | 11822 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `heinsen_it_blocklist` | 11563 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11352 |
| `herrbischoff_ipbl` | 11281 |
| `dataplane_dnsversion` ⭐ | 10459 |
| `cercatrova21_blocklist` | 10014 |
| `reputation_blacklist.txt` | 9990 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9675 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `icdat30s_paloalto_edl` | 9374 |
| `blu_teams_bloqueos` | 9205 |
| `zikmadol_trapline_ioc` ⭐ | 9089 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `abuseipdb_score100` ⭐ | 9010 |
| `zikmadol_trapline_ioc_indicators` | 8908 |
| `si_infra_blocklist` | 8815 |
| `crowdsec_ssh` ⭐ | 8810 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8608 |
| `araskargo_ioas` | 8485 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8230 |
| `tweetfeed_ips.txt` | 8197 |
| `proshiba_research_bench` | 8157 |
| `viriback_c2` | 8148 |
| `cbuijs_accomplist_adblock_ip_v2` | 8023 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7328 |
| `cloudlvadmin_alert_cert_il` | 7075 |
| `blawoblowa_blackened_ip_list` | 7051 |
| `neo_wabow_security_blocklist` | 6897 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `1birdo_lyrebird_intel` ⭐ | 6402 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6359 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5937 |
| `verkombr_block_list_firewalls` | 5690 |
| `dataplane_ntpmode3` | 5640 |
| `devil6_badips` | 5380 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `bsdly_pop3` | 5298 |
| `fadouse_rat` | 5248 |
| `csms750_debug_fortigate_ip_blacklist` | 5114 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 4941 |
| `zcsoc_az_zal_blocklist` | 4787 |
| `pourih_pfs_servers_list` | 4688 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `s3nm_block_list` | 4078 |
| `ipsum_level5` ⭐ | 3935 |
| `adriyansyah_mf_threat_intel` | 3890 |
| `dshield_daily_sources` | 3640 |
| `binary_defense` ⭐ | 3534 |
| `firehol_abusers_1d` ⭐ | 3474 |
| `f3csystems` | 3175 |
| `webcor_wb_ti_repo` | 3126 |
| `dataplane_vncrfb` ⭐ | 3047 |
| `bobcom2_hestia_trap_catches` | 2646 |
| `proofsoc_iocs` | 2558 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2540 |
| `greensnow` ⭐ | 2514 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2290 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `rutgers_drop` ⭐ | 2125 |
| `fadouse_stealer` | 2051 |
| `danger_bruteforce` ⭐ | 1894 |
| `axians_support_fw_blocklist` | 1851 |
| `et_compromised` ⭐ | 1845 |
| `antanagit_antana_blacklist_ip` | 1827 |
| `ssgsir_ssgs_zararl__ips` | 1754 |
| `fadouse_loader` | 1716 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1439 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1060 |
| `duesky_blocklist` | 1002 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_dnsrdany` ⭐ | 897 |
| `dataplane_ntpmode7` ⭐ | 848 |
| `infra_infinetworks_badip` | 777 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 711 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 620 |
| `lelabtechnique_listes` ⭐ | 595 |
| `dataplane_ntpmode6` ⭐ | 594 |
| `bsdly_traplist` | 570 |
| `fauzan_ship_it_brengsek_ip` | 562 |
| `lffdll_mikrotik` | 555 |
| `gennadii75_sml_network_v2` | 479 |
| `ipsum_level7` ⭐ | 476 |
| `olizimmermann_decoyra_threatfeed` | 470 |
| `kubehive_net_blocklists` | 418 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 410 |
| `dataplane_smtpdata` ⭐ | 398 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 362 |
| `ddrimus_http_threats` | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 308 |
| `chezokid44_ip_block_list` | 307 |
| `blocklist_de_strongips` ⭐ | 281 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 252 |
| `pebblehost_hunter` | 228 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 206 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 192 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 179 |
| `yuexuan_hfish` | 173 |
| `c2_iplist` ⭐ | 105 |
| `dataplane_sipinvitation` ⭐ | 88 |
| `securitylist1568_fortigate` | 74 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `turntuptechnologies_iocs` | 58 |
| `carebigon_threat_feeds_iocs` | 40 |
| `bnlktm_ipblock` | 1 |
| `isc_webscanner` | 0 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
