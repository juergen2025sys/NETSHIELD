# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-25 07:11 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11569819** IPs
- Stufe 2 (active, 30T + Conf≥60): **569460** IPs | herausgefiltert: 6822407 zu alt, 603516 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **9**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `hezhidong_scanguard` | eingefroren seit 22 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3755690 |
| `firehol_anonymous` ⭐ | 2825152 |
| `honeypot_ips.txt` | 2144269 |
| `magicteamc_bad_ips` | 1653792 |
| `bot_detector_blacklist_ipv4.txt` | 1260453 |
| `socwexler_iocswexler` | 1026942 |
| `aptwatcher_aptwatch` | 596201 |
| `risaro_checkrkn` | 552354 |
| `risaro_checkrkn_blocklist` | 499025 |
| `ankaboot_source_email_open_data` | 495769 |
| `honigtopf_2` | 440079 |
| `gazpitchy92_ip_blocklist` | 415017 |
| `nerd_bl_scan` | 389151 |
| `configserverapps_service_blocklists_http_365d` | 371288 |
| `sky_poppy_fwfeed` | 323133 |
| `threathive_blocklist` | 314053 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 278962 |
| `ufukart_blacklist` | 271796 |
| `configserverapps_service_blocklists_telnet_365d` | 264039 |
| `sefinek_malicious` | 232948 |
| `arnsec_cti_feed_black_list` | 219572 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 210115 |
| `blocklist_net_ua` ⭐ | 207468 |
| `stamparm_c2_ips` | 201441 |
| `abuseipdb_s100_30d` ⭐ | 196357 |
| `configserverapps_service_blocklists_ssh_365d` | 188244 |
| `configserverapps_service_blocklists_abusers_30d` | 168482 |
| `nerd_bad_ips_med_conf` | 168287 |
| `firehol_level4` | 164358 |
| `nuug_pop3gropers` | 157915 |
| `nerd_bl_login` | 150537 |
| `icdat30s_paloalto_edl` | 149954 |
| `ipsum_master` | 149931 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 141127 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `abuseipdb_s100_7d` ⭐ | 130987 |
| `bitwire_outbound` ⭐ | 122429 |
| `voipbl` | 119268 |
| `data_shield_full` | 114310 |
| `cbuijs_accomplist` | 111122 |
| `scriptzteam_tor_snowflake_collector` | 107508 |
| `shadowwhisperer_threats_uncl` | 101241 |
| `abuseipdb_axllent` | 86545 |
| `sky_poppy_recent` | 79954 |
| `fadouse_malware` | 79390 |
| `configserverapps_service_blocklists_blacklist_all` | 73430 |
| `4ip_high_security` | 73410 |
| `shadowwhisperer_scanners` | 70572 |
| `netmountains_blocklist` | 70151 |
| `claudiusdecimius_threatfox` | 64362 |
| `kyos0109_bad_bad_ips` | 59941 |
| `cve_exploit_ips.txt` | 56846 |
| `rtbh_com_tr` ⭐ | 50878 |
| `dataplane_proto41` ⭐ | 50455 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 43851 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `interserver` | 39391 |
| `configserverapps_service_blocklists_sip_365d` | 38183 |
| `hagezi_tif_cdn` | 37959 |
| `knock_knock_month` | 37788 |
| `dataplane_telnetlogin` ⭐ | 37339 |
| `shadowwhisperer_probes` | 36203 |
| `bancodebogotaint_blacklist` | 35923 |
| `configserverapps_service_blocklists_rdp_365d` | 34976 |
| `zerof_ipextractor` | 33626 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32636 |
| `threat_live` ⭐ | 31973 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30230 |
| `freakuency_threatfeed` | 27578 |
| `bgrimm_github_cybersec_ioc` | 27050 |
| `dataplane_sshclient` ⭐ | 27028 |
| `blocklist_de_all` ⭐ | 25972 |
| `blocklist_de_export` ⭐ | 25972 |
| `agent6_6_6_wordpress_login_blocklist` | 23489 |
| `agp_inf_rst_public` | 23417 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22781 |
| `honigtopf_ips.txt` | 22637 |
| `oktayalver_siberkapan_list` | 20763 |
| `fadouse_c2` | 20674 |
| `claudiusdecimius_ics_ip` | 19514 |
| `usom_ips` | 19492 |
| `fadouse_botnet` | 19252 |
| `shadowwhisperer_threats` | 19235 |
| `configserverapps_service_blocklists_vnc_365d` | 19167 |
| `urlhaus_agh` ⭐ | 18475 |
| `firehol_level2` ⭐ | 18278 |
| `threatview_high_conf` ⭐ | 16837 |
| `emth361h_honeypot_iocs` | 16258 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14537 |
| `dataplane_sshpwauth` ⭐ | 14355 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13312 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12715 |
| `enapor_fortigate_feeds` | 12696 |
| `heinsen_it_blocklist` | 11815 |
| `herrbischoff_ipbl` | 11430 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11418 |
| `dataplane_dnsrd` ⭐ | 10604 |
| `ustc_blacklist` | 10554 |
| `reputation_blacklist.txt` | 9982 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9712 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `akedasbt_ioc` | 9449 |
| `zikmadol_trapline_ioc` ⭐ | 9424 |
| `abuseipdb_score100` ⭐ | 9334 |
| `zikmadol_trapline_ioc_indicators` | 9237 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8981 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8689 |
| `pgl_yoyo_adservers` | 8664 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8260 |
| `cbuijs_accomplist_adblock_ip_v2` | 8235 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `dataplane_sipquery` ⭐ | 7001 |
| `neo_wabow_security_blocklist` | 6907 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6320 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `verkombr_block_list_firewalls` | 5837 |
| `dataplane_ntpmode3` | 5645 |
| `devil6_badips` | 5534 |
| `blocklist_de_ssh` ⭐ | 5341 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `bsdly_pop3` | 5303 |
| `fadouse_rat` | 5266 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4801 |
| `goredhell_blacklisted_ips` | 4326 |
| `binary_defense` ⭐ | 4097 |
| `s3nm_block_list` | 4078 |
| `dshield_daily_sources` | 3913 |
| `ipsum_level5` ⭐ | 3906 |
| `firehol_abusers_1d` ⭐ | 3679 |
| `dataplane_vncrfb` ⭐ | 3314 |
| `f3csystems` | 3206 |
| `webcor_wb_ti_repo` | 3127 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2626 |
| `proofsoc_iocs` | 2568 |
| `antanagit_antana_blacklist_ip` | 2274 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2057 |
| `axians_support_fw_blocklist` | 1982 |
| `danger_bruteforce` ⭐ | 1897 |
| `et_compromised` ⭐ | 1884 |
| `rutgers_drop` ⭐ | 1865 |
| `ssgsir_ssgs_zararl__ips` | 1846 |
| `fadouse_loader` | 1744 |
| `dataplane_dnstcp` ⭐ | 1431 |
| `tkolaski_ans_blocked` | 1405 |
| `pourih_pfs_servers_list` | 1375 |
| `duesky_blocklist` | 1016 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 812 |
| `infra_infinetworks_badip` | 783 |
| `bsdly_traplist` | 773 |
| `olizimmermann_decoyra_threatfeed` | 759 |
| `yanivil_home_threat_feed` | 737 |
| `facialwash_repot` | 733 |
| `dataplane_ntpmode7` ⭐ | 721 |
| `lelabtechnique_listes` ⭐ | 633 |
| `vituperative_i2pplus` | 630 |
| `itsecuser1_bmblocklistioa` | 624 |
| `dataplane_ntpmode6` ⭐ | 590 |
| `fauzan_ship_it_brengsek_ip` | 572 |
| `gennadii75_sml_network_v2` | 506 |
| `lffdll_mikrotik` | 470 |
| `dataplane_dnsrdany` ⭐ | 463 |
| `ipsum_level7` ⭐ | 453 |
| `chezokid44_ip_block_list` | 420 |
| `fadouse_ransomware` | 366 |
| `dataplane_smtpdata` ⭐ | 362 |
| `dataplane_sipregistration` ⭐ | 352 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `ddrimus_http_threats` | 345 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 291 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `yuexuan_hfish` | 272 |
| `edanwong_ip_list` | 270 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `fadouse_worm` | 208 |
| `demonrok_fail2ban_blacklist` | 204 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 189 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `c2_iplist` ⭐ | 113 |
| `dataplane_sipinvitation` ⭐ | 79 |
| `securitylist1568_fortigate` | 71 |
| `turntuptechnologies_iocs` | 41 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greensnow` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
| `isc_webscanner` | 0 |
