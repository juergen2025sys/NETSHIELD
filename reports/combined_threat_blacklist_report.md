# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-24 19:55 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11594375** IPs
- Stufe 2 (active, 30T + Conf≥60): **586106** IPs | herausgefiltert: 6822312 zu alt, 596428 Score<60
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
| `bitwire_ipblocklist` | 3756540 |
| `firehol_anonymous` ⭐ | 2825152 |
| `honeypot_ips.txt` | 2152605 |
| `magicteamc_bad_ips` | 1652119 |
| `bot_detector_blacklist_ipv4.txt` | 1263780 |
| `socwexler_iocswexler` | 1026942 |
| `aptwatcher_aptwatch` | 596201 |
| `risaro_checkrkn` | 548341 |
| `ankaboot_source_email_open_data` | 495951 |
| `risaro_checkrkn_blocklist` | 495913 |
| `honigtopf_2` | 484528 |
| `isc_webscanner` | 429697 |
| `arnsec_cti_feed_black_list` | 425524 |
| `gazpitchy92_ip_blocklist` | 415017 |
| `nerd_bl_scan` | 387907 |
| `configserverapps_service_blocklists_http_365d` | 370569 |
| `sky_poppy_fwfeed` | 322949 |
| `threathive_blocklist` | 310736 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278931 |
| `ufukart_blacklist` | 273976 |
| `configserverapps_service_blocklists_telnet_365d` | 263702 |
| `sefinek_malicious` | 232880 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 211011 |
| `blocklist_net_ua` ⭐ | 207697 |
| `stamparm_c2_ips` | 201433 |
| `abuseipdb_s100_30d` ⭐ | 196588 |
| `configserverapps_service_blocklists_ssh_365d` | 187511 |
| `nerd_bad_ips_med_conf` | 171657 |
| `configserverapps_service_blocklists_abusers_30d` | 168801 |
| `firehol_level4` | 164358 |
| `nuug_pop3gropers` | 157913 |
| `ipsum_master` | 154426 |
| `nerd_bl_login` | 151937 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 140982 |
| `abuseipdb_s100_7d` ⭐ | 132700 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 123850 |
| `data_shield_full` | 113722 |
| `cbuijs_accomplist` | 111122 |
| `scriptzteam_tor_snowflake_collector` | 106763 |
| `shadowwhisperer_threats_uncl` | 101059 |
| `abuseipdb_axllent` | 86954 |
| `sky_poppy_recent` | 79954 |
| `fadouse_malware` | 79366 |
| `4ip_high_security` | 77697 |
| `configserverapps_service_blocklists_blacklist_all` | 73461 |
| `akedasbt_ioc` | 73271 |
| `netmountains_blocklist` | 71323 |
| `shadowwhisperer_scanners` | 70570 |
| `claudiusdecimius_threatfox` | 64027 |
| `dhrinkino_honeysec` | 60264 |
| `kyos0109_bad_bad_ips` | 59941 |
| `cve_exploit_ips.txt` | 56471 |
| `mead_informatica_ioc` | 55589 |
| `webgenium_blacklist` | 51711 |
| `rtbh_com_tr` ⭐ | 50512 |
| `dataplane_proto41` ⭐ | 50281 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44194 |
| `threatslist_paloalto_edl` ⭐ | 43851 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `hagezi_tif_cdn` | 38139 |
| `configserverapps_service_blocklists_sip_365d` | 38123 |
| `knock_knock_month` | 37851 |
| `dataplane_telnetlogin` ⭐ | 37802 |
| `shadowwhisperer_probes` | 36192 |
| `bancodebogotaint_blacklist` | 35923 |
| `configserverapps_service_blocklists_rdp_365d` | 34888 |
| `interserver` | 34058 |
| `zerof_ipextractor` | 33684 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32636 |
| `threat_live` ⭐ | 32099 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30259 |
| `freakuency_threatfeed` | 27510 |
| `dataplane_sshclient` ⭐ | 27495 |
| `bgrimm_github_cybersec_ioc` | 27022 |
| `blocklist_de_export` ⭐ | 25865 |
| `blocklist_de_all` ⭐ | 25865 |
| `agent6_6_6_wordpress_login_blocklist` | 23488 |
| `agp_inf_rst_public` | 23380 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22616 |
| `honigtopf_ips.txt` | 22154 |
| `fadouse_c2` | 20663 |
| `oktayalver_siberkapan_list` | 20630 |
| `threatview_high_conf` ⭐ | 19529 |
| `claudiusdecimius_ics_ip` | 19514 |
| `usom_ips` | 19377 |
| `shadowwhisperer_threats` | 19316 |
| `fadouse_botnet` | 19243 |
| `configserverapps_service_blocklists_vnc_365d` | 19151 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18932 |
| `urlhaus_agh` ⭐ | 18505 |
| `firehol_level2` ⭐ | 18123 |
| `configserverapps_service_blocklists_smtp_365d` | 17433 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16258 |
| `jmobastos_bug_free_broccoli` | 15615 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `dataplane_sshpwauth` ⭐ | 14664 |
| `firehol_level3` ⭐ | 14044 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13312 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12545 |
| `auss_knf_ioc_blocklist` | 11840 |
| `heinsen_it_blocklist` | 11782 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11409 |
| `herrbischoff_ipbl` | 11341 |
| `cercatrova21_blocklist` | 11003 |
| `ustc_blacklist` | 10651 |
| `dataplane_dnsrd` ⭐ | 10495 |
| `reputation_blacklist.txt` | 9987 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `icdat30s_paloalto_edl` | 9800 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9651 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc` ⭐ | 9372 |
| `blu_teams_bloqueos` | 9205 |
| `zikmadol_trapline_ioc_indicators` | 9186 |
| `araskargo_ioas` | 9095 |
| `abuseipdb_score100` ⭐ | 9034 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8882 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8671 |
| `pgl_yoyo_adservers` | 8664 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8260 |
| `kpnsec_iplist` | 8258 |
| `cbuijs_accomplist_adblock_ip_v2` | 8235 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7174 |
| `blawoblowa_blackened_ip_list` | 7163 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6905 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6320 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5938 |
| `verkombr_block_list_firewalls` | 5835 |
| `devil6_badips` | 5462 |
| `dataplane_ntpmode3` | 5420 |
| `blocklist_de_ssh` ⭐ | 5340 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `bsdly_pop3` | 5303 |
| `fadouse_rat` | 5261 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4801 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `s3nm_block_list` | 4078 |
| `ipsum_level5` ⭐ | 4057 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `binary_defense` ⭐ | 3793 |
| `firehol_abusers_1d` ⭐ | 3679 |
| `dshield_daily_sources` | 3679 |
| `bobcom2_hestia_trap_catches` | 3434 |
| `f3csystems` | 3195 |
| `dataplane_vncrfb` ⭐ | 3178 |
| `webcor_wb_ti_repo` | 3126 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2608 |
| `proofsoc_iocs` | 2568 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2308 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `greensnow` ⭐ | 2130 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `antanagit_antana_blacklist_ip` | 2091 |
| `fadouse_stealer` | 2054 |
| `axians_support_fw_blocklist` | 1982 |
| `danger_bruteforce` ⭐ | 1900 |
| `et_compromised` ⭐ | 1884 |
| `ssgsir_ssgs_zararl__ips` | 1842 |
| `fadouse_loader` | 1735 |
| `bsdly_traplist` | 1533 |
| `rutgers_drop` ⭐ | 1498 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1422 |
| `tkolaski_ans_blocked` | 1403 |
| `pourih_pfs_servers_list` | 1161 |
| `secarchferraroby00_kimengine_threat_feeds` | 1065 |
| `duesky_blocklist` | 1013 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 796 |
| `infra_infinetworks_badip` | 783 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 746 |
| `yanivil_home_threat_feed` | 737 |
| `facialwash_repot` | 733 |
| `dataplane_ntpmode7` ⭐ | 720 |
| `vituperative_i2pplus` | 637 |
| `lelabtechnique_listes` ⭐ | 636 |
| `itsecuser1_bmblocklistioa` | 623 |
| `dataplane_ntpmode6` ⭐ | 587 |
| `fauzan_ship_it_brengsek_ip` | 570 |
| `kubehive_net_blocklists` | 524 |
| `gennadii75_sml_network_v2` | 501 |
| `ipsum_level7` ⭐ | 467 |
| `lffdll_mikrotik` | 424 |
| `dataplane_dnsrdany` ⭐ | 398 |
| `dataplane_smtpdata` ⭐ | 370 |
| `fadouse_ransomware` | 366 |
| `chezokid44_ip_block_list` | 362 |
| `dataplane_sipregistration` ⭐ | 356 |
| `ddrimus_http_threats` | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `germanyague_blocklist` | 329 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 291 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 252 |
| `yuexuan_hfish` | 225 |
| `pebblehost_hunter` | 223 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 207 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `demonrok_fail2ban_blacklist` | 203 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 186 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `c2_iplist` ⭐ | 112 |
| `dataplane_sipinvitation` ⭐ | 83 |
| `securitylist1568_fortigate` | 79 |
| `teohumble1_teohumble` | 69 |
| `turntuptechnologies_iocs` | 66 |
| `carebigon_threat_feeds_iocs` | 61 |
| `dkt69_storage` | 61 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
| `voipbl` | 0 |
