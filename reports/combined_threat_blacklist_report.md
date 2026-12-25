# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-25 02:34 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11506462** IPs
- Stufe 2 (active, 30T + Conf≥60): **563585** IPs | herausgefiltert: 6822700 zu alt, 603588 Score<60
- Abgelaufen & entfernt: **121441**
- Spiegel-Familien (zaehlen als 1 Quelle): **8**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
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
| `bitwire_ipblocklist` | 3754013 |
| `firehol_anonymous` ⭐ | 2825152 |
| `honeypot_ips.txt` | 2158578 |
| `magicteamc_bad_ips` | 1652397 |
| `bot_detector_blacklist_ipv4.txt` | 1258733 |
| `socwexler_iocswexler` | 1026942 |
| `aptwatcher_aptwatch` | 596201 |
| `risaro_checkrkn` | 552354 |
| `risaro_checkrkn_blocklist` | 499025 |
| `ankaboot_source_email_open_data` | 495951 |
| `honigtopf_2` | 486645 |
| `arnsec_cti_feed_black_list` | 427214 |
| `gazpitchy92_ip_blocklist` | 415017 |
| `nerd_bl_scan` | 388138 |
| `configserverapps_service_blocklists_http_365d` | 371025 |
| `sky_poppy_fwfeed` | 323133 |
| `threathive_blocklist` | 312754 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278948 |
| `ufukart_blacklist` | 275934 |
| `configserverapps_service_blocklists_telnet_365d` | 263917 |
| `sefinek_malicious` | 232918 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 210469 |
| `blocklist_net_ua` ⭐ | 207582 |
| `stamparm_c2_ips` | 201434 |
| `abuseipdb_s100_30d` ⭐ | 195615 |
| `configserverapps_service_blocklists_ssh_365d` | 187997 |
| `configserverapps_service_blocklists_abusers_30d` | 168801 |
| `nerd_bad_ips_med_conf` | 168483 |
| `firehol_level4` | 164358 |
| `nuug_pop3gropers` | 157913 |
| `ipsum_master` | 154426 |
| `nerd_bl_login` | 151114 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 141084 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `abuseipdb_s100_7d` ⭐ | 129753 |
| `bitwire_outbound` ⭐ | 119958 |
| `voipbl` | 119228 |
| `data_shield_full` | 114012 |
| `cbuijs_accomplist` | 111122 |
| `scriptzteam_tor_snowflake_collector` | 107197 |
| `shadowwhisperer_threats_uncl` | 101177 |
| `abuseipdb_axllent` | 87443 |
| `sky_poppy_recent` | 79954 |
| `fadouse_malware` | 79386 |
| `akedasbt_ioc` | 74501 |
| `configserverapps_service_blocklists_blacklist_all` | 73461 |
| `netmountains_blocklist` | 71569 |
| `4ip_high_security` | 71492 |
| `shadowwhisperer_scanners` | 70572 |
| `claudiusdecimius_threatfox` | 64263 |
| `dhrinkino_honeysec` | 60264 |
| `kyos0109_bad_bad_ips` | 59941 |
| `cve_exploit_ips.txt` | 56472 |
| `mead_informatica_ioc` | 55589 |
| `webgenium_blacklist` | 51711 |
| `rtbh_com_tr` ⭐ | 50664 |
| `dataplane_proto41` ⭐ | 50368 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44204 |
| `threatslist_paloalto_edl` ⭐ | 43851 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `configserverapps_service_blocklists_sip_365d` | 38159 |
| `interserver` | 38077 |
| `hagezi_tif_cdn` | 37959 |
| `knock_knock_month` | 37814 |
| `dataplane_telnetlogin` ⭐ | 37565 |
| `shadowwhisperer_probes` | 36187 |
| `bancodebogotaint_blacklist` | 35923 |
| `configserverapps_service_blocklists_rdp_365d` | 34929 |
| `zerof_ipextractor` | 33626 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32636 |
| `threat_live` ⭐ | 31874 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30237 |
| `freakuency_threatfeed` | 27550 |
| `dataplane_sshclient` ⭐ | 27135 |
| `bgrimm_github_cybersec_ioc` | 27041 |
| `blocklist_de_export` ⭐ | 26024 |
| `blocklist_de_all` ⭐ | 26024 |
| `agent6_6_6_wordpress_login_blocklist` | 23488 |
| `agp_inf_rst_public` | 23380 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `honigtopf_ips.txt` | 22693 |
| `c2intel_unverified_30d` | 22301 |
| `oktayalver_siberkapan_list` | 20763 |
| `fadouse_c2` | 20674 |
| `shadowwhisperer_threats` | 19583 |
| `claudiusdecimius_ics_ip` | 19514 |
| `usom_ips` | 19492 |
| `fadouse_botnet` | 19252 |
| `configserverapps_service_blocklists_vnc_365d` | 19156 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18932 |
| `urlhaus_agh` ⭐ | 18475 |
| `firehol_level2` ⭐ | 17628 |
| `configserverapps_service_blocklists_smtp_365d` | 17468 |
| `secopsovl_ioc` | 16865 |
| `threatview_high_conf` ⭐ | 16605 |
| `emth361h_honeypot_iocs` | 16258 |
| `jmobastos_bug_free_broccoli` | 15616 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14487 |
| `dataplane_sshpwauth` ⭐ | 14399 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13312 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12784 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `heinsen_it_blocklist` | 11801 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11411 |
| `herrbischoff_ipbl` | 11404 |
| `ustc_blacklist` | 10651 |
| `dataplane_dnsrd` ⭐ | 10573 |
| `reputation_blacklist.txt` | 9981 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cercatrova21_blocklist` | 9791 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9660 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc` ⭐ | 9401 |
| `zikmadol_trapline_ioc_indicators` | 9215 |
| `blu_teams_bloqueos` | 9205 |
| `araskargo_ioas` | 9130 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8973 |
| `abuseipdb_score100` ⭐ | 8872 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8679 |
| `pgl_yoyo_adservers` | 8664 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8273 |
| `tweetfeed_ips.txt` | 8260 |
| `cbuijs_accomplist_adblock_ip_v2` | 8235 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `icdat30s_paloalto_edl` | 8102 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7207 |
| `blawoblowa_blackened_ip_list` | 7192 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6906 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6320 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5938 |
| `verkombr_block_list_firewalls` | 5835 |
| `dataplane_ntpmode3` | 5645 |
| `devil6_badips` | 5534 |
| `blocklist_de_ssh` ⭐ | 5341 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `bsdly_pop3` | 5303 |
| `fadouse_rat` | 5266 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4801 |
| `goredhell_blacklisted_ips` | 4326 |
| `binary_defense` ⭐ | 4097 |
| `s3nm_block_list` | 4078 |
| `ipsum_level5` ⭐ | 4057 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `firehol_abusers_1d` ⭐ | 3679 |
| `dshield_daily_sources` | 3679 |
| `bobcom2_hestia_trap_catches` | 3529 |
| `dataplane_vncrfb` ⭐ | 3304 |
| `f3csystems` | 3205 |
| `webcor_wb_ti_repo` | 3127 |
| `greensnow` ⭐ | 2626 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2617 |
| `proofsoc_iocs` | 2568 |
| `rutgers_drop` ⭐ | 2342 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2311 |
| `antanagit_antana_blacklist_ip` | 2274 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2055 |
| `axians_support_fw_blocklist` | 1982 |
| `danger_bruteforce` ⭐ | 1895 |
| `et_compromised` ⭐ | 1884 |
| `ssgsir_ssgs_zararl__ips` | 1846 |
| `fadouse_loader` | 1740 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1430 |
| `tkolaski_ans_blocked` | 1405 |
| `pourih_pfs_servers_list` | 1375 |
| `secarchferraroby00_kimengine_threat_feeds` | 1066 |
| `duesky_blocklist` | 1016 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 788 |
| `infra_infinetworks_badip` | 783 |
| `bsdly_traplist` | 773 |
| `olizimmermann_decoyra_threatfeed` | 759 |
| `yanivil_home_threat_feed` | 737 |
| `facialwash_repot` | 733 |
| `dataplane_ntpmode7` ⭐ | 721 |
| `lelabtechnique_listes` ⭐ | 636 |
| `vituperative_i2pplus` | 630 |
| `itsecuser1_bmblocklistioa` | 624 |
| `dataplane_ntpmode6` ⭐ | 590 |
| `fauzan_ship_it_brengsek_ip` | 572 |
| `kubehive_net_blocklists` | 524 |
| `gennadii75_sml_network_v2` | 506 |
| `ipsum_level7` ⭐ | 467 |
| `lffdll_mikrotik` | 465 |
| `dataplane_dnsrdany` ⭐ | 462 |
| `chezokid44_ip_block_list` | 420 |
| `fadouse_ransomware` | 366 |
| `dataplane_smtpdata` ⭐ | 366 |
| `dataplane_sipregistration` ⭐ | 353 |
| `ddrimus_http_threats` | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `germanyague_blocklist` | 330 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 292 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `yuexuan_hfish` | 268 |
| `itorizinsumit01_spec_malicious_ip` | 252 |
| `pebblehost_hunter` | 223 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 208 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `demonrok_fail2ban_blacklist` | 203 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 189 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `c2_iplist` ⭐ | 113 |
| `dataplane_sipinvitation` ⭐ | 79 |
| `securitylist1568_fortigate` | 75 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 62 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 41 |
| `bnlktm_ipblock` | 1 |
| `isc_webscanner` | 0 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
