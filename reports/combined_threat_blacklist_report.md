# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-22 02:18 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11424741** IPs
- Stufe 2 (active, 30T + Conf≥60): **599177** IPs | herausgefiltert: 6827311 zu alt, 552433 Score<60
- Abgelaufen & entfernt: **123879**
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
| `bitwire_ipblocklist` | 3752704 |
| `firehol_anonymous` ⭐ | 2813043 |
| `honeypot_ips.txt` | 2120297 |
| `magicteamc_bad_ips` | 1628266 |
| `bot_detector_blacklist_ipv4.txt` | 1254087 |
| `socwexler_iocswexler` | 1018444 |
| `aptwatcher_aptwatch` | 597976 |
| `risaro_checkrkn` | 523222 |
| `ankaboot_source_email_open_data` | 495922 |
| `risaro_checkrkn_blocklist` | 475203 |
| `honigtopf_2` | 456483 |
| `arnsec_cti_feed_black_list` | 429623 |
| `nerd_bl_scan` | 381446 |
| `gazpitchy92_ip_blocklist` | 371785 |
| `configserverapps_service_blocklists_http_365d` | 365937 |
| `sky_poppy_fwfeed` | 321915 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `threathive_blocklist` | 290216 |
| `ufukart_blacklist` | 279709 |
| `configserverapps_service_blocklists_ftp_365d` | 278788 |
| `configserverapps_service_blocklists_telnet_365d` | 261284 |
| `sefinek_malicious` | 232490 |
| `stamparm_c2_ips` | 214911 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 207473 |
| `blocklist_net_ua` ⭐ | 205603 |
| `abuseipdb_s100_30d` ⭐ | 193736 |
| `configserverapps_service_blocklists_ssh_365d` | 181320 |
| `configserverapps_service_blocklists_abusers_30d` | 169885 |
| `firehol_level4` | 163386 |
| `nuug_pop3gropers` | 157892 |
| `ipsum_master` | 155242 |
| `nerd_bl_login` | 151076 |
| `nerd_bad_ips_med_conf` | 147470 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 139780 |
| `romainmarcoux_outgoing_aa` | 128547 |
| `abuseipdb_s100_7d` ⭐ | 127845 |
| `voipbl` | 118615 |
| `bitwire_outbound` ⭐ | 114905 |
| `data_shield_full` | 113749 |
| `cbuijs_accomplist` | 110931 |
| `scriptzteam_tor_snowflake_collector` | 101335 |
| `shadowwhisperer_threats_uncl` | 99424 |
| `abuseipdb_axllent` | 88205 |
| `sky_poppy_recent` | 83692 |
| `fadouse_malware` | 79191 |
| `configserverapps_service_blocklists_blacklist_all` | 75023 |
| `4ip_high_security` | 74123 |
| `netmountains_blocklist` | 74035 |
| `shadowwhisperer_scanners` | 70512 |
| `claudiusdecimius_threatfox` | 62114 |
| `dhrinkino_honeysec` | 59931 |
| `kyos0109_bad_bad_ips` | 58938 |
| `mead_informatica_ioc` | 56824 |
| `akedasbt_ioc` | 54563 |
| `cve_exploit_ips.txt` | 54513 |
| `webgenium_blacklist` | 50293 |
| `dataplane_proto41` ⭐ | 49979 |
| `safe_decision_blocked_ips` | 48467 |
| `rtbh_com_tr` ⭐ | 47728 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 43703 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42782 |
| `dataplane_telnetlogin` ⭐ | 40050 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38104 |
| `configserverapps_service_blocklists_sip_365d` | 37549 |
| `hagezi_tif_cdn` | 36853 |
| `shadowwhisperer_probes` | 36157 |
| `bancodebogotaint_blacklist` | 35902 |
| `configserverapps_service_blocklists_rdp_365d` | 34292 |
| `zerof_ipextractor` | 32871 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32406 |
| `threat_live` ⭐ | 31431 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30416 |
| `blocklist_de_all` ⭐ | 29117 |
| `blocklist_de_export` ⭐ | 29117 |
| `freakuency_threatfeed` | 26939 |
| `bgrimm_github_cybersec_ioc` | 26799 |
| `dataplane_sshclient` ⭐ | 25854 |
| `c2intel_unverified_30d` | 23500 |
| `agent6_6_6_wordpress_login_blocklist` | 23482 |
| `agp_inf_rst_public` | 23154 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20563 |
| `oktayalver_siberkapan_list` | 19945 |
| `claudiusdecimius_ics_ip` | 19427 |
| `honigtopf_ips.txt` | 19381 |
| `usom_ips` | 19249 |
| `fadouse_botnet` | 19145 |
| `shadowwhisperer_threats` | 19021 |
| `configserverapps_service_blocklists_vnc_365d` | 18980 |
| `firehol_level2` ⭐ | 18920 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18849 |
| `urlhaus_agh` ⭐ | 18425 |
| `threatview_high_conf` ⭐ | 18014 |
| `configserverapps_service_blocklists_smtp_365d` | 17223 |
| `secopsovl_ioc` | 16864 |
| `emth361h_honeypot_iocs` | 15910 |
| `jmobastos_bug_free_broccoli` | 15613 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14244 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `tuckernet_blocklists_tor_ip` | 13064 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12888 |
| `dataplane_sshpwauth` ⭐ | 12778 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_dnsrd` ⭐ | 11802 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11297 |
| `herrbischoff_ipbl` | 11264 |
| `heinsen_it_blocklist` | 11187 |
| `icdat30s_paloalto_edl` | 10216 |
| `dataplane_dnsversion` ⭐ | 10169 |
| `reputation_blacklist.txt` | 9988 |
| `interserver` | 9958 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cercatrova21_blocklist` | 9913 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9567 |
| `l4ys0n_my_public_blacklist` | 9518 |
| `abuseipdb_score100` ⭐ | 9472 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `zikmadol_trapline_ioc` ⭐ | 8963 |
| `crowdsec_ssh` ⭐ | 8860 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `zikmadol_trapline_ioc_indicators` | 8785 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8550 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8230 |
| `proshiba_research_bench` | 8156 |
| `viriback_c2` | 8148 |
| `tweetfeed_ips.txt` | 8106 |
| `cbuijs_accomplist_adblock_ip_v2` | 8064 |
| `dataplane_sipquery` ⭐ | 7602 |
| `araskargo_ioas` | 7516 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `blawoblowa_blackened_ip_list` | 6988 |
| `neo_wabow_security_blocklist` | 6894 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6328 |
| `1birdo_lyrebird_intel` ⭐ | 6294 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5934 |
| `verkombr_block_list_firewalls` | 5668 |
| `dataplane_ntpmode3` | 5549 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5338 |
| `devil6_badips` | 5318 |
| `bsdly_pop3` | 5300 |
| `fadouse_rat` | 5234 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 4963 |
| `zcsoc_az_zal_blocklist` | 4786 |
| `csms750_debug_fortigate_ip_blacklist` | 4746 |
| `globus_intr_lists` | 4589 |
| `rutgers_drop` ⭐ | 4440 |
| `pourih_pfs_servers_list` | 4380 |
| `goredhell_blacklisted_ips` | 4321 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3888 |
| `ipsum_level5` ⭐ | 3708 |
| `binary_defense` ⭐ | 3258 |
| `f3csystems` | 3224 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 3001 |
| `firehol_abusers_1d` ⭐ | 2869 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2497 |
| `greensnow` ⭐ | 2430 |
| `bobcom2_hestia_trap_catches` | 2315 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2130 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2048 |
| `danger_bruteforce` ⭐ | 1860 |
| `et_compromised` ⭐ | 1835 |
| `axians_support_fw_blocklist` | 1832 |
| `antanagit_antana_blacklist_ip` | 1783 |
| `ssgsir_ssgs_zararl__ips` | 1751 |
| `fadouse_loader` | 1699 |
| `dshield_daily_sources` | 1620 |
| `infosecuniversity_block_list` | 1478 |
| `dataplane_dnstcp` ⭐ | 1443 |
| `tkolaski_ans_blocked` | 1389 |
| `dataplane_dnsrdany` ⭐ | 1151 |
| `secarchferraroby00_kimengine_threat_feeds` | 1054 |
| `duesky_blocklist` | 965 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 847 |
| `infra_infinetworks_badip` | 770 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 699 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 618 |
| `dataplane_ntpmode6` ⭐ | 590 |
| `lelabtechnique_listes` ⭐ | 585 |
| `bsdly_traplist` | 568 |
| `fauzan_ship_it_brengsek_ip` | 551 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 525 |
| `olizimmermann_decoyra_threatfeed` | 480 |
| `gennadii75_sml_network_v2` | 465 |
| `dataplane_smtpdata` ⭐ | 413 |
| `ipsum_level7` ⭐ | 403 |
| `kubehive_net_blocklists` | 386 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 363 |
| `ddrimus_http_threats` | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `lffdll_mikrotik` | 345 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 293 |
| `yuexuan_hfish` | 292 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 278 |
| `blocklist_de_strongips` ⭐ | 277 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 276 |
| `chezokid44_ip_block_list` | 266 |
| `edanwong_ip_list` | 254 |
| `itorizinsumit01_spec_malicious_ip` | 250 |
| `pebblehost_hunter` | 233 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 225 |
| `ps1985sw_blocklists` | 215 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 209 |
| `fadouse_worm` | 206 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `demonrok_fail2ban_blacklist` | 170 |
| `redblue232_threat_feed_publisher` | 161 |
| `c2_iplist` ⭐ | 105 |
| `dataplane_sipinvitation` ⭐ | 81 |
| `securitylist1568_fortigate` | 76 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `turntuptechnologies_iocs` | 50 |
| `carebigon_threat_feeds_iocs` | 36 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `isc_webscanner` | 0 |
| `greedybear_recur` ⭐ | 0 |
