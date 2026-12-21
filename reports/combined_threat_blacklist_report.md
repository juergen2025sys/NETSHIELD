# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-21 13:47 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11509216** IPs
- Stufe 2 (active, 30T + Conf≥60): **613400** IPs | herausgefiltert: 6826863 zu alt, 550620 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **12**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `bitwire_outbound` = `romainmarcoux_outgoing_aa`
  - `blocklist_de_all` = `blocklist_de_export`
  - `blocklist_net_ua` = `firehol_level4`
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
| `bitwire_ipblocklist` | 3752975 |
| `firehol_anonymous` ⭐ | 2813043 |
| `honeypot_ips.txt` | 2116249 |
| `magicteamc_bad_ips` | 1626629 |
| `bot_detector_blacklist_ipv4.txt` | 1283249 |
| `socwexler_iocswexler` | 1015267 |
| `aptwatcher_aptwatch` | 598194 |
| `risaro_checkrkn` | 516767 |
| `ankaboot_source_email_open_data` | 495922 |
| `risaro_checkrkn_blocklist` | 470002 |
| `honigtopf_2` | 463668 |
| `arnsec_cti_feed_black_list` | 425938 |
| `gazpitchy92_ip_blocklist` | 398396 |
| `nerd_bl_scan` | 384438 |
| `configserverapps_service_blocklists_http_365d` | 365368 |
| `sky_poppy_fwfeed` | 321739 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299988 |
| `threathive_blocklist` | 287277 |
| `configserverapps_service_blocklists_ftp_365d` | 278741 |
| `ufukart_blacklist` | 276208 |
| `configserverapps_service_blocklists_telnet_365d` | 260897 |
| `isc_webscanner` | 238939 |
| `sefinek_malicious` | 232431 |
| `stamparm_c2_ips` | 214906 |
| `netapi_compromised` | 206809 |
| `blocklist_net_ua` ⭐ | 203494 |
| `armor_64_rosenritter` | 202794 |
| `abuseipdb_s100_30d` ⭐ | 193368 |
| `configserverapps_service_blocklists_ssh_365d` | 180447 |
| `configserverapps_service_blocklists_abusers_30d` | 169885 |
| `firehol_level4` | 163386 |
| `nuug_pop3gropers` | 157891 |
| `ipsum_master` | 155242 |
| `nerd_bl_login` | 152432 |
| `nerd_bad_ips_med_conf` | 145138 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 139541 |
| `abuseipdb_s100_7d` ⭐ | 128648 |
| `romainmarcoux_outgoing_aa` | 126336 |
| `voipbl` | 118557 |
| `bitwire_outbound` ⭐ | 116580 |
| `cbuijs_accomplist` | 110931 |
| `data_shield_full` | 110649 |
| `scriptzteam_tor_snowflake_collector` | 100719 |
| `shadowwhisperer_threats_uncl` | 99281 |
| `abuseipdb_axllent` | 86338 |
| `sky_poppy_recent` | 83692 |
| `fadouse_malware` | 79152 |
| `4ip_high_security` | 75949 |
| `configserverapps_service_blocklists_blacklist_all` | 75023 |
| `netmountains_blocklist` | 71066 |
| `shadowwhisperer_scanners` | 70495 |
| `claudiusdecimius_threatfox` | 61705 |
| `dhrinkino_honeysec` | 59931 |
| `kyos0109_bad_bad_ips` | 58938 |
| `mead_informatica_ioc` | 56812 |
| `cve_exploit_ips.txt` | 54498 |
| `akedasbt_ioc` | 54192 |
| `webgenium_blacklist` | 50293 |
| `dataplane_proto41` ⭐ | 49973 |
| `safe_decision_blocked_ips` | 48467 |
| `rtbh_com_tr` ⭐ | 47262 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 43688 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42782 |
| `dataplane_telnetlogin` ⭐ | 41491 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38075 |
| `configserverapps_service_blocklists_sip_365d` | 37466 |
| `hagezi_tif_cdn` | 36850 |
| `shadowwhisperer_probes` | 36157 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 34202 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32406 |
| `zerof_ipextractor` | 32245 |
| `threat_live` ⭐ | 31677 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30463 |
| `blocklist_de_all` ⭐ | 27299 |
| `blocklist_de_export` ⭐ | 27262 |
| `freakuency_threatfeed` | 26809 |
| `bgrimm_github_cybersec_ioc` | 26725 |
| `dataplane_sshclient` ⭐ | 25532 |
| `agent6_6_6_wordpress_login_blocklist` | 23481 |
| `honigtopf_ips.txt` | 23475 |
| `agp_inf_rst_public` | 23154 |
| `c2intel_unverified_30d` | 23134 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20536 |
| `oktayalver_siberkapan_list` | 19781 |
| `claudiusdecimius_ics_ip` | 19427 |
| `usom_ips` | 19181 |
| `fadouse_botnet` | 19116 |
| `shadowwhisperer_threats` | 18980 |
| `configserverapps_service_blocklists_vnc_365d` | 18939 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18827 |
| `firehol_level2` ⭐ | 18758 |
| `urlhaus_agh` ⭐ | 18358 |
| `threatview_high_conf` ⭐ | 17312 |
| `configserverapps_service_blocklists_smtp_365d` | 17199 |
| `secopsovl_ioc` | 16857 |
| `emth361h_honeypot_iocs` | 15910 |
| `jmobastos_bug_free_broccoli` | 15575 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14278 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `tuckernet_blocklists_tor_ip` | 13064 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12818 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_sshpwauth` ⭐ | 12650 |
| `dataplane_dnsrd` ⭐ | 12329 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11279 |
| `herrbischoff_ipbl` | 11251 |
| `heinsen_it_blocklist` | 11004 |
| `cercatrova21_blocklist` | 10817 |
| `dataplane_dnsversion` ⭐ | 10077 |
| `reputation_blacklist.txt` | 9984 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9567 |
| `l4ys0n_my_public_blacklist` | 9518 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `icdat30s_paloalto_edl` | 8952 |
| `zikmadol_trapline_ioc` ⭐ | 8912 |
| `abuseipdb_score100` ⭐ | 8902 |
| `interserver` | 8885 |
| `crowdsec_ssh` ⭐ | 8820 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `zikmadol_trapline_ioc_indicators` | 8730 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8531 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8219 |
| `proshiba_research_bench` | 8156 |
| `viriback_c2` | 8148 |
| `tweetfeed_ips.txt` | 8106 |
| `cbuijs_accomplist_adblock_ip_v2` | 8064 |
| `dataplane_sipquery` ⭐ | 7567 |
| `araskargo_ioas` | 7435 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6890 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6693 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6328 |
| `1birdo_lyrebird_intel` ⭐ | 6073 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5901 |
| `verkombr_block_list_firewalls` | 5651 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5338 |
| `bsdly_pop3` | 5288 |
| `devil6_badips` | 5252 |
| `fadouse_rat` | 5229 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `dataplane_ntpmode3` | 4987 |
| `blocklist_de_ssh` ⭐ | 4927 |
| `zcsoc_az_zal_blocklist` | 4786 |
| `globus_intr_lists` | 4589 |
| `csms750_debug_fortigate_ip_blacklist` | 4475 |
| `goredhell_blacklisted_ips` | 4321 |
| `pourih_pfs_servers_list` | 4134 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3888 |
| `ipsum_level5` ⭐ | 3708 |
| `f3csystems` | 3219 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 2985 |
| `binary_defense` ⭐ | 2937 |
| `firehol_abusers_1d` ⭐ | 2869 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2472 |
| `rutgers_drop` ⭐ | 2258 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `cristianmvper_forti_blacklists` | 2127 |
| `bobcom2_hestia_trap_catches` | 2089 |
| `fadouse_stealer` | 2047 |
| `greensnow` ⭐ | 1942 |
| `danger_bruteforce` ⭐ | 1854 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1818 |
| `antanagit_antana_blacklist_ip` | 1766 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `fadouse_loader` | 1688 |
| `dataplane_dnsrdany` ⭐ | 1649 |
| `dshield_daily_sources` | 1620 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1429 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1052 |
| `duesky_blocklist` | 962 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 842 |
| `infra_infinetworks_badip` | 770 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 699 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 612 |
| `dataplane_ntpmode6` ⭐ | 594 |
| `lelabtechnique_listes` ⭐ | 585 |
| `bsdly_traplist` | 562 |
| `fauzan_ship_it_brengsek_ip` | 540 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 489 |
| `gennadii75_sml_network_v2` | 453 |
| `olizimmermann_decoyra_threatfeed` | 418 |
| `dataplane_smtpdata` ⭐ | 416 |
| `lffdll_mikrotik` | 407 |
| `ipsum_level7` ⭐ | 403 |
| `kubehive_net_blocklists` | 386 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 357 |
| `ddrimus_http_threats` | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `yuexuan_hfish` | 303 |
| `germanyague_blocklist` | 285 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 278 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 276 |
| `blocklist_de_strongips` ⭐ | 276 |
| `edanwong_ip_list` | 252 |
| `itorizinsumit01_spec_malicious_ip` | 249 |
| `pebblehost_hunter` | 236 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 225 |
| `chezokid44_ip_block_list` | 224 |
| `ps1985sw_blocklists` | 215 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 209 |
| `fadouse_worm` | 206 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 155 |
| `demonrok_fail2ban_blacklist` | 149 |
| `zabbixsti_ips` | 124 |
| `c2_iplist` ⭐ | 108 |
| `dataplane_sipinvitation` ⭐ | 75 |
| `securitylist1568_fortigate` | 73 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `carebigon_threat_feeds_iocs` | 36 |
| `turntuptechnologies_iocs` | 27 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
