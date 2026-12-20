# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-20 11:27 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11459423** IPs
- Stufe 2 (active, 30T + Conf≥60): **682952** IPs | herausgefiltert: 6829823 zu alt, 480325 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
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
| `bitwire_ipblocklist` | 3752714 |
| `firehol_anonymous` ⭐ | 2826478 |
| `honeypot_ips.txt` | 2158686 |
| `magicteamc_bad_ips` | 1622153 |
| `bot_detector_blacklist_ipv4.txt` | 1198949 |
| `socwexler_iocswexler` | 1011799 |
| `aptwatcher_aptwatch` | 597807 |
| `risaro_checkrkn` | 499244 |
| `ankaboot_source_email_open_data` | 496045 |
| `honigtopf_2` | 458837 |
| `risaro_checkrkn_blocklist` | 454572 |
| `isc_webscanner` | 448990 |
| `arnsec_cti_feed_black_list` | 420596 |
| `nerd_bl_scan` | 379630 |
| `gazpitchy92_ip_blocklist` | 373850 |
| `configserverapps_service_blocklists_http_365d` | 363184 |
| `sky_poppy_fwfeed` | 320954 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `threathive_blocklist` | 279456 |
| `configserverapps_service_blocklists_ftp_365d` | 278621 |
| `ufukart_blacklist` | 272502 |
| `configserverapps_service_blocklists_telnet_365d` | 259536 |
| `sefinek_malicious` | 232282 |
| `stamparm_c2_ips` | 214014 |
| `netapi_compromised` | 205692 |
| `blocklist_net_ua` ⭐ | 202523 |
| `armor_64_rosenritter` | 198706 |
| `abuseipdb_s100_30d` ⭐ | 190550 |
| `configserverapps_service_blocklists_ssh_365d` | 177728 |
| `configserverapps_service_blocklists_abusers_30d` | 170119 |
| `firehol_level4` | 161950 |
| `nuug_pop3gropers` | 157879 |
| `ipsum_master` | 154125 |
| `nerd_bl_login` | 151802 |
| `nerd_bad_ips_med_conf` | 144662 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 139218 |
| `abuseipdb_s100_7d` ⭐ | 126079 |
| `romainmarcoux_outgoing_aa` | 123617 |
| `voipbl` | 118354 |
| `bitwire_outbound` ⭐ | 115095 |
| `cbuijs_accomplist` | 110873 |
| `data_shield_full` | 108694 |
| `scriptzteam_tor_snowflake_collector` | 100719 |
| `shadowwhisperer_threats_uncl` | 98983 |
| `sky_poppy_recent` | 85374 |
| `abuseipdb_axllent` | 84540 |
| `fadouse_malware` | 79034 |
| `4ip_high_security` | 75786 |
| `configserverapps_service_blocklists_blacklist_all` | 73780 |
| `shadowwhisperer_scanners` | 70472 |
| `netmountains_blocklist` | 70201 |
| `claudiusdecimius_threatfox` | 61350 |
| `dhrinkino_honeysec` | 59821 |
| `mead_informatica_ioc` | 58363 |
| `cve_exploit_ips.txt` | 54106 |
| `akedasbt_ioc` | 53581 |
| `webgenium_blacklist` | 50243 |
| `dataplane_proto41` ⭐ | 49967 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 46477 |
| `razorlabs_blacklist` | 43654 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42916 |
| `dataplane_telnetlogin` ⭐ | 42609 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38051 |
| `configserverapps_service_blocklists_sip_365d` | 37189 |
| `hagezi_tif_cdn` | 37002 |
| `shadowwhisperer_probes` | 36151 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 33931 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32358 |
| `zerof_ipextractor` | 32166 |
| `threat_live` ⭐ | 30909 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `blocklist_de_export` ⭐ | 27896 |
| `blocklist_de_all` ⭐ | 27896 |
| `bgrimm_github_cybersec_ioc` | 26545 |
| `freakuency_threatfeed` | 26235 |
| `dataplane_sshclient` ⭐ | 24963 |
| `agent6_6_6_wordpress_login_blocklist` | 23479 |
| `c2intel_unverified_30d` | 23096 |
| `agp_inf_rst_public` | 23086 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `honigtopf_ips.txt` | 22513 |
| `offensiveaihunter_offensiveaihunter_github_io` | 22316 |
| `fadouse_c2` | 20485 |
| `oktayalver_siberkapan_list` | 19490 |
| `claudiusdecimius_ics_ip` | 19401 |
| `firehol_level2` ⭐ | 19248 |
| `usom_ips` | 19170 |
| `fadouse_botnet` | 19056 |
| `shadowwhisperer_threats` | 18937 |
| `configserverapps_service_blocklists_vnc_365d` | 18825 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18799 |
| `urlhaus_agh` ⭐ | 18232 |
| `configserverapps_service_blocklists_smtp_365d` | 17123 |
| `secopsovl_ioc` | 16857 |
| `threatview_high_conf` ⭐ | 16146 |
| `emth361h_honeypot_iocs` | 15767 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `jmobastos_bug_free_broccoli` | 15527 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14196 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12890 |
| `dataplane_smtpgreet` | 12723 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_sshpwauth` ⭐ | 12135 |
| `dataplane_dnsrd` ⭐ | 12130 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11229 |
| `herrbischoff_ipbl` | 10975 |
| `cercatrova21_blocklist` | 10952 |
| `reputation_blacklist.txt` | 9977 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9808 |
| `icdat30s_paloalto_edl` | 9800 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `ustc_blacklist` | 9421 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `abuseipdb_score100` ⭐ | 9022 |
| `si_infra_blocklist` | 8812 |
| `fontaine_cloud` | 8800 |
| `crowdsec_ssh` ⭐ | 8789 |
| `zikmadol_trapline_ioc` ⭐ | 8771 |
| `interserver` | 8697 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc_indicators` | 8599 |
| `serp07_dude_blacklist` | 8499 |
| `kpnsec_iplist` | 8197 |
| `proshiba_research_bench` | 8156 |
| `viriback_c2` | 8148 |
| `tweetfeed_ips.txt` | 8071 |
| `cbuijs_accomplist_adblock_ip_v2` | 7785 |
| `dataplane_sipquery` ⭐ | 7372 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6857 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6571 |
| `araskargo_ioas` | 6548 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6277 |
| `1birdo_lyrebird_intel` ⭐ | 6095 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5890 |
| `verkombr_block_list_firewalls` | 5636 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5357 |
| `bsdly_pop3` | 5298 |
| `dataplane_ntpmode3` | 5272 |
| `fadouse_rat` | 5211 |
| `devil6_badips` | 5181 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `globus_intr_lists` | 4589 |
| `blocklist_de_ssh` ⭐ | 4497 |
| `goredhell_blacklisted_ips` | 4321 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `pourih_pfs_servers_list` | 3805 |
| `ipsum_level5` ⭐ | 3470 |
| `firehol_abusers_1d` ⭐ | 3411 |
| `dshield_daily_sources` | 3352 |
| `f3csystems` | 3193 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 2967 |
| `binary_defense` ⭐ | 2596 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2412 |
| `greensnow` ⭐ | 2364 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `cristianmvper_forti_blacklists` | 2127 |
| `fadouse_stealer` | 2039 |
| `rutgers_drop` ⭐ | 1956 |
| `danger_bruteforce` ⭐ | 1844 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1818 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `dataplane_dnsrdany` ⭐ | 1655 |
| `fadouse_loader` | 1637 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1407 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1048 |
| `duesky_blocklist` | 926 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 824 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 689 |
| `vituperative_i2pplus` | 637 |
| `dataplane_ntpmode6` ⭐ | 614 |
| `lelabtechnique_listes` ⭐ | 597 |
| `itsecuser1_bmblocklistioa` | 594 |
| `bsdly_traplist` | 557 |
| `fauzan_ship_it_brengsek_ip` | 526 |
| `kubehive_net_blocklists` | 492 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 460 |
| `gennadii75_sml_network_v2` | 438 |
| `dataplane_smtpdata` ⭐ | 419 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `dataplane_sipregistration` ⭐ | 383 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 364 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 346 |
| `lffdll_mikrotik` | 340 |
| `olizimmermann_decoyra_threatfeed` | 334 |
| `ipsum_level7` ⭐ | 328 |
| `hezhidong_scanguard` ⭐ | 323 |
| `yuexuan_hfish` | 319 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `blocklist_de_strongips` ⭐ | 270 |
| `pebblehost_hunter` | 256 |
| `germanyague_blocklist` | 251 |
| `edanwong_ip_list` | 250 |
| `itorizinsumit01_spec_malicious_ip` | 248 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `chezokid44_ip_block_list` | 183 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `demonrok_fail2ban_blacklist` | 127 |
| `redblue232_threat_feed_publisher` | 125 |
| `zabbixsti_ips` | 124 |
| `c2_iplist` ⭐ | 109 |
| `securitylist1568_fortigate` | 77 |
| `dataplane_sipinvitation` ⭐ | 77 |
| `dkt69_storage` | 59 |
| `teohumble1_teohumble` | 51 |
| `carebigon_threat_feeds_iocs` | 32 |
| `turntuptechnologies_iocs` | 22 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
