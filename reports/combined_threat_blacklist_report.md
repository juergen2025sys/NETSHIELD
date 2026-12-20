# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-20 17:28 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11505037** IPs
- Stufe 2 (active, 30T + Conf≥60): **690130** IPs | herausgefiltert: 6829182 zu alt, 480182 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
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
| `bitwire_ipblocklist` | 3750624 |
| `firehol_anonymous` ⭐ | 2815989 |
| `honeypot_ips.txt` | 1851012 |
| `magicteamc_bad_ips` | 1623228 |
| `bot_detector_blacklist_ipv4.txt` | 1278608 |
| `socwexler_iocswexler` | 1015267 |
| `aptwatcher_aptwatch` | 598194 |
| `risaro_checkrkn` | 503552 |
| `ankaboot_source_email_open_data` | 496045 |
| `honigtopf_2` | 475066 |
| `risaro_checkrkn_blocklist` | 458222 |
| `isc_webscanner` | 448993 |
| `arnsec_cti_feed_black_list` | 423551 |
| `nerd_bl_scan` | 388244 |
| `gazpitchy92_ip_blocklist` | 373850 |
| `configserverapps_service_blocklists_http_365d` | 363723 |
| `sky_poppy_fwfeed` | 321173 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `threathive_blocklist` | 280864 |
| `configserverapps_service_blocklists_ftp_365d` | 278647 |
| `ufukart_blacklist` | 274502 |
| `configserverapps_service_blocklists_telnet_365d` | 259845 |
| `sefinek_malicious` | 232308 |
| `stamparm_c2_ips` | 214031 |
| `netapi_compromised` | 205922 |
| `blocklist_net_ua` ⭐ | 202483 |
| `armor_64_rosenritter` | 198706 |
| `abuseipdb_s100_30d` ⭐ | 191172 |
| `configserverapps_service_blocklists_ssh_365d` | 178285 |
| `configserverapps_service_blocklists_abusers_30d` | 170119 |
| `firehol_level4` | 162219 |
| `nuug_pop3gropers` | 157883 |
| `ipsum_master` | 154125 |
| `nerd_bl_login` | 152767 |
| `icdat30s_paloalto_edl` | 149954 |
| `nerd_bad_ips_med_conf` | 148061 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 139275 |
| `abuseipdb_s100_7d` ⭐ | 126931 |
| `romainmarcoux_outgoing_aa` | 123612 |
| `voipbl` | 118386 |
| `bitwire_outbound` ⭐ | 115207 |
| `cbuijs_accomplist` | 110873 |
| `data_shield_full` | 109658 |
| `scriptzteam_tor_snowflake_collector` | 100719 |
| `shadowwhisperer_threats_uncl` | 99066 |
| `abuseipdb_axllent` | 85005 |
| `sky_poppy_recent` | 84587 |
| `fadouse_malware` | 79063 |
| `4ip_high_security` | 76284 |
| `configserverapps_service_blocklists_blacklist_all` | 73780 |
| `netmountains_blocklist` | 71396 |
| `shadowwhisperer_scanners` | 70475 |
| `claudiusdecimius_threatfox` | 61392 |
| `kyos0109_bad_bad_ips` | 60485 |
| `dhrinkino_honeysec` | 59821 |
| `mead_informatica_ioc` | 56744 |
| `cve_exploit_ips.txt` | 54106 |
| `akedasbt_ioc` | 53718 |
| `webgenium_blacklist` | 50243 |
| `dataplane_proto41` ⭐ | 49963 |
| `safe_decision_blocked_ips` | 48460 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 46800 |
| `razorlabs_blacklist` | 43663 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42916 |
| `dataplane_telnetlogin` ⭐ | 42524 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38064 |
| `configserverapps_service_blocklists_sip_365d` | 37215 |
| `hagezi_tif_cdn` | 37002 |
| `shadowwhisperer_probes` | 36146 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 33995 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `zerof_ipextractor` | 32707 |
| `cypher139_ipblacklist` | 32358 |
| `threat_live` ⭐ | 31368 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30498 |
| `blocklist_de_all` ⭐ | 27892 |
| `blocklist_de_export` ⭐ | 27892 |
| `bgrimm_github_cybersec_ioc` | 26608 |
| `freakuency_threatfeed` | 26400 |
| `dataplane_sshclient` ⭐ | 25278 |
| `agent6_6_6_wordpress_login_blocklist` | 23479 |
| `c2intel_unverified_30d` | 23096 |
| `agp_inf_rst_public` | 23086 |
| `offensiveaihunter_offensiveaihunter_github_io` | 22954 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `honigtopf_ips.txt` | 21566 |
| `fadouse_c2` | 20499 |
| `oktayalver_siberkapan_list` | 19613 |
| `claudiusdecimius_ics_ip` | 19401 |
| `shadowwhisperer_threats` | 19177 |
| `usom_ips` | 19170 |
| `fadouse_botnet` | 19072 |
| `configserverapps_service_blocklists_vnc_365d` | 18844 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18827 |
| `firehol_level2` ⭐ | 18558 |
| `urlhaus_agh` ⭐ | 18376 |
| `configserverapps_service_blocklists_smtp_365d` | 17140 |
| `secopsovl_ioc` | 16857 |
| `threatview_high_conf` ⭐ | 16146 |
| `emth361h_honeypot_iocs` | 15767 |
| `jmobastos_bug_free_broccoli` | 15532 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14250 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `tuckernet_blocklists_tor_ip` | 12974 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12740 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_sshpwauth` ⭐ | 12396 |
| `dataplane_dnsrd` ⭐ | 12187 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11240 |
| `cercatrova21_blocklist` | 11229 |
| `heinsen_it_blocklist` | 10506 |
| `reputation_blacklist.txt` | 9989 |
| `dataplane_dnsversion` ⭐ | 9944 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `ustc_blacklist` | 9421 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `abuseipdb_score100` ⭐ | 8814 |
| `si_infra_blocklist` | 8813 |
| `zikmadol_trapline_ioc` ⭐ | 8803 |
| `fontaine_cloud` | 8800 |
| `crowdsec_ssh` ⭐ | 8788 |
| `interserver` | 8690 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc_indicators` | 8630 |
| `serp07_dude_blacklist` | 8504 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8208 |
| `proshiba_research_bench` | 8156 |
| `viriback_c2` | 8148 |
| `tweetfeed_ips.txt` | 8071 |
| `cbuijs_accomplist_adblock_ip_v2` | 7785 |
| `dataplane_sipquery` ⭐ | 7546 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6858 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `araskargo_ioas` | 6595 |
| `blawoblowa_blackened_ip_list` | 6590 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6277 |
| `1birdo_lyrebird_intel` ⭐ | 6174 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5890 |
| `verkombr_block_list_firewalls` | 5640 |
| `dataplane_ntpmode3` | 5446 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5357 |
| `bsdly_pop3` | 5304 |
| `fadouse_rat` | 5217 |
| `devil6_badips` | 5181 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `blocklist_de_ssh` ⭐ | 4615 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `csms750_debug_fortigate_ip_blacklist` | 4090 |
| `s3nm_block_list` | 4078 |
| `pourih_pfs_servers_list` | 3899 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `firehol_abusers_1d` ⭐ | 3686 |
| `ipsum_level5` ⭐ | 3470 |
| `dshield_daily_sources` | 3352 |
| `f3csystems` | 3190 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 2965 |
| `binary_defense` ⭐ | 2596 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2423 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `cristianmvper_forti_blacklists` | 2127 |
| `fadouse_stealer` | 2042 |
| `greensnow` ⭐ | 1871 |
| `danger_bruteforce` ⭐ | 1844 |
| `bobcom2_hestia_trap_catches` | 1837 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1818 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `dataplane_dnsrdany` ⭐ | 1652 |
| `fadouse_loader` | 1646 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1401 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1049 |
| `duesky_blocklist` | 926 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 819 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 689 |
| `vituperative_i2pplus` | 637 |
| `dataplane_ntpmode6` ⭐ | 614 |
| `lelabtechnique_listes` ⭐ | 597 |
| `itsecuser1_bmblocklistioa` | 594 |
| `bsdly_traplist` | 554 |
| `fauzan_ship_it_brengsek_ip` | 529 |
| `kubehive_net_blocklists` | 492 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 463 |
| `gennadii75_sml_network_v2` | 443 |
| `dataplane_smtpdata` ⭐ | 411 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `lffdll_mikrotik` | 385 |
| `chawkr_iocs` | 378 |
| `dataplane_sipregistration` ⭐ | 375 |
| `fadouse_ransomware` | 364 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 346 |
| `ipsum_level7` ⭐ | 328 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `yuexuan_hfish` | 297 |
| `blocklist_de_strongips` ⭐ | 270 |
| `germanyague_blocklist` | 253 |
| `edanwong_ip_list` | 251 |
| `itorizinsumit01_spec_malicious_ip` | 248 |
| `pebblehost_hunter` | 248 |
| `olizimmermann_decoyra_threatfeed` | 224 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `chezokid44_ip_block_list` | 183 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 142 |
| `demonrok_fail2ban_blacklist` | 136 |
| `zabbixsti_ips` | 124 |
| `c2_iplist` ⭐ | 109 |
| `dataplane_sipinvitation` ⭐ | 78 |
| `securitylist1568_fortigate` | 73 |
| `dkt69_storage` | 59 |
| `teohumble1_teohumble` | 51 |
| `carebigon_threat_feeds_iocs` | 32 |
| `turntuptechnologies_iocs` | 22 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
| `cinsscore` ⭐ | 0 |
| `herrbischoff_ipbl` | 0 |
| `rutgers_drop` ⭐ | 0 |
