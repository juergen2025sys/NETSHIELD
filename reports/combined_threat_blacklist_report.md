# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-21 01:50 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11390747** IPs
- Stufe 2 (active, 30T + Conf≥60): **601293** IPs | herausgefiltert: 6827768 zu alt, 550796 Score<60
- Abgelaufen & entfernt: **127111**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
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
| `bitwire_ipblocklist` | 3754110 |
| `firehol_anonymous` ⭐ | 2815989 |
| `honeypot_ips.txt` | 2165035 |
| `magicteamc_bad_ips` | 1626189 |
| `bot_detector_blacklist_ipv4.txt` | 1279909 |
| `socwexler_iocswexler` | 1015267 |
| `aptwatcher_aptwatch` | 598194 |
| `risaro_checkrkn` | 509785 |
| `ankaboot_source_email_open_data` | 496045 |
| `risaro_checkrkn_blocklist` | 464417 |
| `isc_webscanner` | 448988 |
| `honigtopf_2` | 439456 |
| `arnsec_cti_feed_black_list` | 426751 |
| `gazpitchy92_ip_blocklist` | 398396 |
| `nerd_bl_scan` | 388755 |
| `configserverapps_service_blocklists_http_365d` | 364695 |
| `sky_poppy_fwfeed` | 321475 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299988 |
| `threathive_blocklist` | 284845 |
| `configserverapps_service_blocklists_ftp_365d` | 278710 |
| `ufukart_blacklist` | 277799 |
| `configserverapps_service_blocklists_telnet_365d` | 260459 |
| `sefinek_malicious` | 232384 |
| `stamparm_c2_ips` | 214702 |
| `armor_64_rosenritter` | 208797 |
| `netapi_compromised` | 206548 |
| `blocklist_net_ua` ⭐ | 202409 |
| `abuseipdb_s100_30d` ⭐ | 191700 |
| `configserverapps_service_blocklists_ssh_365d` | 179501 |
| `configserverapps_service_blocklists_abusers_30d` | 169912 |
| `firehol_level4` | 162219 |
| `nuug_pop3gropers` | 157884 |
| `ipsum_master` | 154125 |
| `nerd_bl_login` | 152824 |
| `nerd_bad_ips_med_conf` | 147266 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 139421 |
| `romainmarcoux_outgoing_aa` | 126821 |
| `abuseipdb_s100_7d` ⭐ | 126364 |
| `voipbl` | 118469 |
| `bitwire_outbound` ⭐ | 115156 |
| `data_shield_full` | 112278 |
| `cbuijs_accomplist` | 110873 |
| `scriptzteam_tor_snowflake_collector` | 100719 |
| `shadowwhisperer_threats_uncl` | 99174 |
| `abuseipdb_axllent` | 87350 |
| `sky_poppy_recent` | 84587 |
| `fadouse_malware` | 79088 |
| `configserverapps_service_blocklists_blacklist_all` | 73780 |
| `netmountains_blocklist` | 72842 |
| `4ip_high_security` | 71936 |
| `shadowwhisperer_scanners` | 70489 |
| `claudiusdecimius_threatfox` | 61495 |
| `kyos0109_bad_bad_ips` | 60485 |
| `dhrinkino_honeysec` | 59821 |
| `mead_informatica_ioc` | 56748 |
| `cve_exploit_ips.txt` | 54106 |
| `akedasbt_ioc` | 53905 |
| `webgenium_blacklist` | 50243 |
| `dataplane_proto41` ⭐ | 49986 |
| `safe_decision_blocked_ips` | 48460 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 46539 |
| `razorlabs_blacklist` | 43674 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42916 |
| `dataplane_telnetlogin` ⭐ | 41759 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38060 |
| `configserverapps_service_blocklists_sip_365d` | 37363 |
| `hagezi_tif_cdn` | 37002 |
| `shadowwhisperer_probes` | 36135 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 34111 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32358 |
| `zerof_ipextractor` | 32083 |
| `threat_live` ⭐ | 31089 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30469 |
| `blocklist_de_all` ⭐ | 27086 |
| `blocklist_de_export` ⭐ | 27081 |
| `bgrimm_github_cybersec_ioc` | 26658 |
| `freakuency_threatfeed` | 26474 |
| `dataplane_sshclient` ⭐ | 25493 |
| `agent6_6_6_wordpress_login_blocklist` | 23479 |
| `c2intel_unverified_30d` | 23175 |
| `agp_inf_rst_public` | 23086 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20516 |
| `honigtopf_ips.txt` | 20372 |
| `oktayalver_siberkapan_list` | 19789 |
| `claudiusdecimius_ics_ip` | 19401 |
| `shadowwhisperer_threats` | 19209 |
| `usom_ips` | 19170 |
| `fadouse_botnet` | 19093 |
| `configserverapps_service_blocklists_vnc_365d` | 18906 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18827 |
| `urlhaus_agh` ⭐ | 18358 |
| `configserverapps_service_blocklists_smtp_365d` | 17170 |
| `firehol_level2` ⭐ | 17099 |
| `threatview_high_conf` ⭐ | 17080 |
| `secopsovl_ioc` | 16857 |
| `emth361h_honeypot_iocs` | 15767 |
| `jmobastos_bug_free_broccoli` | 15547 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14305 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `tuckernet_blocklists_tor_ip` | 12974 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12779 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_sshpwauth` ⭐ | 12593 |
| `dataplane_dnsrd` ⭐ | 12255 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11254 |
| `herrbischoff_ipbl` | 11217 |
| `heinsen_it_blocklist` | 10584 |
| `cercatrova21_blocklist` | 10013 |
| `dataplane_dnsversion` ⭐ | 10008 |
| `reputation_blacklist.txt` | 9990 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `ustc_blacklist` | 9421 |
| `icdat30s_paloalto_edl` | 9374 |
| `abuseipdb_score100` ⭐ | 9296 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `zikmadol_trapline_ioc` ⭐ | 8851 |
| `interserver` | 8838 |
| `crowdsec_ssh` ⭐ | 8817 |
| `si_infra_blocklist` | 8814 |
| `fontaine_cloud` | 8800 |
| `zikmadol_trapline_ioc_indicators` | 8668 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8513 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8210 |
| `proshiba_research_bench` | 8156 |
| `viriback_c2` | 8148 |
| `tweetfeed_ips.txt` | 8071 |
| `cbuijs_accomplist_adblock_ip_v2` | 7785 |
| `dataplane_sipquery` ⭐ | 7645 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6879 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6614 |
| `araskargo_ioas` | 6609 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6277 |
| `1birdo_lyrebird_intel` ⭐ | 6174 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5895 |
| `verkombr_block_list_firewalls` | 5645 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5357 |
| `bsdly_pop3` | 5287 |
| `devil6_badips` | 5252 |
| `fadouse_rat` | 5226 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `dataplane_ntpmode3` | 4995 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `blocklist_de_ssh` ⭐ | 4752 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `csms750_debug_fortigate_ip_blacklist` | 4090 |
| `s3nm_block_list` | 4078 |
| `pourih_pfs_servers_list` | 4012 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `firehol_abusers_1d` ⭐ | 3686 |
| `ipsum_level5` ⭐ | 3470 |
| `dshield_daily_sources` | 3352 |
| `f3csystems` | 3204 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 2992 |
| `binary_defense` ⭐ | 2937 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2446 |
| `greensnow` ⭐ | 2224 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `cristianmvper_forti_blacklists` | 2127 |
| `fadouse_stealer` | 2045 |
| `bobcom2_hestia_trap_catches` | 1976 |
| `danger_bruteforce` ⭐ | 1853 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1818 |
| `rutgers_drop` ⭐ | 1760 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `fadouse_loader` | 1652 |
| `dataplane_dnsrdany` ⭐ | 1647 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1421 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1051 |
| `duesky_blocklist` | 962 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 831 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 689 |
| `vituperative_i2pplus` | 637 |
| `dataplane_ntpmode6` ⭐ | 614 |
| `itsecuser1_bmblocklistioa` | 609 |
| `lelabtechnique_listes` ⭐ | 597 |
| `bsdly_traplist` | 552 |
| `fauzan_ship_it_brengsek_ip` | 536 |
| `kubehive_net_blocklists` | 492 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 479 |
| `gennadii75_sml_network_v2` | 447 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `lffdll_mikrotik` | 406 |
| `dataplane_smtpdata` ⭐ | 405 |
| `chawkr_iocs` | 378 |
| `dataplane_sipregistration` ⭐ | 369 |
| `fadouse_ransomware` | 364 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 346 |
| `olizimmermann_decoyra_threatfeed` | 335 |
| `ipsum_level7` ⭐ | 328 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `yuexuan_hfish` | 294 |
| `blocklist_de_strongips` ⭐ | 275 |
| `germanyague_blocklist` | 274 |
| `edanwong_ip_list` | 252 |
| `itorizinsumit01_spec_malicious_ip` | 248 |
| `pebblehost_hunter` | 244 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 205 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `chezokid44_ip_block_list` | 183 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `demonrok_fail2ban_blacklist` | 148 |
| `redblue232_threat_feed_publisher` | 142 |
| `zabbixsti_ips` | 124 |
| `c2_iplist` ⭐ | 109 |
| `securitylist1568_fortigate` | 81 |
| `dataplane_sipinvitation` ⭐ | 75 |
| `dkt69_storage` | 59 |
| `teohumble1_teohumble` | 51 |
| `carebigon_threat_feeds_iocs` | 32 |
| `turntuptechnologies_iocs` | 22 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
