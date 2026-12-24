# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-24 07:22 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11561381** IPs
- Stufe 2 (active, 30T + Conf≥60): **572962** IPs | herausgefiltert: 6824925 zu alt, 596751 Score<60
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
| `hezhidong_scanguard` | eingefroren seit 21 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3755046 |
| `firehol_anonymous` ⭐ | 2825116 |
| `honeypot_ips.txt` | 2149646 |
| `magicteamc_bad_ips` | 1649177 |
| `bot_detector_blacklist_ipv4.txt` | 1269543 |
| `socwexler_iocswexler` | 1024903 |
| `aptwatcher_aptwatch` | 601347 |
| `risaro_checkrkn` | 544145 |
| `ankaboot_source_email_open_data` | 495951 |
| `risaro_checkrkn_blocklist` | 491895 |
| `honigtopf_2` | 467361 |
| `arnsec_cti_feed_black_list` | 422357 |
| `gazpitchy92_ip_blocklist` | 388302 |
| `nerd_bl_scan` | 387767 |
| `configserverapps_service_blocklists_http_365d` | 369478 |
| `sky_poppy_fwfeed` | 322754 |
| `threathive_blocklist` | 306151 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278908 |
| `ufukart_blacklist` | 270102 |
| `configserverapps_service_blocklists_telnet_365d` | 263279 |
| `sefinek_malicious` | 232854 |
| `netapi_compromised` | 212894 |
| `armor_64_rosenritter` | 212310 |
| `blocklist_net_ua` ⭐ | 203522 |
| `stamparm_c2_ips` | 201613 |
| `abuseipdb_s100_30d` ⭐ | 194536 |
| `configserverapps_service_blocklists_ssh_365d` | 186169 |
| `configserverapps_service_blocklists_abusers_30d` | 168801 |
| `firehol_level4` | 164733 |
| `nerd_bad_ips_med_conf` | 164120 |
| `nuug_pop3gropers` | 157904 |
| `nerd_bl_login` | 152339 |
| `ipsum_master` | 150285 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 140799 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `abuseipdb_s100_7d` ⭐ | 130070 |
| `bitwire_outbound` ⭐ | 121720 |
| `voipbl` | 118965 |
| `data_shield_full` | 113170 |
| `cbuijs_accomplist` | 111065 |
| `scriptzteam_tor_snowflake_collector` | 105566 |
| `shadowwhisperer_threats_uncl` | 100265 |
| `abuseipdb_axllent` | 85909 |
| `sky_poppy_recent` | 80415 |
| `fadouse_malware` | 79325 |
| `4ip_high_security` | 76163 |
| `configserverapps_service_blocklists_blacklist_all` | 73461 |
| `akedasbt_ioc` | 70685 |
| `shadowwhisperer_scanners` | 70554 |
| `netmountains_blocklist` | 69560 |
| `claudiusdecimius_threatfox` | 63754 |
| `dhrinkino_honeysec` | 60264 |
| `kyos0109_bad_bad_ips` | 59941 |
| `mead_informatica_ioc` | 57842 |
| `cve_exploit_ips.txt` | 55831 |
| `webgenium_blacklist` | 51711 |
| `dataplane_proto41` ⭐ | 50208 |
| `rtbh_com_tr` ⭐ | 49846 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 45137 |
| `razorlabs_blacklist` | 44165 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 38355 |
| `configserverapps_service_blocklists_sip_365d` | 37970 |
| `knock_knock_month` | 37969 |
| `hagezi_tif_cdn` | 37772 |
| `shadowwhisperer_probes` | 36184 |
| `bancodebogotaint_blacklist` | 35907 |
| `configserverapps_service_blocklists_rdp_365d` | 34789 |
| `zerof_ipextractor` | 34600 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32579 |
| `threat_live` ⭐ | 31848 |
| `interserver` | 31109 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30273 |
| `freakuency_threatfeed` | 27460 |
| `dataplane_sshclient` ⭐ | 27013 |
| `blocklist_de_all` ⭐ | 27006 |
| `blocklist_de_export` ⭐ | 27006 |
| `bgrimm_github_cybersec_ioc` | 27000 |
| `agent6_6_6_wordpress_login_blocklist` | 23487 |
| `agp_inf_rst_public` | 23380 |
| `c2intel_unverified_30d` | 23088 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20644 |
| `oktayalver_siberkapan_list` | 20494 |
| `threatview_high_conf` ⭐ | 19529 |
| `claudiusdecimius_ics_ip` | 19500 |
| `honigtopf_ips.txt` | 19403 |
| `usom_ips` | 19353 |
| `shadowwhisperer_threats` | 19320 |
| `fadouse_botnet` | 19217 |
| `configserverapps_service_blocklists_vnc_365d` | 19118 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18903 |
| `firehol_level2` ⭐ | 18886 |
| `urlhaus_agh` ⭐ | 18502 |
| `configserverapps_service_blocklists_smtp_365d` | 17415 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16258 |
| `jmobastos_bug_free_broccoli` | 15615 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `dataplane_sshpwauth` ⭐ | 14261 |
| `firehol_level3` ⭐ | 14024 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13234 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12449 |
| `auss_knf_ioc_blocklist` | 11840 |
| `heinsen_it_blocklist` | 11735 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11399 |
| `herrbischoff_ipbl` | 11352 |
| `dataplane_dnsrd` ⭐ | 11083 |
| `ustc_blacklist` | 10651 |
| `cercatrova21_blocklist` | 10253 |
| `dataplane_dnsversion` ⭐ | 10220 |
| `reputation_blacklist.txt` | 9983 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `zikmadol_trapline_ioc` ⭐ | 9299 |
| `blu_teams_bloqueos` | 9205 |
| `abuseipdb_score100` ⭐ | 9194 |
| `zikmadol_trapline_ioc_indicators` | 9113 |
| `araskargo_ioas` | 9048 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8867 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8653 |
| `icdat30s_paloalto_edl` | 8528 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8238 |
| `kpnsec_iplist` | 8237 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 7883 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7308 |
| `blawoblowa_blackened_ip_list` | 7125 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6903 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6288 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5938 |
| `verkombr_block_list_firewalls` | 5791 |
| `devil6_badips` | 5462 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `bsdly_pop3` | 5298 |
| `fadouse_rat` | 5257 |
| `blocklist_de_ssh` ⭐ | 5194 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `dataplane_ntpmode3` | 5002 |
| `zcsoc_az_zal_blocklist` | 4787 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `ipsum_level5` ⭐ | 4087 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `binary_defense` ⭐ | 3793 |
| `dshield_daily_sources` | 3679 |
| `bobcom2_hestia_trap_catches` | 3275 |
| `firehol_abusers_1d` ⭐ | 3237 |
| `f3csystems` | 3204 |
| `webcor_wb_ti_repo` | 3126 |
| `dataplane_vncrfb` ⭐ | 3074 |
| `greensnow` ⭐ | 2638 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2590 |
| `proofsoc_iocs` | 2566 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2302 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2054 |
| `rutgers_drop` ⭐ | 1987 |
| `axians_support_fw_blocklist` | 1980 |
| `danger_bruteforce` ⭐ | 1896 |
| `et_compromised` ⭐ | 1884 |
| `antanagit_antana_blacklist_ip` | 1883 |
| `ssgsir_ssgs_zararl__ips` | 1785 |
| `fadouse_loader` | 1729 |
| `bsdly_traplist` | 1531 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1428 |
| `tkolaski_ans_blocked` | 1392 |
| `secarchferraroby00_kimengine_threat_feeds` | 1063 |
| `duesky_blocklist` | 1013 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `pourih_pfs_servers_list` | 855 |
| `infra_infinetworks_badip` | 783 |
| `yanivil_home_threat_feed` | 736 |
| `dataplane_ntpmode7` ⭐ | 734 |
| `facialwash_repot` | 733 |
| `olizimmermann_decoyra_threatfeed` | 733 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 641 |
| `vituperative_i2pplus` | 637 |
| `lelabtechnique_listes` ⭐ | 636 |
| `itsecuser1_bmblocklistioa` | 623 |
| `dataplane_ntpmode6` ⭐ | 597 |
| `fauzan_ship_it_brengsek_ip` | 570 |
| `kubehive_net_blocklists` | 524 |
| `gennadii75_sml_network_v2` | 499 |
| `ipsum_level7` ⭐ | 451 |
| `lffdll_mikrotik` | 445 |
| `dataplane_dnsrdany` ⭐ | 400 |
| `dataplane_smtpdata` ⭐ | 373 |
| `fadouse_ransomware` | 365 |
| `chezokid44_ip_block_list` | 362 |
| `dataplane_sipregistration` ⭐ | 362 |
| `ddrimus_http_threats` | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 321 |
| `blocklist_de_strongips` ⭐ | 290 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 252 |
| `pebblehost_hunter` | 222 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 207 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 193 |
| `yuexuan_hfish` | 187 |
| `redblue232_threat_feed_publisher` | 186 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `c2_iplist` ⭐ | 117 |
| `dataplane_sipinvitation` ⭐ | 89 |
| `securitylist1568_fortigate` | 76 |
| `teohumble1_teohumble` | 69 |
| `turntuptechnologies_iocs` | 66 |
| `carebigon_threat_feeds_iocs` | 60 |
| `dkt69_storage` | 60 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `isc_webscanner` | 0 |
| `greedybear_recur` ⭐ | 0 |
