# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-26 02:20 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11509451** IPs
- Stufe 2 (active, 30T + Conf≥60): **472914** IPs | herausgefiltert: 6821213 zu alt, 709018 Score<60
- Abgelaufen & entfernt: **117644**
- Spiegel-Familien (zaehlen als 1 Quelle): **9**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `hezhidong_scanguard` | eingefroren seit 23 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3762986 |
| `firehol_anonymous` ⭐ | 2837245 |
| `honeypot_ips.txt` | 2155727 |
| `magicteamc_bad_ips` | 1656324 |
| `bot_detector_blacklist_ipv4.txt` | 1264463 |
| `socwexler_iocswexler` | 1030004 |
| `aptwatcher_aptwatch` | 598414 |
| `risaro_checkrkn` | 536782 |
| `ankaboot_source_email_open_data` | 495769 |
| `risaro_checkrkn_blocklist` | 491060 |
| `honigtopf_2` | 455731 |
| `arnsec_cti_feed_black_list` | 426285 |
| `gazpitchy92_ip_blocklist` | 415017 |
| `threathive_blocklist` | 401209 |
| `nerd_bl_scan` | 386753 |
| `configserverapps_service_blocklists_http_365d` | 372603 |
| `sky_poppy_fwfeed` | 323543 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 279021 |
| `ufukart_blacklist` | 277671 |
| `configserverapps_service_blocklists_telnet_365d` | 264728 |
| `sefinek_malicious` | 233005 |
| `netapi_compromised` | 209760 |
| `blocklist_net_ua` ⭐ | 206867 |
| `stamparm_c2_ips` | 201716 |
| `abuseipdb_s100_30d` ⭐ | 196993 |
| `configserverapps_service_blocklists_ssh_365d` | 189918 |
| `nerd_bad_ips_med_conf` | 169495 |
| `configserverapps_service_blocklists_abusers_30d` | 168545 |
| `firehol_level4` | 164388 |
| `armor_64_rosenritter` | 158955 |
| `nuug_pop3gropers` | 157932 |
| `ipsum_master` | 149931 |
| `nerd_bl_login` | 146911 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 141351 |
| `abuseipdb_s100_7d` ⭐ | 131141 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 119542 |
| `voipbl` | 119365 |
| `data_shield_full` | 115636 |
| `cbuijs_accomplist` | 111178 |
| `scriptzteam_tor_snowflake_collector` | 109084 |
| `shadowwhisperer_threats_uncl` | 101571 |
| `abuseipdb_axllent` | 88306 |
| `sky_poppy_recent` | 79650 |
| `fadouse_malware` | 79447 |
| `configserverapps_service_blocklists_blacklist_all` | 72125 |
| `netmountains_blocklist` | 71987 |
| `4ip_high_security` | 70673 |
| `shadowwhisperer_scanners` | 70592 |
| `claudiusdecimius_threatfox` | 65167 |
| `dhrinkino_honeysec` | 60451 |
| `kyos0109_bad_bad_ips` | 58249 |
| `mead_informatica_ioc` | 57365 |
| `cve_exploit_ips.txt` | 57101 |
| `webgenium_blacklist` | 50723 |
| `rtbh_com_tr` ⭐ | 50670 |
| `dataplane_proto41` ⭐ | 50537 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `interserver` | 46237 |
| `razorlabs_blacklist` | 44244 |
| `threatslist_paloalto_edl` ⭐ | 44193 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `configserverapps_service_blocklists_sip_365d` | 38338 |
| `knock_knock_month` | 37680 |
| `hagezi_tif_cdn` | 37420 |
| `dataplane_telnetlogin` ⭐ | 36598 |
| `shadowwhisperer_probes` | 36212 |
| `bancodebogotaint_blacklist` | 35923 |
| `configserverapps_service_blocklists_rdp_365d` | 35144 |
| `zerof_ipextractor` | 34102 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32693 |
| `threat_live` ⭐ | 31738 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30240 |
| `freakuency_threatfeed` | 28076 |
| `bgrimm_github_cybersec_ioc` | 27102 |
| `dataplane_sshclient` ⭐ | 26939 |
| `blocklist_de_all` ⭐ | 26411 |
| `blocklist_de_export` ⭐ | 26411 |
| `agent6_6_6_wordpress_login_blocklist` | 23489 |
| `agp_inf_rst_public` | 23417 |
| `c2intel_unverified_30d` | 23055 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20708 |
| `oktayalver_siberkapan_list` | 20663 |
| `honigtopf_ips.txt` | 19604 |
| `usom_ips` | 19575 |
| `claudiusdecimius_ics_ip` | 19526 |
| `shadowwhisperer_threats` | 19445 |
| `fadouse_botnet` | 19283 |
| `configserverapps_service_blocklists_vnc_365d` | 19206 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18960 |
| `urlhaus_agh` ⭐ | 18533 |
| `firehol_level2` ⭐ | 18144 |
| `configserverapps_service_blocklists_smtp_365d` | 17531 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16258 |
| `araskargo_ioas` | 16094 |
| `threatview_high_conf` ⭐ | 16036 |
| `jmobastos_bug_free_broccoli` | 15616 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14403 |
| `dataplane_sshpwauth` ⭐ | 14352 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13388 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12733 |
| `akedasbt_ioc` | 12717 |
| `enapor_fortigate_feeds` | 12696 |
| `heinsen_it_blocklist` | 11957 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11452 |
| `herrbischoff_ipbl` | 11297 |
| `dataplane_dnsrd` ⭐ | 10722 |
| `ustc_blacklist` | 10554 |
| `reputation_blacklist.txt` | 9983 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cercatrova21_blocklist` | 9816 |
| `dataplane_dnsversion` ⭐ | 9778 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc` ⭐ | 9532 |
| `zikmadol_trapline_ioc_indicators` | 9340 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `abuseipdb_score100` ⭐ | 8980 |
| `crowdsec_ssh` ⭐ | 8973 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8713 |
| `pgl_yoyo_adservers` | 8622 |
| `icdat30s_paloalto_edl` | 8528 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8365 |
| `kpnsec_iplist` | 8302 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 8028 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `blawoblowa_blackened_ip_list` | 7313 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6912 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `dataplane_sipquery` ⭐ | 6861 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6287 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5940 |
| `verkombr_block_list_firewalls` | 5847 |
| `devil6_badips` | 5602 |
| `dataplane_ntpmode3` | 5554 |
| `blocklist_de_ssh` ⭐ | 5382 |
| `bsdly_pop3` | 5330 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `fadouse_rat` | 5275 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4801 |
| `binary_defense` ⭐ | 4362 |
| `goredhell_blacklisted_ips` | 4327 |
| `s3nm_block_list` | 4078 |
| `dshield_daily_sources` | 3913 |
| `ipsum_level5` ⭐ | 3906 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `bobcom2_hestia_trap_catches` | 3738 |
| `dataplane_vncrfb` ⭐ | 3600 |
| `f3csystems` | 3220 |
| `webcor_wb_ti_repo` | 3127 |
| `firehol_abusers_1d` ⭐ | 3088 |
| `antanagit_antana_blacklist_ip` | 3008 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2667 |
| `proofsoc_iocs` | 2568 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2318 |
| `greensnow` ⭐ | 2215 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2063 |
| `axians_support_fw_blocklist` | 1982 |
| `danger_bruteforce` ⭐ | 1889 |
| `et_compromised` ⭐ | 1884 |
| `ssgsir_ssgs_zararl__ips` | 1859 |
| `rutgers_drop` ⭐ | 1856 |
| `pourih_pfs_servers_list` | 1768 |
| `fadouse_loader` | 1756 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1429 |
| `tkolaski_ans_blocked` | 1412 |
| `secarchferraroby00_kimengine_threat_feeds` | 1067 |
| `duesky_blocklist` | 1015 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 943 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 840 |
| `infra_infinetworks_badip` | 787 |
| `bsdly_traplist` | 760 |
| `yanivil_home_threat_feed` | 754 |
| `dataplane_ntpmode7` ⭐ | 744 |
| `facialwash_repot` | 733 |
| `lelabtechnique_listes` ⭐ | 633 |
| `vituperative_i2pplus` | 630 |
| `itsecuser1_bmblocklistioa` | 629 |
| `dataplane_ntpmode6` ⭐ | 590 |
| `kubehive_net_blocklists` | 576 |
| `fauzan_ship_it_brengsek_ip` | 574 |
| `gennadii75_sml_network_v2` | 512 |
| `chezokid44_ip_block_list` | 483 |
| `dataplane_dnsrdany` ⭐ | 463 |
| `ipsum_level7` ⭐ | 453 |
| `lffdll_mikrotik` | 441 |
| `fadouse_ransomware` | 368 |
| `dataplane_smtpdata` ⭐ | 356 |
| `germanyague_blocklist` | 348 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `ddrimus_http_threats` | 345 |
| `dataplane_sipregistration` ⭐ | 340 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 294 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `yuexuan_hfish` | 264 |
| `itorizinsumit01_spec_malicious_ip` | 253 |
| `pebblehost_hunter` | 222 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 209 |
| `demonrok_fail2ban_blacklist` | 205 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 190 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `c2_iplist` ⭐ | 113 |
| `dataplane_sipinvitation` ⭐ | 78 |
| `securitylist1568_fortigate` | 77 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 62 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 52 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `isc_webscanner` | 0 |
| `greedybear_recur` ⭐ | 0 |
