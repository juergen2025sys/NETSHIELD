# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-25 20:26 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11617772** IPs
- Stufe 2 (active, 30T + Conf≥60): **591630** IPs | herausgefiltert: 6821306 zu alt, 603190 Score<60
- Abgelaufen & entfernt: **0**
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
| `bitwire_ipblocklist` | 3766324 |
| `firehol_anonymous` ⭐ | 2837245 |
| `honeypot_ips.txt` | 2149830 |
| `magicteamc_bad_ips` | 1654576 |
| `bot_detector_blacklist_ipv4.txt` | 1263575 |
| `socwexler_iocswexler` | 1030004 |
| `aptwatcher_aptwatch` | 598414 |
| `risaro_checkrkn` | 536141 |
| `ankaboot_source_email_open_data` | 495769 |
| `risaro_checkrkn_blocklist` | 489489 |
| `honigtopf_2` | 452751 |
| `arnsec_cti_feed_black_list` | 428511 |
| `isc_webscanner` | 428477 |
| `gazpitchy92_ip_blocklist` | 415017 |
| `threathive_blocklist` | 400234 |
| `nerd_bl_scan` | 387378 |
| `configserverapps_service_blocklists_http_365d` | 372256 |
| `sky_poppy_fwfeed` | 323351 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 279000 |
| `ufukart_blacklist` | 276253 |
| `configserverapps_service_blocklists_telnet_365d` | 264515 |
| `sefinek_malicious` | 232983 |
| `netapi_compromised` | 209535 |
| `blocklist_net_ua` ⭐ | 206771 |
| `stamparm_c2_ips` | 201715 |
| `abuseipdb_s100_30d` ⭐ | 198406 |
| `configserverapps_service_blocklists_ssh_365d` | 189456 |
| `nerd_bad_ips_med_conf` | 171424 |
| `configserverapps_service_blocklists_abusers_30d` | 168482 |
| `firehol_level4` | 164388 |
| `nuug_pop3gropers` | 157931 |
| `armor_64_rosenritter` | 155648 |
| `ipsum_master` | 149931 |
| `nerd_bl_login` | 147471 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 141325 |
| `abuseipdb_s100_7d` ⭐ | 133952 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 122975 |
| `voipbl` | 119330 |
| `data_shield_full` | 115617 |
| `cbuijs_accomplist` | 111178 |
| `scriptzteam_tor_snowflake_collector` | 108687 |
| `shadowwhisperer_threats_uncl` | 101445 |
| `abuseipdb_axllent` | 87823 |
| `sky_poppy_recent` | 79650 |
| `fadouse_malware` | 79431 |
| `4ip_high_security` | 76249 |
| `configserverapps_service_blocklists_blacklist_all` | 73430 |
| `netmountains_blocklist` | 72312 |
| `shadowwhisperer_scanners` | 70590 |
| `claudiusdecimius_threatfox` | 64893 |
| `dhrinkino_honeysec` | 60451 |
| `kyos0109_bad_bad_ips` | 58249 |
| `mead_informatica_ioc` | 57360 |
| `cve_exploit_ips.txt` | 57101 |
| `rtbh_com_tr` ⭐ | 51451 |
| `webgenium_blacklist` | 50723 |
| `dataplane_proto41` ⭐ | 50544 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44236 |
| `threatslist_paloalto_edl` ⭐ | 44193 |
| `interserver` | 43514 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `configserverapps_service_blocklists_sip_365d` | 38305 |
| `knock_knock_month` | 37730 |
| `hagezi_tif_cdn` | 37420 |
| `dataplane_telnetlogin` ⭐ | 36893 |
| `shadowwhisperer_probes` | 36188 |
| `bancodebogotaint_blacklist` | 35923 |
| `configserverapps_service_blocklists_rdp_365d` | 35105 |
| `zerof_ipextractor` | 33929 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32693 |
| `threat_live` ⭐ | 32282 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30234 |
| `freakuency_threatfeed` | 27994 |
| `bgrimm_github_cybersec_ioc` | 27091 |
| `dataplane_sshclient` ⭐ | 27074 |
| `blocklist_de_all` ⭐ | 26399 |
| `blocklist_de_export` ⭐ | 26399 |
| `agent6_6_6_wordpress_login_blocklist` | 23489 |
| `agp_inf_rst_public` | 23417 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22053 |
| `fadouse_c2` | 20701 |
| `oktayalver_siberkapan_list` | 20539 |
| `usom_ips` | 19574 |
| `shadowwhisperer_threats` | 19546 |
| `claudiusdecimius_ics_ip` | 19526 |
| `honigtopf_ips.txt` | 19410 |
| `fadouse_botnet` | 19277 |
| `configserverapps_service_blocklists_vnc_365d` | 19194 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18960 |
| `urlhaus_agh` ⭐ | 18503 |
| `firehol_level2` ⭐ | 18037 |
| `configserverapps_service_blocklists_smtp_365d` | 17520 |
| `secopsovl_ioc` | 16865 |
| `threatview_high_conf` ⭐ | 16837 |
| `emth361h_honeypot_iocs` | 16258 |
| `jmobastos_bug_free_broccoli` | 15616 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14505 |
| `dataplane_sshpwauth` ⭐ | 14345 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13388 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12795 |
| `enapor_fortigate_feeds` | 12696 |
| `heinsen_it_blocklist` | 11919 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `akedasbt_ioc` | 11498 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11434 |
| `herrbischoff_ipbl` | 11348 |
| `cercatrova21_blocklist` | 10900 |
| `dataplane_dnsrd` ⭐ | 10725 |
| `ustc_blacklist` | 10554 |
| `reputation_blacklist.txt` | 9987 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9837 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `araskargo_ioas` | 9577 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc` ⭐ | 9502 |
| `zikmadol_trapline_ioc_indicators` | 9312 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `icdat30s_paloalto_edl` | 8952 |
| `crowdsec_ssh` ⭐ | 8950 |
| `si_infra_blocklist` | 8815 |
| `abuseipdb_score100` ⭐ | 8810 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8705 |
| `pgl_yoyo_adservers` | 8622 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8365 |
| `kpnsec_iplist` | 8288 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 8028 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `blawoblowa_blackened_ip_list` | 7292 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6912 |
| `dataplane_sipquery` ⭐ | 6884 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6287 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5940 |
| `verkombr_block_list_firewalls` | 5840 |
| `dataplane_ntpmode3` | 5647 |
| `devil6_badips` | 5534 |
| `blocklist_de_ssh` ⭐ | 5370 |
| `bsdly_pop3` | 5330 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `fadouse_rat` | 5270 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4801 |
| `goredhell_blacklisted_ips` | 4327 |
| `binary_defense` ⭐ | 4097 |
| `s3nm_block_list` | 4078 |
| `dshield_daily_sources` | 3913 |
| `ipsum_level5` ⭐ | 3906 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `bobcom2_hestia_trap_catches` | 3711 |
| `dataplane_vncrfb` ⭐ | 3448 |
| `f3csystems` | 3208 |
| `webcor_wb_ti_repo` | 3127 |
| `firehol_abusers_1d` ⭐ | 3088 |
| `antanagit_antana_blacklist_ip` | 2781 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2644 |
| `proofsoc_iocs` | 2568 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2316 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2062 |
| `axians_support_fw_blocklist` | 1982 |
| `rutgers_drop` ⭐ | 1958 |
| `danger_bruteforce` ⭐ | 1892 |
| `et_compromised` ⭐ | 1884 |
| `greensnow` ⭐ | 1879 |
| `ssgsir_ssgs_zararl__ips` | 1859 |
| `fadouse_loader` | 1750 |
| `pourih_pfs_servers_list` | 1638 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1420 |
| `tkolaski_ans_blocked` | 1412 |
| `secarchferraroby00_kimengine_threat_feeds` | 1067 |
| `duesky_blocklist` | 1016 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 921 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 828 |
| `infra_infinetworks_badip` | 787 |
| `bsdly_traplist` | 768 |
| `yanivil_home_threat_feed` | 754 |
| `dataplane_ntpmode7` ⭐ | 740 |
| `facialwash_repot` | 733 |
| `lelabtechnique_listes` ⭐ | 633 |
| `vituperative_i2pplus` | 630 |
| `itsecuser1_bmblocklistioa` | 624 |
| `dataplane_ntpmode6` ⭐ | 589 |
| `kubehive_net_blocklists` | 576 |
| `fauzan_ship_it_brengsek_ip` | 573 |
| `gennadii75_sml_network_v2` | 510 |
| `dataplane_dnsrdany` ⭐ | 466 |
| `ipsum_level7` ⭐ | 453 |
| `lffdll_mikrotik` | 445 |
| `chezokid44_ip_block_list` | 420 |
| `fadouse_ransomware` | 368 |
| `dataplane_smtpdata` ⭐ | 359 |
| `dataplane_sipregistration` ⭐ | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `ddrimus_http_threats` | 345 |
| `germanyague_blocklist` | 343 |
| `hezhidong_scanguard` ⭐ | 323 |
| `yuexuan_hfish` | 299 |
| `blocklist_de_strongips` ⭐ | 293 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 253 |
| `pebblehost_hunter` | 224 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 209 |
| `demonrok_fail2ban_blacklist` | 205 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 193 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `c2_iplist` ⭐ | 113 |
| `dataplane_sipinvitation` ⭐ | 79 |
| `securitylist1568_fortigate` | 72 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 62 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 41 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
