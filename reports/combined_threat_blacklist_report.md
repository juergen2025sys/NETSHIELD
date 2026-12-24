# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-24 13:11 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11584364** IPs
- Stufe 2 (active, 30T + Conf≥60): **577894** IPs | herausgefiltert: 6824388 zu alt, 596665 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `blocklist_net_ua` = `firehol_level4`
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
| `bitwire_ipblocklist` | 3755429 |
| `firehol_anonymous` ⭐ | 2825152 |
| `honeypot_ips.txt` | 2151167 |
| `magicteamc_bad_ips` | 1650876 |
| `bot_detector_blacklist_ipv4.txt` | 1271516 |
| `socwexler_iocswexler` | 1024903 |
| `aptwatcher_aptwatch` | 601347 |
| `risaro_checkrkn` | 546999 |
| `ankaboot_source_email_open_data` | 495951 |
| `risaro_checkrkn_blocklist` | 494163 |
| `honigtopf_2` | 482002 |
| `isc_webscanner` | 429697 |
| `arnsec_cti_feed_black_list` | 423795 |
| `gazpitchy92_ip_blocklist` | 388302 |
| `nerd_bl_scan` | 387409 |
| `configserverapps_service_blocklists_http_365d` | 369938 |
| `sky_poppy_fwfeed` | 322949 |
| `threathive_blocklist` | 308353 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278918 |
| `ufukart_blacklist` | 272623 |
| `configserverapps_service_blocklists_telnet_365d` | 263452 |
| `sefinek_malicious` | 232854 |
| `netapi_compromised` | 212799 |
| `armor_64_rosenritter` | 212310 |
| `blocklist_net_ua` ⭐ | 203534 |
| `stamparm_c2_ips` | 201617 |
| `abuseipdb_s100_30d` ⭐ | 195314 |
| `configserverapps_service_blocklists_ssh_365d` | 186828 |
| `configserverapps_service_blocklists_abusers_30d` | 168801 |
| `nerd_bad_ips_med_conf` | 167942 |
| `firehol_level4` | 164358 |
| `nuug_pop3gropers` | 157912 |
| `nerd_bl_login` | 151860 |
| `ipsum_master` | 150285 |
| `icdat30s_paloalto_edl` | 149954 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 140896 |
| `abuseipdb_s100_7d` ⭐ | 131076 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 123740 |
| `voipbl` | 118965 |
| `data_shield_full` | 113582 |
| `cbuijs_accomplist` | 111122 |
| `scriptzteam_tor_snowflake_collector` | 106078 |
| `shadowwhisperer_threats_uncl` | 100386 |
| `abuseipdb_axllent` | 86456 |
| `sky_poppy_recent` | 79954 |
| `fadouse_malware` | 79354 |
| `4ip_high_security` | 76865 |
| `configserverapps_service_blocklists_blacklist_all` | 73461 |
| `akedasbt_ioc` | 70952 |
| `shadowwhisperer_scanners` | 70555 |
| `netmountains_blocklist` | 70045 |
| `claudiusdecimius_threatfox` | 63862 |
| `dhrinkino_honeysec` | 60264 |
| `kyos0109_bad_bad_ips` | 59941 |
| `cve_exploit_ips.txt` | 56471 |
| `mead_informatica_ioc` | 55581 |
| `webgenium_blacklist` | 51711 |
| `dataplane_proto41` ⭐ | 50327 |
| `rtbh_com_tr` ⭐ | 50179 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44178 |
| `threatslist_paloalto_edl` ⭐ | 43851 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 38268 |
| `hagezi_tif_cdn` | 38139 |
| `configserverapps_service_blocklists_sip_365d` | 38042 |
| `knock_knock_month` | 37910 |
| `shadowwhisperer_probes` | 36171 |
| `bancodebogotaint_blacklist` | 35907 |
| `configserverapps_service_blocklists_rdp_365d` | 34857 |
| `zerof_ipextractor` | 33684 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32636 |
| `interserver` | 32450 |
| `threat_live` ⭐ | 31965 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30266 |
| `freakuency_threatfeed` | 27469 |
| `dataplane_sshclient` ⭐ | 27221 |
| `bgrimm_github_cybersec_ioc` | 27009 |
| `blocklist_de_export` ⭐ | 26295 |
| `blocklist_de_all` ⭐ | 26295 |
| `agent6_6_6_wordpress_login_blocklist` | 23487 |
| `agp_inf_rst_public` | 23380 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22616 |
| `fadouse_c2` | 20653 |
| `oktayalver_siberkapan_list` | 20494 |
| `threatview_high_conf` ⭐ | 19529 |
| `claudiusdecimius_ics_ip` | 19514 |
| `shadowwhisperer_threats` | 19457 |
| `usom_ips` | 19354 |
| `honigtopf_ips.txt` | 19309 |
| `fadouse_botnet` | 19234 |
| `configserverapps_service_blocklists_vnc_365d` | 19132 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18903 |
| `urlhaus_agh` ⭐ | 18502 |
| `firehol_level2` ⭐ | 18405 |
| `configserverapps_service_blocklists_smtp_365d` | 17423 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16258 |
| `jmobastos_bug_free_broccoli` | 15615 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `dataplane_sshpwauth` ⭐ | 14427 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `firehol_level3` ⭐ | 13721 |
| `tuckernet_blocklists_tor_ip` | 13312 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12485 |
| `auss_knf_ioc_blocklist` | 11840 |
| `heinsen_it_blocklist` | 11770 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11401 |
| `herrbischoff_ipbl` | 11333 |
| `ustc_blacklist` | 10651 |
| `dataplane_dnsrd` ⭐ | 10574 |
| `cercatrova21_blocklist` | 10550 |
| `reputation_blacklist.txt` | 9988 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9712 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc` ⭐ | 9331 |
| `blu_teams_bloqueos` | 9205 |
| `abuseipdb_score100` ⭐ | 9194 |
| `zikmadol_trapline_ioc_indicators` | 9145 |
| `araskargo_ioas` | 9073 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8867 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8660 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8260 |
| `kpnsec_iplist` | 8247 |
| `cbuijs_accomplist_adblock_ip_v2` | 8235 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7227 |
| `blawoblowa_blackened_ip_list` | 7135 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6903 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6125 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5938 |
| `verkombr_block_list_firewalls` | 5829 |
| `devil6_badips` | 5462 |
| `dataplane_ntpmode3` | 5434 |
| `bsdly_pop3` | 5330 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `fadouse_rat` | 5261 |
| `blocklist_de_ssh` ⭐ | 5189 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4799 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `ipsum_level5` ⭐ | 4087 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `binary_defense` ⭐ | 3793 |
| `firehol_abusers_1d` ⭐ | 3679 |
| `dshield_daily_sources` | 3679 |
| `bobcom2_hestia_trap_catches` | 3350 |
| `f3csystems` | 3199 |
| `webcor_wb_ti_repo` | 3126 |
| `dataplane_vncrfb` ⭐ | 3077 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2599 |
| `proofsoc_iocs` | 2566 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2307 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2054 |
| `axians_support_fw_blocklist` | 1982 |
| `rutgers_drop` ⭐ | 1932 |
| `danger_bruteforce` ⭐ | 1900 |
| `antanagit_antana_blacklist_ip` | 1889 |
| `et_compromised` ⭐ | 1884 |
| `ssgsir_ssgs_zararl__ips` | 1827 |
| `fadouse_loader` | 1733 |
| `greensnow` ⭐ | 1635 |
| `bsdly_traplist` | 1543 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1418 |
| `tkolaski_ans_blocked` | 1401 |
| `secarchferraroby00_kimengine_threat_feeds` | 1063 |
| `pourih_pfs_servers_list` | 1033 |
| `duesky_blocklist` | 1013 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 796 |
| `infra_infinetworks_badip` | 783 |
| `yanivil_home_threat_feed` | 736 |
| `facialwash_repot` | 733 |
| `dataplane_ntpmode7` ⭐ | 728 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 713 |
| `vituperative_i2pplus` | 637 |
| `lelabtechnique_listes` ⭐ | 636 |
| `itsecuser1_bmblocklistioa` | 623 |
| `dataplane_ntpmode6` ⭐ | 586 |
| `fauzan_ship_it_brengsek_ip` | 570 |
| `kubehive_net_blocklists` | 524 |
| `gennadii75_sml_network_v2` | 500 |
| `ipsum_level7` ⭐ | 451 |
| `lffdll_mikrotik` | 440 |
| `dataplane_dnsrdany` ⭐ | 402 |
| `dataplane_smtpdata` ⭐ | 371 |
| `fadouse_ransomware` | 366 |
| `chezokid44_ip_block_list` | 362 |
| `dataplane_sipregistration` ⭐ | 359 |
| `ddrimus_http_threats` | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `germanyague_blocklist` | 325 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 291 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 252 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `pebblehost_hunter` | 220 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 207 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `demonrok_fail2ban_blacklist` | 201 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 186 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `yuexuan_hfish` | 172 |
| `c2_iplist` ⭐ | 114 |
| `dataplane_sipinvitation` ⭐ | 86 |
| `securitylist1568_fortigate` | 74 |
| `teohumble1_teohumble` | 69 |
| `turntuptechnologies_iocs` | 66 |
| `carebigon_threat_feeds_iocs` | 61 |
| `dkt69_storage` | 61 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
