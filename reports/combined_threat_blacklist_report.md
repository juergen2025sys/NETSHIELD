# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-24 10:16 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11567216** IPs
- Stufe 2 (active, 30T + Conf≥60): **575508** IPs | herausgefiltert: 6824716 zu alt, 596702 Score<60
- Abgelaufen & entfernt: **0**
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
| `bitwire_ipblocklist` | 3755429 |
| `firehol_anonymous` ⭐ | 2825116 |
| `honeypot_ips.txt` | 2150219 |
| `magicteamc_bad_ips` | 1649177 |
| `bot_detector_blacklist_ipv4.txt` | 1270381 |
| `socwexler_iocswexler` | 1024903 |
| `aptwatcher_aptwatch` | 601347 |
| `risaro_checkrkn` | 546999 |
| `ankaboot_source_email_open_data` | 495951 |
| `risaro_checkrkn_blocklist` | 494163 |
| `honigtopf_2` | 475378 |
| `arnsec_cti_feed_black_list` | 423795 |
| `gazpitchy92_ip_blocklist` | 388302 |
| `nerd_bl_scan` | 387925 |
| `configserverapps_service_blocklists_http_365d` | 369478 |
| `sky_poppy_fwfeed` | 322754 |
| `threathive_blocklist` | 307813 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278908 |
| `ufukart_blacklist` | 272623 |
| `configserverapps_service_blocklists_telnet_365d` | 263279 |
| `sefinek_malicious` | 232854 |
| `netapi_compromised` | 212798 |
| `armor_64_rosenritter` | 212310 |
| `blocklist_net_ua` ⭐ | 203534 |
| `stamparm_c2_ips` | 201613 |
| `abuseipdb_s100_30d` ⭐ | 194953 |
| `configserverapps_service_blocklists_ssh_365d` | 186169 |
| `configserverapps_service_blocklists_abusers_30d` | 168801 |
| `nerd_bad_ips_med_conf` | 167111 |
| `firehol_level4` | 164733 |
| `nuug_pop3gropers` | 157904 |
| `nerd_bl_login` | 152302 |
| `ipsum_master` | 150285 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 140851 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `abuseipdb_s100_7d` ⭐ | 130618 |
| `bitwire_outbound` ⭐ | 123740 |
| `voipbl` | 118965 |
| `data_shield_full` | 113146 |
| `cbuijs_accomplist` | 111122 |
| `scriptzteam_tor_snowflake_collector` | 106078 |
| `shadowwhisperer_threats_uncl` | 100323 |
| `abuseipdb_axllent` | 85909 |
| `sky_poppy_recent` | 80415 |
| `fadouse_malware` | 79344 |
| `4ip_high_security` | 76301 |
| `configserverapps_service_blocklists_blacklist_all` | 73461 |
| `akedasbt_ioc` | 70933 |
| `shadowwhisperer_scanners` | 70555 |
| `netmountains_blocklist` | 69724 |
| `claudiusdecimius_threatfox` | 63821 |
| `dhrinkino_honeysec` | 60264 |
| `kyos0109_bad_bad_ips` | 59941 |
| `mead_informatica_ioc` | 57849 |
| `cve_exploit_ips.txt` | 56471 |
| `webgenium_blacklist` | 51711 |
| `dataplane_proto41` ⭐ | 50286 |
| `rtbh_com_tr` ⭐ | 50013 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 45137 |
| `razorlabs_blacklist` | 44171 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 38359 |
| `hagezi_tif_cdn` | 38139 |
| `configserverapps_service_blocklists_sip_365d` | 37970 |
| `knock_knock_month` | 37927 |
| `shadowwhisperer_probes` | 36177 |
| `bancodebogotaint_blacklist` | 35907 |
| `configserverapps_service_blocklists_rdp_365d` | 34789 |
| `zerof_ipextractor` | 34600 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32636 |
| `interserver` | 31944 |
| `threat_live` ⭐ | 31903 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30269 |
| `freakuency_threatfeed` | 27467 |
| `dataplane_sshclient` ⭐ | 27051 |
| `bgrimm_github_cybersec_ioc` | 27003 |
| `blocklist_de_all` ⭐ | 26256 |
| `blocklist_de_export` ⭐ | 26256 |
| `agent6_6_6_wordpress_login_blocklist` | 23487 |
| `agp_inf_rst_public` | 23380 |
| `c2intel_unverified_30d` | 23088 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20650 |
| `oktayalver_siberkapan_list` | 20494 |
| `threatview_high_conf` ⭐ | 19529 |
| `claudiusdecimius_ics_ip` | 19514 |
| `shadowwhisperer_threats` | 19434 |
| `usom_ips` | 19353 |
| `fadouse_botnet` | 19232 |
| `honigtopf_ips.txt` | 19175 |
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
| `dataplane_sshpwauth` ⭐ | 14268 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `firehol_level3` ⭐ | 13721 |
| `tuckernet_blocklists_tor_ip` | 13234 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12455 |
| `auss_knf_ioc_blocklist` | 11840 |
| `heinsen_it_blocklist` | 11755 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `icdat30s_paloalto_edl` | 11420 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11400 |
| `herrbischoff_ipbl` | 11321 |
| `ustc_blacklist` | 10651 |
| `dataplane_dnsrd` ⭐ | 10646 |
| `cercatrova21_blocklist` | 10372 |
| `reputation_blacklist.txt` | 9984 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9788 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `zikmadol_trapline_ioc` ⭐ | 9317 |
| `blu_teams_bloqueos` | 9205 |
| `abuseipdb_score100` ⭐ | 9194 |
| `zikmadol_trapline_ioc_indicators` | 9131 |
| `araskargo_ioas` | 9068 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8867 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8653 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8244 |
| `tweetfeed_ips.txt` | 8238 |
| `cbuijs_accomplist_adblock_ip_v2` | 8235 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7247 |
| `blawoblowa_blackened_ip_list` | 7131 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6903 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6125 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5938 |
| `verkombr_block_list_firewalls` | 5829 |
| `devil6_badips` | 5462 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `bsdly_pop3` | 5274 |
| `fadouse_rat` | 5259 |
| `dataplane_ntpmode3` | 5201 |
| `blocklist_de_ssh` ⭐ | 5192 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4799 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `ipsum_level5` ⭐ | 4087 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `binary_defense` ⭐ | 3793 |
| `dshield_daily_sources` | 3679 |
| `bobcom2_hestia_trap_catches` | 3309 |
| `firehol_abusers_1d` ⭐ | 3237 |
| `f3csystems` | 3197 |
| `webcor_wb_ti_repo` | 3126 |
| `dataplane_vncrfb` ⭐ | 3072 |
| `greensnow` ⭐ | 2632 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2594 |
| `proofsoc_iocs` | 2566 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2306 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2054 |
| `rutgers_drop` ⭐ | 2005 |
| `axians_support_fw_blocklist` | 1982 |
| `danger_bruteforce` ⭐ | 1899 |
| `antanagit_antana_blacklist_ip` | 1889 |
| `et_compromised` ⭐ | 1884 |
| `ssgsir_ssgs_zararl__ips` | 1785 |
| `fadouse_loader` | 1731 |
| `bsdly_traplist` | 1535 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1425 |
| `tkolaski_ans_blocked` | 1392 |
| `secarchferraroby00_kimengine_threat_feeds` | 1063 |
| `pourih_pfs_servers_list` | 1033 |
| `duesky_blocklist` | 1013 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `infra_infinetworks_badip` | 783 |
| `yanivil_home_threat_feed` | 736 |
| `facialwash_repot` | 733 |
| `olizimmermann_decoyra_threatfeed` | 733 |
| `dataplane_ntpmode7` ⭐ | 729 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 681 |
| `vituperative_i2pplus` | 637 |
| `lelabtechnique_listes` ⭐ | 636 |
| `itsecuser1_bmblocklistioa` | 623 |
| `dataplane_ntpmode6` ⭐ | 586 |
| `fauzan_ship_it_brengsek_ip` | 570 |
| `kubehive_net_blocklists` | 524 |
| `gennadii75_sml_network_v2` | 500 |
| `ipsum_level7` ⭐ | 451 |
| `lffdll_mikrotik` | 428 |
| `dataplane_dnsrdany` ⭐ | 401 |
| `dataplane_smtpdata` ⭐ | 371 |
| `fadouse_ransomware` | 365 |
| `chezokid44_ip_block_list` | 362 |
| `dataplane_sipregistration` ⭐ | 361 |
| `ddrimus_http_threats` | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `germanyague_blocklist` | 324 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 291 |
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
| `demonrok_fail2ban_blacklist` | 197 |
| `redblue232_threat_feed_publisher` | 186 |
| `yuexuan_hfish` | 185 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `c2_iplist` ⭐ | 117 |
| `dataplane_sipinvitation` ⭐ | 86 |
| `securitylist1568_fortigate` | 74 |
| `teohumble1_teohumble` | 69 |
| `turntuptechnologies_iocs` | 66 |
| `carebigon_threat_feeds_iocs` | 61 |
| `dkt69_storage` | 60 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `isc_webscanner` | 0 |
| `greedybear_recur` ⭐ | 0 |
