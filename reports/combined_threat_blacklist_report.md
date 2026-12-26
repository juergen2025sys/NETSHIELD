# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-26 19:15 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11632676** IPs
- Stufe 2 (active, 30T + Conf≥60): **490696** IPs | herausgefiltert: 6820122 zu alt, 708793 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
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
| `hezhidong_scanguard` | eingefroren seit 24 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3763414 |
| `firehol_anonymous` ⭐ | 2837341 |
| `honeypot_ips.txt` | 2015443 |
| `magicteamc_bad_ips` | 1658147 |
| `socwexler_iocswexler` | 1031970 |
| `bot_detector_blacklist_ipv4.txt` | 1031406 |
| `aptwatcher_aptwatch` | 595097 |
| `risaro_checkrkn` | 544753 |
| `risaro_checkrkn_blocklist` | 496061 |
| `ankaboot_source_email_open_data` | 495658 |
| `arnsec_cti_feed_black_list` | 429051 |
| `isc_webscanner` | 428731 |
| `honigtopf_2` | 426557 |
| `gazpitchy92_ip_blocklist` | 409913 |
| `threathive_blocklist` | 404781 |
| `nerd_bl_scan` | 388310 |
| `configserverapps_service_blocklists_http_365d` | 373739 |
| `sky_poppy_fwfeed` | 323772 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 279070 |
| `ufukart_blacklist` | 276694 |
| `configserverapps_service_blocklists_telnet_365d` | 265322 |
| `sefinek_malicious` | 233071 |
| `netapi_compromised` | 208672 |
| `blocklist_net_ua` ⭐ | 207116 |
| `stamparm_c2_ips` | 201718 |
| `abuseipdb_s100_30d` ⭐ | 198727 |
| `configserverapps_service_blocklists_ssh_365d` | 191334 |
| `configserverapps_service_blocklists_abusers_30d` | 168409 |
| `nerd_bad_ips_med_conf` | 165127 |
| `firehol_level4` | 164218 |
| `nuug_pop3gropers` | 157936 |
| `armor_64_rosenritter` | 155763 |
| `ipsum_master` | 152564 |
| `nerd_bl_login` | 146591 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 141483 |
| `abuseipdb_s100_7d` ⭐ | 133866 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 124219 |
| `voipbl` | 119519 |
| `data_shield_full` | 115289 |
| `cbuijs_accomplist` | 111236 |
| `scriptzteam_tor_snowflake_collector` | 110428 |
| `shadowwhisperer_threats_uncl` | 101940 |
| `abuseipdb_axllent` | 88676 |
| `sky_poppy_recent` | 79971 |
| `fadouse_malware` | 79739 |
| `4ip_high_security` | 73826 |
| `configserverapps_service_blocklists_blacklist_all` | 72125 |
| `shadowwhisperer_scanners` | 70596 |
| `netmountains_blocklist` | 70267 |
| `claudiusdecimius_threatfox` | 65802 |
| `dhrinkino_honeysec` | 60551 |
| `kyos0109_bad_bad_ips` | 58380 |
| `cve_exploit_ips.txt` | 57871 |
| `mead_informatica_ioc` | 57697 |
| `rtbh_com_tr` ⭐ | 51463 |
| `dataplane_proto41` ⭐ | 50482 |
| `interserver` | 50299 |
| `webgenium_blacklist` | 48669 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44286 |
| `threatslist_paloalto_edl` ⭐ | 44077 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `configserverapps_service_blocklists_sip_365d` | 38612 |
| `hagezi_tif_cdn` | 37683 |
| `knock_knock_month` | 37542 |
| `shadowwhisperer_probes` | 36180 |
| `bancodebogotaint_blacklist` | 35923 |
| `dataplane_telnetlogin` ⭐ | 35793 |
| `configserverapps_service_blocklists_rdp_365d` | 35309 |
| `zerof_ipextractor` | 33739 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32775 |
| `threat_live` ⭐ | 32198 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30093 |
| `freakuency_threatfeed` | 28357 |
| `bgrimm_github_cybersec_ioc` | 27148 |
| `dataplane_sshclient` ⭐ | 26931 |
| `offensiveaihunter_offensiveaihunter_github_io` | 26124 |
| `blocklist_de_all` ⭐ | 25707 |
| `blocklist_de_export` ⭐ | 25707 |
| `agent6_6_6_wordpress_login_blocklist` | 23492 |
| `agp_inf_rst_public` | 23461 |
| `c2intel_unverified_30d` | 23082 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20958 |
| `oktayalver_siberkapan_list` | 20638 |
| `honigtopf_ips.txt` | 20488 |
| `shadowwhisperer_threats` | 20176 |
| `usom_ips` | 19575 |
| `fadouse_botnet` | 19541 |
| `claudiusdecimius_ics_ip` | 19526 |
| `configserverapps_service_blocklists_vnc_365d` | 19275 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18977 |
| `urlhaus_agh` ⭐ | 18679 |
| `configserverapps_service_blocklists_smtp_365d` | 17567 |
| `firehol_level2` ⭐ | 17322 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16363 |
| `threatview_high_conf` ⭐ | 16268 |
| `araskargo_ioas` | 16183 |
| `jmobastos_bug_free_broccoli` | 15616 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `akedasbt_ioc` | 14823 |
| `dataplane_sshpwauth` ⭐ | 14340 |
| `firehol_level3` ⭐ | 14085 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13476 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12461 |
| `heinsen_it_blocklist` | 12053 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11485 |
| `ustc_blacklist` | 10954 |
| `cercatrova21_blocklist` | 10927 |
| `herrbischoff_ipbl` | 10736 |
| `dataplane_dnsrd` ⭐ | 10562 |
| `reputation_blacklist.txt` | 9978 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9629 |
| `zikmadol_trapline_ioc` ⭐ | 9619 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc_indicators` | 9425 |
| `blu_teams_bloqueos` | 9205 |
| `abuseipdb_score100` ⭐ | 9098 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `icdat30s_paloalto_edl` | 8952 |
| `crowdsec_ssh` ⭐ | 8948 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8730 |
| `pgl_yoyo_adservers` | 8622 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8354 |
| `kpnsec_iplist` | 8338 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 7974 |
| `blawoblowa_blackened_ip_list` | 7344 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6913 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `dataplane_sipquery` ⭐ | 6755 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6418 |
| `1birdo_lyrebird_intel` ⭐ | 6255 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5940 |
| `verkombr_block_list_firewalls` | 5858 |
| `devil6_badips` | 5602 |
| `bsdly_pop3` | 5361 |
| `dataplane_ntpmode3` | 5324 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `blocklist_de_ssh` ⭐ | 5290 |
| `fadouse_rat` | 5286 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4803 |
| `zcsoc_az_zal_blocklist` | 4802 |
| `binary_defense` ⭐ | 4362 |
| `goredhell_blacklisted_ips` | 4327 |
| `s3nm_block_list` | 4078 |
| `dshield_daily_sources` | 4004 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `bobcom2_hestia_trap_catches` | 3774 |
| `dataplane_vncrfb` ⭐ | 3663 |
| `ipsum_level5` ⭐ | 3649 |
| `antanagit_antana_blacklist_ip` | 3277 |
| `f3csystems` | 3237 |
| `webcor_wb_ti_repo` | 3127 |
| `firehol_abusers_1d` ⭐ | 2955 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2687 |
| `proofsoc_iocs` | 2568 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2325 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2066 |
| `axians_support_fw_blocklist` | 1982 |
| `pourih_pfs_servers_list` | 1957 |
| `ssgsir_ssgs_zararl__ips` | 1908 |
| `danger_bruteforce` ⭐ | 1886 |
| `et_compromised` ⭐ | 1884 |
| `rutgers_drop` ⭐ | 1853 |
| `greensnow` ⭐ | 1823 |
| `fadouse_loader` | 1791 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1461 |
| `tkolaski_ans_blocked` | 1419 |
| `secarchferraroby00_kimengine_threat_feeds` | 1067 |
| `duesky_blocklist` | 1015 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 931 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 894 |
| `infra_infinetworks_badip` | 792 |
| `yanivil_home_threat_feed` | 764 |
| `dataplane_ntpmode7` ⭐ | 742 |
| `bsdly_traplist` | 741 |
| `facialwash_repot` | 733 |
| `lelabtechnique_listes` ⭐ | 680 |
| `vituperative_i2pplus` | 633 |
| `itsecuser1_bmblocklistioa` | 629 |
| `kubehive_net_blocklists` | 610 |
| `dataplane_ntpmode6` ⭐ | 595 |
| `fauzan_ship_it_brengsek_ip` | 580 |
| `gennadii75_sml_network_v2` | 519 |
| `lffdll_mikrotik` | 505 |
| `chezokid44_ip_block_list` | 483 |
| `dataplane_dnsrdany` ⭐ | 463 |
| `ipsum_level7` ⭐ | 440 |
| `fadouse_ransomware` | 373 |
| `dataplane_smtpdata` ⭐ | 359 |
| `germanyague_blocklist` | 357 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `ddrimus_http_threats` | 342 |
| `dataplane_sipregistration` ⭐ | 332 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 297 |
| `yuexuan_hfish` | 270 |
| `edanwong_ip_list` | 269 |
| `itorizinsumit01_spec_malicious_ip` | 254 |
| `pebblehost_hunter` | 219 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 218 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 218 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 209 |
| `demonrok_fail2ban_blacklist` | 208 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 193 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 174 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 168 |
| `c2_iplist` ⭐ | 116 |
| `securitylist1568_fortigate` | 76 |
| `dataplane_sipinvitation` ⭐ | 76 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 62 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 52 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
