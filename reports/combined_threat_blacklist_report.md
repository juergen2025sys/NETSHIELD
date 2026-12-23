# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-23 12:14 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11560337** IPs
- Stufe 2 (active, 30T + Conf≥60): **614717** IPs | herausgefiltert: 6823851 zu alt, 557004 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
  - `danger_bruteforce` = `et_compromised`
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
| `hezhidong_scanguard` | eingefroren seit 21 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3757395 |
| `firehol_anonymous` ⭐ | 2821061 |
| `honeypot_ips.txt` | 2155455 |
| `magicteamc_bad_ips` | 1646810 |
| `bot_detector_blacklist_ipv4.txt` | 1265954 |
| `socwexler_iocswexler` | 1022190 |
| `aptwatcher_aptwatch` | 602361 |
| `risaro_checkrkn` | 535016 |
| `ankaboot_source_email_open_data` | 495706 |
| `honigtopf_2` | 482945 |
| `risaro_checkrkn_blocklist` | 482028 |
| `isc_webscanner` | 439005 |
| `arnsec_cti_feed_black_list` | 425632 |
| `gazpitchy92_ip_blocklist` | 395341 |
| `nerd_bl_scan` | 382448 |
| `configserverapps_service_blocklists_http_365d` | 367931 |
| `sky_poppy_fwfeed` | 322387 |
| `threathive_blocklist` | 302270 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278849 |
| `ufukart_blacklist` | 276796 |
| `configserverapps_service_blocklists_telnet_365d` | 262421 |
| `sefinek_malicious` | 232697 |
| `stamparm_c2_ips` | 215435 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 212137 |
| `blocklist_net_ua` ⭐ | 207996 |
| `abuseipdb_s100_30d` ⭐ | 196055 |
| `configserverapps_service_blocklists_ssh_365d` | 184018 |
| `configserverapps_service_blocklists_abusers_30d` | 168856 |
| `firehol_level4` | 164597 |
| `nuug_pop3gropers` | 157901 |
| `ipsum_master` | 156132 |
| `nerd_bl_login` | 152886 |
| `nerd_bad_ips_med_conf` | 147414 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 140401 |
| `abuseipdb_s100_7d` ⭐ | 131111 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 122927 |
| `voipbl` | 118785 |
| `data_shield_full` | 114234 |
| `cbuijs_accomplist` | 111065 |
| `scriptzteam_tor_snowflake_collector` | 103986 |
| `shadowwhisperer_threats_uncl` | 99833 |
| `abuseipdb_axllent` | 85682 |
| `sky_poppy_recent` | 83164 |
| `fadouse_malware` | 79293 |
| `4ip_high_security` | 79047 |
| `configserverapps_service_blocklists_blacklist_all` | 75204 |
| `netmountains_blocklist` | 72956 |
| `shadowwhisperer_scanners` | 70524 |
| `akedasbt_ioc` | 66194 |
| `claudiusdecimius_threatfox` | 63205 |
| `dhrinkino_honeysec` | 60158 |
| `kyos0109_bad_bad_ips` | 59941 |
| `mead_informatica_ioc` | 57172 |
| `cve_exploit_ips.txt` | 55792 |
| `webgenium_blacklist` | 50553 |
| `dataplane_proto41` ⭐ | 49985 |
| `rtbh_com_tr` ⭐ | 48827 |
| `safe_decision_blocked_ips` | 48493 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 45137 |
| `razorlabs_blacklist` | 44053 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 39630 |
| `knock_knock_month` | 38059 |
| `hagezi_tif_cdn` | 37775 |
| `configserverapps_service_blocklists_sip_365d` | 37736 |
| `zerof_ipextractor` | 36445 |
| `shadowwhisperer_probes` | 36173 |
| `bancodebogotaint_blacklist` | 35902 |
| `configserverapps_service_blocklists_rdp_365d` | 34578 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32579 |
| `threat_live` ⭐ | 32008 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30317 |
| `blocklist_de_export` ⭐ | 29648 |
| `blocklist_de_all` ⭐ | 29648 |
| `freakuency_threatfeed` | 27337 |
| `dataplane_sshclient` ⭐ | 27171 |
| `bgrimm_github_cybersec_ioc` | 26959 |
| `interserver` | 26958 |
| `c2intel_unverified_30d` | 23794 |
| `agent6_6_6_wordpress_login_blocklist` | 23485 |
| `agp_inf_rst_public` | 23306 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `firehol_level2` ⭐ | 20653 |
| `fadouse_c2` | 20622 |
| `oktayalver_siberkapan_list` | 20326 |
| `threatview_high_conf` ⭐ | 19688 |
| `claudiusdecimius_ics_ip` | 19500 |
| `shadowwhisperer_threats` | 19343 |
| `usom_ips` | 19310 |
| `fadouse_botnet` | 19197 |
| `configserverapps_service_blocklists_vnc_365d` | 19050 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18877 |
| `honigtopf_ips.txt` | 18635 |
| `urlhaus_agh` ⭐ | 18460 |
| `configserverapps_service_blocklists_smtp_365d` | 17348 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16150 |
| `jmobastos_bug_free_broccoli` | 15615 |
| `cinsscore` ⭐ | 14999 |
| `cinsarmy` ⭐ | 14999 |
| `firehol_level3` ⭐ | 14225 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `dataplane_sshpwauth` ⭐ | 13893 |
| `tuckernet_blocklists_tor_ip` | 13152 |
| `dataplane_smtpgreet` | 12982 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `heinsen_it_blocklist` | 11627 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11373 |
| `herrbischoff_ipbl` | 11327 |
| `dataplane_dnsrd` ⭐ | 11087 |
| `cercatrova21_blocklist` | 10603 |
| `dataplane_dnsversion` ⭐ | 10239 |
| `reputation_blacklist.txt` | 9983 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `icdat30s_paloalto_edl` | 9800 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `blu_teams_bloqueos` | 9205 |
| `ustc_blacklist` | 9183 |
| `zikmadol_trapline_ioc` ⭐ | 9145 |
| `abuseipdb_score100` ⭐ | 9036 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `zikmadol_trapline_ioc_indicators` | 8963 |
| `crowdsec_ssh` ⭐ | 8830 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8634 |
| `araskargo_ioas` | 8532 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8238 |
| `kpnsec_iplist` | 8230 |
| `proshiba_research_bench` | 8167 |
| `viriback_c2` | 8148 |
| `cbuijs_accomplist_adblock_ip_v2` | 7883 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7275 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `blawoblowa_blackened_ip_list` | 7068 |
| `neo_wabow_security_blocklist` | 6902 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `1birdo_lyrebird_intel` ⭐ | 6402 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6389 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5938 |
| `verkombr_block_list_firewalls` | 5708 |
| `dataplane_ntpmode3` | 5629 |
| `devil6_badips` | 5380 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `bsdly_pop3` | 5264 |
| `fadouse_rat` | 5251 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 4850 |
| `pourih_pfs_servers_list` | 4794 |
| `zcsoc_az_zal_blocklist` | 4787 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3891 |
| `ipsum_level5` ⭐ | 3866 |
| `dshield_daily_sources` | 3539 |
| `binary_defense` ⭐ | 3534 |
| `firehol_abusers_1d` ⭐ | 3474 |
| `f3csystems` | 3182 |
| `webcor_wb_ti_repo` | 3126 |
| `dataplane_vncrfb` ⭐ | 3053 |
| `bobcom2_hestia_trap_catches` | 2888 |
| `greensnow` ⭐ | 2701 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2560 |
| `proofsoc_iocs` | 2558 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2298 |
| `rutgers_drop` ⭐ | 2142 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2052 |
| `axians_support_fw_blocklist` | 1980 |
| `danger_bruteforce` ⭐ | 1907 |
| `antanagit_antana_blacklist_ip` | 1845 |
| `et_compromised` ⭐ | 1845 |
| `ssgsir_ssgs_zararl__ips` | 1771 |
| `fadouse_loader` | 1720 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1450 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1061 |
| `duesky_blocklist` | 1002 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 826 |
| `infra_infinetworks_badip` | 777 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 725 |
| `lelabtechnique_listes` ⭐ | 645 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 620 |
| `dataplane_ntpmode6` ⭐ | 599 |
| `fauzan_ship_it_brengsek_ip` | 570 |
| `bsdly_traplist` | 556 |
| `gennadii75_sml_network_v2` | 487 |
| `olizimmermann_decoyra_threatfeed` | 475 |
| `kubehive_net_blocklists` | 471 |
| `lffdll_mikrotik` | 449 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 409 |
| `dataplane_dnsrdany` ⭐ | 403 |
| `ipsum_level7` ⭐ | 402 |
| `dataplane_smtpdata` ⭐ | 396 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 354 |
| `ddrimus_http_threats` | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 313 |
| `chezokid44_ip_block_list` | 307 |
| `blocklist_de_strongips` ⭐ | 284 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 252 |
| `yuexuan_hfish` | 231 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `pebblehost_hunter` | 219 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 206 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 190 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 179 |
| `c2_iplist` ⭐ | 106 |
| `dataplane_sipinvitation` ⭐ | 88 |
| `securitylist1568_fortigate` | 72 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `turntuptechnologies_iocs` | 58 |
| `carebigon_threat_feeds_iocs` | 45 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
