# Combined Threat Blacklist Report

- Aktualisiert: **2027-01-01 18:19 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **12178599** IPs
- Stufe 2 (active, 30T + Conf≥60): **528484** IPs | herausgefiltert: 6847788 zu alt, 689177 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **9**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_botnet` = `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `hezhidong_scanguard` | eingefroren seit 30 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `kotivahdit_blocklist` | eingefroren seit 26 Tagen | https://raw.githubusercontent.com/kotivahdit/blocklist/HEAD/ipv4-all-7d.csv |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |
| `toxyl_ossh_swarm_wordlists` | eingefroren seit 23 Tagen | https://raw.githubusercontent.com/toxyl/ossh-swarm-wordlists/HEAD/hosts-3m.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3805758 |
| `firehol_anonymous` ⭐ | 2850932 |
| `honeypot_ips.txt` | 2170112 |
| `magicteamc_bad_ips` | 1675343 |
| `socwexler_iocswexler` | 1047404 |
| `bot_detector_blacklist_ipv4.txt` | 1022637 |
| `risaro_checkrkn` | 621381 |
| `aptwatcher_aptwatch` | 596718 |
| `hydraraptor81_blocklistv4_ip_000` | 572226 |
| `risaro_checkrkn_blocklist` | 554863 |
| `ankaboot_source_email_open_data` | 495091 |
| `threathive_blocklist` | 476689 |
| `isc_webscanner` | 450959 |
| `hydraraptor81_blocklistv4` | 445856 |
| `arnsec_cti_feed_black_list` | 434932 |
| `configserverapps_service_blocklists_http_365d` | 383873 |
| `gazpitchy92_ip_blocklist` | 378155 |
| `nerd_bl_scan` | 364864 |
| `sky_poppy_fwfeed` | 326429 |
| `honigtopf_2` | 316045 |
| `ufukart_blacklist` | 301618 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299993 |
| `configserverapps_service_blocklists_ftp_365d` | 279488 |
| `configserverapps_service_blocklists_telnet_365d` | 270120 |
| `sefinek_malicious` | 233645 |
| `blocklist_net_ua` ⭐ | 212210 |
| `abuseipdb_s100_30d` ⭐ | 203251 |
| `configserverapps_service_blocklists_ssh_365d` | 199489 |
| `netapi_compromised` | 196166 |
| `ipsum_master` | 173111 |
| `configserverapps_service_blocklists_abusers_30d` | 169072 |
| `firehol_level4` | 168952 |
| `stamparm_c2_ips` | 166998 |
| `nerd_bad_ips_med_conf` | 163990 |
| `nuug_pop3gropers` | 157986 |
| `icdat30s_paloalto_edl` | 149953 |
| `ultimate_hosts_ips0` | 144533 |
| `nerd_bl_login` | 141113 |
| `abuseipdb_s100_7d` ⭐ | 133465 |
| `romainmarcoux_outgoing_aa` | 131070 |
| `bitwire_outbound` ⭐ | 124299 |
| `voipbl` | 121956 |
| `scriptzteam_tor_snowflake_collector` | 121721 |
| `data_shield_full` | 118418 |
| `cbuijs_accomplist` | 111656 |
| `shadowwhisperer_threats_uncl` | 108177 |
| `bsdly_bruteforcers` | 96429 |
| `abuseipdb_axllent` | 89360 |
| `fadouse_malware` | 80741 |
| `sky_poppy_recent` | 77993 |
| `4ip_high_security` | 73473 |
| `rix4uni_resolvers` | 73419 |
| `configserverapps_service_blocklists_blacklist_all` | 71301 |
| `shadowwhisperer_scanners` | 70645 |
| `claudiusdecimius_threatfox` | 68827 |
| `netmountains_blocklist` | 68058 |
| `dhrinkino_honeysec` | 61341 |
| `cve_exploit_ips.txt` | 60852 |
| `mead_informatica_ioc` | 58862 |
| `dataplane_proto41` ⭐ | 49417 |
| `akedasbt_ioc` | 49219 |
| `rtbh_com_tr` ⭐ | 49163 |
| `webgenium_blacklist` | 48555 |
| `safe_decision_blocked_ips` | 48548 |
| `razorlabs_blacklist` | 44815 |
| `threatslist_paloalto_edl` ⭐ | 44134 |
| `configserverapps_service_blocklists_sip_365d` | 41152 |
| `romain_marcoux` | 40000 |
| `hagezi_tif_cdn` | 38881 |
| `knock_knock_month` | 36794 |
| `nwiecz_c2intelfeedsfgt` | 36767 |
| `configserverapps_service_blocklists_rdp_365d` | 36589 |
| `shadowwhisperer_probes` | 36271 |
| `bancodebogotaint_blacklist` | 36021 |
| `dataplane_telnetlogin` ⭐ | 34157 |
| `threat_live` ⭐ | 33092 |
| `cypher139_ipblacklist` | 33080 |
| `dataplane_sshclient` ⭐ | 32825 |
| `criticalpathsecurity_public_intelligence_feeds` | 32813 |
| `freakuency_threatfeed` | 31490 |
| `cntmd_networksecurity_blacklisted_ip` | 30959 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `zerof_ipextractor` | 29515 |
| `offensiveaihunter_offensiveaihunter_github_io` | 28409 |
| `bgrimm_github_cybersec_ioc` | 27514 |
| `dataplane_dnsrd` ⭐ | 26412 |
| `sykt_org_threat_ip_list` | 26189 |
| `blocklist_de_all` ⭐ | 24441 |
| `blocklist_de_export` ⭐ | 24440 |
| `agp_inf_rst_public` | 23745 |
| `agent6_6_6_wordpress_login_blocklist` | 23496 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22628 |
| `oertle_ip_blocklist` | 22044 |
| `fadouse_c2` | 21781 |
| `araskargo_ioas` | 21730 |
| `auss_knf_ioc_blocklist` | 21201 |
| `shadowwhisperer_threats` | 20851 |
| `lokadns_tik` | 20515 |
| `fadouse_botnet` | 20371 |
| `dataplane_sshpwauth` ⭐ | 20136 |
| `usom_ips` | 19824 |
| `configserverapps_service_blocklists_vnc_365d` | 19633 |
| `claudiusdecimius_ics_ip` | 19616 |
| `oktayalver_siberkapan_list` | 19546 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 19169 |
| `urlhaus_agh` ⭐ | 19132 |
| `honigtopf_ips.txt` | 18140 |
| `configserverapps_service_blocklists_smtp_365d` | 17843 |
| `emth361h_honeypot_iocs` | 16835 |
| `secopsovl_ioc` | 16794 |
| `firehol_level2` ⭐ | 16560 |
| `dataplane_dnsrdany` ⭐ | 16363 |
| `jmobastos_bug_free_broccoli` | 15675 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `threatview_high_conf` ⭐ | 15599 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 13991 |
| `tuckernet_blocklists_tor_ip` | 13977 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13970 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12757 |
| `cercatrova21_blocklist` | 12396 |
| `heinsen_it_blocklist` | 12323 |
| `herrbischoff_ipbl` | 12250 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11780 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `dataplane_smtpgreet` | 10577 |
| `zikmadol_trapline_ioc` ⭐ | 10482 |
| `reputation_blacklist.txt` | 9986 |
| `zikmadol_trapline_ioc_indicators` | 9966 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `crowdsec_ssh` ⭐ | 9874 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `craneit_banned_ip_list` | 9563 |
| `dataplane_dnsversion` ⭐ | 9424 |
| `ustc_blacklist` | 9236 |
| `blu_teams_bloqueos` | 9203 |
| `abuseipdb_score100` ⭐ | 9046 |
| `serp07_dude_blacklist` | 8935 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8622 |
| `kpnsec_iplist` | 8528 |
| `tweetfeed_ips.txt` | 8528 |
| `proshiba_research_bench` | 8212 |
| `viriback_c2` | 8182 |
| `blawoblowa_blackened_ip_list` | 7941 |
| `cbuijs_accomplist_adblock_ip_v2` | 7884 |
| `dataplane_sipquery` ⭐ | 7404 |
| `cloudlvadmin_alert_cert_il` | 7093 |
| `neo_wabow_security_blocklist` | 6956 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `0x1_so_honeypot_blocklist` | 6832 |
| `1birdo_lyrebird_intel` ⭐ | 6651 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6476 |
| `fit_max_iplists` | 6119 |
| `verkombr_block_list_firewalls` | 6054 |
| `devil6_badips` | 6002 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5955 |
| `bobcom2_hestia_trap_catches` | 5529 |
| `fadouse_rat` | 5368 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `antanagit_antana_blacklist_ip` | 5291 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5269 |
| `blocklist_de_ssh` ⭐ | 5113 |
| `dataplane_ntpmode3` | 5083 |
| `zcsoc_az_zal_blocklist` | 4825 |
| `bsdly_pop3` | 4594 |
| `ipsum_level5` ⭐ | 4392 |
| `goredhell_blacklisted_ips` | 4329 |
| `dshield_daily_sources` | 4164 |
| `sroel0fs_syn_ip_blocklist` | 4085 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `interserver` | 3540 |
| `kusa_it_ban_list` | 3491 |
| `dataplane_vncrfb` ⭐ | 3489 |
| `pourih_pfs_servers_list` | 3286 |
| `f3csystems` | 3221 |
| `firehol_abusers_1d` ⭐ | 3211 |
| `webcor_wb_ti_repo` | 3136 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2960 |
| `proofsoc_iocs` | 2582 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2359 |
| `cristianmvper_forti_blacklists` | 2191 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `rix_it_fg_internal_blocklist` | 2136 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2087 |
| `axians_support_fw_blocklist` | 1983 |
| `et_compromised` ⭐ | 1972 |
| `ssgsir_ssgs_zararl__ips` | 1950 |
| `danger_bruteforce` ⭐ | 1944 |
| `fadouse_loader` | 1863 |
| `rutgers_drop` ⭐ | 1610 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1481 |
| `tkolaski_ans_blocked` | 1437 |
| `duesky_blocklist` | 1121 |
| `secarchferraroby00_kimengine_threat_feeds` | 1088 |
| `bsdly_traplist` | 975 |
| `shofu_ipfeeds_ipfeeds` | 964 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 948 |
| `infra_infinetworks_badip` | 900 |
| `kubehive_net_blocklists` | 870 |
| `binary_defense` ⭐ | 828 |
| `yanivil_home_threat_feed` | 823 |
| `chezokid44_ip_block_list` | 763 |
| `pebblehost_hunter` | 729 |
| `dataplane_ntpmode7` ⭐ | 713 |
| `itsecuser1_bmblocklistioa` | 684 |
| `fauzan_ship_it_brengsek_ip` | 648 |
| `vituperative_i2pplus` | 637 |
| `lelabtechnique_listes` ⭐ | 628 |
| `olizimmermann_decoyra_threatfeed` | 612 |
| `dataplane_ntpmode6` ⭐ | 604 |
| `gennadii75_sml_network_v2` | 555 |
| `haydoso77_honeypot_project` | 516 |
| `project_ut_intellicious` | 510 |
| `ipsum_level7` ⭐ | 477 |
| `germanyague_blocklist` | 467 |
| `lffdll_mikrotik` | 427 |
| `c2_iplist` ⭐ | 415 |
| `fadouse_ransomware` | 375 |
| `dataplane_sipregistration` ⭐ | 356 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 352 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 339 |
| `ddrimus_http_threats` | 326 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 310 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 298 |
| `itorizinsumit01_spec_malicious_ip` | 287 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 283 |
| `dataplane_smtpdata` ⭐ | 274 |
| `edanwong_ip_list` | 269 |
| `demonrok_fail2ban_blacklist` | 247 |
| `fadouse_worm` | 216 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 130 |
| `dataplane_sipinvitation` ⭐ | 125 |
| `securitylist1568_fortigate` | 75 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 67 |
| `dkt69_storage` | 62 |
| `yuexuan_hfish` | 59 |
| `turntuptechnologies_iocs` | 49 |
| `tn3w_opendata` ⭐ | 0 |
| `greensnow` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
