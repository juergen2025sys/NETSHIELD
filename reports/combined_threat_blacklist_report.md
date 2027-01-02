# Combined Threat Blacklist Report

- Aktualisiert: **2027-01-02 07:17 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **12159682** IPs
- Stufe 2 (active, 30T + Conf≥60): **506424** IPs | herausgefiltert: 6843354 zu alt, 698206 Score<60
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
| `bitwire_ipblocklist` | 3796531 |
| `firehol_anonymous` ⭐ | 2850932 |
| `honeypot_ips.txt` | 2174343 |
| `magicteamc_bad_ips` | 1677441 |
| `socwexler_iocswexler` | 1047404 |
| `bot_detector_blacklist_ipv4.txt` | 1025784 |
| `risaro_checkrkn` | 625317 |
| `aptwatcher_aptwatch` | 596718 |
| `hydraraptor81_blocklistv4_ip_000` | 572226 |
| `risaro_checkrkn_blocklist` | 557489 |
| `ankaboot_source_email_open_data` | 494905 |
| `hydraraptor81_blocklistv4` | 445856 |
| `arnsec_cti_feed_black_list` | 432136 |
| `gazpitchy92_ip_blocklist` | 400515 |
| `configserverapps_service_blocklists_http_365d` | 384790 |
| `nerd_bl_scan` | 364973 |
| `threathive_blocklist` | 344878 |
| `sky_poppy_fwfeed` | 326664 |
| `honigtopf_2` | 302722 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299993 |
| `ufukart_blacklist` | 297253 |
| `configserverapps_service_blocklists_ftp_365d` | 279565 |
| `configserverapps_service_blocklists_telnet_365d` | 270680 |
| `sefinek_malicious` | 233702 |
| `blocklist_net_ua` ⭐ | 212694 |
| `abuseipdb_s100_30d` ⭐ | 202977 |
| `configserverapps_service_blocklists_ssh_365d` | 200185 |
| `netapi_compromised` | 196168 |
| `ipsum_master` | 173164 |
| `firehol_level4` | 168952 |
| `configserverapps_service_blocklists_abusers_30d` | 168947 |
| `stamparm_c2_ips` | 166998 |
| `nerd_bad_ips_med_conf` | 159913 |
| `nuug_pop3gropers` | 157990 |
| `icdat30s_paloalto_edl` | 149953 |
| `ultimate_hosts_ips0` | 144534 |
| `nerd_bl_login` | 140145 |
| `abuseipdb_s100_7d` ⭐ | 131577 |
| `romainmarcoux_outgoing_aa` | 131070 |
| `scriptzteam_tor_snowflake_collector` | 122669 |
| `bitwire_outbound` ⭐ | 122597 |
| `voipbl` | 122103 |
| `data_shield_full` | 118649 |
| `cbuijs_accomplist` | 111656 |
| `shadowwhisperer_threats_uncl` | 108633 |
| `bsdly_bruteforcers` | 96508 |
| `abuseipdb_axllent` | 89754 |
| `fadouse_malware` | 80795 |
| `sky_poppy_recent` | 77993 |
| `rix4uni_resolvers` | 73422 |
| `configserverapps_service_blocklists_blacklist_all` | 70757 |
| `4ip_high_security` | 70685 |
| `shadowwhisperer_scanners` | 70657 |
| `claudiusdecimius_threatfox` | 69091 |
| `netmountains_blocklist` | 66698 |
| `dhrinkino_honeysec` | 61401 |
| `cve_exploit_ips.txt` | 60853 |
| `mead_informatica_ioc` | 58864 |
| `akedasbt_ioc` | 50792 |
| `dataplane_proto41` ⭐ | 49253 |
| `safe_decision_blocked_ips` | 48548 |
| `webgenium_blacklist` | 48227 |
| `rtbh_com_tr` ⭐ | 47813 |
| `razorlabs_blacklist` | 44827 |
| `threatslist_paloalto_edl` ⭐ | 44134 |
| `configserverapps_service_blocklists_sip_365d` | 41351 |
| `romain_marcoux` | 40000 |
| `hagezi_tif_cdn` | 38881 |
| `knock_knock_month` | 37123 |
| `nwiecz_c2intelfeedsfgt` | 36989 |
| `configserverapps_service_blocklists_rdp_365d` | 36689 |
| `shadowwhisperer_probes` | 36284 |
| `bancodebogotaint_blacklist` | 36021 |
| `dataplane_telnetlogin` ⭐ | 34013 |
| `cypher139_ipblacklist` | 33080 |
| `criticalpathsecurity_public_intelligence_feeds` | 32813 |
| `threat_live` ⭐ | 32801 |
| `dataplane_sshclient` ⭐ | 32680 |
| `freakuency_threatfeed` | 31603 |
| `cntmd_networksecurity_blacklisted_ip` | 30959 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `zerof_ipextractor` | 29385 |
| `offensiveaihunter_offensiveaihunter_github_io` | 28491 |
| `bgrimm_github_cybersec_ioc` | 27534 |
| `dataplane_dnsrd` ⭐ | 26463 |
| `sykt_org_threat_ip_list` | 25904 |
| `blocklist_de_export` ⭐ | 24437 |
| `blocklist_de_all` ⭐ | 24437 |
| `agp_inf_rst_public` | 23791 |
| `agent6_6_6_wordpress_login_blocklist` | 23504 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22551 |
| `oertle_ip_blocklist` | 22044 |
| `araskargo_ioas` | 21856 |
| `fadouse_c2` | 21811 |
| `auss_knf_ioc_blocklist` | 21460 |
| `shadowwhisperer_threats` | 21008 |
| `fadouse_botnet` | 20401 |
| `dataplane_sshpwauth` ⭐ | 19963 |
| `lokadns_tik` | 19949 |
| `usom_ips` | 19824 |
| `oktayalver_siberkapan_list` | 19813 |
| `configserverapps_service_blocklists_vnc_365d` | 19658 |
| `claudiusdecimius_ics_ip` | 19616 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 19169 |
| `urlhaus_agh` ⭐ | 19122 |
| `honigtopf_ips.txt` | 18903 |
| `configserverapps_service_blocklists_smtp_365d` | 17859 |
| `firehol_level2` ⭐ | 17082 |
| `emth361h_honeypot_iocs` | 16932 |
| `secopsovl_ioc` | 16794 |
| `dataplane_dnsrdany` ⭐ | 16359 |
| `jmobastos_bug_free_broccoli` | 15676 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `threatview_high_conf` ⭐ | 15397 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `tuckernet_blocklists_tor_ip` | 13977 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13970 |
| `firehol_level3` ⭐ | 13910 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `herrbischoff_ipbl` | 12806 |
| `enapor_fortigate_feeds` | 12757 |
| `heinsen_it_blocklist` | 12327 |
| `cercatrova21_blocklist` | 11825 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11800 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `zikmadol_trapline_ioc` ⭐ | 10583 |
| `dataplane_smtpgreet` | 10520 |
| `crowdsec_ssh` ⭐ | 10220 |
| `zikmadol_trapline_ioc_indicators` | 10060 |
| `reputation_blacklist.txt` | 9980 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `blu_teams_bloqueos` | 9657 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `craneit_banned_ip_list` | 9563 |
| `dataplane_dnsversion` ⭐ | 9360 |
| `serp07_dude_blacklist` | 8956 |
| `abuseipdb_score100` ⭐ | 8866 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `ustc_blacklist` | 8778 |
| `pgl_yoyo_adservers` | 8622 |
| `kpnsec_iplist` | 8549 |
| `tweetfeed_ips.txt` | 8528 |
| `proshiba_research_bench` | 8212 |
| `viriback_c2` | 8187 |
| `blawoblowa_blackened_ip_list` | 8044 |
| `cbuijs_accomplist_adblock_ip_v2` | 7884 |
| `dataplane_sipquery` ⭐ | 7525 |
| `cloudlvadmin_alert_cert_il` | 7093 |
| `neo_wabow_security_blocklist` | 6962 |
| `0x1_so_honeypot_blocklist` | 6934 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `1birdo_lyrebird_intel` ⭐ | 6703 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6484 |
| `fit_max_iplists` | 6127 |
| `devil6_badips` | 6066 |
| `verkombr_block_list_firewalls` | 6062 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5955 |
| `bobcom2_hestia_trap_catches` | 5765 |
| `blocklist_de_ssh` ⭐ | 5476 |
| `antanagit_antana_blacklist_ip` | 5381 |
| `fadouse_rat` | 5373 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5269 |
| `dataplane_ntpmode3` | 5213 |
| `zcsoc_az_zal_blocklist` | 4825 |
| `ipsum_level5` ⭐ | 4749 |
| `bsdly_pop3` | 4594 |
| `goredhell_blacklisted_ips` | 4329 |
| `sroel0fs_syn_ip_blocklist` | 4097 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `dshield_daily_sources` | 3772 |
| `interserver` | 3590 |
| `kusa_it_ban_list` | 3491 |
| `pourih_pfs_servers_list` | 3342 |
| `dataplane_vncrfb` ⭐ | 3338 |
| `f3csystems` | 3220 |
| `firehol_abusers_1d` ⭐ | 3211 |
| `webcor_wb_ti_repo` | 3136 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2978 |
| `proofsoc_iocs` | 2582 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2359 |
| `cristianmvper_forti_blacklists` | 2191 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2091 |
| `axians_support_fw_blocklist` | 1983 |
| `ssgsir_ssgs_zararl__ips` | 1979 |
| `et_compromised` ⭐ | 1972 |
| `rix_it_fg_internal_blocklist` | 1960 |
| `danger_bruteforce` ⭐ | 1944 |
| `rutgers_drop` ⭐ | 1937 |
| `fadouse_loader` | 1886 |
| `dataplane_dnstcp` ⭐ | 1542 |
| `infosecuniversity_block_list` | 1482 |
| `tkolaski_ans_blocked` | 1438 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1124 |
| `duesky_blocklist` | 1115 |
| `secarchferraroby00_kimengine_threat_feeds` | 1088 |
| `kubehive_net_blocklists` | 1000 |
| `bsdly_traplist` | 980 |
| `shofu_ipfeeds_ipfeeds` | 964 |
| `infra_infinetworks_badip` | 900 |
| `yanivil_home_threat_feed` | 823 |
| `pebblehost_hunter` | 786 |
| `chezokid44_ip_block_list` | 772 |
| `dataplane_ntpmode7` ⭐ | 717 |
| `itsecuser1_bmblocklistioa` | 684 |
| `fauzan_ship_it_brengsek_ip` | 654 |
| `vituperative_i2pplus` | 637 |
| `olizimmermann_decoyra_threatfeed` | 628 |
| `lelabtechnique_listes` ⭐ | 626 |
| `dataplane_ntpmode6` ⭐ | 606 |
| `gennadii75_sml_network_v2` | 561 |
| `ipsum_level7` ⭐ | 519 |
| `haydoso77_honeypot_project` | 516 |
| `project_ut_intellicious` | 510 |
| `germanyague_blocklist` | 475 |
| `lffdll_mikrotik` | 436 |
| `c2_iplist` ⭐ | 407 |
| `binary_defense` ⭐ | 382 |
| `fadouse_ransomware` | 376 |
| `dataplane_sipregistration` ⭐ | 360 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 352 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 339 |
| `ddrimus_http_threats` | 324 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 314 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 298 |
| `itorizinsumit01_spec_malicious_ip` | 289 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 283 |
| `edanwong_ip_list` | 269 |
| `dataplane_smtpdata` ⭐ | 269 |
| `demonrok_fail2ban_blacklist` | 253 |
| `fadouse_worm` | 218 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 134 |
| `dataplane_sipinvitation` ⭐ | 123 |
| `securitylist1568_fortigate` | 73 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 67 |
| `dkt69_storage` | 63 |
| `yuexuan_hfish` | 57 |
| `turntuptechnologies_iocs` | 46 |
| `tn3w_opendata` ⭐ | 0 |
| `isc_webscanner` | 0 |
| `greensnow` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
