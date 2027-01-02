# Combined Threat Blacklist Report

- Aktualisiert: **2027-01-02 23:01 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **12102787** IPs
- Stufe 2 (active, 30T + Conf≥60): **522114** IPs | herausgefiltert: 6842398 zu alt, 697990 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_botnet` = `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `risaro_checkrkn` = `risaro_checkrkn_blocklist`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `hezhidong_scanguard` | eingefroren seit 31 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `kotivahdit_blocklist` | eingefroren seit 27 Tagen | https://raw.githubusercontent.com/kotivahdit/blocklist/HEAD/ipv4-all-7d.csv |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |
| `toxyl_ossh_swarm_wordlists` | eingefroren seit 24 Tagen | https://raw.githubusercontent.com/toxyl/ossh-swarm-wordlists/HEAD/hosts-3m.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3798374 |
| `firehol_anonymous` ⭐ | 2851029 |
| `honeypot_ips.txt` | 2179735 |
| `magicteamc_bad_ips` | 1679219 |
| `socwexler_iocswexler` | 1049936 |
| `bot_detector_blacklist_ipv4.txt` | 1025368 |
| `risaro_checkrkn` | 634237 |
| `aptwatcher_aptwatch` | 594795 |
| `hydraraptor81_blocklistv4_ip_000` | 572226 |
| `risaro_checkrkn_blocklist` | 543994 |
| `ankaboot_source_email_open_data` | 494905 |
| `isc_webscanner` | 451250 |
| `hydraraptor81_blocklistv4` | 445856 |
| `arnsec_cti_feed_black_list` | 435822 |
| `configserverapps_service_blocklists_http_365d` | 385799 |
| `gazpitchy92_ip_blocklist` | 372372 |
| `nerd_bl_scan` | 364753 |
| `threathive_blocklist` | 354179 |
| `honigtopf_2` | 327893 |
| `sky_poppy_fwfeed` | 326833 |
| `ufukart_blacklist` | 302604 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299993 |
| `configserverapps_service_blocklists_ftp_365d` | 279628 |
| `configserverapps_service_blocklists_telnet_365d` | 271174 |
| `sefinek_malicious` | 233807 |
| `blocklist_net_ua` ⭐ | 213036 |
| `abuseipdb_s100_30d` ⭐ | 204284 |
| `configserverapps_service_blocklists_ssh_365d` | 200886 |
| `netapi_compromised` | 195374 |
| `ipsum_master` | 173164 |
| `firehol_level4` | 169468 |
| `configserverapps_service_blocklists_abusers_30d` | 168647 |
| `stamparm_c2_ips` | 167003 |
| `nuug_pop3gropers` | 157997 |
| `nerd_bad_ips_med_conf` | 149124 |
| `ultimate_hosts_ips0` | 144534 |
| `nerd_bl_login` | 139641 |
| `abuseipdb_s100_7d` ⭐ | 133387 |
| `romainmarcoux_outgoing_aa` | 131070 |
| `scriptzteam_tor_snowflake_collector` | 124050 |
| `bitwire_outbound` ⭐ | 122556 |
| `voipbl` | 122241 |
| `data_shield_full` | 119546 |
| `cbuijs_accomplist` | 111717 |
| `shadowwhisperer_threats_uncl` | 108915 |
| `bsdly_bruteforcers` | 96738 |
| `abuseipdb_axllent` | 91076 |
| `fadouse_malware` | 80901 |
| `sky_poppy_recent` | 77792 |
| `rix4uni_resolvers` | 73414 |
| `4ip_high_security` | 73282 |
| `configserverapps_service_blocklists_blacklist_all` | 70757 |
| `shadowwhisperer_scanners` | 70664 |
| `netmountains_blocklist` | 69735 |
| `claudiusdecimius_threatfox` | 69334 |
| `dhrinkino_honeysec` | 61401 |
| `cve_exploit_ips.txt` | 61101 |
| `mead_informatica_ioc` | 59525 |
| `akedasbt_ioc` | 53526 |
| `dataplane_proto41` ⭐ | 49257 |
| `safe_decision_blocked_ips` | 48548 |
| `webgenium_blacklist` | 48227 |
| `rtbh_com_tr` ⭐ | 47164 |
| `threatslist_paloalto_edl` ⭐ | 44863 |
| `razorlabs_blacklist` | 44847 |
| `configserverapps_service_blocklists_sip_365d` | 41480 |
| `romain_marcoux` | 40000 |
| `hagezi_tif_cdn` | 39472 |
| `nwiecz_c2intelfeedsfgt` | 37032 |
| `knock_knock_month` | 36994 |
| `configserverapps_service_blocklists_rdp_365d` | 36824 |
| `shadowwhisperer_probes` | 36247 |
| `bancodebogotaint_blacklist` | 36021 |
| `dataplane_telnetlogin` ⭐ | 33844 |
| `threat_live` ⭐ | 33351 |
| `cypher139_ipblacklist` | 33144 |
| `criticalpathsecurity_public_intelligence_feeds` | 32813 |
| `dataplane_sshclient` ⭐ | 32743 |
| `freakuency_threatfeed` | 31706 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `cntmd_networksecurity_blacklisted_ip` | 30036 |
| `zerof_ipextractor` | 29390 |
| `offensiveaihunter_offensiveaihunter_github_io` | 28771 |
| `bgrimm_github_cybersec_ioc` | 27565 |
| `dataplane_dnsrd` ⭐ | 26550 |
| `sykt_org_threat_ip_list` | 25369 |
| `blocklist_de_export` ⭐ | 24235 |
| `blocklist_de_all` ⭐ | 24235 |
| `agp_inf_rst_public` | 23791 |
| `agent6_6_6_wordpress_login_blocklist` | 23510 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `honigtopf_ips.txt` | 22648 |
| `c2intel_unverified_30d` | 22275 |
| `araskargo_ioas` | 22143 |
| `oertle_ip_blocklist` | 22047 |
| `fadouse_c2` | 21887 |
| `auss_knf_ioc_blocklist` | 21777 |
| `shadowwhisperer_threats` | 21740 |
| `fadouse_botnet` | 20451 |
| `lokadns_tik` | 19851 |
| `usom_ips` | 19824 |
| `dataplane_sshpwauth` ⭐ | 19801 |
| `configserverapps_service_blocklists_vnc_365d` | 19765 |
| `oktayalver_siberkapan_list` | 19714 |
| `claudiusdecimius_ics_ip` | 19617 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 19197 |
| `urlhaus_agh` ⭐ | 19106 |
| `configserverapps_service_blocklists_smtp_365d` | 17900 |
| `emth361h_honeypot_iocs` | 16932 |
| `secopsovl_ioc` | 16795 |
| `firehol_level2` ⭐ | 16360 |
| `dataplane_dnsrdany` ⭐ | 16353 |
| `jmobastos_bug_free_broccoli` | 15677 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `threatview_high_conf` ⭐ | 15397 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `tuckernet_blocklists_tor_ip` | 14064 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13976 |
| `firehol_level3` ⭐ | 13906 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12757 |
| `cercatrova21_blocklist` | 12681 |
| `heinsen_it_blocklist` | 12329 |
| `herrbischoff_ipbl` | 12261 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11819 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `dataplane_smtpgreet` | 10876 |
| `zikmadol_trapline_ioc` ⭐ | 10701 |
| `crowdsec_ssh` ⭐ | 10404 |
| `zikmadol_trapline_ioc_indicators` | 10172 |
| `reputation_blacklist.txt` | 9974 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `icdat30s_paloalto_edl` | 9800 |
| `blu_teams_bloqueos` | 9676 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `craneit_banned_ip_list` | 9563 |
| `dataplane_dnsversion` ⭐ | 9356 |
| `serp07_dude_blacklist` | 8965 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `ustc_blacklist` | 8778 |
| `abuseipdb_score100` ⭐ | 8744 |
| `pgl_yoyo_adservers` | 8622 |
| `kpnsec_iplist` | 8549 |
| `tweetfeed_ips.txt` | 8533 |
| `blawoblowa_blackened_ip_list` | 8274 |
| `proshiba_research_bench` | 8212 |
| `viriback_c2` | 8190 |
| `dataplane_sipquery` ⭐ | 7546 |
| `cbuijs_accomplist_adblock_ip_v2` | 7119 |
| `cloudlvadmin_alert_cert_il` | 7093 |
| `0x1_so_honeypot_blocklist` | 7009 |
| `neo_wabow_security_blocklist` | 7005 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `1birdo_lyrebird_intel` ⭐ | 6703 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6484 |
| `fit_max_iplists` | 6131 |
| `devil6_badips` | 6119 |
| `verkombr_block_list_firewalls` | 6100 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5955 |
| `bobcom2_hestia_trap_catches` | 5945 |
| `antanagit_antana_blacklist_ip` | 5471 |
| `blocklist_de_ssh` ⭐ | 5395 |
| `fadouse_rat` | 5386 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5251 |
| `dataplane_ntpmode3` | 5206 |
| `zcsoc_az_zal_blocklist` | 4825 |
| `ipsum_level5` ⭐ | 4749 |
| `bsdly_pop3` | 4513 |
| `goredhell_blacklisted_ips` | 4331 |
| `sroel0fs_syn_ip_blocklist` | 4149 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `dshield_daily_sources` | 3772 |
| `interserver` | 3561 |
| `kusa_it_ban_list` | 3491 |
| `pourih_pfs_servers_list` | 3382 |
| `dataplane_vncrfb` ⭐ | 3346 |
| `f3csystems` | 3222 |
| `webcor_wb_ti_repo` | 3136 |
| `firehol_abusers_1d` ⭐ | 3052 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2996 |
| `proofsoc_iocs` | 2582 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2359 |
| `cristianmvper_forti_blacklists` | 2191 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `fadouse_stealer` | 2101 |
| `ssgsir_ssgs_zararl__ips` | 1987 |
| `axians_support_fw_blocklist` | 1983 |
| `greensnow` ⭐ | 1983 |
| `et_compromised` ⭐ | 1972 |
| `danger_bruteforce` ⭐ | 1948 |
| `fadouse_loader` | 1893 |
| `rutgers_drop` ⭐ | 1842 |
| `rix_it_fg_internal_blocklist` | 1841 |
| `dataplane_dnstcp` ⭐ | 1550 |
| `infosecuniversity_block_list` | 1482 |
| `tkolaski_ans_blocked` | 1436 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1257 |
| `duesky_blocklist` | 1111 |
| `secarchferraroby00_kimengine_threat_feeds` | 1092 |
| `kubehive_net_blocklists` | 1000 |
| `shofu_ipfeeds_ipfeeds` | 964 |
| `pebblehost_hunter` | 918 |
| `infra_infinetworks_badip` | 900 |
| `yanivil_home_threat_feed` | 834 |
| `chezokid44_ip_block_list` | 772 |
| `dataplane_ntpmode7` ⭐ | 698 |
| `itsecuser1_bmblocklistioa` | 684 |
| `fauzan_ship_it_brengsek_ip` | 656 |
| `olizimmermann_decoyra_threatfeed` | 654 |
| `vituperative_i2pplus` | 637 |
| `lelabtechnique_listes` ⭐ | 626 |
| `dataplane_ntpmode6` ⭐ | 605 |
| `bsdly_traplist` | 575 |
| `gennadii75_sml_network_v2` | 565 |
| `ipsum_level7` ⭐ | 519 |
| `haydoso77_honeypot_project` | 516 |
| `project_ut_intellicious` | 510 |
| `germanyague_blocklist` | 486 |
| `c2_iplist` ⭐ | 418 |
| `lffdll_mikrotik` | 416 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 387 |
| `binary_defense` ⭐ | 382 |
| `fadouse_ransomware` | 376 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 374 |
| `dataplane_sipregistration` ⭐ | 362 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 343 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 328 |
| `ddrimus_http_threats` | 324 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 314 |
| `itorizinsumit01_spec_malicious_ip` | 289 |
| `edanwong_ip_list` | 269 |
| `dataplane_smtpdata` ⭐ | 260 |
| `demonrok_fail2ban_blacklist` | 256 |
| `fadouse_worm` | 219 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 128 |
| `dataplane_sipinvitation` ⭐ | 123 |
| `securitylist1568_fortigate` | 78 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 68 |
| `dkt69_storage` | 63 |
| `yuexuan_hfish` | 59 |
| `turntuptechnologies_iocs` | 46 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
