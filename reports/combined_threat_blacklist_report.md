# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-17 06:59 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11290362** IPs
- Stufe 2 (active, 30T + Conf≥60): **562612** IPs | herausgefiltert: 6812403 zu alt, 497383 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **12**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `sky_poppy_fwfeed` = `sky_poppy_recent`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3760827 |
| `firehol_anonymous` ⭐ | 2829193 |
| `honeypot_ips.txt` | 2090873 |
| `magicteamc_bad_ips` | 1611579 |
| `bot_detector_blacklist_ipv4.txt` | 1123790 |
| `socwexler_iocswexler` | 1004714 |
| `aptwatcher_aptwatch` | 593484 |
| `ankaboot_source_email_open_data` | 495900 |
| `risaro_checkrkn` | 475726 |
| `isc_webscanner` | 448513 |
| `risaro_checkrkn_blocklist` | 424851 |
| `honigtopf_2` | 420674 |
| `arnsec_cti_feed_black_list` | 413826 |
| `nerd_bl_scan` | 379971 |
| `configserverapps_service_blocklists_http_365d` | 351233 |
| `gazpitchy92_ip_blocklist` | 342365 |
| `sky_poppy_fwfeed` | 319323 |
| `threathive_blocklist` | 317677 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 278324 |
| `ufukart_blacklist` | 264383 |
| `configserverapps_service_blocklists_telnet_365d` | 256566 |
| `sefinek_malicious` | 232069 |
| `stamparm_c2_ips` | 211394 |
| `netapi_compromised` | 203946 |
| `blocklist_net_ua` ⭐ | 201650 |
| `armor_64_rosenritter` | 194695 |
| `abuseipdb_s100_30d` ⭐ | 187165 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_ssh_365d` | 174273 |
| `configserverapps_service_blocklists_abusers_30d` | 169895 |
| `firehol_level4` | 160868 |
| `nuug_pop3gropers` | 157839 |
| `nerd_bl_login` | 153454 |
| `ipsum_master` | 150467 |
| `nerd_bad_ips_med_conf` | 147373 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 137422 |
| `romainmarcoux_outgoing_aa` | 122297 |
| `abuseipdb_s100_7d` ⭐ | 121280 |
| `voipbl` | 117764 |
| `bitwire_outbound` ⭐ | 113066 |
| `cbuijs_accomplist` | 110725 |
| `data_shield_full` | 107838 |
| `shadowwhisperer_threats_uncl` | 98096 |
| `scriptzteam_tor_snowflake_collector` | 94607 |
| `sky_poppy_recent` | 86992 |
| `abuseipdb_axllent` | 82034 |
| `fadouse_malware` | 78524 |
| `configserverapps_service_blocklists_blacklist_all` | 74460 |
| `4ip_high_security` | 72648 |
| `shadowwhisperer_scanners` | 70432 |
| `netmountains_blocklist` | 67224 |
| `dhrinkino_honeysec` | 59442 |
| `claudiusdecimius_threatfox` | 58576 |
| `mead_informatica_ioc` | 54752 |
| `webgenium_blacklist` | 54536 |
| `cve_exploit_ips.txt` | 51424 |
| `akedasbt_ioc` | 50697 |
| `dataplane_proto41` ⭐ | 50193 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 44110 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `razorlabs_blacklist` | 43416 |
| `dataplane_telnetlogin` ⭐ | 41291 |
| `romain_marcoux` | 40000 |
| `threatslist_paloalto_edl` ⭐ | 39779 |
| `knock_knock_month` | 38448 |
| `configserverapps_service_blocklists_sip_365d` | 36679 |
| `shadowwhisperer_probes` | 36117 |
| `bancodebogotaint_blacklist` | 35846 |
| `oktayalver_siberkapan_list` | 35834 |
| `hagezi_tif_cdn` | 35097 |
| `configserverapps_service_blocklists_rdp_365d` | 33310 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32143 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 29389 |
| `zerof_ipextractor` | 29249 |
| `bgrimm_github_cybersec_ioc` | 25959 |
| `blocklist_de_all` ⭐ | 25509 |
| `blocklist_de_export` ⭐ | 25509 |
| `freakuency_threatfeed` | 25403 |
| `dataplane_sshclient` ⭐ | 23514 |
| `agent6_6_6_wordpress_login_blocklist` | 23467 |
| `agp_inf_rst_public` | 22853 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `honigtopf_ips.txt` | 22105 |
| `c2intel_unverified_30d` | 21635 |
| `runtechx_dns_runtech_ao` | 21372 |
| `offensiveaihunter_offensiveaihunter_github_io` | 21284 |
| `fadouse_c2` | 20182 |
| `shadowwhisperer_threats` | 19835 |
| `claudiusdecimius_ics_ip` | 19293 |
| `usom_ips` | 19017 |
| `fadouse_botnet` | 18745 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18706 |
| `configserverapps_service_blocklists_vnc_365d` | 18505 |
| `urlhaus_agh` ⭐ | 17909 |
| `firehol_level2` ⭐ | 17197 |
| `threatview_high_conf` ⭐ | 16987 |
| `configserverapps_service_blocklists_smtp_365d` | 16972 |
| `secopsovl_ioc` | 16849 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `jmobastos_bug_free_broccoli` | 15385 |
| `emth361h_honeypot_iocs` | 15329 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14542 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12695 |
| `tuckernet_blocklists_tor_ip` | 12610 |
| `dataplane_dnsrd` ⭐ | 12126 |
| `dataplane_smtpgreet` | 12053 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11457 |
| `herrbischoff_ipbl` | 11080 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11071 |
| `dataplane_sshpwauth` ⭐ | 10918 |
| `cercatrova21_blocklist` | 10565 |
| `reputation_blacklist.txt` | 9971 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `reportedip_reportedip_blacklist` | 9847 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9433 |
| `dataplane_dnsversion` ⭐ | 9397 |
| `abuseipdb_score100` ⭐ | 9230 |
| `blu_teams_bloqueos` | 9205 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `lycosa9527_mindgraph` | 8979 |
| `fontaine_cloud` | 8852 |
| `si_infra_blocklist` | 8811 |
| `crowdsec_ssh` ⭐ | 8713 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8398 |
| `serp07_dude_blacklist` | 8337 |
| `ustc_blacklist` | 8251 |
| `zikmadol_trapline_ioc_indicators` | 8236 |
| `interserver` | 8216 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8080 |
| `tweetfeed_ips.txt` | 8008 |
| `cbuijs_accomplist_adblock_ip_v2` | 8002 |
| `proshiba_research_bench` | 7995 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `dataplane_sipquery` ⭐ | 6998 |
| `neo_wabow_security_blocklist` | 6842 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `1birdo_lyrebird_intel` ⭐ | 6469 |
| `blawoblowa_blackened_ip_list` | 6342 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6143 |
| `lithographic_communications_pfsense_blocklist` | 5955 |
| `ozuedu_blacklist_txt` | 5880 |
| `araskargo_ioas` | 5836 |
| `verkombr_block_list_firewalls` | 5570 |
| `fadouse_rat` | 5131 |
| `bsdly_pop3` | 5086 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `dataplane_ntpmode3` | 5056 |
| `devil6_badips` | 4977 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4887 |
| `zcsoc_az_zal_blocklist` | 4783 |
| `globus_intr_lists` | 4589 |
| `blocklist_de_ssh` ⭐ | 4349 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4041 |
| `dshield_daily_sources` | 4015 |
| `adriyansyah_mf_threat_intel` | 3874 |
| `firehol_abusers_1d` ⭐ | 3360 |
| `f3csystems` | 3162 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `dataplane_vncrfb` ⭐ | 3020 |
| `nasbmss_nasb_ip_blocking_list` | 2785 |
| `greensnow` ⭐ | 2774 |
| `proofsoc_iocs` | 2521 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2279 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `cristianmvper_forti_blacklists` | 2150 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `fadouse_stealer` | 1985 |
| `rutgers_drop` ⭐ | 1917 |
| `axians_support_fw_blocklist` | 1817 |
| `danger_bruteforce` ⭐ | 1808 |
| `et_compromised` ⭐ | 1785 |
| `ssgsir_ssgs_zararl__ips` | 1741 |
| `antanagit_antana_blacklist_ip` | 1738 |
| `dataplane_dnsrdany` ⭐ | 1665 |
| `fadouse_loader` | 1535 |
| `binary_defense` ⭐ | 1509 |
| `infosecuniversity_block_list` | 1469 |
| `tkolaski_ans_blocked` | 1387 |
| `dataplane_dnstcp` ⭐ | 1359 |
| `pourih_pfs_servers_list` | 1306 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1138 |
| `secarchferraroby00_kimengine_threat_feeds` | 1009 |
| `duesky_blocklist` | 877 |
| `dataplane_ntpmode7` ⭐ | 860 |
| `infra_infinetworks_badip` | 758 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 652 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 621 |
| `bsdly_traplist` | 584 |
| `lelabtechnique_listes` ⭐ | 543 |
| `fauzan_ship_it_brengsek_ip` | 488 |
| `carebigon_threat_feeds_iocs` | 464 |
| `lffdll_mikrotik` | 443 |
| `itsecuser1_bmblocklistioa` | 436 |
| `dataplane_smtpdata` ⭐ | 428 |
| `gennadii75_sml_network_v2` | 411 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `ipsum_level7` ⭐ | 395 |
| `dataplane_sipregistration` ⭐ | 387 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 361 |
| `kubehive_net_blocklists` | 357 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 341 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 292 |
| `blocklist_de_strongips` ⭐ | 265 |
| `edanwong_ip_list` | 242 |
| `olizimmermann_decoyra_threatfeed` | 232 |
| `yuexuan_hfish` | 228 |
| `itorizinsumit01_spec_malicious_ip` | 215 |
| `ps1985sw_blocklists` | 215 |
| `germanyague_blocklist` | 210 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `fadouse_worm` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 136 |
| `zabbixsti_ips` | 124 |
| `chezokid44_ip_block_list` | 113 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `c2_iplist` ⭐ | 96 |
| `securitylist1568_fortigate` | 80 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 67 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 58 |
| `teohumble1_teohumble` | 51 |
| `turntuptechnologies_iocs` | 18 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
