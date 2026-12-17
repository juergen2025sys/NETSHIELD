# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-17 10:40 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11309166** IPs
- Stufe 2 (active, 30T + Conf≥60): **566329** IPs | herausgefiltert: 6812167 zu alt, 497325 Score<60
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
| `bitwire_ipblocklist` | 3763172 |
| `firehol_anonymous` ⭐ | 2829193 |
| `honeypot_ips.txt` | 2092676 |
| `magicteamc_bad_ips` | 1611579 |
| `bot_detector_blacklist_ipv4.txt` | 1123571 |
| `socwexler_iocswexler` | 1004714 |
| `aptwatcher_aptwatch` | 593484 |
| `ankaboot_source_email_open_data` | 495900 |
| `risaro_checkrkn` | 480169 |
| `honigtopf_2` | 440248 |
| `isc_webscanner` | 434955 |
| `risaro_checkrkn_blocklist` | 429147 |
| `arnsec_cti_feed_black_list` | 413826 |
| `nerd_bl_scan` | 377263 |
| `configserverapps_service_blocklists_http_365d` | 351233 |
| `gazpitchy92_ip_blocklist` | 342365 |
| `sky_poppy_fwfeed` | 319323 |
| `threathive_blocklist` | 318408 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 278324 |
| `ufukart_blacklist` | 267555 |
| `configserverapps_service_blocklists_telnet_365d` | 256566 |
| `sefinek_malicious` | 232069 |
| `stamparm_c2_ips` | 211395 |
| `netapi_compromised` | 203960 |
| `blocklist_net_ua` ⭐ | 201883 |
| `armor_64_rosenritter` | 194695 |
| `abuseipdb_s100_30d` ⭐ | 188378 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_ssh_365d` | 174273 |
| `configserverapps_service_blocklists_abusers_30d` | 169895 |
| `firehol_level4` | 160868 |
| `nuug_pop3gropers` | 157847 |
| `nerd_bl_login` | 154006 |
| `ipsum_master` | 150467 |
| `nerd_bad_ips_med_conf` | 149197 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 137422 |
| `abuseipdb_s100_7d` ⭐ | 122857 |
| `romainmarcoux_outgoing_aa` | 122496 |
| `voipbl` | 117820 |
| `bitwire_outbound` ⭐ | 115743 |
| `cbuijs_accomplist` | 110726 |
| `data_shield_full` | 108953 |
| `shadowwhisperer_threats_uncl` | 98141 |
| `scriptzteam_tor_snowflake_collector` | 94607 |
| `sky_poppy_recent` | 86992 |
| `abuseipdb_axllent` | 82807 |
| `fadouse_malware` | 78576 |
| `configserverapps_service_blocklists_blacklist_all` | 74460 |
| `4ip_high_security` | 73861 |
| `shadowwhisperer_scanners` | 70433 |
| `netmountains_blocklist` | 67963 |
| `dhrinkino_honeysec` | 59442 |
| `claudiusdecimius_threatfox` | 58873 |
| `mead_informatica_ioc` | 54754 |
| `webgenium_blacklist` | 54536 |
| `cve_exploit_ips.txt` | 51719 |
| `akedasbt_ioc` | 50992 |
| `dataplane_proto41` ⭐ | 50155 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 44312 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `razorlabs_blacklist` | 43426 |
| `threatslist_paloalto_edl` ⭐ | 42105 |
| `dataplane_telnetlogin` ⭐ | 41375 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38334 |
| `hagezi_tif_cdn` | 37044 |
| `configserverapps_service_blocklists_sip_365d` | 36679 |
| `shadowwhisperer_probes` | 36107 |
| `bancodebogotaint_blacklist` | 35846 |
| `oktayalver_siberkapan_list` | 35599 |
| `configserverapps_service_blocklists_rdp_365d` | 33310 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32185 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `zerof_ipextractor` | 29765 |
| `threat_live` ⭐ | 29694 |
| `blocklist_de_all` ⭐ | 26956 |
| `blocklist_de_export` ⭐ | 26956 |
| `bgrimm_github_cybersec_ioc` | 26006 |
| `freakuency_threatfeed` | 25449 |
| `dataplane_sshclient` ⭐ | 23531 |
| `agent6_6_6_wordpress_login_blocklist` | 23467 |
| `agp_inf_rst_public` | 22854 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `honigtopf_ips.txt` | 22656 |
| `c2intel_unverified_30d` | 21832 |
| `runtechx_dns_runtech_ao` | 21372 |
| `offensiveaihunter_offensiveaihunter_github_io` | 21284 |
| `fadouse_c2` | 20229 |
| `shadowwhisperer_threats` | 19881 |
| `claudiusdecimius_ics_ip` | 19324 |
| `usom_ips` | 19021 |
| `fadouse_botnet` | 18765 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18706 |
| `configserverapps_service_blocklists_vnc_365d` | 18505 |
| `urlhaus_agh` ⭐ | 17909 |
| `firehol_level2` ⭐ | 17671 |
| `threatview_high_conf` ⭐ | 16987 |
| `configserverapps_service_blocklists_smtp_365d` | 16972 |
| `secopsovl_ioc` | 16849 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `jmobastos_bug_free_broccoli` | 15404 |
| `emth361h_honeypot_iocs` | 15329 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14543 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12695 |
| `tuckernet_blocklists_tor_ip` | 12610 |
| `dataplane_dnsrd` ⭐ | 12349 |
| `dataplane_smtpgreet` | 12086 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11457 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11079 |
| `dataplane_sshpwauth` ⭐ | 10924 |
| `cercatrova21_blocklist` | 10873 |
| `herrbischoff_ipbl` | 10562 |
| `reputation_blacklist.txt` | 9988 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `reportedip_reportedip_blacklist` | 9847 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9607 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `abuseipdb_score100` ⭐ | 9230 |
| `blu_teams_bloqueos` | 9205 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `lycosa9527_mindgraph` | 8930 |
| `fontaine_cloud` | 8852 |
| `si_infra_blocklist` | 8811 |
| `crowdsec_ssh` ⭐ | 8713 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8414 |
| `serp07_dude_blacklist` | 8345 |
| `ustc_blacklist` | 8251 |
| `zikmadol_trapline_ioc_indicators` | 8249 |
| `interserver` | 8245 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8080 |
| `tweetfeed_ips.txt` | 8012 |
| `proshiba_research_bench` | 7995 |
| `cbuijs_accomplist_adblock_ip_v2` | 7874 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7098 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6843 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6349 |
| `1birdo_lyrebird_intel` ⭐ | 6174 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6143 |
| `araskargo_ioas` | 6022 |
| `lithographic_communications_pfsense_blocklist` | 5955 |
| `ozuedu_blacklist_txt` | 5880 |
| `verkombr_block_list_firewalls` | 5570 |
| `bsdly_pop3` | 5143 |
| `fadouse_rat` | 5135 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `dataplane_ntpmode3` | 5056 |
| `devil6_badips` | 4977 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4887 |
| `zcsoc_az_zal_blocklist` | 4783 |
| `globus_intr_lists` | 4589 |
| `blocklist_de_ssh` ⭐ | 4381 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4041 |
| `dshield_daily_sources` | 4015 |
| `adriyansyah_mf_threat_intel` | 3874 |
| `rutgers_drop` ⭐ | 3582 |
| `firehol_abusers_1d` ⭐ | 3360 |
| `f3csystems` | 3177 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `dataplane_vncrfb` ⭐ | 3006 |
| `greensnow` ⭐ | 2830 |
| `nasbmss_nasb_ip_blocking_list` | 2785 |
| `proofsoc_iocs` | 2521 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2286 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `cristianmvper_forti_blacklists` | 2150 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `fadouse_stealer` | 1997 |
| `axians_support_fw_blocklist` | 1817 |
| `danger_bruteforce` ⭐ | 1811 |
| `et_compromised` ⭐ | 1785 |
| `ssgsir_ssgs_zararl__ips` | 1741 |
| `antanagit_antana_blacklist_ip` | 1738 |
| `dataplane_dnsrdany` ⭐ | 1666 |
| `fadouse_loader` | 1538 |
| `binary_defense` ⭐ | 1509 |
| `pourih_pfs_servers_list` | 1498 |
| `infosecuniversity_block_list` | 1469 |
| `tkolaski_ans_blocked` | 1389 |
| `dataplane_dnstcp` ⭐ | 1356 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1093 |
| `secarchferraroby00_kimengine_threat_feeds` | 1014 |
| `duesky_blocklist` | 877 |
| `dataplane_ntpmode7` ⭐ | 856 |
| `infra_infinetworks_badip` | 758 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 662 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 621 |
| `bsdly_traplist` | 576 |
| `lelabtechnique_listes` ⭐ | 543 |
| `carebigon_threat_feeds_iocs` | 496 |
| `fauzan_ship_it_brengsek_ip` | 490 |
| `itsecuser1_bmblocklistioa` | 441 |
| `dataplane_smtpdata` ⭐ | 427 |
| `lffdll_mikrotik` | 426 |
| `gennadii75_sml_network_v2` | 411 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `ipsum_level7` ⭐ | 395 |
| `dataplane_sipregistration` ⭐ | 383 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 361 |
| `kubehive_net_blocklists` | 357 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 341 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 290 |
| `blocklist_de_strongips` ⭐ | 265 |
| `edanwong_ip_list` | 242 |
| `olizimmermann_decoyra_threatfeed` | 232 |
| `yuexuan_hfish` | 231 |
| `itorizinsumit01_spec_malicious_ip` | 215 |
| `ps1985sw_blocklists` | 215 |
| `germanyague_blocklist` | 211 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `fadouse_worm` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 136 |
| `zabbixsti_ips` | 124 |
| `chezokid44_ip_block_list` | 113 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `c2_iplist` ⭐ | 96 |
| `securitylist1568_fortigate` | 82 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 66 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 58 |
| `teohumble1_teohumble` | 51 |
| `turntuptechnologies_iocs` | 18 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
