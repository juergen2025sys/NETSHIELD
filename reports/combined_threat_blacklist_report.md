# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-18 05:49 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11258368** IPs
- Stufe 2 (active, 30T + Conf≥60): **561225** IPs | herausgefiltert: 6812320 zu alt, 498948 Score<60
- Abgelaufen & entfernt: **122341**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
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
| `bitwire_ipblocklist` | 3766410 |
| `firehol_anonymous` ⭐ | 2831771 |
| `honeypot_ips.txt` | 2099232 |
| `magicteamc_bad_ips` | 1615104 |
| `bot_detector_blacklist_ipv4.txt` | 1123635 |
| `socwexler_iocswexler` | 1007279 |
| `aptwatcher_aptwatch` | 595173 |
| `ankaboot_source_email_open_data` | 495927 |
| `risaro_checkrkn` | 483485 |
| `isc_webscanner` | 444614 |
| `risaro_checkrkn_blocklist` | 441211 |
| `honigtopf_2` | 431430 |
| `arnsec_cti_feed_black_list` | 417965 |
| `gazpitchy92_ip_blocklist` | 385398 |
| `nerd_bl_scan` | 375001 |
| `configserverapps_service_blocklists_http_365d` | 354309 |
| `threathive_blocklist` | 320812 |
| `sky_poppy_fwfeed` | 320076 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299988 |
| `configserverapps_service_blocklists_ftp_365d` | 278434 |
| `ufukart_blacklist` | 264827 |
| `configserverapps_service_blocklists_telnet_365d` | 257559 |
| `sefinek_malicious` | 232149 |
| `stamparm_c2_ips` | 211431 |
| `netapi_compromised` | 204524 |
| `blocklist_net_ua` ⭐ | 201746 |
| `armor_64_rosenritter` | 198147 |
| `abuseipdb_s100_30d` ⭐ | 189319 |
| `configserverapps_service_blocklists_ssh_365d` | 175445 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169622 |
| `firehol_level4` | 162521 |
| `nuug_pop3gropers` | 157856 |
| `nerd_bl_login` | 153430 |
| `ipsum_master` | 153065 |
| `nerd_bad_ips_med_conf` | 146159 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 137532 |
| `romainmarcoux_outgoing_aa` | 124594 |
| `abuseipdb_s100_7d` ⭐ | 123781 |
| `voipbl` | 117968 |
| `bitwire_outbound` ⭐ | 113669 |
| `cbuijs_accomplist` | 110726 |
| `data_shield_full` | 107829 |
| `shadowwhisperer_threats_uncl` | 98414 |
| `scriptzteam_tor_snowflake_collector` | 96768 |
| `sky_poppy_recent` | 86435 |
| `abuseipdb_axllent` | 83961 |
| `fadouse_malware` | 78741 |
| `configserverapps_service_blocklists_blacklist_all` | 74991 |
| `4ip_high_security` | 73639 |
| `shadowwhisperer_scanners` | 70436 |
| `netmountains_blocklist` | 66922 |
| `claudiusdecimius_threatfox` | 59781 |
| `dhrinkino_honeysec` | 59442 |
| `mead_informatica_ioc` | 56751 |
| `webgenium_blacklist` | 54536 |
| `akedasbt_ioc` | 51768 |
| `cve_exploit_ips.txt` | 51722 |
| `dataplane_proto41` ⭐ | 50044 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 45062 |
| `razorlabs_blacklist` | 43526 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42105 |
| `dataplane_telnetlogin` ⭐ | 41437 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38216 |
| `hagezi_tif_cdn` | 37052 |
| `configserverapps_service_blocklists_sip_365d` | 36861 |
| `shadowwhisperer_probes` | 36113 |
| `bancodebogotaint_blacklist` | 35848 |
| `oktayalver_siberkapan_list` | 34773 |
| `configserverapps_service_blocklists_rdp_365d` | 33561 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32185 |
| `zerof_ipextractor` | 30841 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 29596 |
| `blocklist_de_all` ⭐ | 26179 |
| `blocklist_de_export` ⭐ | 26174 |
| `bgrimm_github_cybersec_ioc` | 26166 |
| `freakuency_threatfeed` | 25484 |
| `dataplane_sshclient` ⭐ | 24218 |
| `agent6_6_6_wordpress_login_blocklist` | 23478 |
| `agp_inf_rst_public` | 22854 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22065 |
| `offensiveaihunter_offensiveaihunter_github_io` | 21677 |
| `runtechx_dns_runtech_ao` | 21372 |
| `honigtopf_ips.txt` | 20874 |
| `fadouse_c2` | 20364 |
| `shadowwhisperer_threats` | 19981 |
| `claudiusdecimius_ics_ip` | 19324 |
| `usom_ips` | 19098 |
| `fadouse_botnet` | 18926 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18730 |
| `configserverapps_service_blocklists_vnc_365d` | 18663 |
| `firehol_level2` ⭐ | 18163 |
| `urlhaus_agh` ⭐ | 17987 |
| `threatview_high_conf` ⭐ | 17302 |
| `configserverapps_service_blocklists_smtp_365d` | 17013 |
| `secopsovl_ioc` | 16850 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `emth361h_honeypot_iocs` | 15492 |
| `jmobastos_bug_free_broccoli` | 15442 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14860 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12717 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_dnsrd` ⭐ | 12496 |
| `dataplane_smtpgreet` | 12181 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_sshpwauth` ⭐ | 11542 |
| `redinheaven_ssh_tarpit_blocklist` | 11501 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11131 |
| `herrbischoff_ipbl` | 11126 |
| `cercatrova21_blocklist` | 10472 |
| `reputation_blacklist.txt` | 9985 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `reportedip_reportedip_blacklist` | 9847 |
| `dataplane_dnsversion` ⭐ | 9779 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9555 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `fontaine_cloud` | 9113 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 9000 |
| `lycosa9527_mindgraph` | 8930 |
| `si_infra_blocklist` | 8812 |
| `crowdsec_ssh` ⭐ | 8770 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8496 |
| `serp07_dude_blacklist` | 8379 |
| `zikmadol_trapline_ioc_indicators` | 8330 |
| `interserver` | 8306 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8112 |
| `proshiba_research_bench` | 8021 |
| `tweetfeed_ips.txt` | 8012 |
| `cbuijs_accomplist_adblock_ip_v2` | 7874 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7266 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6846 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `1birdo_lyrebird_intel` ⭐ | 6406 |
| `blawoblowa_blackened_ip_list` | 6364 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6192 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `araskargo_ioas` | 5888 |
| `ozuedu_blacklist_txt` | 5883 |
| `verkombr_block_list_firewalls` | 5605 |
| `bsdly_pop3` | 5169 |
| `fadouse_rat` | 5157 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `devil6_badips` | 5051 |
| `dataplane_ntpmode3` | 5014 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4887 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `blocklist_de_ssh` ⭐ | 4738 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4232 |
| `dshield_daily_sources` | 4134 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `f3csystems` | 3174 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `firehol_abusers_1d` ⭐ | 3142 |
| `greensnow` ⭐ | 3075 |
| `dataplane_vncrfb` ⭐ | 3037 |
| `nasbmss_nasb_ip_blocking_list` | 2785 |
| `proofsoc_iocs` | 2538 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2316 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `cristianmvper_forti_blacklists` | 2122 |
| `pourih_pfs_servers_list` | 2045 |
| `fadouse_stealer` | 2011 |
| `binary_defense` ⭐ | 1891 |
| `danger_bruteforce` ⭐ | 1842 |
| `axians_support_fw_blocklist` | 1817 |
| `et_compromised` ⭐ | 1790 |
| `ssgsir_ssgs_zararl__ips` | 1741 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `dataplane_dnsrdany` ⭐ | 1663 |
| `rutgers_drop` ⭐ | 1621 |
| `fadouse_loader` | 1552 |
| `infosecuniversity_block_list` | 1471 |
| `dataplane_dnstcp` ⭐ | 1396 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1040 |
| `duesky_blocklist` | 888 |
| `dataplane_ntpmode7` ⭐ | 861 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 821 |
| `infra_infinetworks_badip` | 764 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 662 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 623 |
| `bsdly_traplist` | 610 |
| `lelabtechnique_listes` ⭐ | 543 |
| `carebigon_threat_feeds_iocs` | 505 |
| `fauzan_ship_it_brengsek_ip` | 498 |
| `itsecuser1_bmblocklistioa` | 461 |
| `dataplane_smtpdata` ⭐ | 421 |
| `gennadii75_sml_network_v2` | 414 |
| `ipsum_level7` ⭐ | 411 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `lffdll_mikrotik` | 394 |
| `dataplane_sipregistration` ⭐ | 394 |
| `kubehive_net_blocklists` | 392 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 362 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 335 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 282 |
| `blocklist_de_strongips` ⭐ | 267 |
| `yuexuan_hfish` | 266 |
| `olizimmermann_decoyra_threatfeed` | 248 |
| `edanwong_ip_list` | 242 |
| `germanyague_blocklist` | 223 |
| `itorizinsumit01_spec_malicious_ip` | 217 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 202 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 134 |
| `chezokid44_ip_block_list` | 129 |
| `zabbixsti_ips` | 124 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `c2_iplist` ⭐ | 94 |
| `securitylist1568_fortigate` | 80 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 65 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 58 |
| `teohumble1_teohumble` | 51 |
| `turntuptechnologies_iocs` | 31 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
