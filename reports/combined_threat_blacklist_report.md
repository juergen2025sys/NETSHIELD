# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-19 06:18 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11376921** IPs
- Stufe 2 (active, 30T + Conf≥60): **667800** IPs | herausgefiltert: 6817031 zu alt, 490242 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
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
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3762507 |
| `firehol_anonymous` ⭐ | 2827936 |
| `honeypot_ips.txt` | 2125549 |
| `magicteamc_bad_ips` | 1619036 |
| `bot_detector_blacklist_ipv4.txt` | 1123973 |
| `socwexler_iocswexler` | 1008978 |
| `aptwatcher_aptwatch` | 597516 |
| `ankaboot_source_email_open_data` | 495868 |
| `risaro_checkrkn` | 483675 |
| `risaro_checkrkn_blocklist` | 441545 |
| `arnsec_cti_feed_black_list` | 419107 |
| `honigtopf_2` | 414455 |
| `gazpitchy92_ip_blocklist` | 406101 |
| `nerd_bl_scan` | 368288 |
| `configserverapps_service_blocklists_http_365d` | 359252 |
| `sky_poppy_fwfeed` | 320598 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278551 |
| `threathive_blocklist` | 274006 |
| `ufukart_blacklist` | 265210 |
| `configserverapps_service_blocklists_telnet_365d` | 258531 |
| `sefinek_malicious` | 232212 |
| `stamparm_c2_ips` | 212706 |
| `netapi_compromised` | 205659 |
| `blocklist_net_ua` ⭐ | 202186 |
| `armor_64_rosenritter` | 201029 |
| `abuseipdb_s100_30d` ⭐ | 189763 |
| `configserverapps_service_blocklists_ssh_365d` | 176665 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169980 |
| `firehol_level4` | 162442 |
| `nuug_pop3gropers` | 157866 |
| `nerd_bl_login` | 155220 |
| `ipsum_master` | 150874 |
| `nerd_bad_ips_med_conf` | 149558 |
| `ultimate_hosts_ips0` | 144533 |
| `bsdly_bruteforcers` | 138049 |
| `abuseipdb_s100_7d` ⭐ | 124588 |
| `romainmarcoux_outgoing_aa` | 124156 |
| `voipbl` | 118190 |
| `bitwire_outbound` ⭐ | 115225 |
| `cbuijs_accomplist` | 110771 |
| `data_shield_full` | 106491 |
| `shadowwhisperer_threats_uncl` | 98838 |
| `scriptzteam_tor_snowflake_collector` | 97611 |
| `sky_poppy_recent` | 85652 |
| `abuseipdb_axllent` | 84795 |
| `fadouse_malware` | 78882 |
| `configserverapps_service_blocklists_blacklist_all` | 74477 |
| `4ip_high_security` | 73524 |
| `shadowwhisperer_scanners` | 70451 |
| `netmountains_blocklist` | 65545 |
| `claudiusdecimius_threatfox` | 60691 |
| `dhrinkino_honeysec` | 59581 |
| `mead_informatica_ioc` | 57444 |
| `cve_exploit_ips.txt` | 53337 |
| `webgenium_blacklist` | 53329 |
| `akedasbt_ioc` | 52755 |
| `dataplane_proto41` ⭐ | 49896 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 46108 |
| `razorlabs_blacklist` | 43625 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 43478 |
| `dataplane_telnetlogin` ⭐ | 42153 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38229 |
| `hagezi_tif_cdn` | 37813 |
| `configserverapps_service_blocklists_sip_365d` | 36988 |
| `shadowwhisperer_probes` | 36134 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 33780 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32270 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 30063 |
| `zerof_ipextractor` | 29885 |
| `bgrimm_github_cybersec_ioc` | 26358 |
| `blocklist_de_export` ⭐ | 26059 |
| `blocklist_de_all` ⭐ | 26059 |
| `freakuency_threatfeed` | 25827 |
| `honigtopf_ips.txt` | 25512 |
| `dataplane_sshclient` ⭐ | 24511 |
| `agent6_6_6_wordpress_login_blocklist` | 23478 |
| `agp_inf_rst_public` | 22992 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22498 |
| `offensiveaihunter_offensiveaihunter_github_io` | 22316 |
| `fadouse_c2` | 20434 |
| `shadowwhisperer_threats` | 19960 |
| `oktayalver_siberkapan_list` | 19424 |
| `claudiusdecimius_ics_ip` | 19365 |
| `usom_ips` | 19170 |
| `fadouse_botnet` | 19004 |
| `configserverapps_service_blocklists_vnc_365d` | 18763 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18760 |
| `urlhaus_agh` ⭐ | 18044 |
| `firehol_level2` ⭐ | 17395 |
| `configserverapps_service_blocklists_smtp_365d` | 17054 |
| `secopsovl_ioc` | 16857 |
| `threatview_high_conf` ⭐ | 16442 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `emth361h_honeypot_iocs` | 15609 |
| `jmobastos_bug_free_broccoli` | 15481 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14445 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12808 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_smtpgreet` | 12374 |
| `dataplane_dnsrd` ⭐ | 12261 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_sshpwauth` ⭐ | 11750 |
| `redinheaven_ssh_tarpit_blocklist` | 11531 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11167 |
| `cercatrova21_blocklist` | 10638 |
| `herrbischoff_ipbl` | 10608 |
| `reputation_blacklist.txt` | 9995 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9846 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `ustc_blacklist` | 8959 |
| `crowdsec_ssh` ⭐ | 8835 |
| `abuseipdb_score100` ⭐ | 8830 |
| `si_infra_blocklist` | 8812 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8614 |
| `interserver` | 8506 |
| `zikmadol_trapline_ioc_indicators` | 8446 |
| `serp07_dude_blacklist` | 8446 |
| `kpnsec_iplist` | 8145 |
| `proshiba_research_bench` | 8143 |
| `viriback_c2` | 8137 |
| `tweetfeed_ips.txt` | 8030 |
| `cbuijs_accomplist_adblock_ip_v2` | 7466 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7288 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6851 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `1birdo_lyrebird_intel` ⭐ | 6423 |
| `blawoblowa_blackened_ip_list` | 6388 |
| `araskargo_ioas` | 6267 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6216 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5885 |
| `verkombr_block_list_firewalls` | 5622 |
| `dataplane_ntpmode3` | 5274 |
| `fadouse_rat` | 5201 |
| `bsdly_pop3` | 5200 |
| `devil6_badips` | 5109 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 5034 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4881 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4290 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `firehol_abusers_1d` ⭐ | 3593 |
| `dshield_daily_sources` | 3500 |
| `greensnow` ⭐ | 3228 |
| `f3csystems` | 3187 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `dataplane_vncrfb` ⭐ | 2992 |
| `pourih_pfs_servers_list` | 2886 |
| `proofsoc_iocs` | 2554 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2367 |
| `binary_defense` ⭐ | 2252 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `cristianmvper_forti_blacklists` | 2127 |
| `fadouse_stealer` | 2025 |
| `danger_bruteforce` ⭐ | 1857 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1817 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `rutgers_drop` ⭐ | 1678 |
| `dataplane_dnsrdany` ⭐ | 1669 |
| `fadouse_loader` | 1571 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1392 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1044 |
| `duesky_blocklist` | 890 |
| `dataplane_ntpmode7` ⭐ | 858 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 675 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 624 |
| `lelabtechnique_listes` ⭐ | 587 |
| `bsdly_traplist` | 568 |
| `itsecuser1_bmblocklistioa` | 553 |
| `fauzan_ship_it_brengsek_ip` | 506 |
| `kubehive_net_blocklists` | 453 |
| `gennadii75_sml_network_v2` | 421 |
| `dataplane_smtpdata` ⭐ | 419 |
| `ipsum_level7` ⭐ | 417 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `dataplane_sipregistration` ⭐ | 390 |
| `lffdll_mikrotik` | 388 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 363 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 348 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 340 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `yuexuan_hfish` | 293 |
| `pebblehost_hunter` | 270 |
| `blocklist_de_strongips` ⭐ | 268 |
| `olizimmermann_decoyra_threatfeed` | 265 |
| `edanwong_ip_list` | 248 |
| `germanyague_blocklist` | 234 |
| `itorizinsumit01_spec_malicious_ip` | 220 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 202 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `zabbixsti_ips` | 124 |
| `redblue232_threat_feed_publisher` | 123 |
| `c2_iplist` ⭐ | 90 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `securitylist1568_fortigate` | 71 |
| `dataplane_sipinvitation` ⭐ | 71 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 59 |
| `teohumble1_teohumble` | 51 |
| `carebigon_threat_feeds_iocs` | 32 |
| `turntuptechnologies_iocs` | 22 |
| `chezokid44_ip_block_list` | 2 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `isc_webscanner` | 0 |
| `greedybear_recur` ⭐ | 0 |
