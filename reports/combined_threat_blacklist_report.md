# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-19 13:56 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11416308** IPs
- Stufe 2 (active, 30T + Conf≥60): **682417** IPs | herausgefiltert: 6816220 zu alt, 490151 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **12**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `blocklist_net_ua` = `firehol_level4`
  - `cinsarmy` = `cinsscore`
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
| `bitwire_ipblocklist` | 3762974 |
| `firehol_anonymous` ⭐ | 2826478 |
| `honeypot_ips.txt` | 2120075 |
| `magicteamc_bad_ips` | 1619661 |
| `bot_detector_blacklist_ipv4.txt` | 1130047 |
| `socwexler_iocswexler` | 1008978 |
| `aptwatcher_aptwatch` | 597516 |
| `ankaboot_source_email_open_data` | 495868 |
| `risaro_checkrkn` | 486993 |
| `risaro_checkrkn_blocklist` | 444149 |
| `honigtopf_2` | 443938 |
| `isc_webscanner` | 435400 |
| `arnsec_cti_feed_black_list` | 419133 |
| `gazpitchy92_ip_blocklist` | 406101 |
| `nerd_bl_scan` | 378331 |
| `configserverapps_service_blocklists_http_365d` | 360295 |
| `sky_poppy_fwfeed` | 320777 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278561 |
| `threathive_blocklist` | 271205 |
| `ufukart_blacklist` | 267329 |
| `configserverapps_service_blocklists_telnet_365d` | 258789 |
| `sefinek_malicious` | 232230 |
| `stamparm_c2_ips` | 213216 |
| `netapi_compromised` | 205760 |
| `blocklist_net_ua` ⭐ | 202300 |
| `armor_64_rosenritter` | 195094 |
| `abuseipdb_s100_30d` ⭐ | 190782 |
| `configserverapps_service_blocklists_ssh_365d` | 176942 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169980 |
| `firehol_level4` | 161950 |
| `nuug_pop3gropers` | 157871 |
| `nerd_bl_login` | 155915 |
| `ipsum_master` | 150874 |
| `nerd_bad_ips_med_conf` | 149994 |
| `ultimate_hosts_ips0` | 144533 |
| `bsdly_bruteforcers` | 138471 |
| `abuseipdb_s100_7d` ⭐ | 126081 |
| `romainmarcoux_outgoing_aa` | 124554 |
| `voipbl` | 118234 |
| `bitwire_outbound` ⭐ | 116461 |
| `cbuijs_accomplist` | 110813 |
| `data_shield_full` | 106682 |
| `scriptzteam_tor_snowflake_collector` | 98870 |
| `shadowwhisperer_threats_uncl` | 98836 |
| `sky_poppy_recent` | 85374 |
| `abuseipdb_axllent` | 85124 |
| `fadouse_malware` | 78936 |
| `configserverapps_service_blocklists_blacklist_all` | 74477 |
| `4ip_high_security` | 74477 |
| `shadowwhisperer_scanners` | 70451 |
| `netmountains_blocklist` | 67824 |
| `claudiusdecimius_threatfox` | 60817 |
| `dhrinkino_honeysec` | 59707 |
| `mead_informatica_ioc` | 58307 |
| `cve_exploit_ips.txt` | 53392 |
| `akedasbt_ioc` | 52936 |
| `dataplane_proto41` ⭐ | 49905 |
| `webgenium_blacklist` | 49887 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 46538 |
| `threatslist_paloalto_edl` ⭐ | 44202 |
| `razorlabs_blacklist` | 43633 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `dataplane_telnetlogin` ⭐ | 42432 |
| `romain_marcoux` | 40000 |
| `hagezi_tif_cdn` | 38673 |
| `knock_knock_month` | 38184 |
| `configserverapps_service_blocklists_sip_365d` | 37024 |
| `shadowwhisperer_probes` | 36171 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 33840 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32311 |
| `zerof_ipextractor` | 31005 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 30574 |
| `bgrimm_github_cybersec_ioc` | 26404 |
| `freakuency_threatfeed` | 26077 |
| `blocklist_de_all` ⭐ | 25975 |
| `blocklist_de_export` ⭐ | 25975 |
| `dataplane_sshclient` ⭐ | 24778 |
| `honigtopf_ips.txt` | 24199 |
| `agent6_6_6_wordpress_login_blocklist` | 23478 |
| `agp_inf_rst_public` | 23051 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22679 |
| `offensiveaihunter_offensiveaihunter_github_io` | 22316 |
| `fadouse_c2` | 20462 |
| `oktayalver_siberkapan_list` | 19442 |
| `claudiusdecimius_ics_ip` | 19367 |
| `usom_ips` | 19170 |
| `shadowwhisperer_threats` | 19114 |
| `fadouse_botnet` | 19027 |
| `configserverapps_service_blocklists_vnc_365d` | 18785 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18760 |
| `urlhaus_agh` ⭐ | 18072 |
| `firehol_level2` ⭐ | 17780 |
| `configserverapps_service_blocklists_smtp_365d` | 17075 |
| `secopsovl_ioc` | 16857 |
| `threatview_high_conf` ⭐ | 16442 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `emth361h_honeypot_iocs` | 15609 |
| `jmobastos_bug_free_broccoli` | 15499 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14115 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12890 |
| `dataplane_smtpgreet` | 12732 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_dnsrd` ⭐ | 12442 |
| `dataplane_sshpwauth` ⭐ | 11895 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11531 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11180 |
| `cercatrova21_blocklist` | 11037 |
| `herrbischoff_ipbl` | 11016 |
| `dataplane_dnsversion` ⭐ | 10038 |
| `reputation_blacklist.txt` | 9990 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `abuseipdb_score100` ⭐ | 9060 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `ustc_blacklist` | 8959 |
| `crowdsec_ssh` ⭐ | 8821 |
| `si_infra_blocklist` | 8812 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8636 |
| `interserver` | 8490 |
| `zikmadol_trapline_ioc_indicators` | 8465 |
| `serp07_dude_blacklist` | 8463 |
| `kpnsec_iplist` | 8154 |
| `proshiba_research_bench` | 8143 |
| `viriback_c2` | 8137 |
| `tweetfeed_ips.txt` | 8021 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7294 |
| `cbuijs_accomplist_adblock_ip_v2` | 7272 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6854 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `araskargo_ioas` | 6546 |
| `blawoblowa_blackened_ip_list` | 6398 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6216 |
| `1birdo_lyrebird_intel` ⭐ | 6187 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5885 |
| `verkombr_block_list_firewalls` | 5627 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5357 |
| `dataplane_ntpmode3` | 5291 |
| `bsdly_pop3` | 5252 |
| `fadouse_rat` | 5207 |
| `devil6_badips` | 5109 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `blocklist_de_ssh` ⭐ | 4756 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4290 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `dshield_daily_sources` | 3500 |
| `firehol_abusers_1d` ⭐ | 3411 |
| `pourih_pfs_servers_list` | 3294 |
| `f3csystems` | 3199 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 3002 |
| `proofsoc_iocs` | 2554 |
| `greensnow` ⭐ | 2514 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2379 |
| `binary_defense` ⭐ | 2252 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `cristianmvper_forti_blacklists` | 2127 |
| `fadouse_stealer` | 2031 |
| `danger_bruteforce` ⭐ | 1853 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1817 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `dataplane_dnsrdany` ⭐ | 1670 |
| `rutgers_drop` ⭐ | 1664 |
| `fadouse_loader` | 1584 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1391 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1044 |
| `duesky_blocklist` | 890 |
| `dataplane_ntpmode7` ⭐ | 839 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 682 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 630 |
| `itsecuser1_bmblocklistioa` | 594 |
| `lelabtechnique_listes` ⭐ | 570 |
| `bsdly_traplist` | 567 |
| `fauzan_ship_it_brengsek_ip` | 508 |
| `kubehive_net_blocklists` | 453 |
| `gennadii75_sml_network_v2` | 421 |
| `dataplane_smtpdata` ⭐ | 419 |
| `ipsum_level7` ⭐ | 417 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `dataplane_sipregistration` ⭐ | 397 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 364 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `lffdll_mikrotik` | 345 |
| `ddrimus_http_threats` | 340 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 308 |
| `yuexuan_hfish` | 307 |
| `pebblehost_hunter` | 271 |
| `olizimmermann_decoyra_threatfeed` | 270 |
| `blocklist_de_strongips` ⭐ | 268 |
| `edanwong_ip_list` | 249 |
| `germanyague_blocklist` | 238 |
| `itorizinsumit01_spec_malicious_ip` | 220 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `zabbixsti_ips` | 124 |
| `redblue232_threat_feed_publisher` | 123 |
| `c2_iplist` ⭐ | 90 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 73 |
| `securitylist1568_fortigate` | 72 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 59 |
| `teohumble1_teohumble` | 51 |
| `carebigon_threat_feeds_iocs` | 32 |
| `turntuptechnologies_iocs` | 22 |
| `chezokid44_ip_block_list` | 2 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
