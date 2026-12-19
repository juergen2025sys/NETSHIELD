# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-19 09:14 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11387067** IPs
- Stufe 2 (active, 30T + Conf≥60): **672872** IPs | herausgefiltert: 6816808 zu alt, 490208 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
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
| `firehol_anonymous` ⭐ | 2827936 |
| `honeypot_ips.txt` | 2121749 |
| `magicteamc_bad_ips` | 1619036 |
| `bot_detector_blacklist_ipv4.txt` | 1129698 |
| `socwexler_iocswexler` | 1008978 |
| `aptwatcher_aptwatch` | 597516 |
| `ankaboot_source_email_open_data` | 495868 |
| `risaro_checkrkn` | 486993 |
| `risaro_checkrkn_blocklist` | 444149 |
| `honigtopf_2` | 434935 |
| `arnsec_cti_feed_black_list` | 417836 |
| `gazpitchy92_ip_blocklist` | 406101 |
| `nerd_bl_scan` | 375827 |
| `configserverapps_service_blocklists_http_365d` | 359252 |
| `sky_poppy_fwfeed` | 320598 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278551 |
| `threathive_blocklist` | 270236 |
| `ufukart_blacklist` | 265210 |
| `configserverapps_service_blocklists_telnet_365d` | 258531 |
| `sefinek_malicious` | 232212 |
| `stamparm_c2_ips` | 212837 |
| `netapi_compromised` | 205347 |
| `blocklist_net_ua` ⭐ | 202190 |
| `armor_64_rosenritter` | 201029 |
| `abuseipdb_s100_30d` ⭐ | 190161 |
| `configserverapps_service_blocklists_ssh_365d` | 176665 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169980 |
| `firehol_level4` | 162442 |
| `nuug_pop3gropers` | 157868 |
| `nerd_bl_login` | 155203 |
| `ipsum_master` | 150874 |
| `nerd_bad_ips_med_conf` | 150475 |
| `ultimate_hosts_ips0` | 144533 |
| `bsdly_bruteforcers` | 138192 |
| `abuseipdb_s100_7d` ⭐ | 125193 |
| `romainmarcoux_outgoing_aa` | 124284 |
| `voipbl` | 118190 |
| `bitwire_outbound` ⭐ | 116461 |
| `cbuijs_accomplist` | 110813 |
| `data_shield_full` | 106740 |
| `shadowwhisperer_threats_uncl` | 98838 |
| `scriptzteam_tor_snowflake_collector` | 97611 |
| `sky_poppy_recent` | 85652 |
| `abuseipdb_axllent` | 84795 |
| `fadouse_malware` | 78902 |
| `configserverapps_service_blocklists_blacklist_all` | 74477 |
| `4ip_high_security` | 73965 |
| `shadowwhisperer_scanners` | 70451 |
| `netmountains_blocklist` | 66075 |
| `claudiusdecimius_threatfox` | 60775 |
| `dhrinkino_honeysec` | 59707 |
| `mead_informatica_ioc` | 57444 |
| `cve_exploit_ips.txt` | 53337 |
| `akedasbt_ioc` | 52909 |
| `dataplane_proto41` ⭐ | 49948 |
| `webgenium_blacklist` | 49887 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 46250 |
| `razorlabs_blacklist` | 43628 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 43478 |
| `dataplane_telnetlogin` ⭐ | 42129 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38191 |
| `hagezi_tif_cdn` | 37813 |
| `configserverapps_service_blocklists_sip_365d` | 36988 |
| `shadowwhisperer_probes` | 36167 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 33780 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32311 |
| `zerof_ipextractor` | 31005 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 30186 |
| `bgrimm_github_cybersec_ioc` | 26381 |
| `blocklist_de_all` ⭐ | 26118 |
| `blocklist_de_export` ⭐ | 26118 |
| `freakuency_threatfeed` | 26066 |
| `honigtopf_ips.txt` | 25687 |
| `dataplane_sshclient` ⭐ | 24479 |
| `agent6_6_6_wordpress_login_blocklist` | 23478 |
| `agp_inf_rst_public` | 23051 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22498 |
| `offensiveaihunter_offensiveaihunter_github_io` | 22316 |
| `fadouse_c2` | 20448 |
| `claudiusdecimius_ics_ip` | 19367 |
| `oktayalver_siberkapan_list` | 19319 |
| `usom_ips` | 19170 |
| `shadowwhisperer_threats` | 19145 |
| `fadouse_botnet` | 19010 |
| `configserverapps_service_blocklists_vnc_365d` | 18763 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18760 |
| `urlhaus_agh` ⭐ | 18044 |
| `firehol_level2` ⭐ | 17889 |
| `configserverapps_service_blocklists_smtp_365d` | 17054 |
| `secopsovl_ioc` | 16857 |
| `threatview_high_conf` ⭐ | 16442 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `emth361h_honeypot_iocs` | 15609 |
| `jmobastos_bug_free_broccoli` | 15481 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14059 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12808 |
| `dataplane_smtpgreet` | 12703 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_dnsrd` ⭐ | 12222 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_sshpwauth` ⭐ | 11740 |
| `redinheaven_ssh_tarpit_blocklist` | 11531 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11173 |
| `herrbischoff_ipbl` | 11056 |
| `cercatrova21_blocklist` | 10785 |
| `reputation_blacklist.txt` | 9989 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9815 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `ustc_blacklist` | 8959 |
| `abuseipdb_score100` ⭐ | 8830 |
| `crowdsec_ssh` ⭐ | 8821 |
| `si_infra_blocklist` | 8812 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8623 |
| `interserver` | 8483 |
| `zikmadol_trapline_ioc_indicators` | 8454 |
| `serp07_dude_blacklist` | 8451 |
| `kpnsec_iplist` | 8150 |
| `proshiba_research_bench` | 8143 |
| `viriback_c2` | 8137 |
| `tweetfeed_ips.txt` | 8030 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7291 |
| `cbuijs_accomplist_adblock_ip_v2` | 7272 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6853 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `araskargo_ioas` | 6456 |
| `blawoblowa_blackened_ip_list` | 6393 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6216 |
| `1birdo_lyrebird_intel` ⭐ | 6121 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5885 |
| `verkombr_block_list_firewalls` | 5624 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5357 |
| `dataplane_ntpmode3` | 5282 |
| `fadouse_rat` | 5202 |
| `bsdly_pop3` | 5200 |
| `devil6_badips` | 5109 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 5050 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4290 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `firehol_abusers_1d` ⭐ | 3593 |
| `dshield_daily_sources` | 3500 |
| `f3csystems` | 3195 |
| `greensnow` ⭐ | 3167 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `pourih_pfs_servers_list` | 3085 |
| `dataplane_vncrfb` ⭐ | 2989 |
| `proofsoc_iocs` | 2554 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2373 |
| `binary_defense` ⭐ | 2252 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `cristianmvper_forti_blacklists` | 2127 |
| `fadouse_stealer` | 2028 |
| `danger_bruteforce` ⭐ | 1858 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1817 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `rutgers_drop` ⭐ | 1684 |
| `dataplane_dnsrdany` ⭐ | 1669 |
| `fadouse_loader` | 1577 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1393 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1044 |
| `duesky_blocklist` | 890 |
| `dataplane_ntpmode7` ⭐ | 843 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 682 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 630 |
| `lelabtechnique_listes` ⭐ | 570 |
| `bsdly_traplist` | 564 |
| `itsecuser1_bmblocklistioa` | 553 |
| `fauzan_ship_it_brengsek_ip` | 506 |
| `kubehive_net_blocklists` | 453 |
| `gennadii75_sml_network_v2` | 421 |
| `dataplane_smtpdata` ⭐ | 418 |
| `ipsum_level7` ⭐ | 417 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `dataplane_sipregistration` ⭐ | 392 |
| `chawkr_iocs` | 378 |
| `lffdll_mikrotik` | 366 |
| `fadouse_ransomware` | 363 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 340 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 300 |
| `yuexuan_hfish` | 281 |
| `pebblehost_hunter` | 270 |
| `blocklist_de_strongips` ⭐ | 268 |
| `olizimmermann_decoyra_threatfeed` | 265 |
| `edanwong_ip_list` | 248 |
| `germanyague_blocklist` | 235 |
| `itorizinsumit01_spec_malicious_ip` | 220 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 202 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `zabbixsti_ips` | 124 |
| `redblue232_threat_feed_publisher` | 123 |
| `c2_iplist` ⭐ | 90 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 72 |
| `securitylist1568_fortigate` | 71 |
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
