# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-18 23:14 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11432575** IPs
- Stufe 2 (active, 30T + Conf≥60): **682568** IPs | herausgefiltert: 6811074 zu alt, 498703 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **13**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `abuseipdb_score100` = `reputation_blacklist.txt`
  - `bitwire_outbound` = `romainmarcoux_outgoing_aa`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `blocklist_net_ua` = `firehol_level4`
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
| `bitwire_ipblocklist` | 3761432 |
| `firehol_anonymous` ⭐ | 2827936 |
| `honeypot_ips.txt` | 2120459 |
| `magicteamc_bad_ips` | 1618037 |
| `bot_detector_blacklist_ipv4.txt` | 1126096 |
| `socwexler_iocswexler` | 1008978 |
| `aptwatcher_aptwatch` | 597528 |
| `ankaboot_source_email_open_data` | 495927 |
| `risaro_checkrkn` | 477798 |
| `honigtopf_2` | 462423 |
| `risaro_checkrkn_blocklist` | 436352 |
| `isc_webscanner` | 429541 |
| `arnsec_cti_feed_black_list` | 420600 |
| `gazpitchy92_ip_blocklist` | 406101 |
| `nerd_bl_scan` | 368403 |
| `configserverapps_service_blocklists_http_365d` | 357872 |
| `sky_poppy_fwfeed` | 320404 |
| `threathive_blocklist` | 315117 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278494 |
| `ufukart_blacklist` | 270102 |
| `configserverapps_service_blocklists_telnet_365d` | 258070 |
| `sefinek_malicious` | 232181 |
| `stamparm_c2_ips` | 212706 |
| `netapi_compromised` | 205410 |
| `blocklist_net_ua` ⭐ | 202245 |
| `armor_64_rosenritter` | 198146 |
| `abuseipdb_s100_30d` ⭐ | 190896 |
| `configserverapps_service_blocklists_ssh_365d` | 176094 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169622 |
| `firehol_level4` | 162442 |
| `nuug_pop3gropers` | 157866 |
| `nerd_bl_login` | 154350 |
| `ipsum_master` | 153065 |
| `nerd_bad_ips_med_conf` | 150555 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 137660 |
| `abuseipdb_s100_7d` ⭐ | 126230 |
| `romainmarcoux_outgoing_aa` | 125236 |
| `voipbl` | 118112 |
| `bitwire_outbound` ⭐ | 115739 |
| `cbuijs_accomplist` | 110771 |
| `data_shield_full` | 107334 |
| `shadowwhisperer_threats_uncl` | 98839 |
| `scriptzteam_tor_snowflake_collector` | 97611 |
| `sky_poppy_recent` | 85652 |
| `abuseipdb_axllent` | 85615 |
| `fadouse_malware` | 78856 |
| `4ip_high_security` | 75618 |
| `configserverapps_service_blocklists_blacklist_all` | 74991 |
| `shadowwhisperer_scanners` | 70451 |
| `netmountains_blocklist` | 68358 |
| `claudiusdecimius_threatfox` | 60500 |
| `dhrinkino_honeysec` | 59581 |
| `mead_informatica_ioc` | 57435 |
| `webgenium_blacklist` | 53329 |
| `cve_exploit_ips.txt` | 52924 |
| `akedasbt_ioc` | 52350 |
| `dataplane_proto41` ⭐ | 49969 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 45762 |
| `razorlabs_blacklist` | 43617 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 43478 |
| `dataplane_telnetlogin` ⭐ | 42001 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38196 |
| `hagezi_tif_cdn` | 37813 |
| `configserverapps_service_blocklists_sip_365d` | 36911 |
| `shadowwhisperer_probes` | 36131 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 33703 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32270 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 30340 |
| `zerof_ipextractor` | 29885 |
| `bgrimm_github_cybersec_ioc` | 26300 |
| `freakuency_threatfeed` | 25816 |
| `blocklist_de_all` ⭐ | 25500 |
| `blocklist_de_export` ⭐ | 25476 |
| `honigtopf_ips.txt` | 25097 |
| `dataplane_sshclient` ⭐ | 24506 |
| `agent6_6_6_wordpress_login_blocklist` | 23478 |
| `agp_inf_rst_public` | 22992 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22519 |
| `offensiveaihunter_offensiveaihunter_github_io` | 22316 |
| `runtechx_dns_runtech_ao` | 21372 |
| `fadouse_c2` | 20419 |
| `shadowwhisperer_threats` | 19963 |
| `claudiusdecimius_ics_ip` | 19365 |
| `oktayalver_siberkapan_list` | 19250 |
| `usom_ips` | 19170 |
| `fadouse_botnet` | 18983 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18760 |
| `configserverapps_service_blocklists_vnc_365d` | 18728 |
| `urlhaus_agh` ⭐ | 17979 |
| `firehol_level2` ⭐ | 17770 |
| `threatview_high_conf` ⭐ | 17302 |
| `configserverapps_service_blocklists_smtp_365d` | 17032 |
| `secopsovl_ioc` | 16857 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `emth361h_honeypot_iocs` | 15492 |
| `jmobastos_bug_free_broccoli` | 15473 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14314 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12808 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_smtpgreet` | 12346 |
| `dataplane_dnsrd` ⭐ | 12284 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_sshpwauth` ⭐ | 11750 |
| `redinheaven_ssh_tarpit_blocklist` | 11531 |
| `cercatrova21_blocklist` | 11445 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11151 |
| `herrbischoff_ipbl` | 11105 |
| `reputation_blacklist.txt` | 9981 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9860 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9555 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8831 |
| `si_infra_blocklist` | 8812 |
| `fontaine_cloud` | 8800 |
| `abuseipdb_score100` ⭐ | 8702 |
| `pgl_yoyo_adservers` | 8664 |
| `interserver` | 8609 |
| `zikmadol_trapline_ioc` ⭐ | 8558 |
| `serp07_dude_blacklist` | 8421 |
| `zikmadol_trapline_ioc_indicators` | 8392 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8124 |
| `tweetfeed_ips.txt` | 8030 |
| `proshiba_research_bench` | 8021 |
| `cbuijs_accomplist_adblock_ip_v2` | 7466 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7317 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6851 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6383 |
| `1birdo_lyrebird_intel` ⭐ | 6296 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6192 |
| `araskargo_ioas` | 6029 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5885 |
| `verkombr_block_list_firewalls` | 5617 |
| `bsdly_pop3` | 5200 |
| `fadouse_rat` | 5196 |
| `dataplane_ntpmode3` | 5126 |
| `devil6_badips` | 5109 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4881 |
| `blocklist_de_ssh` ⭐ | 4867 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4232 |
| `dshield_daily_sources` | 4134 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `firehol_abusers_1d` ⭐ | 3593 |
| `f3csystems` | 3186 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `dataplane_vncrfb` ⭐ | 2995 |
| `greensnow` ⭐ | 2776 |
| `pourih_pfs_servers_list` | 2714 |
| `proofsoc_iocs` | 2554 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2351 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `cristianmvper_forti_blacklists` | 2127 |
| `fadouse_stealer` | 2024 |
| `binary_defense` ⭐ | 1891 |
| `danger_bruteforce` ⭐ | 1842 |
| `axians_support_fw_blocklist` | 1817 |
| `et_compromised` ⭐ | 1790 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `dataplane_dnsrdany` ⭐ | 1669 |
| `fadouse_loader` | 1564 |
| `infosecuniversity_block_list` | 1473 |
| `rutgers_drop` ⭐ | 1429 |
| `dataplane_dnstcp` ⭐ | 1394 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1043 |
| `duesky_blocklist` | 890 |
| `dataplane_ntpmode7` ⭐ | 856 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 675 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 625 |
| `lelabtechnique_listes` ⭐ | 587 |
| `bsdly_traplist` | 566 |
| `itsecuser1_bmblocklistioa` | 553 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 534 |
| `fauzan_ship_it_brengsek_ip` | 501 |
| `gennadii75_sml_network_v2` | 420 |
| `dataplane_smtpdata` ⭐ | 416 |
| `ipsum_level7` ⭐ | 411 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `lffdll_mikrotik` | 395 |
| `dataplane_sipregistration` ⭐ | 395 |
| `kubehive_net_blocklists` | 392 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 362 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 335 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 275 |
| `yuexuan_hfish` | 273 |
| `blocklist_de_strongips` ⭐ | 268 |
| `olizimmermann_decoyra_threatfeed` | 262 |
| `edanwong_ip_list` | 247 |
| `germanyague_blocklist` | 228 |
| `itorizinsumit01_spec_malicious_ip` | 219 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 202 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `chezokid44_ip_block_list` | 129 |
| `redblue232_threat_feed_publisher` | 126 |
| `zabbixsti_ips` | 124 |
| `c2_iplist` ⭐ | 89 |
| `securitylist1568_fortigate` | 76 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 70 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 59 |
| `teohumble1_teohumble` | 51 |
| `carebigon_threat_feeds_iocs` | 32 |
| `turntuptechnologies_iocs` | 31 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
