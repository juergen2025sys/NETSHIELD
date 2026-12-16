# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-16 16:27 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11316745** IPs
- Stufe 2 (active, 30T + Conf≥60): **569877** IPs | herausgefiltert: 6813837 zu alt, 498606 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **12**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `blocklist_net_ua` = `firehol_level4`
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
| `bitwire_ipblocklist` | 3764139 |
| `firehol_anonymous` ⭐ | 2829193 |
| `honeypot_ips.txt` | 2117862 |
| `magicteamc_bad_ips` | 1607844 |
| `bot_detector_blacklist_ipv4.txt` | 1123678 |
| `socwexler_iocswexler` | 1004714 |
| `aptwatcher_aptwatch` | 593500 |
| `ankaboot_source_email_open_data` | 496192 |
| `risaro_checkrkn` | 469684 |
| `isc_webscanner` | 433797 |
| `risaro_checkrkn_blocklist` | 419045 |
| `honigtopf_2` | 418463 |
| `arnsec_cti_feed_black_list` | 412177 |
| `nerd_bl_scan` | 380893 |
| `gazpitchy92_ip_blocklist` | 364599 |
| `lokadns_tik` | 358109 |
| `configserverapps_service_blocklists_http_365d` | 348902 |
| `sky_poppy_fwfeed` | 319107 |
| `threathive_blocklist` | 311322 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 278255 |
| `ufukart_blacklist` | 268703 |
| `configserverapps_service_blocklists_telnet_365d` | 255725 |
| `sefinek_malicious` | 232018 |
| `stamparm_c2_ips` | 211391 |
| `netapi_compromised` | 204002 |
| `blocklist_net_ua` ⭐ | 200558 |
| `armor_64_rosenritter` | 189503 |
| `abuseipdb_s100_30d` ⭐ | 186446 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_ssh_365d` | 173349 |
| `configserverapps_service_blocklists_abusers_30d` | 170097 |
| `firehol_level4` | 160868 |
| `nuug_pop3gropers` | 157832 |
| `nerd_bl_login` | 152097 |
| `ipsum_master` | 150244 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 137355 |
| `nerd_bad_ips_med_conf` | 132656 |
| `abuseipdb_s100_7d` ⭐ | 121627 |
| `romainmarcoux_outgoing_aa` | 120944 |
| `voipbl` | 117737 |
| `bitwire_outbound` ⭐ | 113233 |
| `cbuijs_accomplist` | 110725 |
| `data_shield_full` | 106615 |
| `shadowwhisperer_threats_uncl` | 97932 |
| `scriptzteam_tor_snowflake_collector` | 93300 |
| `sky_poppy_recent` | 86992 |
| `abuseipdb_axllent` | 81844 |
| `fadouse_malware` | 78475 |
| `configserverapps_service_blocklists_blacklist_all` | 74986 |
| `4ip_high_security` | 73438 |
| `shadowwhisperer_scanners` | 70420 |
| `netmountains_blocklist` | 66086 |
| `dhrinkino_honeysec` | 59330 |
| `claudiusdecimius_threatfox` | 58092 |
| `mead_informatica_ioc` | 54736 |
| `webgenium_blacklist` | 52456 |
| `cve_exploit_ips.txt` | 50892 |
| `dataplane_proto41` ⭐ | 50360 |
| `akedasbt_ioc` | 50218 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 44258 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `razorlabs_blacklist` | 43337 |
| `dataplane_telnetlogin` ⭐ | 41009 |
| `romain_marcoux` | 40000 |
| `threatslist_paloalto_edl` ⭐ | 39779 |
| `knock_knock_month` | 38561 |
| `configserverapps_service_blocklists_sip_365d` | 36518 |
| `shadowwhisperer_probes` | 36104 |
| `bancodebogotaint_blacklist` | 35838 |
| `oktayalver_siberkapan_list` | 35425 |
| `hagezi_tif_cdn` | 35096 |
| `configserverapps_service_blocklists_rdp_365d` | 33119 |
| `criticalpathsecurity_public_intelligence_feeds` | 32796 |
| `cypher139_ipblacklist` | 32143 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 29819 |
| `zerof_ipextractor` | 28361 |
| `bgrimm_github_cybersec_ioc` | 25845 |
| `freakuency_threatfeed` | 25380 |
| `blocklist_de_all` ⭐ | 24486 |
| `blocklist_de_export` ⭐ | 24462 |
| `honigtopf_ips.txt` | 23748 |
| `dataplane_sshclient` ⭐ | 23612 |
| `agent6_6_6_wordpress_login_blocklist` | 23467 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `agp_inf_rst_public` | 22718 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `c2intel_unverified_30d` | 21357 |
| `fadouse_c2` | 20144 |
| `shadowwhisperer_threats` | 19712 |
| `claudiusdecimius_ics_ip` | 19293 |
| `offensiveaihunter_offensiveaihunter_github_io` | 19253 |
| `usom_ips` | 19017 |
| `fadouse_botnet` | 18713 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18706 |
| `configserverapps_service_blocklists_vnc_365d` | 18425 |
| `urlhaus_agh` ⭐ | 17956 |
| `secopsovl_ioc` | 16849 |
| `configserverapps_service_blocklists_smtp_365d` | 16635 |
| `firehol_level2` ⭐ | 16231 |
| `threatview_high_conf` ⭐ | 15910 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `jmobastos_bug_free_broccoli` | 15346 |
| `emth361h_honeypot_iocs` | 15329 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14060 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12695 |
| `tuckernet_blocklists_tor_ip` | 12610 |
| `dataplane_dnsrd` ⭐ | 12106 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_smtpgreet` | 11679 |
| `redinheaven_ssh_tarpit_blocklist` | 11415 |
| `herrbischoff_ipbl` | 11127 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11015 |
| `cercatrova21_blocklist` | 10971 |
| `dataplane_sshpwauth` ⭐ | 10600 |
| `reputation_blacklist.txt` | 9985 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `reportedip_reportedip_blacklist` | 9584 |
| `l4ys0n_my_public_blacklist` | 9433 |
| `dataplane_dnsversion` ⭐ | 9211 |
| `blu_teams_bloqueos` | 9205 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `lycosa9527_mindgraph` | 8979 |
| `fontaine_cloud` | 8883 |
| `si_infra_blocklist` | 8810 |
| `abuseipdb_score100` ⭐ | 8750 |
| `pgl_yoyo_adservers` | 8667 |
| `crowdsec_ssh` ⭐ | 8614 |
| `zikmadol_trapline_ioc` ⭐ | 8344 |
| `ustc_blacklist` | 8332 |
| `serp07_dude_blacklist` | 8308 |
| `zikmadol_trapline_ioc_indicators` | 8183 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8053 |
| `interserver` | 8037 |
| `tweetfeed_ips.txt` | 8008 |
| `cbuijs_accomplist_adblock_ip_v2` | 8002 |
| `proshiba_research_bench` | 7995 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `dataplane_sipquery` ⭐ | 7038 |
| `neo_wabow_security_blocklist` | 6842 |
| `oneoncologyit_palo_alto___blocklist` | 6788 |
| `blawoblowa_blackened_ip_list` | 6312 |
| `1birdo_lyrebird_intel` ⭐ | 6273 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6143 |
| `lithographic_communications_pfsense_blocklist` | 5955 |
| `ozuedu_blacklist_txt` | 5878 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `verkombr_block_list_firewalls` | 5570 |
| `fadouse_rat` | 5128 |
| `araskargo_ioas` | 5103 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `bsdly_pop3` | 5027 |
| `devil6_badips` | 4918 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4887 |
| `dataplane_ntpmode3` | 4865 |
| `zcsoc_az_zal_blocklist` | 4783 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `dshield_daily_sources` | 4189 |
| `blocklist_de_ssh` ⭐ | 4045 |
| `adriyansyah_mf_threat_intel` | 3870 |
| `ipsum_level5` ⭐ | 3640 |
| `firehol_abusers_1d` ⭐ | 3360 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `f3csystems` | 3147 |
| `dataplane_vncrfb` ⭐ | 2962 |
| `nasbmss_nasb_ip_blocking_list` | 2785 |
| `proofsoc_iocs` | 2520 |
| `greensnow` ⭐ | 2346 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2247 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2137 |
| `rutgers_drop` ⭐ | 2082 |
| `cristianmvper_forti_blacklists` | 2042 |
| `fadouse_stealer` | 1985 |
| `dataplane_dnsrdany` ⭐ | 1919 |
| `axians_support_fw_blocklist` | 1817 |
| `danger_bruteforce` ⭐ | 1808 |
| `et_compromised` ⭐ | 1787 |
| `ssgsir_ssgs_zararl__ips` | 1741 |
| `antanagit_antana_blacklist_ip` | 1736 |
| `fadouse_loader` | 1526 |
| `infosecuniversity_block_list` | 1468 |
| `tkolaski_ans_blocked` | 1383 |
| `dataplane_dnstcp` ⭐ | 1308 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1283 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `binary_defense` ⭐ | 1105 |
| `secarchferraroby00_kimengine_threat_feeds` | 990 |
| `duesky_blocklist` | 855 |
| `dataplane_ntpmode7` ⭐ | 776 |
| `infra_infinetworks_badip` | 755 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 652 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 613 |
| `bsdly_traplist` | 607 |
| `lelabtechnique_listes` ⭐ | 519 |
| `fauzan_ship_it_brengsek_ip` | 487 |
| `lffdll_mikrotik` | 460 |
| `itsecuser1_bmblocklistioa` | 425 |
| `carebigon_threat_feeds_iocs` | 416 |
| `dataplane_smtpdata` ⭐ | 409 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `gennadii75_sml_network_v2` | 405 |
| `inversetangent_honeypot_lab` | 404 |
| `dataplane_sipregistration` ⭐ | 385 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 361 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 337 |
| `kubehive_net_blocklists` | 325 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 293 |
| `ipsum_level7` ⭐ | 270 |
| `blocklist_de_strongips` ⭐ | 266 |
| `edanwong_ip_list` | 241 |
| `yuexuan_hfish` | 215 |
| `ps1985sw_blocklists` | 215 |
| `itorizinsumit01_spec_malicious_ip` | 212 |
| `fadouse_worm` | 200 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `germanyague_blocklist` | 194 |
| `olizimmermann_decoyra_threatfeed` | 185 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `mannan_adnan_c2_honeypot` | 152 |
| `redblue232_threat_feed_publisher` | 133 |
| `zabbixsti_ips` | 124 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `chezokid44_ip_block_list` | 104 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `c2_iplist` ⭐ | 97 |
| `securitylist1568_fortigate` | 76 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 63 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 58 |
| `teohumble1_teohumble` | 51 |
| `turntuptechnologies_iocs` | 10 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 0 |
| `pourih_pfs_servers_list` | 0 |
