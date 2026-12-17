# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-17 16:44 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11324109** IPs
- Stufe 2 (active, 30T + Conf≥60): **575101** IPs | herausgefiltert: 6811694 zu alt, 497233 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **12**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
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
| `bitwire_ipblocklist` | 3763825 |
| `firehol_anonymous` ⭐ | 2831771 |
| `honeypot_ips.txt` | 2093236 |
| `magicteamc_bad_ips` | 1612908 |
| `bot_detector_blacklist_ipv4.txt` | 1123855 |
| `socwexler_iocswexler` | 1007279 |
| `aptwatcher_aptwatch` | 595184 |
| `ankaboot_source_email_open_data` | 495900 |
| `risaro_checkrkn` | 477049 |
| `honigtopf_2` | 450767 |
| `isc_webscanner` | 433279 |
| `risaro_checkrkn_blocklist` | 427046 |
| `arnsec_cti_feed_black_list` | 416621 |
| `nerd_bl_scan` | 377126 |
| `lokadns_tik` | 359294 |
| `configserverapps_service_blocklists_http_365d` | 352102 |
| `gazpitchy92_ip_blocklist` | 342365 |
| `sky_poppy_fwfeed` | 319720 |
| `threathive_blocklist` | 318538 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 278354 |
| `ufukart_blacklist` | 269247 |
| `configserverapps_service_blocklists_telnet_365d` | 256816 |
| `sefinek_malicious` | 232092 |
| `stamparm_c2_ips` | 211428 |
| `netapi_compromised` | 204041 |
| `blocklist_net_ua` ⭐ | 202267 |
| `armor_64_rosenritter` | 195739 |
| `abuseipdb_s100_30d` ⭐ | 189403 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_ssh_365d` | 174599 |
| `configserverapps_service_blocklists_abusers_30d` | 169895 |
| `firehol_level4` | 162521 |
| `nuug_pop3gropers` | 157848 |
| `nerd_bl_login` | 154062 |
| `nerd_bad_ips_med_conf` | 151018 |
| `ipsum_master` | 150467 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 137460 |
| `abuseipdb_s100_7d` ⭐ | 124148 |
| `romainmarcoux_outgoing_aa` | 122517 |
| `voipbl` | 117820 |
| `bitwire_outbound` ⭐ | 115705 |
| `cbuijs_accomplist` | 110726 |
| `data_shield_full` | 108976 |
| `shadowwhisperer_threats_uncl` | 98269 |
| `scriptzteam_tor_snowflake_collector` | 95475 |
| `sky_poppy_recent` | 86435 |
| `abuseipdb_axllent` | 83828 |
| `fadouse_malware` | 78615 |
| `4ip_high_security` | 76113 |
| `configserverapps_service_blocklists_blacklist_all` | 74460 |
| `shadowwhisperer_scanners` | 70433 |
| `netmountains_blocklist` | 68595 |
| `dhrinkino_honeysec` | 59442 |
| `claudiusdecimius_threatfox` | 59137 |
| `mead_informatica_ioc` | 56731 |
| `webgenium_blacklist` | 54536 |
| `cve_exploit_ips.txt` | 51719 |
| `akedasbt_ioc` | 51171 |
| `dataplane_proto41` ⭐ | 50133 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 44677 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `razorlabs_blacklist` | 43439 |
| `threatslist_paloalto_edl` ⭐ | 42105 |
| `dataplane_telnetlogin` ⭐ | 41566 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38269 |
| `hagezi_tif_cdn` | 37044 |
| `configserverapps_service_blocklists_sip_365d` | 36708 |
| `shadowwhisperer_probes` | 36113 |
| `bancodebogotaint_blacklist` | 35848 |
| `oktayalver_siberkapan_list` | 35755 |
| `configserverapps_service_blocklists_rdp_365d` | 33382 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32185 |
| `zerof_ipextractor` | 31031 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 30032 |
| `blocklist_de_export` ⭐ | 26804 |
| `blocklist_de_all` ⭐ | 26804 |
| `bgrimm_github_cybersec_ioc` | 26062 |
| `freakuency_threatfeed` | 25458 |
| `dataplane_sshclient` ⭐ | 23835 |
| `agent6_6_6_wordpress_login_blocklist` | 23467 |
| `agp_inf_rst_public` | 22854 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `c2intel_unverified_30d` | 21832 |
| `offensiveaihunter_offensiveaihunter_github_io` | 21490 |
| `runtechx_dns_runtech_ao` | 21372 |
| `fadouse_c2` | 20254 |
| `honigtopf_ips.txt` | 20234 |
| `shadowwhisperer_threats` | 19932 |
| `claudiusdecimius_ics_ip` | 19324 |
| `usom_ips` | 19088 |
| `firehol_level2` ⭐ | 19043 |
| `fadouse_botnet` | 18814 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18730 |
| `configserverapps_service_blocklists_vnc_365d` | 18587 |
| `urlhaus_agh` ⭐ | 17929 |
| `configserverapps_service_blocklists_smtp_365d` | 16991 |
| `threatview_high_conf` ⭐ | 16987 |
| `secopsovl_ioc` | 16849 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `jmobastos_bug_free_broccoli` | 15411 |
| `emth361h_honeypot_iocs` | 15329 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14443 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12717 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_dnsrd` ⭐ | 12470 |
| `dataplane_smtpgreet` | 12143 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11457 |
| `cercatrova21_blocklist` | 11269 |
| `dataplane_sshpwauth` ⭐ | 11132 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11079 |
| `herrbischoff_ipbl` | 11056 |
| `reputation_blacklist.txt` | 9986 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `reportedip_reportedip_blacklist` | 9847 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9747 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `fontaine_cloud` | 9081 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 8994 |
| `lycosa9527_mindgraph` | 8930 |
| `si_infra_blocklist` | 8811 |
| `crowdsec_ssh` ⭐ | 8694 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8430 |
| `serp07_dude_blacklist` | 8358 |
| `interserver` | 8275 |
| `zikmadol_trapline_ioc_indicators` | 8267 |
| `ustc_blacklist` | 8251 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8085 |
| `tweetfeed_ips.txt` | 8012 |
| `proshiba_research_bench` | 7995 |
| `cbuijs_accomplist_adblock_ip_v2` | 7874 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7142 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6844 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6354 |
| `1birdo_lyrebird_intel` ⭐ | 6249 |
| `araskargo_ioas` | 6188 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6143 |
| `lithographic_communications_pfsense_blocklist` | 5955 |
| `ozuedu_blacklist_txt` | 5880 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `verkombr_block_list_firewalls` | 5570 |
| `bsdly_pop3` | 5143 |
| `fadouse_rat` | 5142 |
| `dataplane_ntpmode3` | 5071 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `devil6_badips` | 4977 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4887 |
| `zcsoc_az_zal_blocklist` | 4783 |
| `globus_intr_lists` | 4589 |
| `blocklist_de_ssh` ⭐ | 4463 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4041 |
| `dshield_daily_sources` | 4015 |
| `adriyansyah_mf_threat_intel` | 3881 |
| `f3csystems` | 3177 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `firehol_abusers_1d` ⭐ | 3142 |
| `dataplane_vncrfb` ⭐ | 2973 |
| `nasbmss_nasb_ip_blocking_list` | 2785 |
| `greensnow` ⭐ | 2658 |
| `proofsoc_iocs` | 2535 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2299 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `cristianmvper_forti_blacklists` | 2150 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `fadouse_stealer` | 2005 |
| `pourih_pfs_servers_list` | 1848 |
| `danger_bruteforce` ⭐ | 1817 |
| `axians_support_fw_blocklist` | 1817 |
| `et_compromised` ⭐ | 1785 |
| `ssgsir_ssgs_zararl__ips` | 1741 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `dataplane_dnsrdany` ⭐ | 1664 |
| `fadouse_loader` | 1540 |
| `rutgers_drop` ⭐ | 1526 |
| `binary_defense` ⭐ | 1509 |
| `infosecuniversity_block_list` | 1471 |
| `tkolaski_ans_blocked` | 1389 |
| `dataplane_dnstcp` ⭐ | 1375 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `secarchferraroby00_kimengine_threat_feeds` | 1020 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1004 |
| `duesky_blocklist` | 877 |
| `dataplane_ntpmode7` ⭐ | 848 |
| `infra_infinetworks_badip` | 763 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 662 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 618 |
| `bsdly_traplist` | 578 |
| `lelabtechnique_listes` ⭐ | 543 |
| `carebigon_threat_feeds_iocs` | 496 |
| `fauzan_ship_it_brengsek_ip` | 491 |
| `itsecuser1_bmblocklistioa` | 441 |
| `dataplane_smtpdata` ⭐ | 424 |
| `gennadii75_sml_network_v2` | 412 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `lffdll_mikrotik` | 404 |
| `inversetangent_honeypot_lab` | 404 |
| `ipsum_level7` ⭐ | 395 |
| `dataplane_sipregistration` ⭐ | 392 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 361 |
| `kubehive_net_blocklists` | 357 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 341 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 287 |
| `blocklist_de_strongips` ⭐ | 265 |
| `olizimmermann_decoyra_threatfeed` | 246 |
| `edanwong_ip_list` | 242 |
| `yuexuan_hfish` | 235 |
| `itorizinsumit01_spec_malicious_ip` | 216 |
| `ps1985sw_blocklists` | 215 |
| `germanyague_blocklist` | 214 |
| `fadouse_worm` | 201 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `mannan_adnan_c2_honeypot` | 152 |
| `redblue232_threat_feed_publisher` | 137 |
| `zabbixsti_ips` | 124 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `chezokid44_ip_block_list` | 113 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `c2_iplist` ⭐ | 95 |
| `securitylist1568_fortigate` | 77 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 66 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 58 |
| `teohumble1_teohumble` | 51 |
| `turntuptechnologies_iocs` | 18 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 0 |
