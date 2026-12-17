# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-17 19:18 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11328536** IPs
- Stufe 2 (active, 30T + Conf≥60): **577388** IPs | herausgefiltert: 6811472 zu alt, 497179 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **13**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `blocklist_net_ua` = `firehol_level4`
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
| `bitwire_ipblocklist` | 3763825 |
| `firehol_anonymous` ⭐ | 2831771 |
| `honeypot_ips.txt` | 2093985 |
| `magicteamc_bad_ips` | 1613777 |
| `bot_detector_blacklist_ipv4.txt` | 1123873 |
| `socwexler_iocswexler` | 1007279 |
| `aptwatcher_aptwatch` | 595184 |
| `ankaboot_source_email_open_data` | 495900 |
| `risaro_checkrkn` | 480454 |
| `honigtopf_2` | 451372 |
| `isc_webscanner` | 433279 |
| `risaro_checkrkn_blocklist` | 430258 |
| `arnsec_cti_feed_black_list` | 417928 |
| `gazpitchy92_ip_blocklist` | 385398 |
| `nerd_bl_scan` | 377532 |
| `configserverapps_service_blocklists_http_365d` | 353230 |
| `sky_poppy_fwfeed` | 319720 |
| `threathive_blocklist` | 319468 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 278399 |
| `ufukart_blacklist` | 269247 |
| `configserverapps_service_blocklists_telnet_365d` | 257149 |
| `sefinek_malicious` | 232092 |
| `stamparm_c2_ips` | 211428 |
| `netapi_compromised` | 204137 |
| `blocklist_net_ua` ⭐ | 202337 |
| `armor_64_rosenritter` | 195739 |
| `abuseipdb_s100_30d` ⭐ | 189624 |
| `configserverapps_service_blocklists_ssh_365d` | 174961 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169622 |
| `firehol_level4` | 162521 |
| `nuug_pop3gropers` | 157855 |
| `nerd_bl_login` | 152351 |
| `ipsum_master` | 150467 |
| `nerd_bad_ips_med_conf` | 149932 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 137480 |
| `abuseipdb_s100_7d` ⭐ | 124421 |
| `romainmarcoux_outgoing_aa` | 122524 |
| `voipbl` | 117918 |
| `bitwire_outbound` ⭐ | 115705 |
| `cbuijs_accomplist` | 110726 |
| `data_shield_full` | 109105 |
| `shadowwhisperer_threats_uncl` | 98301 |
| `scriptzteam_tor_snowflake_collector` | 95769 |
| `sky_poppy_recent` | 86435 |
| `abuseipdb_axllent` | 83828 |
| `fadouse_malware` | 78621 |
| `4ip_high_security` | 76383 |
| `configserverapps_service_blocklists_blacklist_all` | 74460 |
| `shadowwhisperer_scanners` | 70433 |
| `netmountains_blocklist` | 69595 |
| `dhrinkino_honeysec` | 59442 |
| `claudiusdecimius_threatfox` | 59216 |
| `mead_informatica_ioc` | 56739 |
| `webgenium_blacklist` | 54536 |
| `cve_exploit_ips.txt` | 51719 |
| `akedasbt_ioc` | 51223 |
| `dataplane_proto41` ⭐ | 50121 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 44811 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `razorlabs_blacklist` | 43445 |
| `threatslist_paloalto_edl` ⭐ | 42105 |
| `dataplane_telnetlogin` ⭐ | 41627 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38293 |
| `hagezi_tif_cdn` | 37044 |
| `configserverapps_service_blocklists_sip_365d` | 36811 |
| `shadowwhisperer_probes` | 36113 |
| `bancodebogotaint_blacklist` | 35848 |
| `oktayalver_siberkapan_list` | 35755 |
| `configserverapps_service_blocklists_rdp_365d` | 33446 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32185 |
| `zerof_ipextractor` | 31031 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 30128 |
| `blocklist_de_export` ⭐ | 26751 |
| `blocklist_de_all` ⭐ | 26735 |
| `bgrimm_github_cybersec_ioc` | 26085 |
| `freakuency_threatfeed` | 25467 |
| `dataplane_sshclient` ⭐ | 23996 |
| `agent6_6_6_wordpress_login_blocklist` | 23478 |
| `agp_inf_rst_public` | 22854 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 21832 |
| `offensiveaihunter_offensiveaihunter_github_io` | 21490 |
| `runtechx_dns_runtech_ao` | 21372 |
| `honigtopf_ips.txt` | 20477 |
| `fadouse_c2` | 20259 |
| `shadowwhisperer_threats` | 19942 |
| `claudiusdecimius_ics_ip` | 19324 |
| `usom_ips` | 19094 |
| `fadouse_botnet` | 18820 |
| `firehol_level2` ⭐ | 18732 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18730 |
| `configserverapps_service_blocklists_vnc_365d` | 18627 |
| `urlhaus_agh` ⭐ | 17929 |
| `configserverapps_service_blocklists_smtp_365d` | 17002 |
| `threatview_high_conf` ⭐ | 16987 |
| `secopsovl_ioc` | 16850 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `jmobastos_bug_free_broccoli` | 15416 |
| `emth361h_honeypot_iocs` | 15329 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14540 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12717 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_dnsrd` ⭐ | 12466 |
| `dataplane_smtpgreet` | 12151 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11457 |
| `cercatrova21_blocklist` | 11410 |
| `dataplane_sshpwauth` ⭐ | 11216 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11080 |
| `herrbischoff_ipbl` | 11064 |
| `reputation_blacklist.txt` | 9991 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `reportedip_reportedip_blacklist` | 9847 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9753 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 8994 |
| `lycosa9527_mindgraph` | 8930 |
| `si_infra_blocklist` | 8811 |
| `fontaine_cloud` | 8737 |
| `crowdsec_ssh` ⭐ | 8694 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8440 |
| `serp07_dude_blacklist` | 8366 |
| `interserver` | 8306 |
| `zikmadol_trapline_ioc_indicators` | 8276 |
| `ustc_blacklist` | 8251 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8088 |
| `tweetfeed_ips.txt` | 8012 |
| `proshiba_research_bench` | 7995 |
| `cbuijs_accomplist_adblock_ip_v2` | 7874 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7132 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6845 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6355 |
| `1birdo_lyrebird_intel` ⭐ | 6249 |
| `araskargo_ioas` | 6245 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6143 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5880 |
| `verkombr_block_list_firewalls` | 5570 |
| `bsdly_pop3` | 5186 |
| `fadouse_rat` | 5142 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `devil6_badips` | 4977 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4887 |
| `dataplane_ntpmode3` | 4873 |
| `zcsoc_az_zal_blocklist` | 4783 |
| `globus_intr_lists` | 4589 |
| `blocklist_de_ssh` ⭐ | 4460 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4041 |
| `dshield_daily_sources` | 4015 |
| `adriyansyah_mf_threat_intel` | 3882 |
| `f3csystems` | 3178 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `firehol_abusers_1d` ⭐ | 3142 |
| `dataplane_vncrfb` ⭐ | 2988 |
| `nasbmss_nasb_ip_blocking_list` | 2785 |
| `greensnow` ⭐ | 2646 |
| `proofsoc_iocs` | 2538 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2305 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `cristianmvper_forti_blacklists` | 2150 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `fadouse_stealer` | 2006 |
| `pourih_pfs_servers_list` | 1954 |
| `rutgers_drop` ⭐ | 1872 |
| `danger_bruteforce` ⭐ | 1819 |
| `axians_support_fw_blocklist` | 1817 |
| `et_compromised` ⭐ | 1785 |
| `ssgsir_ssgs_zararl__ips` | 1741 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `dataplane_dnsrdany` ⭐ | 1661 |
| `fadouse_loader` | 1540 |
| `binary_defense` ⭐ | 1509 |
| `infosecuniversity_block_list` | 1471 |
| `tkolaski_ans_blocked` | 1389 |
| `dataplane_dnstcp` ⭐ | 1372 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `secarchferraroby00_kimengine_threat_feeds` | 1024 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 986 |
| `duesky_blocklist` | 877 |
| `dataplane_ntpmode7` ⭐ | 856 |
| `infra_infinetworks_badip` | 763 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 662 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 619 |
| `bsdly_traplist` | 592 |
| `lelabtechnique_listes` ⭐ | 543 |
| `carebigon_threat_feeds_iocs` | 496 |
| `fauzan_ship_it_brengsek_ip` | 491 |
| `itsecuser1_bmblocklistioa` | 441 |
| `dataplane_smtpdata` ⭐ | 420 |
| `gennadii75_sml_network_v2` | 412 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `ipsum_level7` ⭐ | 395 |
| `dataplane_sipregistration` ⭐ | 395 |
| `lffdll_mikrotik` | 394 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 361 |
| `kubehive_net_blocklists` | 357 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 341 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 286 |
| `blocklist_de_strongips` ⭐ | 264 |
| `olizimmermann_decoyra_threatfeed` | 251 |
| `edanwong_ip_list` | 242 |
| `yuexuan_hfish` | 222 |
| `itorizinsumit01_spec_malicious_ip` | 216 |
| `ps1985sw_blocklists` | 215 |
| `germanyague_blocklist` | 214 |
| `fadouse_worm` | 201 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 137 |
| `zabbixsti_ips` | 124 |
| `chezokid44_ip_block_list` | 113 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `c2_iplist` ⭐ | 95 |
| `securitylist1568_fortigate` | 81 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 67 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 58 |
| `teohumble1_teohumble` | 51 |
| `turntuptechnologies_iocs` | 18 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
