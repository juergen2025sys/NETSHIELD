# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-18 16:35 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11408714** IPs
- Stufe 2 (active, 30T + Conf≥60): **662306** IPs | herausgefiltert: 6811513 zu alt, 498785 Score<60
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
| `bitwire_ipblocklist` | 3762055 |
| `firehol_anonymous` ⭐ | 2827936 |
| `honeypot_ips.txt` | 2119835 |
| `magicteamc_bad_ips` | 1615953 |
| `bot_detector_blacklist_ipv4.txt` | 1126061 |
| `socwexler_iocswexler` | 1008978 |
| `aptwatcher_aptwatch` | 597528 |
| `ankaboot_source_email_open_data` | 495927 |
| `risaro_checkrkn` | 477798 |
| `honigtopf_2` | 453571 |
| `risaro_checkrkn_blocklist` | 436352 |
| `isc_webscanner` | 429538 |
| `arnsec_cti_feed_black_list` | 418579 |
| `gazpitchy92_ip_blocklist` | 385398 |
| `nerd_bl_scan` | 368542 |
| `lokadns_tik` | 361457 |
| `configserverapps_service_blocklists_http_365d` | 355650 |
| `threathive_blocklist` | 323670 |
| `sky_poppy_fwfeed` | 320404 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278446 |
| `ufukart_blacklist` | 268917 |
| `configserverapps_service_blocklists_telnet_365d` | 257755 |
| `sefinek_malicious` | 232167 |
| `stamparm_c2_ips` | 212700 |
| `netapi_compromised` | 204716 |
| `blocklist_net_ua` ⭐ | 202127 |
| `armor_64_rosenritter` | 198146 |
| `abuseipdb_s100_30d` ⭐ | 190266 |
| `configserverapps_service_blocklists_ssh_365d` | 175742 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169622 |
| `firehol_level4` | 162442 |
| `nuug_pop3gropers` | 157860 |
| `nerd_bl_login` | 154080 |
| `ipsum_master` | 153065 |
| `nerd_bad_ips_med_conf` | 152961 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 137593 |
| `romainmarcoux_outgoing_aa` | 125221 |
| `abuseipdb_s100_7d` ⭐ | 125122 |
| `voipbl` | 117975 |
| `bitwire_outbound` ⭐ | 117458 |
| `cbuijs_accomplist` | 110771 |
| `data_shield_full` | 107508 |
| `shadowwhisperer_threats_uncl` | 98804 |
| `scriptzteam_tor_snowflake_collector` | 97134 |
| `sky_poppy_recent` | 85652 |
| `abuseipdb_axllent` | 84437 |
| `fadouse_malware` | 78842 |
| `4ip_high_security` | 75057 |
| `configserverapps_service_blocklists_blacklist_all` | 74991 |
| `shadowwhisperer_scanners` | 70440 |
| `netmountains_blocklist` | 67137 |
| `claudiusdecimius_threatfox` | 60162 |
| `dhrinkino_honeysec` | 59581 |
| `mead_informatica_ioc` | 57431 |
| `webgenium_blacklist` | 53329 |
| `cve_exploit_ips.txt` | 52924 |
| `akedasbt_ioc` | 52143 |
| `dataplane_proto41` ⭐ | 49965 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 45781 |
| `razorlabs_blacklist` | 43549 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 43478 |
| `dataplane_telnetlogin` ⭐ | 41938 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38181 |
| `hagezi_tif_cdn` | 37813 |
| `configserverapps_service_blocklists_sip_365d` | 36850 |
| `shadowwhisperer_probes` | 36128 |
| `bancodebogotaint_blacklist` | 35855 |
| `configserverapps_service_blocklists_rdp_365d` | 33638 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32270 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `zerof_ipextractor` | 30173 |
| `threat_live` ⭐ | 30058 |
| `bgrimm_github_cybersec_ioc` | 26257 |
| `freakuency_threatfeed` | 25805 |
| `blocklist_de_all` ⭐ | 25753 |
| `blocklist_de_export` ⭐ | 25753 |
| `dataplane_sshclient` ⭐ | 24442 |
| `honigtopf_ips.txt` | 23584 |
| `agent6_6_6_wordpress_login_blocklist` | 23478 |
| `agp_inf_rst_public` | 22992 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22268 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `offensiveaihunter_offensiveaihunter_github_io` | 21832 |
| `runtechx_dns_runtech_ao` | 21372 |
| `fadouse_c2` | 20409 |
| `shadowwhisperer_threats` | 19953 |
| `claudiusdecimius_ics_ip` | 19365 |
| `oktayalver_siberkapan_list` | 19250 |
| `usom_ips` | 19142 |
| `fadouse_botnet` | 18976 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18760 |
| `configserverapps_service_blocklists_vnc_365d` | 18702 |
| `firehol_level2` ⭐ | 18122 |
| `urlhaus_agh` ⭐ | 17979 |
| `threatview_high_conf` ⭐ | 17302 |
| `configserverapps_service_blocklists_smtp_365d` | 17025 |
| `secopsovl_ioc` | 16857 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `emth361h_honeypot_iocs` | 15492 |
| `jmobastos_bug_free_broccoli` | 15466 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14185 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12808 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_dnsrd` ⭐ | 12480 |
| `dataplane_smtpgreet` | 12305 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_sshpwauth` ⭐ | 11661 |
| `redinheaven_ssh_tarpit_blocklist` | 11501 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11149 |
| `cercatrova21_blocklist` | 11120 |
| `herrbischoff_ipbl` | 10542 |
| `reputation_blacklist.txt` | 9990 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9777 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9555 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `abuseipdb_score100` ⭐ | 8938 |
| `si_infra_blocklist` | 8812 |
| `fontaine_cloud` | 8800 |
| `crowdsec_ssh` ⭐ | 8759 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8538 |
| `serp07_dude_blacklist` | 8412 |
| `zikmadol_trapline_ioc_indicators` | 8372 |
| `interserver` | 8306 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8118 |
| `tweetfeed_ips.txt` | 8030 |
| `proshiba_research_bench` | 8021 |
| `cbuijs_accomplist_adblock_ip_v2` | 7466 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7243 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6851 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6380 |
| `1birdo_lyrebird_intel` ⭐ | 6233 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6192 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `araskargo_ioas` | 5974 |
| `ozuedu_blacklist_txt` | 5884 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `verkombr_block_list_firewalls` | 5615 |
| `fadouse_rat` | 5196 |
| `bsdly_pop3` | 5191 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `devil6_badips` | 5051 |
| `dataplane_ntpmode3` | 5030 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4881 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `blocklist_de_ssh` ⭐ | 4687 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4232 |
| `dshield_daily_sources` | 4134 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `firehol_abusers_1d` ⭐ | 3593 |
| `f3csystems` | 3184 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `dataplane_vncrfb` ⭐ | 2961 |
| `greensnow` ⭐ | 2802 |
| `pourih_pfs_servers_list` | 2713 |
| `proofsoc_iocs` | 2545 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2335 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `cristianmvper_forti_blacklists` | 2122 |
| `fadouse_stealer` | 2024 |
| `binary_defense` ⭐ | 1891 |
| `danger_bruteforce` ⭐ | 1842 |
| `axians_support_fw_blocklist` | 1817 |
| `et_compromised` ⭐ | 1790 |
| `ssgsir_ssgs_zararl__ips` | 1745 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `dataplane_dnsrdany` ⭐ | 1667 |
| `fadouse_loader` | 1561 |
| `infosecuniversity_block_list` | 1472 |
| `rutgers_drop` ⭐ | 1406 |
| `dataplane_dnstcp` ⭐ | 1399 |
| `tkolaski_ans_blocked` | 1389 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `secarchferraroby00_kimengine_threat_feeds` | 1041 |
| `duesky_blocklist` | 888 |
| `dataplane_ntpmode7` ⭐ | 852 |
| `infra_infinetworks_badip` | 765 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 675 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 662 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 625 |
| `bsdly_traplist` | 609 |
| `lelabtechnique_listes` ⭐ | 587 |
| `itsecuser1_bmblocklistioa` | 553 |
| `fauzan_ship_it_brengsek_ip` | 500 |
| `dataplane_smtpdata` ⭐ | 416 |
| `gennadii75_sml_network_v2` | 416 |
| `ipsum_level7` ⭐ | 411 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `inversetangent_honeypot_lab` | 404 |
| `lffdll_mikrotik` | 400 |
| `kubehive_net_blocklists` | 392 |
| `dataplane_sipregistration` ⭐ | 386 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 362 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 335 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 277 |
| `blocklist_de_strongips` ⭐ | 267 |
| `yuexuan_hfish` | 265 |
| `olizimmermann_decoyra_threatfeed` | 251 |
| `edanwong_ip_list` | 247 |
| `germanyague_blocklist` | 227 |
| `itorizinsumit01_spec_malicious_ip` | 219 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 202 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `mannan_adnan_c2_honeypot` | 152 |
| `chezokid44_ip_block_list` | 129 |
| `redblue232_threat_feed_publisher` | 126 |
| `zabbixsti_ips` | 124 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `c2_iplist` ⭐ | 95 |
| `securitylist1568_fortigate` | 78 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 65 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 59 |
| `teohumble1_teohumble` | 51 |
| `carebigon_threat_feeds_iocs` | 32 |
| `turntuptechnologies_iocs` | 31 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 0 |
