# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-24 00:08 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11489877** IPs
- Stufe 2 (active, 30T + Conf≥60): **627978** IPs | herausgefiltert: 6822991 zu alt, 556872 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `abuseipdb_score100` = `reputation_blacklist.txt`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `risaro_checkrkn` = `risaro_checkrkn_blocklist`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `hezhidong_scanguard` | eingefroren seit 21 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3752526 |
| `firehol_anonymous` ⭐ | 2825116 |
| `honeypot_ips.txt` | 2157315 |
| `magicteamc_bad_ips` | 1647919 |
| `bot_detector_blacklist_ipv4.txt` | 1267797 |
| `socwexler_iocswexler` | 1024903 |
| `aptwatcher_aptwatch` | 601350 |
| `risaro_checkrkn` | 539571 |
| `ankaboot_source_email_open_data` | 495706 |
| `honigtopf_2` | 491740 |
| `risaro_checkrkn_blocklist` | 469987 |
| `isc_webscanner` | 430422 |
| `arnsec_cti_feed_black_list` | 426218 |
| `gazpitchy92_ip_blocklist` | 388302 |
| `nerd_bl_scan` | 380783 |
| `configserverapps_service_blocklists_http_365d` | 368866 |
| `sky_poppy_fwfeed` | 322622 |
| `threathive_blocklist` | 305012 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299989 |
| `ufukart_blacklist` | 279548 |
| `configserverapps_service_blocklists_ftp_365d` | 278883 |
| `configserverapps_service_blocklists_telnet_365d` | 262914 |
| `sefinek_malicious` | 232819 |
| `netapi_compromised` | 212997 |
| `armor_64_rosenritter` | 212310 |
| `blocklist_net_ua` ⭐ | 202548 |
| `stamparm_c2_ips` | 201613 |
| `abuseipdb_s100_30d` ⭐ | 196986 |
| `configserverapps_service_blocklists_ssh_365d` | 185397 |
| `configserverapps_service_blocklists_abusers_30d` | 168856 |
| `firehol_level4` | 164733 |
| `nerd_bad_ips_med_conf` | 159900 |
| `nuug_pop3gropers` | 157904 |
| `ipsum_master` | 156132 |
| `nerd_bl_login` | 152541 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 140689 |
| `abuseipdb_s100_7d` ⭐ | 132418 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 123353 |
| `voipbl` | 118896 |
| `data_shield_full` | 115009 |
| `cbuijs_accomplist` | 111065 |
| `scriptzteam_tor_snowflake_collector` | 105205 |
| `shadowwhisperer_threats_uncl` | 100080 |
| `abuseipdb_axllent` | 86606 |
| `4ip_high_security` | 80878 |
| `sky_poppy_recent` | 80415 |
| `fadouse_malware` | 79313 |
| `configserverapps_service_blocklists_blacklist_all` | 75204 |
| `netmountains_blocklist` | 74726 |
| `shadowwhisperer_scanners` | 70550 |
| `akedasbt_ioc` | 69194 |
| `claudiusdecimius_threatfox` | 63473 |
| `dhrinkino_honeysec` | 60158 |
| `kyos0109_bad_bad_ips` | 59941 |
| `mead_informatica_ioc` | 57832 |
| `cve_exploit_ips.txt` | 55831 |
| `webgenium_blacklist` | 50553 |
| `dataplane_proto41` ⭐ | 49968 |
| `rtbh_com_tr` ⭐ | 49515 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 45137 |
| `razorlabs_blacklist` | 44146 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 38812 |
| `knock_knock_month` | 37973 |
| `configserverapps_service_blocklists_sip_365d` | 37855 |
| `hagezi_tif_cdn` | 37775 |
| `zerof_ipextractor` | 36811 |
| `shadowwhisperer_probes` | 36206 |
| `bancodebogotaint_blacklist` | 35907 |
| `configserverapps_service_blocklists_rdp_365d` | 34724 |
| `interserver` | 33047 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32579 |
| `threat_live` ⭐ | 32302 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30295 |
| `blocklist_de_export` ⭐ | 29857 |
| `blocklist_de_all` ⭐ | 29857 |
| `freakuency_threatfeed` | 27442 |
| `dataplane_sshclient` ⭐ | 27102 |
| `bgrimm_github_cybersec_ioc` | 26981 |
| `agent6_6_6_wordpress_login_blocklist` | 23486 |
| `agp_inf_rst_public` | 23306 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22792 |
| `firehol_level2` ⭐ | 20983 |
| `fadouse_c2` | 20638 |
| `oktayalver_siberkapan_list` | 20629 |
| `threatview_high_conf` ⭐ | 19688 |
| `claudiusdecimius_ics_ip` | 19500 |
| `usom_ips` | 19353 |
| `fadouse_botnet` | 19213 |
| `configserverapps_service_blocklists_vnc_365d` | 19100 |
| `honigtopf_ips.txt` | 19090 |
| `shadowwhisperer_threats` | 18978 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18903 |
| `urlhaus_agh` ⭐ | 18476 |
| `configserverapps_service_blocklists_smtp_365d` | 17384 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16150 |
| `jmobastos_bug_free_broccoli` | 15615 |
| `cinsscore` ⭐ | 14999 |
| `cinsarmy` ⭐ | 14999 |
| `dataplane_sshpwauth` ⭐ | 14299 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `firehol_level3` ⭐ | 13905 |
| `tuckernet_blocklists_tor_ip` | 13234 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12509 |
| `auss_knf_ioc_blocklist` | 11840 |
| `heinsen_it_blocklist` | 11688 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `icdat30s_paloalto_edl` | 11420 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11389 |
| `cercatrova21_blocklist` | 11176 |
| `dataplane_dnsrd` ⭐ | 11036 |
| `herrbischoff_ipbl` | 10723 |
| `dataplane_dnsversion` ⭐ | 10198 |
| `reputation_blacklist.txt` | 9989 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `blu_teams_bloqueos` | 9205 |
| `zikmadol_trapline_ioc` ⭐ | 9204 |
| `ustc_blacklist` | 9183 |
| `araskargo_ioas` | 9134 |
| `abuseipdb_score100` ⭐ | 9048 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `zikmadol_trapline_ioc_indicators` | 9018 |
| `crowdsec_ssh` ⭐ | 8870 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8646 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8238 |
| `kpnsec_iplist` | 8230 |
| `proshiba_research_bench` | 8167 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 7883 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7267 |
| `blawoblowa_blackened_ip_list` | 7111 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6902 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6389 |
| `1birdo_lyrebird_intel` ⭐ | 6288 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5938 |
| `verkombr_block_list_firewalls` | 5711 |
| `devil6_badips` | 5462 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `bsdly_pop3` | 5301 |
| `dataplane_ntpmode3` | 5287 |
| `fadouse_rat` | 5256 |
| `blocklist_de_ssh` ⭐ | 5108 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4787 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3891 |
| `ipsum_level5` ⭐ | 3866 |
| `dshield_daily_sources` | 3539 |
| `binary_defense` ⭐ | 3534 |
| `firehol_abusers_1d` ⭐ | 3237 |
| `f3csystems` | 3192 |
| `webcor_wb_ti_repo` | 3126 |
| `bobcom2_hestia_trap_catches` | 3124 |
| `dataplane_vncrfb` ⭐ | 3076 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2580 |
| `proofsoc_iocs` | 2566 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2298 |
| `greensnow` ⭐ | 2222 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2054 |
| `rutgers_drop` ⭐ | 2030 |
| `axians_support_fw_blocklist` | 1980 |
| `danger_bruteforce` ⭐ | 1901 |
| `et_compromised` ⭐ | 1884 |
| `antanagit_antana_blacklist_ip` | 1883 |
| `ssgsir_ssgs_zararl__ips` | 1781 |
| `fadouse_loader` | 1725 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1421 |
| `tkolaski_ans_blocked` | 1392 |
| `bsdly_traplist` | 1337 |
| `secarchferraroby00_kimengine_threat_feeds` | 1062 |
| `duesky_blocklist` | 1013 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `infra_infinetworks_badip` | 778 |
| `dataplane_ntpmode7` ⭐ | 736 |
| `pourih_pfs_servers_list` | 735 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 725 |
| `lelabtechnique_listes` ⭐ | 645 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 620 |
| `dataplane_ntpmode6` ⭐ | 602 |
| `fauzan_ship_it_brengsek_ip` | 570 |
| `olizimmermann_decoyra_threatfeed` | 560 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 545 |
| `gennadii75_sml_network_v2` | 496 |
| `kubehive_net_blocklists` | 471 |
| `lffdll_mikrotik` | 449 |
| `ipsum_level7` ⭐ | 402 |
| `dataplane_dnsrdany` ⭐ | 400 |
| `dataplane_smtpdata` ⭐ | 387 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 365 |
| `ddrimus_http_threats` | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 316 |
| `chezokid44_ip_block_list` | 307 |
| `blocklist_de_strongips` ⭐ | 290 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 252 |
| `yuexuan_hfish` | 226 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `pebblehost_hunter` | 219 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 207 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 192 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 180 |
| `c2_iplist` ⭐ | 118 |
| `dataplane_sipinvitation` ⭐ | 95 |
| `securitylist1568_fortigate` | 77 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `turntuptechnologies_iocs` | 58 |
| `carebigon_threat_feeds_iocs` | 45 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
