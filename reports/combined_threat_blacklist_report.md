# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-22 15:13 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11549091** IPs
- Stufe 2 (active, 30T + Conf≥60): **619123** IPs | herausgefiltert: 6825884 zu alt, 552227 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **12**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `abuseipdb_score100` = `reputation_blacklist.txt`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `blocklist_net_ua` = `firehol_level4`
  - `cinsarmy` = `cinsscore`
  - `danger_bruteforce` = `et_compromised`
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
| `bitwire_ipblocklist` | 3754801 |
| `firehol_anonymous` ⭐ | 2821061 |
| `honeypot_ips.txt` | 2110961 |
| `magicteamc_bad_ips` | 1636657 |
| `bot_detector_blacklist_ipv4.txt` | 1272921 |
| `socwexler_iocswexler` | 1022190 |
| `aptwatcher_aptwatch` | 602341 |
| `risaro_checkrkn` | 528805 |
| `ankaboot_source_email_open_data` | 496175 |
| `honigtopf_2` | 481016 |
| `risaro_checkrkn_blocklist` | 478562 |
| `isc_webscanner` | 432676 |
| `arnsec_cti_feed_black_list` | 424037 |
| `nerd_bl_scan` | 388360 |
| `gazpitchy92_ip_blocklist` | 371785 |
| `configserverapps_service_blocklists_http_365d` | 366509 |
| `sky_poppy_fwfeed` | 322168 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299990 |
| `threathive_blocklist` | 293307 |
| `configserverapps_service_blocklists_ftp_365d` | 278807 |
| `ufukart_blacklist` | 277516 |
| `configserverapps_service_blocklists_telnet_365d` | 261631 |
| `sefinek_malicious` | 232619 |
| `stamparm_c2_ips` | 214895 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 209988 |
| `blocklist_net_ua` ⭐ | 205553 |
| `abuseipdb_s100_30d` ⭐ | 195234 |
| `configserverapps_service_blocklists_ssh_365d` | 181946 |
| `configserverapps_service_blocklists_abusers_30d` | 169167 |
| `firehol_level4` | 164597 |
| `nuug_pop3gropers` | 157900 |
| `ipsum_master` | 157130 |
| `nerd_bl_login` | 153195 |
| `nerd_bad_ips_med_conf` | 149725 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 139995 |
| `abuseipdb_s100_7d` ⭐ | 130127 |
| `romainmarcoux_outgoing_aa` | 127684 |
| `bitwire_outbound` ⭐ | 118966 |
| `voipbl` | 118697 |
| `data_shield_full` | 113341 |
| `cbuijs_accomplist` | 110999 |
| `scriptzteam_tor_snowflake_collector` | 101864 |
| `shadowwhisperer_threats_uncl` | 99593 |
| `abuseipdb_axllent` | 86915 |
| `sky_poppy_recent` | 83164 |
| `fadouse_malware` | 79229 |
| `4ip_high_security` | 78865 |
| `configserverapps_service_blocklists_blacklist_all` | 75991 |
| `netmountains_blocklist` | 71939 |
| `shadowwhisperer_scanners` | 70515 |
| `akedasbt_ioc` | 62651 |
| `claudiusdecimius_threatfox` | 62562 |
| `kyos0109_bad_bad_ips` | 60966 |
| `dhrinkino_honeysec` | 60045 |
| `mead_informatica_ioc` | 57149 |
| `cve_exploit_ips.txt` | 55171 |
| `webgenium_blacklist` | 51095 |
| `dataplane_proto41` ⭐ | 50125 |
| `safe_decision_blocked_ips` | 48468 |
| `rtbh_com_tr` ⭐ | 48419 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 45573 |
| `razorlabs_blacklist` | 43717 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `dataplane_telnetlogin` ⭐ | 40049 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38056 |
| `configserverapps_service_blocklists_sip_365d` | 37595 |
| `hagezi_tif_cdn` | 37107 |
| `shadowwhisperer_probes` | 36144 |
| `bancodebogotaint_blacklist` | 35902 |
| `zerof_ipextractor` | 35003 |
| `configserverapps_service_blocklists_rdp_365d` | 34369 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32485 |
| `threat_live` ⭐ | 31985 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30372 |
| `blocklist_de_export` ⭐ | 29200 |
| `blocklist_de_all` ⭐ | 29200 |
| `freakuency_threatfeed` | 27037 |
| `bgrimm_github_cybersec_ioc` | 26912 |
| `dataplane_sshclient` ⭐ | 26753 |
| `c2intel_unverified_30d` | 23633 |
| `agent6_6_6_wordpress_login_blocklist` | 23483 |
| `agp_inf_rst_public` | 23204 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20585 |
| `firehol_level2` ⭐ | 20354 |
| `oktayalver_siberkapan_list` | 20286 |
| `claudiusdecimius_ics_ip` | 19438 |
| `honigtopf_ips.txt` | 19310 |
| `usom_ips` | 19287 |
| `shadowwhisperer_threats` | 19247 |
| `fadouse_botnet` | 19164 |
| `configserverapps_service_blocklists_vnc_365d` | 18997 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18877 |
| `urlhaus_agh` ⭐ | 18430 |
| `threatview_high_conf` ⭐ | 18246 |
| `configserverapps_service_blocklists_smtp_365d` | 17250 |
| `interserver` | 17158 |
| `secopsovl_ioc` | 16864 |
| `emth361h_honeypot_iocs` | 16037 |
| `jmobastos_bug_free_broccoli` | 15613 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14259 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `dataplane_sshpwauth` ⭐ | 13194 |
| `dataplane_smtpgreet` | 13164 |
| `tuckernet_blocklists_tor_ip` | 13152 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_dnsrd` ⭐ | 11740 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `heinsen_it_blocklist` | 11420 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11327 |
| `herrbischoff_ipbl` | 11039 |
| `cercatrova21_blocklist` | 10824 |
| `dataplane_dnsversion` ⭐ | 10393 |
| `reputation_blacklist.txt` | 9982 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9675 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `icdat30s_paloalto_edl` | 9374 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `zikmadol_trapline_ioc` ⭐ | 9012 |
| `zikmadol_trapline_ioc_indicators` | 8834 |
| `abuseipdb_score100` ⭐ | 8832 |
| `si_infra_blocklist` | 8815 |
| `crowdsec_ssh` ⭐ | 8803 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8589 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8230 |
| `tweetfeed_ips.txt` | 8197 |
| `proshiba_research_bench` | 8157 |
| `viriback_c2` | 8148 |
| `cbuijs_accomplist_adblock_ip_v2` | 8023 |
| `araskargo_ioas` | 7571 |
| `dataplane_sipquery` ⭐ | 7400 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7075 |
| `blawoblowa_blackened_ip_list` | 7032 |
| `neo_wabow_security_blocklist` | 6896 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6359 |
| `1birdo_lyrebird_intel` ⭐ | 6185 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5937 |
| `verkombr_block_list_firewalls` | 5676 |
| `dataplane_ntpmode3` | 5582 |
| `devil6_badips` | 5318 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `bsdly_pop3` | 5298 |
| `fadouse_rat` | 5242 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `csms750_debug_fortigate_ip_blacklist` | 4999 |
| `blocklist_de_ssh` ⭐ | 4953 |
| `zcsoc_az_zal_blocklist` | 4786 |
| `globus_intr_lists` | 4589 |
| `pourih_pfs_servers_list` | 4575 |
| `goredhell_blacklisted_ips` | 4325 |
| `s3nm_block_list` | 4078 |
| `ipsum_level5` ⭐ | 3935 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `dshield_daily_sources` | 3640 |
| `firehol_abusers_1d` ⭐ | 3474 |
| `binary_defense` ⭐ | 3258 |
| `f3csystems` | 3219 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 3086 |
| `proofsoc_iocs` | 2557 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2522 |
| `bobcom2_hestia_trap_catches` | 2476 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2290 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2130 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `greensnow` ⭐ | 2104 |
| `fadouse_stealer` | 2051 |
| `rutgers_drop` ⭐ | 2016 |
| `danger_bruteforce` ⭐ | 1870 |
| `axians_support_fw_blocklist` | 1851 |
| `et_compromised` ⭐ | 1835 |
| `antanagit_antana_blacklist_ip` | 1794 |
| `ssgsir_ssgs_zararl__ips` | 1753 |
| `fadouse_loader` | 1706 |
| `infosecuniversity_block_list` | 1481 |
| `dataplane_dnstcp` ⭐ | 1466 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1058 |
| `duesky_blocklist` | 965 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_dnsrdany` ⭐ | 895 |
| `dataplane_ntpmode7` ⭐ | 852 |
| `infra_infinetworks_badip` | 770 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 711 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 618 |
| `lelabtechnique_listes` ⭐ | 595 |
| `dataplane_ntpmode6` ⭐ | 591 |
| `bsdly_traplist` | 572 |
| `fauzan_ship_it_brengsek_ip` | 557 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 530 |
| `lffdll_mikrotik` | 505 |
| `olizimmermann_decoyra_threatfeed` | 479 |
| `ipsum_level7` ⭐ | 476 |
| `gennadii75_sml_network_v2` | 471 |
| `kubehive_net_blocklists` | 418 |
| `dataplane_smtpdata` ⭐ | 408 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 365 |
| `ddrimus_http_threats` | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 304 |
| `blocklist_de_strongips` ⭐ | 279 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `chezokid44_ip_block_list` | 266 |
| `edanwong_ip_list` | 263 |
| `itorizinsumit01_spec_malicious_ip` | 250 |
| `pebblehost_hunter` | 232 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 206 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `yuexuan_hfish` | 201 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 189 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 177 |
| `c2_iplist` ⭐ | 104 |
| `dataplane_sipinvitation` ⭐ | 88 |
| `securitylist1568_fortigate` | 82 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `turntuptechnologies_iocs` | 50 |
| `carebigon_threat_feeds_iocs` | 40 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
