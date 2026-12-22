# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-22 23:02 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11561875** IPs
- Stufe 2 (active, 30T + Conf≥60): **627744** IPs | herausgefiltert: 6825103 zu alt, 552073 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `bitwire_outbound` = `romainmarcoux_outgoing_aa`
  - `blocklist_de_all` = `blocklist_de_export`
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
| `bitwire_ipblocklist` | 3753649 |
| `firehol_anonymous` ⭐ | 2821061 |
| `honeypot_ips.txt` | 2117104 |
| `magicteamc_bad_ips` | 1641791 |
| `bot_detector_blacklist_ipv4.txt` | 1255615 |
| `socwexler_iocswexler` | 1022190 |
| `aptwatcher_aptwatch` | 602370 |
| `risaro_checkrkn` | 529978 |
| `ankaboot_source_email_open_data` | 496175 |
| `honigtopf_2` | 487358 |
| `risaro_checkrkn_blocklist` | 479383 |
| `isc_webscanner` | 432653 |
| `arnsec_cti_feed_black_list` | 426942 |
| `gazpitchy92_ip_blocklist` | 395341 |
| `nerd_bl_scan` | 388768 |
| `configserverapps_service_blocklists_http_365d` | 367223 |
| `sky_poppy_fwfeed` | 322168 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299990 |
| `threathive_blocklist` | 297106 |
| `ufukart_blacklist` | 281404 |
| `configserverapps_service_blocklists_ftp_365d` | 278823 |
| `configserverapps_service_blocklists_telnet_365d` | 261955 |
| `sefinek_malicious` | 232660 |
| `stamparm_c2_ips` | 215427 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 211139 |
| `blocklist_net_ua` ⭐ | 208246 |
| `abuseipdb_s100_30d` ⭐ | 196121 |
| `configserverapps_service_blocklists_ssh_365d` | 182940 |
| `configserverapps_service_blocklists_abusers_30d` | 169167 |
| `firehol_level4` | 164597 |
| `nuug_pop3gropers` | 157900 |
| `ipsum_master` | 157130 |
| `nerd_bl_login` | 154776 |
| `nerd_bad_ips_med_conf` | 147723 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 140111 |
| `abuseipdb_s100_7d` ⭐ | 131344 |
| `romainmarcoux_outgoing_aa` | 127932 |
| `voipbl` | 118740 |
| `bitwire_outbound` ⭐ | 115398 |
| `data_shield_full` | 114829 |
| `cbuijs_accomplist` | 110999 |
| `scriptzteam_tor_snowflake_collector` | 103105 |
| `shadowwhisperer_threats_uncl` | 99680 |
| `abuseipdb_axllent` | 87397 |
| `sky_poppy_recent` | 83164 |
| `4ip_high_security` | 79627 |
| `fadouse_malware` | 79263 |
| `configserverapps_service_blocklists_blacklist_all` | 75991 |
| `netmountains_blocklist` | 74469 |
| `shadowwhisperer_scanners` | 70520 |
| `claudiusdecimius_threatfox` | 62808 |
| `akedasbt_ioc` | 62762 |
| `kyos0109_bad_bad_ips` | 60966 |
| `dhrinkino_honeysec` | 60045 |
| `mead_informatica_ioc` | 57158 |
| `cve_exploit_ips.txt` | 55171 |
| `webgenium_blacklist` | 51095 |
| `dataplane_proto41` ⭐ | 50050 |
| `safe_decision_blocked_ips` | 48468 |
| `rtbh_com_tr` ⭐ | 48157 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 45573 |
| `razorlabs_blacklist` | 44029 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 39919 |
| `knock_knock_month` | 38068 |
| `configserverapps_service_blocklists_sip_365d` | 37652 |
| `hagezi_tif_cdn` | 37107 |
| `zerof_ipextractor` | 36567 |
| `shadowwhisperer_probes` | 36199 |
| `bancodebogotaint_blacklist` | 35902 |
| `configserverapps_service_blocklists_rdp_365d` | 34476 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32485 |
| `threat_live` ⭐ | 32110 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30355 |
| `blocklist_de_all` ⭐ | 29149 |
| `blocklist_de_export` ⭐ | 29149 |
| `freakuency_threatfeed` | 27186 |
| `bgrimm_github_cybersec_ioc` | 26929 |
| `dataplane_sshclient` ⭐ | 26829 |
| `c2intel_unverified_30d` | 23794 |
| `agent6_6_6_wordpress_login_blocklist` | 23484 |
| `agp_inf_rst_public` | 23204 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `interserver` | 22264 |
| `fadouse_c2` | 20605 |
| `firehol_level2` ⭐ | 20432 |
| `oktayalver_siberkapan_list` | 20286 |
| `claudiusdecimius_ics_ip` | 19438 |
| `usom_ips` | 19290 |
| `fadouse_botnet` | 19182 |
| `configserverapps_service_blocklists_vnc_365d` | 19027 |
| `shadowwhisperer_threats` | 18900 |
| `honigtopf_ips.txt` | 18900 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18877 |
| `urlhaus_agh` ⭐ | 18430 |
| `threatview_high_conf` ⭐ | 18246 |
| `configserverapps_service_blocklists_smtp_365d` | 17308 |
| `secopsovl_ioc` | 16864 |
| `emth361h_honeypot_iocs` | 16037 |
| `jmobastos_bug_free_broccoli` | 15613 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14104 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `dataplane_sshpwauth` ⭐ | 13489 |
| `tuckernet_blocklists_tor_ip` | 13152 |
| `dataplane_smtpgreet` | 13137 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `dataplane_dnsrd` ⭐ | 11813 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `heinsen_it_blocklist` | 11545 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11345 |
| `cercatrova21_blocklist` | 11292 |
| `herrbischoff_ipbl` | 11170 |
| `icdat30s_paloalto_edl` | 11016 |
| `dataplane_dnsversion` ⭐ | 10453 |
| `reputation_blacklist.txt` | 9988 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9675 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `blu_teams_bloqueos` | 9205 |
| `zikmadol_trapline_ioc` ⭐ | 9071 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `zikmadol_trapline_ioc_indicators` | 8890 |
| `abuseipdb_score100` ⭐ | 8832 |
| `si_infra_blocklist` | 8815 |
| `crowdsec_ssh` ⭐ | 8810 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8599 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `araskargo_ioas` | 8449 |
| `kpnsec_iplist` | 8230 |
| `tweetfeed_ips.txt` | 8197 |
| `proshiba_research_bench` | 8157 |
| `viriback_c2` | 8148 |
| `cbuijs_accomplist_adblock_ip_v2` | 8023 |
| `dataplane_sipquery` ⭐ | 7356 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7075 |
| `blawoblowa_blackened_ip_list` | 7044 |
| `neo_wabow_security_blocklist` | 6897 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6359 |
| `1birdo_lyrebird_intel` ⭐ | 6185 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5937 |
| `verkombr_block_list_firewalls` | 5686 |
| `dataplane_ntpmode3` | 5619 |
| `devil6_badips` | 5380 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `bsdly_pop3` | 5298 |
| `fadouse_rat` | 5246 |
| `csms750_debug_fortigate_ip_blacklist` | 5114 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 4940 |
| `zcsoc_az_zal_blocklist` | 4787 |
| `pourih_pfs_servers_list` | 4608 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `s3nm_block_list` | 4078 |
| `ipsum_level5` ⭐ | 3935 |
| `adriyansyah_mf_threat_intel` | 3890 |
| `dshield_daily_sources` | 3640 |
| `firehol_abusers_1d` ⭐ | 3474 |
| `binary_defense` ⭐ | 3258 |
| `f3csystems` | 3218 |
| `webcor_wb_ti_repo` | 3126 |
| `dataplane_vncrfb` ⭐ | 3046 |
| `proofsoc_iocs` | 2558 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2532 |
| `bobcom2_hestia_trap_catches` | 2530 |
| `rutgers_drop` ⭐ | 2442 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2290 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `greensnow` ⭐ | 2106 |
| `fadouse_stealer` | 2051 |
| `danger_bruteforce` ⭐ | 1886 |
| `axians_support_fw_blocklist` | 1851 |
| `et_compromised` ⭐ | 1835 |
| `antanagit_antana_blacklist_ip` | 1808 |
| `ssgsir_ssgs_zararl__ips` | 1753 |
| `fadouse_loader` | 1715 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1442 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1058 |
| `duesky_blocklist` | 1002 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_dnsrdany` ⭐ | 898 |
| `dataplane_ntpmode7` ⭐ | 844 |
| `infra_infinetworks_badip` | 771 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 711 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 618 |
| `lelabtechnique_listes` ⭐ | 595 |
| `dataplane_ntpmode6` ⭐ | 592 |
| `bsdly_traplist` | 570 |
| `fauzan_ship_it_brengsek_ip` | 562 |
| `lffdll_mikrotik` | 559 |
| `olizimmermann_decoyra_threatfeed` | 480 |
| `ipsum_level7` ⭐ | 476 |
| `gennadii75_sml_network_v2` | 475 |
| `kubehive_net_blocklists` | 418 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 416 |
| `dataplane_smtpdata` ⭐ | 407 |
| `dataplane_sipregistration` ⭐ | 366 |
| `fadouse_ransomware` | 365 |
| `ddrimus_http_threats` | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 308 |
| `blocklist_de_strongips` ⭐ | 281 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 268 |
| `chezokid44_ip_block_list` | 266 |
| `itorizinsumit01_spec_malicious_ip` | 251 |
| `pebblehost_hunter` | 229 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 206 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 190 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 177 |
| `yuexuan_hfish` | 171 |
| `c2_iplist` ⭐ | 105 |
| `dataplane_sipinvitation` ⭐ | 90 |
| `securitylist1568_fortigate` | 73 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `turntuptechnologies_iocs` | 50 |
| `carebigon_threat_feeds_iocs` | 40 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
