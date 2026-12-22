# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-22 08:13 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11528724** IPs
- Stufe 2 (active, 30T + Conf≥60): **606163** IPs | herausgefiltert: 6826495 zu alt, 552365 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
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
| `bitwire_ipblocklist` | 3753356 |
| `firehol_anonymous` ⭐ | 2813043 |
| `honeypot_ips.txt` | 2128470 |
| `magicteamc_bad_ips` | 1631071 |
| `bot_detector_blacklist_ipv4.txt` | 1254205 |
| `socwexler_iocswexler` | 1018444 |
| `aptwatcher_aptwatch` | 597954 |
| `risaro_checkrkn` | 524928 |
| `ankaboot_source_email_open_data` | 496175 |
| `risaro_checkrkn_blocklist` | 475532 |
| `honigtopf_2` | 466426 |
| `isc_webscanner` | 446056 |
| `arnsec_cti_feed_black_list` | 426530 |
| `nerd_bl_scan` | 386781 |
| `gazpitchy92_ip_blocklist` | 371785 |
| `configserverapps_service_blocklists_http_365d` | 366509 |
| `sky_poppy_fwfeed` | 321915 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299990 |
| `threathive_blocklist` | 291923 |
| `configserverapps_service_blocklists_ftp_365d` | 278807 |
| `ufukart_blacklist` | 274188 |
| `configserverapps_service_blocklists_telnet_365d` | 261631 |
| `sefinek_malicious` | 232619 |
| `stamparm_c2_ips` | 214911 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 209458 |
| `blocklist_net_ua` ⭐ | 205605 |
| `abuseipdb_s100_30d` ⭐ | 194627 |
| `configserverapps_service_blocklists_ssh_365d` | 181946 |
| `configserverapps_service_blocklists_abusers_30d` | 169167 |
| `firehol_level4` | 163386 |
| `nuug_pop3gropers` | 157894 |
| `ipsum_master` | 157130 |
| `nerd_bl_login` | 152486 |
| `icdat30s_paloalto_edl` | 149954 |
| `nerd_bad_ips_med_conf` | 148993 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 139896 |
| `abuseipdb_s100_7d` ⭐ | 129295 |
| `romainmarcoux_outgoing_aa` | 126754 |
| `voipbl` | 118667 |
| `bitwire_outbound` ⭐ | 118164 |
| `data_shield_full` | 113160 |
| `cbuijs_accomplist` | 110999 |
| `scriptzteam_tor_snowflake_collector` | 101864 |
| `shadowwhisperer_threats_uncl` | 99495 |
| `abuseipdb_axllent` | 86504 |
| `sky_poppy_recent` | 83692 |
| `fadouse_malware` | 79214 |
| `4ip_high_security` | 77377 |
| `configserverapps_service_blocklists_blacklist_all` | 75991 |
| `netmountains_blocklist` | 71855 |
| `shadowwhisperer_scanners` | 70514 |
| `claudiusdecimius_threatfox` | 62342 |
| `dhrinkino_honeysec` | 60045 |
| `kyos0109_bad_bad_ips` | 58938 |
| `mead_informatica_ioc` | 56827 |
| `akedasbt_ioc` | 55488 |
| `cve_exploit_ips.txt` | 54908 |
| `webgenium_blacklist` | 51095 |
| `dataplane_proto41` ⭐ | 50013 |
| `safe_decision_blocked_ips` | 48467 |
| `rtbh_com_tr` ⭐ | 48035 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 43712 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42782 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 39918 |
| `knock_knock_month` | 38106 |
| `configserverapps_service_blocklists_sip_365d` | 37595 |
| `hagezi_tif_cdn` | 36853 |
| `shadowwhisperer_probes` | 36173 |
| `bancodebogotaint_blacklist` | 35902 |
| `zerof_ipextractor` | 34941 |
| `configserverapps_service_blocklists_rdp_365d` | 34369 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32406 |
| `threat_live` ⭐ | 31609 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30408 |
| `blocklist_de_export` ⭐ | 29394 |
| `blocklist_de_all` ⭐ | 29351 |
| `freakuency_threatfeed` | 26971 |
| `bgrimm_github_cybersec_ioc` | 26857 |
| `dataplane_sshclient` ⭐ | 26158 |
| `c2intel_unverified_30d` | 23500 |
| `agent6_6_6_wordpress_login_blocklist` | 23483 |
| `agp_inf_rst_public` | 23204 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20578 |
| `firehol_level2` ⭐ | 20365 |
| `oktayalver_siberkapan_list` | 20214 |
| `claudiusdecimius_ics_ip` | 19427 |
| `usom_ips` | 19249 |
| `honigtopf_ips.txt` | 19213 |
| `shadowwhisperer_threats` | 19179 |
| `fadouse_botnet` | 19155 |
| `configserverapps_service_blocklists_vnc_365d` | 18997 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18849 |
| `urlhaus_agh` ⭐ | 18425 |
| `threatview_high_conf` ⭐ | 18246 |
| `configserverapps_service_blocklists_smtp_365d` | 17250 |
| `secopsovl_ioc` | 16864 |
| `emth361h_honeypot_iocs` | 16037 |
| `jmobastos_bug_free_broccoli` | 15613 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14002 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `tuckernet_blocklists_tor_ip` | 13064 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_sshpwauth` ⭐ | 12830 |
| `dataplane_smtpgreet` | 12808 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `dataplane_dnsrd` ⭐ | 11526 |
| `interserver` | 11509 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11308 |
| `heinsen_it_blocklist` | 11296 |
| `herrbischoff_ipbl` | 11142 |
| `cercatrova21_blocklist` | 10363 |
| `dataplane_dnsversion` ⭐ | 10163 |
| `reputation_blacklist.txt` | 9982 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9675 |
| `l4ys0n_my_public_blacklist` | 9518 |
| `abuseipdb_score100` ⭐ | 9472 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `zikmadol_trapline_ioc` ⭐ | 8989 |
| `crowdsec_ssh` ⭐ | 8882 |
| `si_infra_blocklist` | 8815 |
| `zikmadol_trapline_ioc_indicators` | 8811 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8570 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8230 |
| `proshiba_research_bench` | 8157 |
| `viriback_c2` | 8148 |
| `tweetfeed_ips.txt` | 8106 |
| `cbuijs_accomplist_adblock_ip_v2` | 8023 |
| `dataplane_sipquery` ⭐ | 7635 |
| `araskargo_ioas` | 7538 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `blawoblowa_blackened_ip_list` | 7015 |
| `neo_wabow_security_blocklist` | 6894 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6359 |
| `1birdo_lyrebird_intel` ⭐ | 6294 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5936 |
| `verkombr_block_list_firewalls` | 5673 |
| `dataplane_ntpmode3` | 5568 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5338 |
| `devil6_badips` | 5318 |
| `bsdly_pop3` | 5300 |
| `fadouse_rat` | 5238 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 4938 |
| `zcsoc_az_zal_blocklist` | 4786 |
| `csms750_debug_fortigate_ip_blacklist` | 4746 |
| `globus_intr_lists` | 4589 |
| `pourih_pfs_servers_list` | 4513 |
| `goredhell_blacklisted_ips` | 4321 |
| `s3nm_block_list` | 4078 |
| `ipsum_level5` ⭐ | 3935 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `dshield_daily_sources` | 3640 |
| `binary_defense` ⭐ | 3258 |
| `f3csystems` | 3238 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 3000 |
| `firehol_abusers_1d` ⭐ | 2869 |
| `rutgers_drop` ⭐ | 2747 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2510 |
| `greensnow` ⭐ | 2477 |
| `bobcom2_hestia_trap_catches` | 2412 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2279 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2130 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2049 |
| `danger_bruteforce` ⭐ | 1866 |
| `et_compromised` ⭐ | 1835 |
| `axians_support_fw_blocklist` | 1832 |
| `antanagit_antana_blacklist_ip` | 1783 |
| `ssgsir_ssgs_zararl__ips` | 1753 |
| `fadouse_loader` | 1701 |
| `infosecuniversity_block_list` | 1478 |
| `dataplane_dnstcp` ⭐ | 1454 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1054 |
| `duesky_blocklist` | 965 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_dnsrdany` ⭐ | 896 |
| `dataplane_ntpmode7` ⭐ | 849 |
| `infra_infinetworks_badip` | 770 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 699 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 618 |
| `lelabtechnique_listes` ⭐ | 595 |
| `dataplane_ntpmode6` ⭐ | 588 |
| `bsdly_traplist` | 574 |
| `fauzan_ship_it_brengsek_ip` | 554 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 535 |
| `olizimmermann_decoyra_threatfeed` | 479 |
| `ipsum_level7` ⭐ | 476 |
| `gennadii75_sml_network_v2` | 465 |
| `kubehive_net_blocklists` | 418 |
| `dataplane_smtpdata` ⭐ | 405 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 363 |
| `ddrimus_http_threats` | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `lffdll_mikrotik` | 339 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 302 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 278 |
| `blocklist_de_strongips` ⭐ | 278 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 276 |
| `chezokid44_ip_block_list` | 266 |
| `edanwong_ip_list` | 257 |
| `itorizinsumit01_spec_malicious_ip` | 250 |
| `yuexuan_hfish` | 244 |
| `pebblehost_hunter` | 234 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 225 |
| `ps1985sw_blocklists` | 215 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 209 |
| `fadouse_worm` | 206 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 187 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 178 |
| `c2_iplist` ⭐ | 106 |
| `dataplane_sipinvitation` ⭐ | 86 |
| `securitylist1568_fortigate` | 71 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `turntuptechnologies_iocs` | 50 |
| `carebigon_threat_feeds_iocs` | 39 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
