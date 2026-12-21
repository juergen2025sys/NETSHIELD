# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-21 10:44 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11502123** IPs
- Stufe 2 (active, 30T + Conf≥60): **609321** IPs | herausgefiltert: 6827102 zu alt, 550661 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `bitwire_outbound` = `romainmarcoux_outgoing_aa`
  - `blocklist_de_all` = `blocklist_de_export`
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
| `bitwire_ipblocklist` | 3752975 |
| `firehol_anonymous` ⭐ | 2815989 |
| `honeypot_ips.txt` | 2128469 |
| `magicteamc_bad_ips` | 1626629 |
| `bot_detector_blacklist_ipv4.txt` | 1283164 |
| `socwexler_iocswexler` | 1015267 |
| `aptwatcher_aptwatch` | 598194 |
| `risaro_checkrkn` | 513196 |
| `ankaboot_source_email_open_data` | 495922 |
| `risaro_checkrkn_blocklist` | 466719 |
| `honigtopf_2` | 459521 |
| `arnsec_cti_feed_black_list` | 425938 |
| `gazpitchy92_ip_blocklist` | 398396 |
| `nerd_bl_scan` | 383962 |
| `configserverapps_service_blocklists_http_365d` | 364915 |
| `sky_poppy_fwfeed` | 321475 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299988 |
| `threathive_blocklist` | 286791 |
| `configserverapps_service_blocklists_ftp_365d` | 278716 |
| `ufukart_blacklist` | 276208 |
| `configserverapps_service_blocklists_telnet_365d` | 260571 |
| `isc_webscanner` | 238939 |
| `sefinek_malicious` | 232431 |
| `stamparm_c2_ips` | 214898 |
| `armor_64_rosenritter` | 208797 |
| `netapi_compromised` | 206994 |
| `blocklist_net_ua` ⭐ | 203393 |
| `abuseipdb_s100_30d` ⭐ | 192927 |
| `configserverapps_service_blocklists_ssh_365d` | 179772 |
| `configserverapps_service_blocklists_abusers_30d` | 169885 |
| `firehol_level4` | 162219 |
| `nuug_pop3gropers` | 157891 |
| `ipsum_master` | 155242 |
| `nerd_bl_login` | 152330 |
| `icdat30s_paloalto_edl` | 149954 |
| `ultimate_hosts_ips0` | 144535 |
| `nerd_bad_ips_med_conf` | 143652 |
| `bsdly_bruteforcers` | 139485 |
| `abuseipdb_s100_7d` ⭐ | 128107 |
| `romainmarcoux_outgoing_aa` | 126284 |
| `voipbl` | 118520 |
| `bitwire_outbound` ⭐ | 116580 |
| `cbuijs_accomplist` | 110931 |
| `data_shield_full` | 110496 |
| `scriptzteam_tor_snowflake_collector` | 100719 |
| `shadowwhisperer_threats_uncl` | 99256 |
| `abuseipdb_axllent` | 86338 |
| `sky_poppy_recent` | 84587 |
| `fadouse_malware` | 79133 |
| `configserverapps_service_blocklists_blacklist_all` | 75023 |
| `4ip_high_security` | 74974 |
| `shadowwhisperer_scanners` | 70494 |
| `netmountains_blocklist` | 68892 |
| `claudiusdecimius_threatfox` | 61607 |
| `kyos0109_bad_bad_ips` | 60485 |
| `dhrinkino_honeysec` | 59931 |
| `mead_informatica_ioc` | 56759 |
| `cve_exploit_ips.txt` | 54355 |
| `akedasbt_ioc` | 54177 |
| `webgenium_blacklist` | 50293 |
| `dataplane_proto41` ⭐ | 49962 |
| `safe_decision_blocked_ips` | 48467 |
| `rtbh_com_tr` ⭐ | 47091 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 43682 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42916 |
| `dataplane_telnetlogin` ⭐ | 41511 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38067 |
| `configserverapps_service_blocklists_sip_365d` | 37404 |
| `hagezi_tif_cdn` | 36848 |
| `shadowwhisperer_probes` | 36130 |
| `bancodebogotaint_blacklist` | 35892 |
| `configserverapps_service_blocklists_rdp_365d` | 34129 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32406 |
| `zerof_ipextractor` | 32245 |
| `threat_live` ⭐ | 31597 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30465 |
| `blocklist_de_export` ⭐ | 26881 |
| `blocklist_de_all` ⭐ | 26881 |
| `freakuency_threatfeed` | 26803 |
| `bgrimm_github_cybersec_ioc` | 26712 |
| `dataplane_sshclient` ⭐ | 25331 |
| `agent6_6_6_wordpress_login_blocklist` | 23481 |
| `c2intel_unverified_30d` | 23175 |
| `agp_inf_rst_public` | 23154 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `honigtopf_ips.txt` | 21900 |
| `fadouse_c2` | 20531 |
| `oktayalver_siberkapan_list` | 19781 |
| `claudiusdecimius_ics_ip` | 19427 |
| `shadowwhisperer_threats` | 19279 |
| `usom_ips` | 19175 |
| `fadouse_botnet` | 19110 |
| `configserverapps_service_blocklists_vnc_365d` | 18912 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18827 |
| `firehol_level2` ⭐ | 18743 |
| `urlhaus_agh` ⭐ | 18358 |
| `threatview_high_conf` ⭐ | 17312 |
| `configserverapps_service_blocklists_smtp_365d` | 17179 |
| `secopsovl_ioc` | 16857 |
| `emth361h_honeypot_iocs` | 15910 |
| `jmobastos_bug_free_broccoli` | 15567 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14277 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `tuckernet_blocklists_tor_ip` | 12974 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12775 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_sshpwauth` ⭐ | 12520 |
| `dataplane_dnsrd` ⭐ | 12311 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11268 |
| `heinsen_it_blocklist` | 10911 |
| `cercatrova21_blocklist` | 10587 |
| `herrbischoff_ipbl` | 10561 |
| `dataplane_dnsversion` ⭐ | 10051 |
| `reputation_blacklist.txt` | 9984 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9567 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `abuseipdb_score100` ⭐ | 8902 |
| `interserver` | 8900 |
| `zikmadol_trapline_ioc` ⭐ | 8897 |
| `crowdsec_ssh` ⭐ | 8820 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `zikmadol_trapline_ioc_indicators` | 8713 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8522 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8219 |
| `proshiba_research_bench` | 8156 |
| `viriback_c2` | 8148 |
| `tweetfeed_ips.txt` | 8071 |
| `cbuijs_accomplist_adblock_ip_v2` | 8064 |
| `dataplane_sipquery` ⭐ | 7559 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `araskargo_ioas` | 7114 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6888 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6687 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6328 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `1birdo_lyrebird_intel` ⭐ | 5970 |
| `ozuedu_blacklist_txt` | 5900 |
| `verkombr_block_list_firewalls` | 5651 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5338 |
| `bsdly_pop3` | 5337 |
| `devil6_badips` | 5252 |
| `fadouse_rat` | 5228 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `dataplane_ntpmode3` | 4992 |
| `blocklist_de_ssh` ⭐ | 4841 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `globus_intr_lists` | 4589 |
| `csms750_debug_fortigate_ip_blacklist` | 4324 |
| `goredhell_blacklisted_ips` | 4321 |
| `pourih_pfs_servers_list` | 4134 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `ipsum_level5` ⭐ | 3708 |
| `firehol_abusers_1d` ⭐ | 3686 |
| `f3csystems` | 3217 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 2967 |
| `binary_defense` ⭐ | 2937 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2464 |
| `greensnow` ⭐ | 2335 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `cristianmvper_forti_blacklists` | 2127 |
| `bobcom2_hestia_trap_catches` | 2063 |
| `fadouse_stealer` | 2047 |
| `danger_bruteforce` ⭐ | 1852 |
| `et_compromised` ⭐ | 1821 |
| `axians_support_fw_blocklist` | 1818 |
| `rutgers_drop` ⭐ | 1786 |
| `ssgsir_ssgs_zararl__ips` | 1746 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `fadouse_loader` | 1677 |
| `dataplane_dnsrdany` ⭐ | 1648 |
| `dshield_daily_sources` | 1620 |
| `infosecuniversity_block_list` | 1473 |
| `dataplane_dnstcp` ⭐ | 1437 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1052 |
| `duesky_blocklist` | 962 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 849 |
| `infra_infinetworks_badip` | 770 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 699 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 609 |
| `dataplane_ntpmode6` ⭐ | 602 |
| `lelabtechnique_listes` ⭐ | 585 |
| `bsdly_traplist` | 551 |
| `fauzan_ship_it_brengsek_ip` | 540 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 485 |
| `gennadii75_sml_network_v2` | 453 |
| `dataplane_smtpdata` ⭐ | 412 |
| `lffdll_mikrotik` | 411 |
| `ipsum_level7` ⭐ | 403 |
| `kubehive_net_blocklists` | 386 |
| `chawkr_iocs` | 378 |
| `olizimmermann_decoyra_threatfeed` | 371 |
| `fadouse_ransomware` | 364 |
| `dataplane_sipregistration` ⭐ | 359 |
| `ddrimus_http_threats` | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `yuexuan_hfish` | 304 |
| `germanyague_blocklist` | 283 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 278 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 276 |
| `blocklist_de_strongips` ⭐ | 276 |
| `edanwong_ip_list` | 252 |
| `itorizinsumit01_spec_malicious_ip` | 248 |
| `pebblehost_hunter` | 242 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 225 |
| `chezokid44_ip_block_list` | 224 |
| `ps1985sw_blocklists` | 215 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 209 |
| `fadouse_worm` | 205 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 155 |
| `demonrok_fail2ban_blacklist` | 149 |
| `zabbixsti_ips` | 124 |
| `c2_iplist` ⭐ | 110 |
| `securitylist1568_fortigate` | 75 |
| `dataplane_sipinvitation` ⭐ | 75 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `carebigon_threat_feeds_iocs` | 36 |
| `turntuptechnologies_iocs` | 27 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
