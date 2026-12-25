# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-25 22:50 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11620417** IPs
- Stufe 2 (active, 30T + Conf≥60): **593167** IPs | herausgefiltert: 6821140 zu alt, 603145 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **10**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `hezhidong_scanguard` | eingefroren seit 23 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3766324 |
| `firehol_anonymous` ⭐ | 2837245 |
| `honeypot_ips.txt` | 2151096 |
| `magicteamc_bad_ips` | 1655680 |
| `bot_detector_blacklist_ipv4.txt` | 1264011 |
| `socwexler_iocswexler` | 1030004 |
| `aptwatcher_aptwatch` | 598414 |
| `risaro_checkrkn` | 536141 |
| `ankaboot_source_email_open_data` | 495769 |
| `risaro_checkrkn_blocklist` | 489489 |
| `honigtopf_2` | 453604 |
| `isc_webscanner` | 428477 |
| `gazpitchy92_ip_blocklist` | 415017 |
| `threathive_blocklist` | 400278 |
| `nerd_bl_scan` | 387241 |
| `configserverapps_service_blocklists_http_365d` | 372256 |
| `sky_poppy_fwfeed` | 323351 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 279000 |
| `ufukart_blacklist` | 277671 |
| `configserverapps_service_blocklists_telnet_365d` | 264515 |
| `sefinek_malicious` | 233005 |
| `netapi_compromised` | 209402 |
| `blocklist_net_ua` ⭐ | 206690 |
| `stamparm_c2_ips` | 201715 |
| `abuseipdb_s100_30d` ⭐ | 198577 |
| `configserverapps_service_blocklists_ssh_365d` | 189456 |
| `nerd_bad_ips_med_conf` | 169124 |
| `configserverapps_service_blocklists_abusers_30d` | 168482 |
| `firehol_level4` | 164388 |
| `nuug_pop3gropers` | 157931 |
| `armor_64_rosenritter` | 155648 |
| `ipsum_master` | 149931 |
| `nerd_bl_login` | 147596 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 141336 |
| `abuseipdb_s100_7d` ⭐ | 134165 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 122975 |
| `voipbl` | 119365 |
| `data_shield_full` | 116212 |
| `cbuijs_accomplist` | 111178 |
| `scriptzteam_tor_snowflake_collector` | 108687 |
| `arnsec_cti_feed_black_list` | 102415 |
| `shadowwhisperer_threats_uncl` | 101485 |
| `abuseipdb_axllent` | 87823 |
| `sky_poppy_recent` | 79650 |
| `fadouse_malware` | 79438 |
| `4ip_high_security` | 76459 |
| `configserverapps_service_blocklists_blacklist_all` | 73430 |
| `netmountains_blocklist` | 72393 |
| `shadowwhisperer_scanners` | 70590 |
| `claudiusdecimius_threatfox` | 65002 |
| `dhrinkino_honeysec` | 60451 |
| `kyos0109_bad_bad_ips` | 58249 |
| `mead_informatica_ioc` | 57364 |
| `cve_exploit_ips.txt` | 57100 |
| `webgenium_blacklist` | 50723 |
| `dataplane_proto41` ⭐ | 50502 |
| `rtbh_com_tr` ⭐ | 50491 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44238 |
| `interserver` | 44203 |
| `threatslist_paloalto_edl` ⭐ | 44193 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `configserverapps_service_blocklists_sip_365d` | 38305 |
| `knock_knock_month` | 37722 |
| `hagezi_tif_cdn` | 37420 |
| `dataplane_telnetlogin` ⭐ | 36798 |
| `shadowwhisperer_probes` | 36175 |
| `bancodebogotaint_blacklist` | 35923 |
| `configserverapps_service_blocklists_rdp_365d` | 35105 |
| `zerof_ipextractor` | 33929 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32693 |
| `threat_live` ⭐ | 32364 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30242 |
| `freakuency_threatfeed` | 28030 |
| `bgrimm_github_cybersec_ioc` | 27092 |
| `dataplane_sshclient` ⭐ | 27022 |
| `blocklist_de_export` ⭐ | 26332 |
| `blocklist_de_all` ⭐ | 26332 |
| `agent6_6_6_wordpress_login_blocklist` | 23489 |
| `agp_inf_rst_public` | 23417 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22507 |
| `fadouse_c2` | 20705 |
| `oktayalver_siberkapan_list` | 20539 |
| `shadowwhisperer_threats` | 19753 |
| `usom_ips` | 19575 |
| `claudiusdecimius_ics_ip` | 19526 |
| `fadouse_botnet` | 19281 |
| `configserverapps_service_blocklists_vnc_365d` | 19194 |
| `honigtopf_ips.txt` | 19149 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18960 |
| `urlhaus_agh` ⭐ | 18503 |
| `firehol_level2` ⭐ | 17996 |
| `configserverapps_service_blocklists_smtp_365d` | 17520 |
| `secopsovl_ioc` | 16865 |
| `threatview_high_conf` ⭐ | 16837 |
| `araskargo_ioas` | 16566 |
| `emth361h_honeypot_iocs` | 16258 |
| `jmobastos_bug_free_broccoli` | 15616 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14362 |
| `dataplane_sshpwauth` ⭐ | 14348 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13388 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12800 |
| `enapor_fortigate_feeds` | 12696 |
| `heinsen_it_blocklist` | 11926 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `akedasbt_ioc` | 11503 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11439 |
| `cercatrova21_blocklist` | 10962 |
| `dataplane_dnsrd` ⭐ | 10717 |
| `herrbischoff_ipbl` | 10693 |
| `ustc_blacklist` | 10554 |
| `reputation_blacklist.txt` | 9990 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9785 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc` ⭐ | 9517 |
| `zikmadol_trapline_ioc_indicators` | 9322 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8968 |
| `si_infra_blocklist` | 8815 |
| `abuseipdb_score100` ⭐ | 8810 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8705 |
| `pgl_yoyo_adservers` | 8622 |
| `icdat30s_paloalto_edl` | 8528 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8365 |
| `kpnsec_iplist` | 8289 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 8028 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `blawoblowa_blackened_ip_list` | 7295 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6912 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `dataplane_sipquery` ⭐ | 6837 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6406 |
| `1birdo_lyrebird_intel` ⭐ | 6287 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5940 |
| `verkombr_block_list_firewalls` | 5840 |
| `devil6_badips` | 5602 |
| `dataplane_ntpmode3` | 5594 |
| `blocklist_de_ssh` ⭐ | 5367 |
| `bsdly_pop3` | 5330 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `fadouse_rat` | 5271 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4801 |
| `goredhell_blacklisted_ips` | 4327 |
| `binary_defense` ⭐ | 4097 |
| `s3nm_block_list` | 4078 |
| `dshield_daily_sources` | 3913 |
| `ipsum_level5` ⭐ | 3906 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `bobcom2_hestia_trap_catches` | 3713 |
| `dataplane_vncrfb` ⭐ | 3474 |
| `f3csystems` | 3206 |
| `webcor_wb_ti_repo` | 3127 |
| `firehol_abusers_1d` ⭐ | 3088 |
| `antanagit_antana_blacklist_ip` | 2869 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2660 |
| `proofsoc_iocs` | 2568 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2316 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2062 |
| `axians_support_fw_blocklist` | 1982 |
| `danger_bruteforce` ⭐ | 1892 |
| `et_compromised` ⭐ | 1884 |
| `ssgsir_ssgs_zararl__ips` | 1859 |
| `rutgers_drop` ⭐ | 1853 |
| `greensnow` ⭐ | 1837 |
| `fadouse_loader` | 1753 |
| `pourih_pfs_servers_list` | 1638 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1417 |
| `tkolaski_ans_blocked` | 1412 |
| `secarchferraroby00_kimengine_threat_feeds` | 1067 |
| `duesky_blocklist` | 1015 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 931 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 832 |
| `infra_infinetworks_badip` | 787 |
| `bsdly_traplist` | 762 |
| `yanivil_home_threat_feed` | 754 |
| `dataplane_ntpmode7` ⭐ | 740 |
| `facialwash_repot` | 733 |
| `lelabtechnique_listes` ⭐ | 633 |
| `vituperative_i2pplus` | 630 |
| `itsecuser1_bmblocklistioa` | 624 |
| `dataplane_ntpmode6` ⭐ | 589 |
| `kubehive_net_blocklists` | 576 |
| `fauzan_ship_it_brengsek_ip` | 573 |
| `gennadii75_sml_network_v2` | 512 |
| `dataplane_dnsrdany` ⭐ | 465 |
| `ipsum_level7` ⭐ | 453 |
| `lffdll_mikrotik` | 448 |
| `chezokid44_ip_block_list` | 420 |
| `fadouse_ransomware` | 368 |
| `dataplane_smtpdata` ⭐ | 359 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `germanyague_blocklist` | 345 |
| `ddrimus_http_threats` | 345 |
| `dataplane_sipregistration` ⭐ | 345 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 293 |
| `yuexuan_hfish` | 293 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 253 |
| `pebblehost_hunter` | 224 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 209 |
| `demonrok_fail2ban_blacklist` | 205 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 193 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `dataplane_sipinvitation` ⭐ | 78 |
| `securitylist1568_fortigate` | 72 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 62 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 41 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `c2_iplist` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
