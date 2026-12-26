# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-26 17:02 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11616023** IPs
- Stufe 2 (active, 30T + Conf≥60): **489329** IPs | herausgefiltert: 6820243 zu alt, 708823 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **9**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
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
| `hezhidong_scanguard` | eingefroren seit 24 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3763515 |
| `firehol_anonymous` ⭐ | 2837341 |
| `honeypot_ips.txt` | 2139081 |
| `magicteamc_bad_ips` | 1657433 |
| `socwexler_iocswexler` | 1031970 |
| `bot_detector_blacklist_ipv4.txt` | 1030950 |
| `aptwatcher_aptwatch` | 595097 |
| `risaro_checkrkn` | 544753 |
| `risaro_checkrkn_blocklist` | 496061 |
| `ankaboot_source_email_open_data` | 495658 |
| `arnsec_cti_feed_black_list` | 429051 |
| `isc_webscanner` | 428731 |
| `honigtopf_2` | 426227 |
| `threathive_blocklist` | 404777 |
| `nerd_bl_scan` | 388757 |
| `configserverapps_service_blocklists_http_365d` | 373271 |
| `sky_poppy_fwfeed` | 323772 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 279043 |
| `ufukart_blacklist` | 276694 |
| `configserverapps_service_blocklists_telnet_365d` | 265098 |
| `sefinek_malicious` | 233071 |
| `netapi_compromised` | 208712 |
| `blocklist_net_ua` ⭐ | 206795 |
| `stamparm_c2_ips` | 201718 |
| `abuseipdb_s100_30d` ⭐ | 198672 |
| `configserverapps_service_blocklists_ssh_365d` | 190742 |
| `configserverapps_service_blocklists_abusers_30d` | 168409 |
| `nerd_bad_ips_med_conf` | 166365 |
| `firehol_level4` | 164218 |
| `nuug_pop3gropers` | 157936 |
| `armor_64_rosenritter` | 155890 |
| `ipsum_master` | 152564 |
| `nerd_bl_login` | 146646 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 141466 |
| `abuseipdb_s100_7d` ⭐ | 133789 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 123845 |
| `voipbl` | 119519 |
| `data_shield_full` | 115458 |
| `cbuijs_accomplist` | 111236 |
| `scriptzteam_tor_snowflake_collector` | 109867 |
| `shadowwhisperer_threats_uncl` | 101905 |
| `abuseipdb_axllent` | 88676 |
| `sky_poppy_recent` | 79971 |
| `fadouse_malware` | 79617 |
| `4ip_high_security` | 73614 |
| `configserverapps_service_blocklists_blacklist_all` | 72125 |
| `shadowwhisperer_scanners` | 70595 |
| `netmountains_blocklist` | 70343 |
| `claudiusdecimius_threatfox` | 65626 |
| `dhrinkino_honeysec` | 60551 |
| `kyos0109_bad_bad_ips` | 58380 |
| `cve_exploit_ips.txt` | 57871 |
| `mead_informatica_ioc` | 57696 |
| `rtbh_com_tr` ⭐ | 51385 |
| `dataplane_proto41` ⭐ | 50522 |
| `interserver` | 50215 |
| `webgenium_blacklist` | 48669 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44283 |
| `threatslist_paloalto_edl` ⭐ | 44077 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `configserverapps_service_blocklists_sip_365d` | 38516 |
| `hagezi_tif_cdn` | 37683 |
| `knock_knock_month` | 37544 |
| `shadowwhisperer_probes` | 36188 |
| `bancodebogotaint_blacklist` | 35923 |
| `dataplane_telnetlogin` ⭐ | 35871 |
| `configserverapps_service_blocklists_rdp_365d` | 35266 |
| `zerof_ipextractor` | 33739 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32775 |
| `threat_live` ⭐ | 32141 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30155 |
| `freakuency_threatfeed` | 28352 |
| `bgrimm_github_cybersec_ioc` | 27138 |
| `dataplane_sshclient` ⭐ | 26849 |
| `offensiveaihunter_offensiveaihunter_github_io` | 25833 |
| `blocklist_de_export` ⭐ | 25696 |
| `blocklist_de_all` ⭐ | 25696 |
| `agent6_6_6_wordpress_login_blocklist` | 23491 |
| `agp_inf_rst_public` | 23461 |
| `c2intel_unverified_30d` | 23082 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20842 |
| `oktayalver_siberkapan_list` | 20638 |
| `honigtopf_ips.txt` | 20365 |
| `shadowwhisperer_threats` | 20162 |
| `usom_ips` | 19575 |
| `claudiusdecimius_ics_ip` | 19526 |
| `fadouse_botnet` | 19422 |
| `configserverapps_service_blocklists_vnc_365d` | 19256 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18977 |
| `urlhaus_agh` ⭐ | 18679 |
| `firehol_level2` ⭐ | 17677 |
| `configserverapps_service_blocklists_smtp_365d` | 17551 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16363 |
| `threatview_high_conf` ⭐ | 16268 |
| `araskargo_ioas` | 16162 |
| `jmobastos_bug_free_broccoli` | 15616 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `akedasbt_ioc` | 14796 |
| `dataplane_sshpwauth` ⭐ | 14268 |
| `firehol_level3` ⭐ | 14094 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13476 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12456 |
| `heinsen_it_blocklist` | 12042 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11480 |
| `herrbischoff_ipbl` | 11225 |
| `ustc_blacklist` | 10954 |
| `cercatrova21_blocklist` | 10827 |
| `dataplane_dnsrd` ⭐ | 10576 |
| `icdat30s_paloalto_edl` | 10216 |
| `reputation_blacklist.txt` | 9982 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `dataplane_dnsversion` ⭐ | 9639 |
| `zikmadol_trapline_ioc` ⭐ | 9612 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc_indicators` | 9413 |
| `blu_teams_bloqueos` | 9205 |
| `abuseipdb_score100` ⭐ | 9098 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8948 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8730 |
| `pgl_yoyo_adservers` | 8622 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8354 |
| `kpnsec_iplist` | 8336 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 7974 |
| `blawoblowa_blackened_ip_list` | 7342 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6913 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `dataplane_sipquery` ⭐ | 6749 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6418 |
| `1birdo_lyrebird_intel` ⭐ | 6255 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5940 |
| `verkombr_block_list_firewalls` | 5855 |
| `devil6_badips` | 5602 |
| `bsdly_pop3` | 5361 |
| `dataplane_ntpmode3` | 5318 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `blocklist_de_ssh` ⭐ | 5289 |
| `fadouse_rat` | 5285 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4803 |
| `zcsoc_az_zal_blocklist` | 4802 |
| `binary_defense` ⭐ | 4362 |
| `goredhell_blacklisted_ips` | 4327 |
| `s3nm_block_list` | 4078 |
| `dshield_daily_sources` | 4004 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `bobcom2_hestia_trap_catches` | 3768 |
| `dataplane_vncrfb` ⭐ | 3657 |
| `ipsum_level5` ⭐ | 3649 |
| `antanagit_antana_blacklist_ip` | 3276 |
| `f3csystems` | 3238 |
| `webcor_wb_ti_repo` | 3127 |
| `firehol_abusers_1d` ⭐ | 2955 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2686 |
| `proofsoc_iocs` | 2568 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2324 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2064 |
| `axians_support_fw_blocklist` | 1982 |
| `pourih_pfs_servers_list` | 1957 |
| `ssgsir_ssgs_zararl__ips` | 1908 |
| `et_compromised` ⭐ | 1884 |
| `danger_bruteforce` ⭐ | 1883 |
| `rutgers_drop` ⭐ | 1858 |
| `greensnow` ⭐ | 1798 |
| `fadouse_loader` | 1780 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1469 |
| `tkolaski_ans_blocked` | 1417 |
| `secarchferraroby00_kimengine_threat_feeds` | 1067 |
| `duesky_blocklist` | 1015 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 952 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 894 |
| `infra_infinetworks_badip` | 792 |
| `yanivil_home_threat_feed` | 764 |
| `dataplane_ntpmode7` ⭐ | 742 |
| `bsdly_traplist` | 739 |
| `facialwash_repot` | 733 |
| `lelabtechnique_listes` ⭐ | 680 |
| `vituperative_i2pplus` | 633 |
| `itsecuser1_bmblocklistioa` | 629 |
| `kubehive_net_blocklists` | 610 |
| `dataplane_ntpmode6` ⭐ | 595 |
| `fauzan_ship_it_brengsek_ip` | 580 |
| `gennadii75_sml_network_v2` | 519 |
| `lffdll_mikrotik` | 494 |
| `chezokid44_ip_block_list` | 483 |
| `dataplane_dnsrdany` ⭐ | 466 |
| `ipsum_level7` ⭐ | 440 |
| `fadouse_ransomware` | 373 |
| `germanyague_blocklist` | 357 |
| `dataplane_smtpdata` ⭐ | 355 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `ddrimus_http_threats` | 342 |
| `dataplane_sipregistration` ⭐ | 334 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 297 |
| `edanwong_ip_list` | 269 |
| `yuexuan_hfish` | 268 |
| `itorizinsumit01_spec_malicious_ip` | 253 |
| `pebblehost_hunter` | 219 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 218 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 218 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 209 |
| `demonrok_fail2ban_blacklist` | 207 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 193 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 174 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 168 |
| `c2_iplist` ⭐ | 79 |
| `dataplane_sipinvitation` ⭐ | 76 |
| `securitylist1568_fortigate` | 72 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 62 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 52 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
