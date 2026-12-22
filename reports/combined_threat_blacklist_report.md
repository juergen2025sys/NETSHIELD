# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-22 10:55 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11532656** IPs
- Stufe 2 (active, 30T + Conf≥60): **608533** IPs | herausgefiltert: 6826252 zu alt, 552310 Score<60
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
| `honeypot_ips.txt` | 2117894 |
| `magicteamc_bad_ips` | 1631071 |
| `bot_detector_blacklist_ipv4.txt` | 1255278 |
| `socwexler_iocswexler` | 1018444 |
| `aptwatcher_aptwatch` | 597954 |
| `risaro_checkrkn` | 524928 |
| `ankaboot_source_email_open_data` | 496175 |
| `risaro_checkrkn_blocklist` | 475532 |
| `honigtopf_2` | 474376 |
| `isc_webscanner` | 446056 |
| `arnsec_cti_feed_black_list` | 422455 |
| `nerd_bl_scan` | 386801 |
| `gazpitchy92_ip_blocklist` | 371785 |
| `configserverapps_service_blocklists_http_365d` | 366509 |
| `sky_poppy_fwfeed` | 321915 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299990 |
| `threathive_blocklist` | 292483 |
| `configserverapps_service_blocklists_ftp_365d` | 278807 |
| `ufukart_blacklist` | 277516 |
| `configserverapps_service_blocklists_telnet_365d` | 261631 |
| `sefinek_malicious` | 232619 |
| `stamparm_c2_ips` | 214911 |
| `armor_64_rosenritter` | 212310 |
| `netapi_compromised` | 209759 |
| `blocklist_net_ua` ⭐ | 205600 |
| `abuseipdb_s100_30d` ⭐ | 194816 |
| `configserverapps_service_blocklists_ssh_365d` | 181946 |
| `configserverapps_service_blocklists_abusers_30d` | 169167 |
| `firehol_level4` | 163386 |
| `nuug_pop3gropers` | 157900 |
| `ipsum_master` | 157130 |
| `nerd_bl_login` | 152616 |
| `nerd_bad_ips_med_conf` | 147959 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 139955 |
| `abuseipdb_s100_7d` ⭐ | 129542 |
| `romainmarcoux_outgoing_aa` | 127486 |
| `voipbl` | 118667 |
| `bitwire_outbound` ⭐ | 118164 |
| `data_shield_full` | 113372 |
| `cbuijs_accomplist` | 110999 |
| `scriptzteam_tor_snowflake_collector` | 101864 |
| `shadowwhisperer_threats_uncl` | 99516 |
| `abuseipdb_axllent` | 86504 |
| `sky_poppy_recent` | 83692 |
| `fadouse_malware` | 79216 |
| `4ip_high_security` | 78319 |
| `configserverapps_service_blocklists_blacklist_all` | 75991 |
| `netmountains_blocklist` | 72450 |
| `shadowwhisperer_scanners` | 70514 |
| `claudiusdecimius_threatfox` | 62388 |
| `dhrinkino_honeysec` | 60045 |
| `kyos0109_bad_bad_ips` | 58938 |
| `mead_informatica_ioc` | 56829 |
| `akedasbt_ioc` | 55785 |
| `cve_exploit_ips.txt` | 54908 |
| `webgenium_blacklist` | 51095 |
| `dataplane_proto41` ⭐ | 50081 |
| `safe_decision_blocked_ips` | 48467 |
| `rtbh_com_tr` ⭐ | 48181 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 43713 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42782 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 39989 |
| `knock_knock_month` | 38092 |
| `configserverapps_service_blocklists_sip_365d` | 37595 |
| `hagezi_tif_cdn` | 37107 |
| `shadowwhisperer_probes` | 36169 |
| `bancodebogotaint_blacklist` | 35902 |
| `zerof_ipextractor` | 34941 |
| `configserverapps_service_blocklists_rdp_365d` | 34369 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32485 |
| `threat_live` ⭐ | 31909 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30397 |
| `blocklist_de_all` ⭐ | 29142 |
| `blocklist_de_export` ⭐ | 29130 |
| `freakuency_threatfeed` | 26998 |
| `bgrimm_github_cybersec_ioc` | 26875 |
| `dataplane_sshclient` ⭐ | 26119 |
| `c2intel_unverified_30d` | 23633 |
| `agent6_6_6_wordpress_login_blocklist` | 23483 |
| `agp_inf_rst_public` | 23204 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20578 |
| `oktayalver_siberkapan_list` | 20214 |
| `firehol_level2` ⭐ | 20046 |
| `claudiusdecimius_ics_ip` | 19438 |
| `usom_ips` | 19258 |
| `honigtopf_ips.txt` | 19180 |
| `fadouse_botnet` | 19156 |
| `configserverapps_service_blocklists_vnc_365d` | 18997 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18849 |
| `shadowwhisperer_threats` | 18777 |
| `urlhaus_agh` ⭐ | 18425 |
| `threatview_high_conf` ⭐ | 18246 |
| `configserverapps_service_blocklists_smtp_365d` | 17250 |
| `secopsovl_ioc` | 16864 |
| `emth361h_honeypot_iocs` | 16037 |
| `jmobastos_bug_free_broccoli` | 15613 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 13972 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `tuckernet_blocklists_tor_ip` | 13064 |
| `interserver` | 13044 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12817 |
| `dataplane_sshpwauth` ⭐ | 12810 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `dataplane_dnsrd` ⭐ | 11486 |
| `heinsen_it_blocklist` | 11343 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11315 |
| `herrbischoff_ipbl` | 10809 |
| `cercatrova21_blocklist` | 10517 |
| `dataplane_dnsversion` ⭐ | 10129 |
| `reputation_blacklist.txt` | 9986 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `ustc_blacklist` | 9675 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `abuseipdb_score100` ⭐ | 9472 |
| `blu_teams_bloqueos` | 9205 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `zikmadol_trapline_ioc` ⭐ | 8998 |
| `icdat30s_paloalto_edl` | 8952 |
| `crowdsec_ssh` ⭐ | 8882 |
| `zikmadol_trapline_ioc_indicators` | 8818 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8570 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `kpnsec_iplist` | 8230 |
| `tweetfeed_ips.txt` | 8197 |
| `proshiba_research_bench` | 8157 |
| `viriback_c2` | 8148 |
| `cbuijs_accomplist_adblock_ip_v2` | 8023 |
| `araskargo_ioas` | 7550 |
| `dataplane_sipquery` ⭐ | 7399 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7075 |
| `blawoblowa_blackened_ip_list` | 7025 |
| `neo_wabow_security_blocklist` | 6895 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6359 |
| `1birdo_lyrebird_intel` ⭐ | 6294 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5937 |
| `verkombr_block_list_firewalls` | 5676 |
| `dataplane_ntpmode3` | 5572 |
| `bsdly_pop3` | 5346 |
| `devil6_badips` | 5318 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `fadouse_rat` | 5239 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 4972 |
| `csms750_debug_fortigate_ip_blacklist` | 4945 |
| `zcsoc_az_zal_blocklist` | 4786 |
| `globus_intr_lists` | 4589 |
| `pourih_pfs_servers_list` | 4513 |
| `goredhell_blacklisted_ips` | 4321 |
| `s3nm_block_list` | 4078 |
| `ipsum_level5` ⭐ | 3935 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `dshield_daily_sources` | 3640 |
| `binary_defense` ⭐ | 3258 |
| `f3csystems` | 3235 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3116 |
| `dataplane_vncrfb` ⭐ | 2989 |
| `firehol_abusers_1d` ⭐ | 2869 |
| `proofsoc_iocs` | 2556 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2515 |
| `greensnow` ⭐ | 2493 |
| `bobcom2_hestia_trap_catches` | 2450 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2287 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2130 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `rutgers_drop` ⭐ | 2096 |
| `fadouse_stealer` | 2049 |
| `danger_bruteforce` ⭐ | 1869 |
| `axians_support_fw_blocklist` | 1843 |
| `et_compromised` ⭐ | 1835 |
| `antanagit_antana_blacklist_ip` | 1786 |
| `ssgsir_ssgs_zararl__ips` | 1753 |
| `fadouse_loader` | 1703 |
| `infosecuniversity_block_list` | 1478 |
| `dataplane_dnstcp` ⭐ | 1458 |
| `tkolaski_ans_blocked` | 1389 |
| `secarchferraroby00_kimengine_threat_feeds` | 1055 |
| `duesky_blocklist` | 965 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_dnsrdany` ⭐ | 895 |
| `dataplane_ntpmode7` ⭐ | 858 |
| `infra_infinetworks_badip` | 770 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 711 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 618 |
| `lelabtechnique_listes` ⭐ | 595 |
| `dataplane_ntpmode6` ⭐ | 592 |
| `bsdly_traplist` | 577 |
| `fauzan_ship_it_brengsek_ip` | 554 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 532 |
| `olizimmermann_decoyra_threatfeed` | 479 |
| `ipsum_level7` ⭐ | 476 |
| `gennadii75_sml_network_v2` | 471 |
| `kubehive_net_blocklists` | 418 |
| `dataplane_smtpdata` ⭐ | 405 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 363 |
| `ddrimus_http_threats` | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `lffdll_mikrotik` | 345 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 302 |
| `blocklist_de_strongips` ⭐ | 278 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `chezokid44_ip_block_list` | 266 |
| `edanwong_ip_list` | 257 |
| `itorizinsumit01_spec_malicious_ip` | 250 |
| `pebblehost_hunter` | 234 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `yuexuan_hfish` | 219 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 206 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 188 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 178 |
| `c2_iplist` ⭐ | 106 |
| `dataplane_sipinvitation` ⭐ | 86 |
| `securitylist1568_fortigate` | 72 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 60 |
| `turntuptechnologies_iocs` | 50 |
| `carebigon_threat_feeds_iocs` | 40 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
