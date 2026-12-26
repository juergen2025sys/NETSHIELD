# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-26 07:09 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11584285** IPs
- Stufe 2 (active, 30T + Conf≥60): **479098** IPs | herausgefiltert: 6820893 zu alt, 708971 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `beartester34_bearbuilds_honeynet` = `beartester34_bearbuilds_honeynet_blocklist_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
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
| `bitwire_ipblocklist` | 3764686 |
| `firehol_anonymous` ⭐ | 2837245 |
| `honeypot_ips.txt` | 2138298 |
| `magicteamc_bad_ips` | 1656324 |
| `socwexler_iocswexler` | 1030004 |
| `bot_detector_blacklist_ipv4.txt` | 1028873 |
| `aptwatcher_aptwatch` | 598414 |
| `risaro_checkrkn` | 536782 |
| `ankaboot_source_email_open_data` | 495658 |
| `risaro_checkrkn_blocklist` | 491060 |
| `arnsec_cti_feed_black_list` | 426285 |
| `honigtopf_2` | 411900 |
| `threathive_blocklist` | 402419 |
| `nerd_bl_scan` | 386973 |
| `configserverapps_service_blocklists_http_365d` | 372859 |
| `lokadns_tik` | 371483 |
| `sky_poppy_fwfeed` | 323543 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 279032 |
| `ufukart_blacklist` | 273264 |
| `configserverapps_service_blocklists_telnet_365d` | 264903 |
| `sefinek_malicious` | 233039 |
| `netapi_compromised` | 209244 |
| `blocklist_net_ua` ⭐ | 206794 |
| `stamparm_c2_ips` | 201718 |
| `abuseipdb_s100_30d` ⭐ | 197685 |
| `configserverapps_service_blocklists_ssh_365d` | 190170 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `nerd_bad_ips_med_conf` | 169383 |
| `configserverapps_service_blocklists_abusers_30d` | 168545 |
| `firehol_level4` | 164388 |
| `nuug_pop3gropers` | 157934 |
| `armor_64_rosenritter` | 157136 |
| `ipsum_master` | 152564 |
| `nerd_bl_login` | 146435 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 141377 |
| `abuseipdb_s100_7d` ⭐ | 132277 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 123736 |
| `voipbl` | 119418 |
| `data_shield_full` | 115112 |
| `cbuijs_accomplist` | 111178 |
| `scriptzteam_tor_snowflake_collector` | 109403 |
| `shadowwhisperer_threats_uncl` | 101645 |
| `abuseipdb_axllent` | 87877 |
| `sky_poppy_recent` | 79650 |
| `fadouse_malware` | 79455 |
| `4ip_high_security` | 72180 |
| `configserverapps_service_blocklists_blacklist_all` | 72125 |
| `shadowwhisperer_scanners` | 70593 |
| `netmountains_blocklist` | 69991 |
| `claudiusdecimius_threatfox` | 65355 |
| `dhrinkino_honeysec` | 60551 |
| `kyos0109_bad_bad_ips` | 58249 |
| `cve_exploit_ips.txt` | 57616 |
| `mead_informatica_ioc` | 57369 |
| `rtbh_com_tr` ⭐ | 50879 |
| `dataplane_proto41` ⭐ | 50481 |
| `webgenium_blacklist` | 48669 |
| `safe_decision_blocked_ips` | 48495 |
| `interserver` | 47999 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44256 |
| `threatslist_paloalto_edl` ⭐ | 44193 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `configserverapps_service_blocklists_sip_365d` | 38369 |
| `knock_knock_month` | 37661 |
| `hagezi_tif_cdn` | 37420 |
| `dataplane_telnetlogin` ⭐ | 36230 |
| `shadowwhisperer_probes` | 36197 |
| `bancodebogotaint_blacklist` | 35923 |
| `configserverapps_service_blocklists_rdp_365d` | 35181 |
| `zerof_ipextractor` | 34102 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32693 |
| `threat_live` ⭐ | 31873 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30237 |
| `freakuency_threatfeed` | 28126 |
| `bgrimm_github_cybersec_ioc` | 27116 |
| `dataplane_sshclient` ⭐ | 26884 |
| `blocklist_de_all` ⭐ | 25966 |
| `blocklist_de_export` ⭐ | 25966 |
| `offensiveaihunter_offensiveaihunter_github_io` | 25833 |
| `agent6_6_6_wordpress_login_blocklist` | 23491 |
| `agp_inf_rst_public` | 23461 |
| `c2intel_unverified_30d` | 23055 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `fadouse_c2` | 20715 |
| `oktayalver_siberkapan_list` | 20532 |
| `honigtopf_ips.txt` | 20167 |
| `shadowwhisperer_threats` | 19808 |
| `usom_ips` | 19575 |
| `claudiusdecimius_ics_ip` | 19526 |
| `fadouse_botnet` | 19290 |
| `configserverapps_service_blocklists_vnc_365d` | 19218 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18960 |
| `urlhaus_agh` ⭐ | 18533 |
| `firehol_level2` ⭐ | 18296 |
| `configserverapps_service_blocklists_smtp_365d` | 17542 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16363 |
| `threatview_high_conf` ⭐ | 16268 |
| `araskargo_ioas` | 16120 |
| `jmobastos_bug_free_broccoli` | 15616 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14374 |
| `dataplane_sshpwauth` ⭐ | 14307 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13388 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `akedasbt_ioc` | 12747 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12425 |
| `heinsen_it_blocklist` | 11990 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11459 |
| `herrbischoff_ipbl` | 11338 |
| `ustc_blacklist` | 10954 |
| `dataplane_dnsrd` ⭐ | 10738 |
| `cercatrova21_blocklist` | 10065 |
| `reputation_blacklist.txt` | 9986 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9808 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `zikmadol_trapline_ioc` ⭐ | 9552 |
| `zikmadol_trapline_ioc_indicators` | 9360 |
| `blu_teams_bloqueos` | 9205 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `crowdsec_ssh` ⭐ | 8969 |
| `icdat30s_paloalto_edl` | 8952 |
| `abuseipdb_score100` ⭐ | 8890 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8714 |
| `pgl_yoyo_adservers` | 8622 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8365 |
| `kpnsec_iplist` | 8322 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 8028 |
| `blawoblowa_blackened_ip_list` | 7339 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6913 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `dataplane_sipquery` ⭐ | 6817 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6418 |
| `1birdo_lyrebird_intel` ⭐ | 6287 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5940 |
| `verkombr_block_list_firewalls` | 5849 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `devil6_badips` | 5602 |
| `dataplane_ntpmode3` | 5348 |
| `blocklist_de_ssh` ⭐ | 5340 |
| `bsdly_pop3` | 5330 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `fadouse_rat` | 5276 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4801 |
| `globus_intr_lists` | 4589 |
| `binary_defense` ⭐ | 4362 |
| `goredhell_blacklisted_ips` | 4327 |
| `s3nm_block_list` | 4078 |
| `dshield_daily_sources` | 4004 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `bobcom2_hestia_trap_catches` | 3754 |
| `ipsum_level5` ⭐ | 3649 |
| `dataplane_vncrfb` ⭐ | 3596 |
| `f3csystems` | 3221 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `webcor_wb_ti_repo` | 3127 |
| `firehol_abusers_1d` ⭐ | 3088 |
| `antanagit_antana_blacklist_ip` | 3008 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2676 |
| `proofsoc_iocs` | 2568 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2328 |
| `greensnow` ⭐ | 2209 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2063 |
| `axians_support_fw_blocklist` | 1982 |
| `danger_bruteforce` ⭐ | 1884 |
| `et_compromised` ⭐ | 1884 |
| `ssgsir_ssgs_zararl__ips` | 1859 |
| `rutgers_drop` ⭐ | 1850 |
| `pourih_pfs_servers_list` | 1768 |
| `fadouse_loader` | 1761 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1447 |
| `tkolaski_ans_blocked` | 1412 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `secarchferraroby00_kimengine_threat_feeds` | 1067 |
| `duesky_blocklist` | 1015 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 978 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 840 |
| `infra_infinetworks_badip` | 791 |
| `yanivil_home_threat_feed` | 754 |
| `dataplane_ntpmode7` ⭐ | 747 |
| `facialwash_repot` | 733 |
| `lelabtechnique_listes` ⭐ | 680 |
| `vituperative_i2pplus` | 630 |
| `itsecuser1_bmblocklistioa` | 629 |
| `kubehive_net_blocklists` | 610 |
| `dataplane_ntpmode6` ⭐ | 592 |
| `fauzan_ship_it_brengsek_ip` | 576 |
| `bsdly_traplist` | 568 |
| `gennadii75_sml_network_v2` | 512 |
| `chezokid44_ip_block_list` | 483 |
| `dataplane_dnsrdany` ⭐ | 466 |
| `lffdll_mikrotik` | 463 |
| `ipsum_level7` ⭐ | 440 |
| `inversetangent_honeypot_lab` | 404 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 372 |
| `dataplane_smtpdata` ⭐ | 354 |
| `germanyague_blocklist` | 351 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `ddrimus_http_threats` | 342 |
| `dataplane_sipregistration` ⭐ | 340 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 296 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `yuexuan_hfish` | 265 |
| `itorizinsumit01_spec_malicious_ip` | 253 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `pebblehost_hunter` | 218 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 209 |
| `demonrok_fail2ban_blacklist` | 206 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 190 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `mannan_adnan_c2_honeypot` | 152 |
| `zabbixsti_ips` | 124 |
| `c2_iplist` ⭐ | 114 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `dataplane_sipinvitation` ⭐ | 79 |
| `securitylist1568_fortigate` | 76 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `teohumble1_teohumble` | 69 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `carebigon_threat_feeds_iocs` | 62 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 52 |
| `bnlktm_ipblock` | 1 |
| `isc_webscanner` | 0 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
| `gazpitchy92_ip_blocklist` | 0 |
