# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-26 09:57 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11602328** IPs
- Stufe 2 (active, 30T + Conf≥60): **482581** IPs | herausgefiltert: 6820715 zu alt, 708926 Score<60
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
| `hezhidong_scanguard` | eingefroren seit 24 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3764686 |
| `firehol_anonymous` ⭐ | 2837245 |
| `honeypot_ips.txt` | 2134777 |
| `magicteamc_bad_ips` | 1656324 |
| `bot_detector_blacklist_ipv4.txt` | 1029916 |
| `aptwatcher_aptwatch` | 598414 |
| `ankaboot_source_email_open_data` | 495658 |
| `risaro_checkrkn_blocklist` | 492981 |
| `isc_webscanner` | 436185 |
| `honigtopf_2` | 417049 |
| `threathive_blocklist` | 402936 |
| `nerd_bl_scan` | 391626 |
| `configserverapps_service_blocklists_http_365d` | 372859 |
| `sky_poppy_fwfeed` | 323543 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299987 |
| `configserverapps_service_blocklists_ftp_365d` | 279032 |
| `ufukart_blacklist` | 273264 |
| `configserverapps_service_blocklists_telnet_365d` | 264903 |
| `sefinek_malicious` | 233039 |
| `netapi_compromised` | 208926 |
| `blocklist_net_ua` ⭐ | 206808 |
| `stamparm_c2_ips` | 201718 |
| `abuseipdb_s100_30d` ⭐ | 198055 |
| `configserverapps_service_blocklists_ssh_365d` | 190170 |
| `nerd_bad_ips_med_conf` | 169482 |
| `firehol_level4` | 164388 |
| `nuug_pop3gropers` | 157934 |
| `armor_64_rosenritter` | 157136 |
| `ipsum_master` | 152564 |
| `nerd_bl_login` | 146477 |
| `ultimate_hosts_ips0` | 144536 |
| `bsdly_bruteforcers` | 141392 |
| `abuseipdb_s100_7d` ⭐ | 132775 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `arnsec_cti_feed_black_list` | 124877 |
| `bitwire_outbound` ⭐ | 123736 |
| `voipbl` | 119418 |
| `data_shield_full` | 115189 |
| `cbuijs_accomplist` | 111236 |
| `scriptzteam_tor_snowflake_collector` | 109403 |
| `shadowwhisperer_threats_uncl` | 101699 |
| `abuseipdb_axllent` | 88236 |
| `sky_poppy_recent` | 79650 |
| `fadouse_malware` | 79474 |
| `4ip_high_security` | 72912 |
| `shadowwhisperer_scanners` | 70593 |
| `netmountains_blocklist` | 70496 |
| `claudiusdecimius_threatfox` | 65440 |
| `dhrinkino_honeysec` | 60551 |
| `kyos0109_bad_bad_ips` | 58249 |
| `cve_exploit_ips.txt` | 57616 |
| `mead_informatica_ioc` | 57369 |
| `rtbh_com_tr` ⭐ | 51063 |
| `dataplane_proto41` ⭐ | 50475 |
| `interserver` | 48774 |
| `webgenium_blacklist` | 48669 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `razorlabs_blacklist` | 44263 |
| `threatslist_paloalto_edl` ⭐ | 44193 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `configserverapps_service_blocklists_sip_365d` | 38369 |
| `hagezi_tif_cdn` | 37683 |
| `knock_knock_month` | 37602 |
| `shadowwhisperer_probes` | 36179 |
| `dataplane_telnetlogin` ⭐ | 36119 |
| `bancodebogotaint_blacklist` | 35923 |
| `zerof_ipextractor` | 33667 |
| `cypher139_ipblacklist` | 32775 |
| `threat_live` ⭐ | 31940 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30229 |
| `freakuency_threatfeed` | 28347 |
| `bgrimm_github_cybersec_ioc` | 27121 |
| `dataplane_sshclient` ⭐ | 26782 |
| `blocklist_de_all` ⭐ | 25816 |
| `blocklist_de_export` ⭐ | 25806 |
| `agent6_6_6_wordpress_login_blocklist` | 23491 |
| `c2intel_unverified_30d` | 23055 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `fadouse_c2` | 20724 |
| `honigtopf_ips.txt` | 20106 |
| `shadowwhisperer_threats` | 20017 |
| `usom_ips` | 19575 |
| `fadouse_botnet` | 19300 |
| `configserverapps_service_blocklists_vnc_365d` | 19218 |
| `urlhaus_agh` ⭐ | 18533 |
| `firehol_level2` ⭐ | 18151 |
| `configserverapps_service_blocklists_smtp_365d` | 17542 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16363 |
| `threatview_high_conf` ⭐ | 16268 |
| `jmobastos_bug_free_broccoli` | 15616 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `dataplane_sshpwauth` ⭐ | 14272 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `firehol_level3` ⭐ | 13912 |
| `tuckernet_blocklists_tor_ip` | 13388 |
| `akedasbt_ioc` | 12919 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `enapor_fortigate_feeds` | 12696 |
| `dataplane_smtpgreet` | 12350 |
| `heinsen_it_blocklist` | 12003 |
| `auss_knf_ioc_blocklist` | 11840 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11463 |
| `herrbischoff_ipbl` | 11407 |
| `ustc_blacklist` | 10954 |
| `dataplane_dnsrd` ⭐ | 10738 |
| `cercatrova21_blocklist` | 10318 |
| `reputation_blacklist.txt` | 9981 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `dataplane_dnsversion` ⭐ | 9802 |
| `zikmadol_trapline_ioc` ⭐ | 9581 |
| `zikmadol_trapline_ioc_indicators` | 9389 |
| `icdat30s_paloalto_edl` | 9374 |
| `blu_teams_bloqueos` | 9205 |
| `crowdsec_ssh` ⭐ | 8969 |
| `abuseipdb_score100` ⭐ | 8890 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `serp07_dude_blacklist` | 8720 |
| `pgl_yoyo_adservers` | 8622 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8365 |
| `kpnsec_iplist` | 8325 |
| `proshiba_research_bench` | 8173 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 7974 |
| `blawoblowa_blackened_ip_list` | 7316 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6913 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `dataplane_sipquery` ⭐ | 6773 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6418 |
| `1birdo_lyrebird_intel` ⭐ | 6154 |
| `ozuedu_blacklist_txt` | 5940 |
| `devil6_badips` | 5602 |
| `dataplane_ntpmode3` | 5346 |
| `blocklist_de_ssh` ⭐ | 5333 |
| `bsdly_pop3` | 5330 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `fadouse_rat` | 5281 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `zcsoc_az_zal_blocklist` | 4802 |
| `binary_defense` ⭐ | 4362 |
| `s3nm_block_list` | 4078 |
| `dshield_daily_sources` | 4004 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `ipsum_level5` ⭐ | 3649 |
| `dataplane_vncrfb` ⭐ | 3589 |
| `antanagit_antana_blacklist_ip` | 3276 |
| `f3csystems` | 3218 |
| `firehol_abusers_1d` ⭐ | 3088 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2683 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2323 |
| `greensnow` ⭐ | 2218 |
| `cristianmvper_forti_blacklists` | 2135 |
| `fadouse_stealer` | 2064 |
| `axians_support_fw_blocklist` | 1982 |
| `danger_bruteforce` ⭐ | 1890 |
| `et_compromised` ⭐ | 1884 |
| `pourih_pfs_servers_list` | 1861 |
| `rutgers_drop` ⭐ | 1763 |
| `fadouse_loader` | 1761 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1449 |
| `tkolaski_ans_blocked` | 1412 |
| `secarchferraroby00_kimengine_threat_feeds` | 1067 |
| `duesky_blocklist` | 1015 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1006 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `olizimmermann_decoyra_threatfeed` | 858 |
| `infra_infinetworks_badip` | 791 |
| `yanivil_home_threat_feed` | 764 |
| `bsdly_traplist` | 748 |
| `dataplane_ntpmode7` ⭐ | 739 |
| `lelabtechnique_listes` ⭐ | 680 |
| `vituperative_i2pplus` | 630 |
| `itsecuser1_bmblocklistioa` | 629 |
| `kubehive_net_blocklists` | 610 |
| `dataplane_ntpmode6` ⭐ | 592 |
| `fauzan_ship_it_brengsek_ip` | 580 |
| `gennadii75_sml_network_v2` | 514 |
| `chezokid44_ip_block_list` | 483 |
| `dataplane_dnsrdany` ⭐ | 466 |
| `ipsum_level7` ⭐ | 440 |
| `fadouse_ransomware` | 372 |
| `dataplane_smtpdata` ⭐ | 350 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `ddrimus_http_threats` | 342 |
| `dataplane_sipregistration` ⭐ | 340 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 296 |
| `edanwong_ip_list` | 270 |
| `yuexuan_hfish` | 260 |
| `itorizinsumit01_spec_malicious_ip` | 253 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 218 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 218 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 209 |
| `demonrok_fail2ban_blacklist` | 206 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 174 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 168 |
| `c2_iplist` ⭐ | 114 |
| `dataplane_sipinvitation` ⭐ | 78 |
| `securitylist1568_fortigate` | 71 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 52 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
