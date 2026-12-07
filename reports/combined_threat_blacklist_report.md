# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-07 10:04 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11325956** IPs
- Stufe 2 (active, 30T + Conf≥60): **450956** IPs | herausgefiltert: 6735775 zu alt, 616934 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **12**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `cinsarmy` = `cinsscore`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `risaro_checkrkn` = `risaro_checkrkn_blocklist`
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
| `bitwire_ipblocklist` | 3783287 |
| `firehol_anonymous` ⭐ | 2810918 |
| `honeypot_ips.txt` | 2136849 |
| `magicteamc_bad_ips` | 1576082 |
| `bot_detector_blacklist_ipv4.txt` | 1475778 |
| `aptwatcher_aptwatch` | 594641 |
| `ankaboot_source_email_open_data` | 498782 |
| `isc_webscanner` | 444706 |
| `nerd_bl_scan` | 422877 |
| `arnsec_cti_feed_black_list` | 391151 |
| `gazpitchy92_ip_blocklist` | 379177 |
| `risaro_checkrkn` | 343106 |
| `configserverapps_service_blocklists_http_365d` | 331791 |
| `sky_poppy_fwfeed` | 314774 |
| `risaro_checkrkn_blocklist` | 314754 |
| `romainmarcoux_aa` | 299994 |
| `romainmarcoux_ab` | 299980 |
| `configserverapps_service_blocklists_ftp_365d` | 277534 |
| `ufukart_blacklist` | 251497 |
| `configserverapps_service_blocklists_telnet_365d` | 249176 |
| `threathive_blocklist` | 246283 |
| `sefinek_malicious` | 231390 |
| `stamparm_c2_ips` | 206119 |
| `blocklist_net_ua` ⭐ | 193219 |
| `netapi_compromised` | 192832 |
| `sjnhawk_ach` | 179911 |
| `abuseipdb_s100_30d` ⭐ | 174875 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 174263 |
| `configserverapps_service_blocklists_ssh_365d` | 159135 |
| `armor_64_rosenritter` | 158709 |
| `nuug_pop3gropers` | 157694 |
| `firehol_level4` | 156191 |
| `honigtopf_2` | 148697 |
| `ultimate_hosts_ips0` | 144545 |
| `ipsum_master` | 142769 |
| `bsdly_bruteforcers` | 135741 |
| `abuseipdb_s100_7d` ⭐ | 118963 |
| `voipbl` | 112592 |
| `romainmarcoux_outgoing_aa` | 111994 |
| `cbuijs_accomplist` | 110704 |
| `data_shield_full` | 107595 |
| `nerd_bad_ips_med_conf` | 103309 |
| `bitwire_outbound` ⭐ | 101367 |
| `sky_poppy_recent` | 100483 |
| `abuseipdb_axllent` | 85267 |
| `nerd_bl_login` | 84368 |
| `configserverapps_service_blocklists_blacklist_all` | 78273 |
| `fadouse_malware` | 76944 |
| `shadowwhisperer_threats_uncl` | 76683 |
| `shadowwhisperer_scanners` | 69994 |
| `4ip_high_security` | 69431 |
| `netmountains_blocklist` | 67628 |
| `scriptzteam_tor_snowflake_collector` | 66651 |
| `mead_informatica_ioc` | 54367 |
| `threat_live` ⭐ | 53985 |
| `dataplane_proto41` ⭐ | 50924 |
| `claudiusdecimius_threatfox` | 49204 |
| `dataplane_telnetlogin` ⭐ | 46012 |
| `rtbh_com_tr` ⭐ | 43953 |
| `cve_exploit_ips.txt` | 41737 |
| `romain_marcoux` | 40000 |
| `akedasbt_ioc` | 39507 |
| `shadowwhisperer_probes` | 39153 |
| `threatslist_paloalto_edl` ⭐ | 39031 |
| `knock_knock_month` | 37393 |
| `bancodebogotaint_blacklist` | 35745 |
| `oktayalver_siberkapan_list` | 34932 |
| `hagezi_tif_cdn` | 34486 |
| `configserverapps_service_blocklists_sip_365d` | 33466 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `cypher139_ipblacklist` | 31767 |
| `configserverapps_service_blocklists_rdp_365d` | 31367 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30722 |
| `mwr_cybersec_ai_driven_attack_tracker` | 28356 |
| `zerof_ipextractor` | 26311 |
| `freakuency_threatfeed` | 24492 |
| `blessedrebus_krawl` | 23984 |
| `agent6_6_6_wordpress_login_blocklist` | 23428 |
| `blocklist_de_all` ⭐ | 23192 |
| `blocklist_de_export` ⭐ | 23192 |
| `dataplane_sshclient` ⭐ | 22975 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `nawabs11_terrarium` ⭐ | 20968 |
| `shadowwhisperer_threats` | 19504 |
| `claudiusdecimius_ics_ip` | 19115 |
| `fadouse_c2` | 18892 |
| `configserverapps_service_blocklists_vnc_365d` | 17753 |
| `c2intel_unverified_30d` | 17634 |
| `fadouse_botnet` | 17627 |
| `urlhaus_agh` ⭐ | 17432 |
| `usom_ips` | 17080 |
| `offensiveaihunter_offensiveaihunter_github_io` | 16103 |
| `configserverapps_service_blocklists_smtp_365d` | 15981 |
| `honigtopf_ips.txt` | 15007 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level2` ⭐ | 14532 |
| `jmobastos_bug_free_broccoli` | 14470 |
| `enendugodwin_threat_intelligence_platform` | 14363 |
| `emth361h_honeypot_iocs` | 14281 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13884 |
| `threatview_high_conf` ⭐ | 13211 |
| `firehol_level3` ⭐ | 12952 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_sshpwauth` ⭐ | 11717 |
| `tuckernet_blocklists_tor_ip` | 11511 |
| `dataplane_dnsrd` ⭐ | 11263 |
| `herrbischoff_ipbl` | 10369 |
| `fontaine_cloud` | 10331 |
| `dataplane_smtpgreet` | 10307 |
| `reputation_blacklist.txt` | 9982 |
| `dataplane_dnsversion` ⭐ | 9761 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9197 |
| `abuseipdb_score100` ⭐ | 9180 |
| `reportedip_reportedip_blacklist` | 9127 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `cercatrova21_blocklist` | 9050 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `pgl_yoyo_adservers` | 8669 |
| `crowdsec_ssh` ⭐ | 8507 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8136 |
| `serp07_dude_blacklist` | 7921 |
| `dataplane_sipquery` ⭐ | 7870 |
| `tweetfeed_ips.txt` | 7818 |
| `cbuijs_accomplist_adblock_ip_v2` | 7600 |
| `zikmadol_trapline_ioc` ⭐ | 7507 |
| `zikmadol_trapline_ioc_indicators` | 7417 |
| `ustc_blacklist` | 7085 |
| `cloudlvadmin_alert_cert_il` | 7044 |
| `neo_wabow_security_blocklist` | 6808 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `1birdo_lyrebird_intel` ⭐ | 6194 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5777 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `fadouse_rat` | 4959 |
| `dataplane_ntpmode3` | 4899 |
| `ciphercortex_artex_iocs` | 4875 |
| `blocklist_de_ssh` ⭐ | 4608 |
| `dshield_daily_sources` | 4409 |
| `devil6_badips` | 4146 |
| `bsdly_pop3` | 4028 |
| `firehol_abusers_1d` ⭐ | 4026 |
| `adriyansyah_mf_threat_intel` | 3882 |
| `interserver` | 3666 |
| `dataplane_vncrfb` ⭐ | 3096 |
| `f3csystems` | 3010 |
| `tn3w_opendata` ⭐ | 2813 |
| `blawoblowa_blackened_ip_list` | 2756 |
| `ipsum_level5` ⭐ | 2525 |
| `rutgers_drop` ⭐ | 2324 |
| `greensnow` ⭐ | 2282 |
| `tsg_netsec_public_fgt_repo` | 2135 |
| `fadouse_stealer` | 1919 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1827 |
| `infosecuniversity_block_list` | 1450 |
| `dataplane_dnstcp` ⭐ | 1435 |
| `fadouse_loader` | 1409 |
| `lelabtechnique_listes` ⭐ | 1382 |
| `danger_bruteforce` ⭐ | 1305 |
| `pourih_pfs_servers_list` | 1174 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `verkombr_block_list_firewalls` | 1122 |
| `olizimmermann_decoyra_threatfeed` | 1055 |
| `secarchferraroby00_kimengine_threat_feeds` | 856 |
| `dataplane_ntpmode7` ⭐ | 844 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `et_compromised` ⭐ | 630 |
| `dataplane_ntpmode6` ⭐ | 618 |
| `bsdly_traplist` | 613 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `brandontroidl_blocklist_all_90d_v2` | 566 |
| `yanivil_home_threat_feed` | 557 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `dataplane_dnsrdany` ⭐ | 453 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 417 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 413 |
| `binary_defense` ⭐ | 413 |
| `dataplane_smtpdata` ⭐ | 403 |
| `dataplane_sipregistration` ⭐ | 388 |
| `configserverapps_service_blocklists_blocklist_v2` | 381 |
| `fadouse_ransomware` | 358 |
| `gennadii75_sml_network_v2` | 347 |
| `ddrimus_http_threats` | 343 |
| `hezhidong_scanguard` ⭐ | 323 |
| `naravid19_php2shell_ioc` | 294 |
| `blocklist_de_strongips` ⭐ | 281 |
| `yuexuan_hfish` | 272 |
| `edanwong_ip_list` | 215 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | 199 |
| `fadouse_worm` | 190 |
| `mannan_adnan_c2_honeypot` | 152 |
| `ipsum_level7` ⭐ | 143 |
| `itorizinsumit01_spec_malicious_ip` | 130 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `c2_iplist` ⭐ | 111 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `securitylist1568_fortigate` | 75 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 57 |
| `dataplane_sipinvitation` ⭐ | 52 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 49 |
| `turntuptechnologies_iocs` | 11 |
| `greedybear_recur` ⭐ | 0 |
