# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-04 19:43 CET (Europe/Berlin)**
- Feeds gesamt: **123** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11363305** IPs
- Stufe 2 (active, 30T + Conf≥60): **486953** IPs | herausgefiltert: 6728171 zu alt, 606940 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **20**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `anaveragebeing_openshield_blocklists` = `blocklist_net_ua` = `configserverapps_service_blocklists_level4` = `firehol_level4`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `bitwire_outbound` = `configserverapps_service_blocklists_outbound` = `feezony_feezony_ip_outbound_blocklist_split`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
  - `configserverapps_service_blocklists_blocklist` = `hagezi_tif_cdn`
  - `danger_bruteforce` = `et_compromised`
  - `data_shield_full` = `maximewewer_heimdallblocklists`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `ipsum_master` = `klonet_it_ip_threat_lists` = `kraloveckey_ipsets_blocklist_ipsum`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
  - `kraloveckey_ipsets_blocklist_threatview_high_conf` = `threatview_high_conf`
  - `kraloveckey_ipsets_blocklist_yoyo_adservers` = `pgl_yoyo_adservers`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `sky_poppy_fwfeed` = `sky_poppy_recent`
  - `theseuss_usom_siber_edl` = `usom_ips`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `firehol_webserver` | eingefroren seit 23 Tagen | https://iplists.firehol.org/files/firehol_webserver.netset |
| `myip_ms` | eingefroren seit 23 Tagen | https://myip.ms/files/blacklist/general/latest_blacklist.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3753277 |
| `firehol_anonymous` ⭐ | 2789956 |
| `honeypot_ips.txt` | 2138919 |
| `magicteamc_bad_ips` | 1568528 |
| `bot_detector_blacklist_ipv4.txt` | 1473692 |
| `aptwatcher_aptwatch` | 596894 |
| `ankaboot_source_email_open_data` | 498703 |
| `nerd_bl_scan` | 429573 |
| `isc_webscanner` | 405407 |
| `gazpitchy92_ip_blocklist` | 353210 |
| `configserverapps_service_blocklists_http_365d` | 329849 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299992 |
| `romainmarcoux_ab` | 299987 |
| `ufukart_blacklist` | 292455 |
| `configserverapps_service_blocklists_ftp_365d` | 277370 |
| `configserverapps_service_blocklists_telnet_365d` | 246536 |
| `sefinek_malicious` | 231183 |
| `threathive_blocklist` | 204242 |
| `netapi_compromised` | 196346 |
| `blocklist_net_ua` ⭐ | 193142 |
| `anaveragebeing_openshield_blocklists` | 192760 |
| `klonet_it_ip_threat_lists` | 187292 |
| `kraloveckey_ipsets_blocklist_ipsum` | 184367 |
| `ipsum_master` | 184367 |
| `configserverapps_service_blocklists_abusers_30d` | 173402 |
| `abuseipdb_s100_30d` ⭐ | 172127 |
| `nuug_pop3gropers` | 157654 |
| `configserverapps_service_blocklists_level4` | 156156 |
| `configserverapps_service_blocklists_ssh_365d` | 156109 |
| `firehol_level4` | 155923 |
| `armor_64_rosenritter` | 146388 |
| `ultimate_hosts_ips0` | 144542 |
| `cbuijs_accomplist_adblock_ip` | 143020 |
| `bsdly_bruteforcers` | 135437 |
| `configserverapps_service_blocklists_level1` | 120319 |
| `nerd_bad_ips_med_conf` | 119024 |
| `abuseipdb_s100_7d` ⭐ | 118944 |
| `voipbl` | 111822 |
| `romainmarcoux_outgoing_aa` | 111586 |
| `cbuijs_accomplist` | 110703 |
| `data_shield_full` | 108812 |
| `maximewewer_heimdallblocklists` | 108314 |
| `bitwire_outbound` ⭐ | 104456 |
| `configserverapps_service_blocklists_outbound` | 104073 |
| `sky_poppy_recent` | 101235 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | 96950 |
| `feezony_feezony_ip_outbound_blocklist_split` | 95890 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | 92948 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | 89611 |
| `abuseipdb_axllent` | 85495 |
| `nerd_bl_login` | 83891 |
| `configserverapps_service_blocklists_blacklist_all` | 80144 |
| `fadouse_malware` | 76556 |
| `shadowwhisperer_threats_uncl` | 75685 |
| `4ip_high_security` | 71844 |
| `configserverapps_service_blocklists_master` | 70773 |
| `shadowwhisperer_scanners` | 69793 |
| `netmountains_blocklist` | 69473 |
| `scriptzteam_tor_snowflake_collector` | 59224 |
| `kyos0109_bad_bad_ips` | 55012 |
| `threat_live` ⭐ | 52561 |
| `idleadmin_threatfeed` | 51897 |
| `dataplane_proto41` ⭐ | 50711 |
| `dataplane_telnetlogin` ⭐ | 48505 |
| `claudiusdecimius_threatfox` | 47748 |
| `dataplane_dnsrd` ⭐ | 46998 |
| `rtbh_com_tr` ⭐ | 43284 |
| `cve_exploit_ips.txt` | 40246 |
| `romain_marcoux` | 40000 |
| `kennybayram_soc_feeds` | 39279 |
| `shadowwhisperer_probes` | 39162 |
| `threatslist_paloalto_edl` ⭐ | 38837 |
| `dataplane_dnsrdany` ⭐ | 36778 |
| `hagezi_tif_cdn` | 34972 |
| `oktayalver_siberkapan_list` | 34588 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `configserverapps_service_blocklists_sip_365d` | 32491 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31735 |
| `cypher139_ipblacklist` | 31690 |
| `configserverapps_service_blocklists_rdp_365d` | 30936 |
| `cbuijs_hagezi` | 29119 |
| `configserverapps_service_blocklists_blocklist` | 28770 |
| `zerof_ipextractor` | 26578 |
| `configserverapps_service_blocklists_level2` | 25789 |
| `freakuency_threatfeed` | 24336 |
| `dataplane_sshclient` ⭐ | 23747 |
| `agent6_6_6_wordpress_login_blocklist` | 23427 |
| `obarve_rr37_malicious_ip_blocklist` | 23378 |
| `blocklist_de_export` ⭐ | 22862 |
| `blocklist_de_all` ⭐ | 22861 |
| `alsyundawy_mikrotik_blacklist_blocklist` | 22841 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21347 |
| `blessedrebus_krawl` | 20944 |
| `nawabs11_terrarium` ⭐ | 20517 |
| `shadowwhisperer_threats` | 19334 |
| `claudiusdecimius_ics_ip` | 19092 |
| `fadouse_c2` | 18572 |
| `alsyundawy_mikrotik_blacklist_ipsum` | 18078 |
| `c2intel_unverified_30d` | 17556 |
| `configserverapps_service_blocklists_vnc_365d` | 17548 |
| `urlhaus_agh` ⭐ | 17314 |
| `fadouse_botnet` | 17289 |
| `usom_ips` | 17075 |
| `honigtopf_ips.txt` | 16531 |
| `theseuss_usom_siber_edl` | 16419 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | 15869 |
| `threatview_high_conf` ⭐ | 15869 |
| `offensiveaihunter_offensiveaihunter_github_io` | 15263 |
| `configserverapps_service_blocklists_smtp_365d` | 15248 |
| `configserverapps_service_blocklists_level2_v2` | 15193 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level2` ⭐ | 14908 |
| `enendugodwin_threat_intelligence_platform` | 14532 |
| `emth361h_honeypot_iocs` | 13895 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13884 |
| `configserverapps_service_blocklists_all` | 13806 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `firehol_level3` ⭐ | 12542 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | 12534 |
| `configserverapps_service_blocklists_level3` | 12494 |
| `dataplane_sshpwauth` ⭐ | 12360 |
| `configserverapps_service_blocklists_level3_v2` | 11343 |
| `herrbischoff_ipbl` | 11047 |
| `dataplane_smtpgreet` | 10721 |
| `fontaine_cloud` | 10304 |
| `reputation_blacklist.txt` | 9988 |
| `cercatrova21_blocklist` | 9483 |
| `dataplane_dnsversion` ⭐ | 9320 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9046 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `abuseipdb_score100` ⭐ | 8794 |
| `crowdsec_ssh` ⭐ | 8789 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | 8690 |
| `pgl_yoyo_adservers` | 8671 |
| `configserverapps_service_blocklists_greylist` | 8540 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | 8183 |
| `viriback_c2` | 8135 |
| `serp07_dude_blacklist` | 7862 |
| `tweetfeed_ips.txt` | 7807 |
| `infosec_tr_usom_ioc_sync` | 7640 |
| `dataplane_sipquery` ⭐ | 7541 |
| `zikmadol_trapline_ioc` ⭐ | 7313 |
| `zikmadol_trapline_ioc_indicators` | 7229 |
| `neo_wabow_security_blocklist` | 6796 |
| `ustc_blacklist` | 6739 |
| `1birdo_lyrebird_intel` ⭐ | 6373 |
| `cbuijs_accomplist_adblock_ip_v2` | 6360 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5663 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `configserverapps_service_blocklists_level4_v2` | 5308 |
| `configserverapps_service_blocklists_all_1d` | 5293 |
| `dataplane_ntpmode3` | 4994 |
| `fadouse_rat` | 4909 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | 4868 |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4843 |
| `ciphercortex_artex_iocs` | 4773 |
| `blocklist_de_ssh` ⭐ | 4277 |
| `interserver` | 4211 |
| `firehol_abusers_1d` ⭐ | 4129 |
| `dshield_daily_sources` | 4101 |
| `configserverapps_service_blocklists_blacklist_today` | 3695 |
| `romainmarcoux_misc_ip_lists` | 3584 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | 3440 |
| `bsdly_pop3` | 3429 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3421 |
| `configserverapps_service_blocklists_telnet_1d` | 3037 |
| `dataplane_vncrfb` ⭐ | 3036 |
| `f3csystems` | 2982 |
| `configserverapps_service_blocklists_http_1d` | 2763 |
| `blawoblowa_blackened_ip_list` | 2622 |
| `ipsum_level5` ⭐ | 2436 |
| `rutgers_drop` ⭐ | 2047 |
| `lelabtechnique_listes` ⭐ | 1930 |
| `fadouse_stealer` | 1909 |
| `greensnow` ⭐ | 1905 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1753 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1743 |
| `olizimmermann_decoyra_threatfeed` | 1722 |
| `configserverapps_service_blocklists_blocklist_v3` | 1475 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1469 |
| `infosecuniversity_block_list` | 1450 |
| `dataplane_dnstcp` ⭐ | 1390 |
| `fadouse_loader` | 1385 |
| `realizelol_torblocklist` | 1374 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `myip_ms` | 1099 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1091 |
| `verkombr_block_list_firewalls` | 1032 |
| `firehol_webserver` ⭐ | 845 |
| `dataplane_ntpmode7` ⭐ | 744 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 726 |
| `binary_defense` ⭐ | 726 |
| `configserverapps_service_blocklists_blocklist_v2` | 686 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `danger_bruteforce` ⭐ | 632 |
| `et_compromised` ⭐ | 622 |
| `dataplane_ntpmode6` ⭐ | 619 |
| `bsdly_traplist` | 604 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `yanivil_home_threat_feed` | 555 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `dataplane_sipregistration` ⭐ | 418 |
| `dataplane_smtpdata` ⭐ | 410 |
| `fadouse_ransomware` | 356 |
| `ddrimus_http_threats` | 355 |
| `gennadii75_sml_network_v2` | 337 |
| `brandontroidl_blocklist_all_90d_v2` | 325 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 283 |
| `edanwong_ip_list` | 193 |
| `fadouse_worm` | 190 |
| `yuexuan_hfish` | 167 |
| `mannan_adnan_c2_honeypot` | 152 |
| `c2_iplist` ⭐ | 116 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `ipsum_level7` ⭐ | 113 |
| `securitylist1568_fortigate` | 72 |
| `dataplane_sipinvitation` ⭐ | 66 |
| `turntuptechnologies_iocs` | 30 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
