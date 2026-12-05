# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-05 15:00 CET (Europe/Berlin)**
- Feeds gesamt: **125** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11337923** IPs
- Stufe 2 (active, 30T + Conf≥60): **492720** IPs | herausgefiltert: 6725826 zu alt, 603950 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **20**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `alsyundawy_mikrotik_blacklist_blocklist` = `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `anaveragebeing_openshield_blocklists` = `blocklist_net_ua` = `configserverapps_service_blocklists_level4` = `firehol_level4`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `bitwire_outbound` = `configserverapps_service_blocklists_outbound` = `feezony_feezony_ip_outbound_blocklist_split`
  - `cinsarmy` = `cinsscore`
  - `claudiusdecimius_ioc_ipsets_firehol_level3` = `configserverapps_service_blocklists_level3` = `firehol_level3`
  - `configserverapps_service_blocklists_blocklist` = `hagezi_tif_cdn`
  - `configserverapps_service_blocklists_level2_v2` = `firehol_level2`
  - `data_shield_full` = `maximewewer_heimdallblocklists`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `klonet_it_ip_threat_lists` = `kraloveckey_ipsets_blocklist_ipsum`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
  - `kraloveckey_ipsets_blocklist_yoyo_adservers` = `pgl_yoyo_adservers`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `sky_poppy_fwfeed` = `sky_poppy_recent`
  - `theseuss_usom_siber_edl` = `usom_ips`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `firehol_webserver` | eingefroren seit 25 Tagen | https://iplists.firehol.org/files/firehol_webserver.netset |
| `myip_ms` | eingefroren seit 25 Tagen | https://myip.ms/files/blacklist/general/latest_blacklist.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3781635 |
| `firehol_anonymous` ⭐ | 2813266 |
| `honeypot_ips.txt` | 2133724 |
| `magicteamc_bad_ips` | 1570319 |
| `bot_detector_blacklist_ipv4.txt` | 1471352 |
| `aptwatcher_aptwatch` | 595543 |
| `ankaboot_source_email_open_data` | 499126 |
| `nerd_bl_scan` | 435672 |
| `isc_webscanner` | 369379 |
| `gazpitchy92_ip_blocklist` | 367961 |
| `configserverapps_service_blocklists_http_365d` | 330815 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299992 |
| `romainmarcoux_ab` | 299980 |
| `ufukart_blacklist` | 290359 |
| `configserverapps_service_blocklists_ftp_365d` | 277439 |
| `configserverapps_service_blocklists_telnet_365d` | 247835 |
| `sefinek_malicious` | 231252 |
| `stamparm_c2_ips` | 206079 |
| `threathive_blocklist` | 202688 |
| `netapi_compromised` | 194247 |
| `blocklist_net_ua` ⭐ | 192796 |
| `anaveragebeing_openshield_blocklists` | 192760 |
| `klonet_it_ip_threat_lists` | 189175 |
| `kraloveckey_ipsets_blocklist_ipsum` | 184367 |
| `ipsum_master` | 182153 |
| `configserverapps_service_blocklists_abusers_30d` | 173927 |
| `abuseipdb_s100_30d` ⭐ | 173425 |
| `nuug_pop3gropers` | 157663 |
| `configserverapps_service_blocklists_ssh_365d` | 157385 |
| `firehol_level4` | 156544 |
| `configserverapps_service_blocklists_level4` | 156494 |
| `armor_64_rosenritter` | 152359 |
| `ultimate_hosts_ips0` | 144542 |
| `cbuijs_accomplist_adblock_ip` | 142463 |
| `bsdly_bruteforcers` | 135521 |
| `configserverapps_service_blocklists_level1` | 119253 |
| `abuseipdb_s100_7d` ⭐ | 119132 |
| `voipbl` | 112026 |
| `romainmarcoux_outgoing_aa` | 110775 |
| `cbuijs_accomplist` | 110703 |
| `maximewewer_heimdallblocklists` | 108211 |
| `data_shield_full` | 107897 |
| `nerd_bad_ips_med_conf` | 107872 |
| `bitwire_outbound` ⭐ | 103987 |
| `configserverapps_service_blocklists_outbound` | 103987 |
| `sky_poppy_recent` | 101235 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | 96909 |
| `feezony_feezony_ip_outbound_blocklist_split` | 95846 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | 94236 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | 92062 |
| `abuseipdb_axllent` | 85808 |
| `nerd_bl_login` | 80499 |
| `configserverapps_service_blocklists_blacklist_all` | 79265 |
| `fadouse_malware` | 76624 |
| `shadowwhisperer_threats_uncl` | 76029 |
| `4ip_high_security` | 69948 |
| `configserverapps_service_blocklists_master` | 69843 |
| `shadowwhisperer_scanners` | 69804 |
| `netmountains_blocklist` | 67957 |
| `scriptzteam_tor_snowflake_collector` | 62069 |
| `kyos0109_bad_bad_ips` | 54684 |
| `threat_live` ⭐ | 53026 |
| `idleadmin_threatfeed` | 51897 |
| `dataplane_proto41` ⭐ | 50586 |
| `claudiusdecimius_threatfox` | 48264 |
| `dataplane_telnetlogin` ⭐ | 48189 |
| `dataplane_dnsrd` ⭐ | 46926 |
| `rtbh_com_tr` ⭐ | 43214 |
| `cve_exploit_ips.txt` | 40594 |
| `romain_marcoux` | 40000 |
| `shadowwhisperer_probes` | 39173 |
| `kennybayram_soc_feeds` | 38771 |
| `threatslist_paloalto_edl` ⭐ | 38418 |
| `knock_knock_month` | 37484 |
| `dataplane_dnsrdany` ⭐ | 36776 |
| `oktayalver_siberkapan_list` | 34709 |
| `hagezi_tif_cdn` | 34417 |
| `configserverapps_service_blocklists_sip_365d` | 32883 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `cypher139_ipblacklist` | 31716 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31447 |
| `configserverapps_service_blocklists_rdp_365d` | 31097 |
| `configserverapps_service_blocklists_blocklist` | 28897 |
| `zerof_ipextractor` | 26160 |
| `configserverapps_service_blocklists_level2` | 25718 |
| `freakuency_threatfeed` | 24472 |
| `agent6_6_6_wordpress_login_blocklist` | 23428 |
| `dataplane_sshclient` ⭐ | 23351 |
| `obarve_rr37_malicious_ip_blocklist` | 23284 |
| `alsyundawy_mikrotik_blacklist_blocklist` | 22636 |
| `blocklist_de_export` ⭐ | 22505 |
| `blocklist_de_all` ⭐ | 22502 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `blessedrebus_krawl` | 20944 |
| `nawabs11_terrarium` ⭐ | 20759 |
| `claudiusdecimius_ics_ip` | 19114 |
| `shadowwhisperer_threats` | 19034 |
| `fadouse_c2` | 18621 |
| `alsyundawy_mikrotik_blacklist_ipsum` | 18078 |
| `configserverapps_service_blocklists_vnc_365d` | 17643 |
| `c2intel_unverified_30d` | 17607 |
| `urlhaus_agh` ⭐ | 17405 |
| `fadouse_botnet` | 17337 |
| `usom_ips` | 17075 |
| `honigtopf_ips.txt` | 16413 |
| `theseuss_usom_siber_edl` | 16299 |
| `offensiveaihunter_offensiveaihunter_github_io` | 16104 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | 15869 |
| `configserverapps_service_blocklists_smtp_365d` | 15318 |
| `threatview_high_conf` ⭐ | 15009 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level2` ⭐ | 14759 |
| `configserverapps_service_blocklists_level2_v2` | 14759 |
| `enendugodwin_threat_intelligence_platform` | 14537 |
| `emth361h_honeypot_iocs` | 14005 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13884 |
| `configserverapps_service_blocklists_all` | 13422 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_sshpwauth` ⭐ | 12106 |
| `firehol_level3` ⭐ | 12090 |
| `configserverapps_service_blocklists_level3` | 12090 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | 12090 |
| `configserverapps_service_blocklists_level3_v2` | 11454 |
| `herrbischoff_ipbl` | 10984 |
| `fontaine_cloud` | 10344 |
| `dataplane_smtpgreet` | 10260 |
| `reputation_blacklist.txt` | 9987 |
| `cercatrova21_blocklist` | 9411 |
| `dataplane_dnsversion` ⭐ | 9269 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9123 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 9058 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `configserverapps_service_blocklists_greylist` | 8790 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | 8690 |
| `pgl_yoyo_adservers` | 8669 |
| `crowdsec_ssh` ⭐ | 8658 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | 8141 |
| `viriback_c2` | 8136 |
| `serp07_dude_blacklist` | 7881 |
| `tweetfeed_ips.txt` | 7832 |
| `dataplane_sipquery` ⭐ | 7698 |
| `infosec_tr_usom_ioc_sync` | 7641 |
| `cbuijs_accomplist_adblock_ip_v2` | 7493 |
| `zikmadol_trapline_ioc` ⭐ | 7384 |
| `zikmadol_trapline_ioc_indicators` | 7312 |
| `neo_wabow_security_blocklist` | 6804 |
| `ustc_blacklist` | 6391 |
| `1birdo_lyrebird_intel` ⭐ | 6350 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5701 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `configserverapps_service_blocklists_level4_v2` | 5140 |
| `firehol_abusers_1d` ⭐ | 4954 |
| `fadouse_rat` | 4920 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | 4897 |
| `dataplane_ntpmode3` | 4857 |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4843 |
| `ciphercortex_artex_iocs` | 4773 |
| `configserverapps_service_blocklists_all_1d` | 4642 |
| `blocklist_de_ssh` ⭐ | 4449 |
| `interserver` | 4089 |
| `dshield_daily_sources` | 3897 |
| `configserverapps_service_blocklists_blacklist_today` | 3768 |
| `bsdly_pop3` | 3644 |
| `romainmarcoux_misc_ip_lists` | 3584 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | 3314 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3248 |
| `dataplane_vncrfb` ⭐ | 3190 |
| `configserverapps_service_blocklists_telnet_1d` | 3018 |
| `f3csystems` | 2988 |
| `configserverapps_service_blocklists_http_1d` | 2740 |
| `blawoblowa_blackened_ip_list` | 2703 |
| `ipsum_level5` ⭐ | 2113 |
| `rutgers_drop` ⭐ | 2030 |
| `fadouse_stealer` | 1911 |
| `greensnow` ⭐ | 1818 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1770 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1752 |
| `lelabtechnique_listes` ⭐ | 1687 |
| `configserverapps_service_blocklists_blocklist_v3` | 1556 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1469 |
| `infosecuniversity_block_list` | 1450 |
| `dataplane_dnstcp` ⭐ | 1442 |
| `fadouse_loader` | 1398 |
| `realizelol_torblocklist` | 1372 |
| `olizimmermann_decoyra_threatfeed` | 1326 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `myip_ms` | 1099 |
| `verkombr_block_list_firewalls` | 1074 |
| `firehol_webserver` ⭐ | 845 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 820 |
| `danger_bruteforce` ⭐ | 754 |
| `dataplane_ntpmode7` ⭐ | 742 |
| `bsdly_traplist` | 681 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `et_compromised` ⭐ | 630 |
| `dataplane_ntpmode6` ⭐ | 630 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `yanivil_home_threat_feed` | 557 |
| `binary_defense` ⭐ | 511 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 511 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `configserverapps_service_blocklists_blocklist_v2` | 471 |
| `dataplane_sipregistration` ⭐ | 426 |
| `dataplane_smtpdata` ⭐ | 412 |
| `inversetangent_honeypot_lab` | 404 |
| `brandontroidl_blocklist_all_90d_v2` | 390 |
| `fadouse_ransomware` | 356 |
| `ddrimus_http_threats` | 349 |
| `gennadii75_sml_network_v2` | 344 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 282 |
| `yuexuan_hfish` | 224 |
| `edanwong_ip_list` | 201 |
| `fadouse_worm` | 190 |
| `mannan_adnan_c2_honeypot` | 152 |
| `c2_iplist` ⭐ | 113 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `ipsum_level7` ⭐ | 108 |
| `securitylist1568_fortigate` | 71 |
| `dataplane_sipinvitation` ⭐ | 64 |
| `turntuptechnologies_iocs` | 4 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
