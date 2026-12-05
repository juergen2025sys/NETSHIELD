# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-05 19:34 CET (Europe/Berlin)**
- Feeds gesamt: **126** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11346241** IPs
- Stufe 2 (active, 30T + Conf≥60): **495561** IPs | herausgefiltert: 6725477 zu alt, 603890 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `blocklist_net_ua` = `firehol_level4`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `sky_poppy_fwfeed` = `sky_poppy_recent`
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
| `honeypot_ips.txt` | 2134881 |
| `magicteamc_bad_ips` | 1571551 |
| `bot_detector_blacklist_ipv4.txt` | 1471591 |
| `aptwatcher_aptwatch` | 595543 |
| `ankaboot_source_email_open_data` | 499126 |
| `nerd_bl_scan` | 436074 |
| `isc_webscanner` | 369382 |
| `gazpitchy92_ip_blocklist` | 367961 |
| `configserverapps_service_blocklists_http_365d` | 330815 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299992 |
| `romainmarcoux_ab` | 299985 |
| `ufukart_blacklist` | 291629 |
| `configserverapps_service_blocklists_ftp_365d` | 277439 |
| `configserverapps_service_blocklists_telnet_365d` | 247835 |
| `sefinek_malicious` | 231283 |
| `stamparm_c2_ips` | 206079 |
| `threathive_blocklist` | 202921 |
| `netapi_compromised` | 194009 |
| `blocklist_net_ua` ⭐ | 192715 |
| `ipsum_master` | 182153 |
| `configserverapps_service_blocklists_blocklist_full` | 174799 |
| `configserverapps_service_blocklists_abusers_30d` | 173927 |
| `abuseipdb_s100_30d` ⭐ | 173864 |
| `nuug_pop3gropers` | 157665 |
| `configserverapps_service_blocklists_ssh_365d` | 157385 |
| `firehol_level4` | 156544 |
| `armor_64_rosenritter` | 152359 |
| `ultimate_hosts_ips0` | 144542 |
| `bsdly_bruteforcers` | 135539 |
| `abuseipdb_s100_7d` ⭐ | 119759 |
| `voipbl` | 112026 |
| `romainmarcoux_outgoing_aa` | 110844 |
| `cbuijs_accomplist` | 110703 |
| `data_shield_full` | 108009 |
| `bitwire_outbound` ⭐ | 103987 |
| `nerd_bad_ips_med_conf` | 102917 |
| `honigtopf_2` | 101575 |
| `sky_poppy_recent` | 101235 |
| `abuseipdb_axllent` | 85808 |
| `nerd_bl_login` | 79983 |
| `configserverapps_service_blocklists_blacklist_all` | 79265 |
| `fadouse_malware` | 76633 |
| `shadowwhisperer_threats_uncl` | 76116 |
| `4ip_high_security` | 70532 |
| `shadowwhisperer_scanners` | 69981 |
| `netmountains_blocklist` | 68269 |
| `scriptzteam_tor_snowflake_collector` | 62069 |
| `threat_live` ⭐ | 53128 |
| `dataplane_proto41` ⭐ | 50607 |
| `claudiusdecimius_threatfox` | 48307 |
| `dataplane_telnetlogin` ⭐ | 47923 |
| `dataplane_dnsrd` ⭐ | 47099 |
| `rtbh_com_tr` ⭐ | 43400 |
| `cve_exploit_ips.txt` | 40595 |
| `romain_marcoux` | 40000 |
| `shadowwhisperer_probes` | 39161 |
| `threatslist_paloalto_edl` ⭐ | 38418 |
| `knock_knock_month` | 37470 |
| `dataplane_dnsrdany` ⭐ | 36756 |
| `oktayalver_siberkapan_list` | 34709 |
| `hagezi_tif_cdn` | 34417 |
| `configserverapps_service_blocklists_sip_365d` | 32883 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `cypher139_ipblacklist` | 31716 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31447 |
| `configserverapps_service_blocklists_rdp_365d` | 31097 |
| `zerof_ipextractor` | 26051 |
| `freakuency_threatfeed` | 24478 |
| `blessedrebus_krawl` | 23984 |
| `nwiecz_c2intelfeedsfgt` | 23568 |
| `agent6_6_6_wordpress_login_blocklist` | 23428 |
| `dataplane_sshclient` ⭐ | 23382 |
| `blocklist_de_all` ⭐ | 22367 |
| `blocklist_de_export` ⭐ | 22367 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `nawabs11_terrarium` ⭐ | 20759 |
| `shadowwhisperer_threats` | 19332 |
| `claudiusdecimius_ics_ip` | 19114 |
| `fadouse_c2` | 18629 |
| `configserverapps_service_blocklists_vnc_365d` | 17643 |
| `c2intel_unverified_30d` | 17607 |
| `urlhaus_agh` ⭐ | 17405 |
| `fadouse_botnet` | 17347 |
| `usom_ips` | 17075 |
| `offensiveaihunter_offensiveaihunter_github_io` | 16104 |
| `honigtopf_ips.txt` | 15553 |
| `configserverapps_service_blocklists_smtp_365d` | 15318 |
| `threatview_high_conf` ⭐ | 15009 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `enendugodwin_threat_intelligence_platform` | 14537 |
| `firehol_level2` ⭐ | 14396 |
| `emth361h_honeypot_iocs` | 14005 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13884 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `firehol_level3` ⭐ | 12179 |
| `dataplane_sshpwauth` ⭐ | 12109 |
| `fontaine_cloud` | 10344 |
| `dataplane_smtpgreet` | 10272 |
| `reputation_blacklist.txt` | 9991 |
| `cercatrova21_blocklist` | 9690 |
| `herrbischoff_ipbl` | 9487 |
| `dataplane_dnsversion` ⭐ | 9259 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9123 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 9058 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `pgl_yoyo_adservers` | 8669 |
| `crowdsec_ssh` ⭐ | 8658 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8136 |
| `serp07_dude_blacklist` | 7888 |
| `tweetfeed_ips.txt` | 7832 |
| `dataplane_sipquery` ⭐ | 7662 |
| `cbuijs_accomplist_adblock_ip_v2` | 7493 |
| `zikmadol_trapline_ioc` ⭐ | 7394 |
| `zikmadol_trapline_ioc_indicators` | 7322 |
| `neo_wabow_security_blocklist` | 6802 |
| `ustc_blacklist` | 6391 |
| `1birdo_lyrebird_intel` ⭐ | 6350 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5701 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `firehol_abusers_1d` ⭐ | 4954 |
| `fadouse_rat` | 4922 |
| `dataplane_ntpmode3` | 4866 |
| `ciphercortex_artex_iocs` | 4773 |
| `blocklist_de_ssh` ⭐ | 4411 |
| `interserver` | 4116 |
| `dshield_daily_sources` | 3897 |
| `configserverapps_service_blocklists_blacklist_today` | 3768 |
| `bsdly_pop3` | 3706 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3246 |
| `dataplane_vncrfb` ⭐ | 3160 |
| `f3csystems` | 2983 |
| `blawoblowa_blackened_ip_list` | 2708 |
| `ipsum_level5` ⭐ | 2113 |
| `fadouse_stealer` | 1911 |
| `greensnow` ⭐ | 1873 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1774 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1752 |
| `rutgers_drop` ⭐ | 1706 |
| `lelabtechnique_listes` ⭐ | 1687 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1469 |
| `infosecuniversity_block_list` | 1450 |
| `dataplane_dnstcp` ⭐ | 1443 |
| `fadouse_loader` | 1398 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `myip_ms` | 1099 |
| `verkombr_block_list_firewalls` | 1075 |
| `olizimmermann_decoyra_threatfeed` | 1062 |
| `firehol_webserver` ⭐ | 845 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 786 |
| `danger_bruteforce` ⭐ | 778 |
| `bsdly_traplist` | 759 |
| `dataplane_ntpmode7` ⭐ | 739 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `et_compromised` ⭐ | 630 |
| `dataplane_ntpmode6` ⭐ | 627 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `yanivil_home_threat_feed` | 557 |
| `binary_defense` ⭐ | 511 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 511 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `configserverapps_service_blocklists_blocklist_v2` | 471 |
| `brandontroidl_blocklist_all_90d_v2` | 440 |
| `dataplane_sipregistration` ⭐ | 422 |
| `dataplane_smtpdata` ⭐ | 417 |
| `inversetangent_honeypot_lab` | 404 |
| `fadouse_ransomware` | 356 |
| `ddrimus_http_threats` | 349 |
| `gennadii75_sml_network_v2` | 344 |
| `hezhidong_scanguard` ⭐ | 323 |
| `naravid19_php2shell_ioc` | 294 |
| `blocklist_de_strongips` ⭐ | 282 |
| `yuexuan_hfish` | 256 |
| `edanwong_ip_list` | 204 |
| `fadouse_worm` | 190 |
| `mannan_adnan_c2_honeypot` | 152 |
| `c2_iplist` ⭐ | 113 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `ipsum_level7` ⭐ | 108 |
| `securitylist1568_fortigate` | 79 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dataplane_sipinvitation` ⭐ | 61 |
| `turntuptechnologies_iocs` | 4 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
