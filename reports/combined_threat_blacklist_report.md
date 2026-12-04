# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-04 05:57 CET (Europe/Berlin)**
- Feeds gesamt: **123** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11341363** IPs
- Stufe 2 (active, 30T + Conf≥60): **473045** IPs | herausgefiltert: 6729429 zu alt, 607229 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **17**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `anaveragebeing_openshield_blocklists` = `blocklist_net_ua`
  - `binary_defense` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `bitwire_outbound` = `configserverapps_service_blocklists_outbound` = `feezony_feezony_ip_outbound_blocklist_split`
  - `blocklist_de_all` = `blocklist_de_export`
  - `configserverapps_service_blocklists_blocklist` = `hagezi_tif_cdn`
  - `configserverapps_service_blocklists_level4` = `firehol_level4`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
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
| `firehol_webserver` | eingefroren seit 23 Tagen | https://iplists.firehol.org/files/firehol_webserver.netset |
| `myip_ms` | eingefroren seit 23 Tagen | https://myip.ms/files/blacklist/general/latest_blacklist.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3753055 |
| `firehol_anonymous` ⭐ | 2789704 |
| `honeypot_ips.txt` | 2143937 |
| `magicteamc_bad_ips` | 1567064 |
| `bot_detector_blacklist_ipv4.txt` | 1472335 |
| `aptwatcher_aptwatch` | 599242 |
| `ankaboot_source_email_open_data` | 498676 |
| `nerd_bl_scan` | 437124 |
| `isc_webscanner` | 404868 |
| `gazpitchy92_ip_blocklist` | 335759 |
| `configserverapps_service_blocklists_http_365d` | 329289 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299993 |
| `romainmarcoux_ab` | 299982 |
| `ufukart_blacklist` | 287913 |
| `configserverapps_service_blocklists_ftp_365d` | 277328 |
| `configserverapps_service_blocklists_telnet_365d` | 245695 |
| `sefinek_malicious` | 231048 |
| `threathive_blocklist` | 203850 |
| `netapi_compromised` | 196840 |
| `anaveragebeing_openshield_blocklists` | 194531 |
| `blocklist_net_ua` ⭐ | 193079 |
| `klonet_it_ip_threat_lists` | 189092 |
| `ipsum_master` | 184367 |
| `kraloveckey_ipsets_blocklist_ipsum` | 178905 |
| `configserverapps_service_blocklists_abusers_30d` | 173295 |
| `abuseipdb_s100_30d` ⭐ | 170322 |
| `nuug_pop3gropers` | 157643 |
| `configserverapps_service_blocklists_level4` | 156273 |
| `firehol_level4` | 156262 |
| `configserverapps_service_blocklists_ssh_365d` | 155391 |
| `armor_64_rosenritter` | 146388 |
| `ultimate_hosts_ips0` | 144542 |
| `cbuijs_accomplist_adblock_ip` | 141239 |
| `bsdly_bruteforcers` | 135280 |
| `configserverapps_service_blocklists_level1` | 120296 |
| `abuseipdb_s100_7d` ⭐ | 116675 |
| `voipbl` | 111772 |
| `romainmarcoux_outgoing_aa` | 111073 |
| `cbuijs_accomplist` | 110701 |
| `maximewewer_heimdallblocklists` | 108828 |
| `data_shield_full` | 108362 |
| `configserverapps_service_blocklists_outbound` | 104220 |
| `bitwire_outbound` ⭐ | 104220 |
| `sky_poppy_recent` | 101235 |
| `nerd_bad_ips_med_conf` | 100575 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | 96983 |
| `feezony_feezony_ip_outbound_blocklist_split` | 95652 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | 95395 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | 89781 |
| `abuseipdb_axllent` | 84882 |
| `configserverapps_service_blocklists_blacklist_all` | 80175 |
| `fadouse_malware` | 76446 |
| `shadowwhisperer_threats_uncl` | 75454 |
| `nerd_bl_login` | 74757 |
| `configserverapps_service_blocklists_master` | 72731 |
| `4ip_high_security` | 69386 |
| `shadowwhisperer_scanners` | 68856 |
| `netmountains_blocklist` | 68830 |
| `scriptzteam_tor_snowflake_collector` | 56392 |
| `threat_live` ⭐ | 52198 |
| `idleadmin_threatfeed` | 52101 |
| `dataplane_proto41` ⭐ | 50602 |
| `dataplane_telnetlogin` ⭐ | 47976 |
| `claudiusdecimius_threatfox` | 47348 |
| `dataplane_dnsrd` ⭐ | 46595 |
| `rtbh_com_tr` ⭐ | 42634 |
| `kennybayram_soc_feeds` | 41869 |
| `romain_marcoux` | 40000 |
| `cve_exploit_ips.txt` | 39781 |
| `shadowwhisperer_probes` | 39158 |
| `threatslist_paloalto_edl` ⭐ | 38837 |
| `dataplane_dnsrdany` ⭐ | 36773 |
| `hagezi_tif_cdn` | 34805 |
| `oktayalver_siberkapan_list` | 34323 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `configserverapps_service_blocklists_sip_365d` | 32150 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31735 |
| `cypher139_ipblacklist` | 31658 |
| `configserverapps_service_blocklists_rdp_365d` | 30818 |
| `cbuijs_hagezi` | 29291 |
| `configserverapps_service_blocklists_blocklist` | 29117 |
| `zerof_ipextractor` | 28184 |
| `configserverapps_service_blocklists_level2` | 26691 |
| `alsyundawy_mikrotik_blacklist_blocklist` | 24535 |
| `freakuency_threatfeed` | 24327 |
| `dataplane_sshclient` ⭐ | 23775 |
| `agent6_6_6_wordpress_login_blocklist` | 23427 |
| `obarve_rr37_malicious_ip_blocklist` | 23150 |
| `blocklist_de_export` ⭐ | 22948 |
| `blocklist_de_all` ⭐ | 22921 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21319 |
| `blessedrebus_krawl` | 20944 |
| `nawabs11_terrarium` ⭐ | 20330 |
| `claudiusdecimius_ics_ip` | 19075 |
| `shadowwhisperer_threats` | 19008 |
| `fadouse_c2` | 18498 |
| `alsyundawy_mikrotik_blacklist_ipsum` | 18078 |
| `c2intel_unverified_30d` | 17541 |
| `configserverapps_service_blocklists_vnc_365d` | 17486 |
| `fadouse_botnet` | 17203 |
| `urlhaus_agh` ⭐ | 17194 |
| `usom_ips` | 17066 |
| `honigtopf_ips.txt` | 16807 |
| `configserverapps_service_blocklists_level2_v2` | 16769 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | 16590 |
| `firehol_level2` ⭐ | 16579 |
| `theseuss_usom_siber_edl` | 16359 |
| `threatview_high_conf` ⭐ | 15869 |
| `configserverapps_service_blocklists_all` | 15312 |
| `offensiveaihunter_offensiveaihunter_github_io` | 15265 |
| `configserverapps_service_blocklists_smtp_365d` | 15183 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `enendugodwin_threat_intelligence_platform` | 14742 |
| `kotivahdit_blocklist` ⭐ | 13980 |
| `emth361h_honeypot_iocs` | 13895 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13859 |
| `firehol_level3` ⭐ | 13176 |
| `configserverapps_service_blocklists_level3` | 12398 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | 12360 |
| `dataplane_sshpwauth` ⭐ | 12358 |
| `configserverapps_service_blocklists_level3_v2` | 11724 |
| `herrbischoff_ipbl` | 10879 |
| `dataplane_smtpgreet` | 10663 |
| `fontaine_cloud` | 10211 |
| `reputation_blacklist.txt` | 9980 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9313 |
| `abuseipdb_score100` ⭐ | 9042 |
| `dataplane_dnsversion` ⭐ | 9028 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 8968 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `configserverapps_service_blocklists_greylist` | 8857 |
| `crowdsec_ssh` ⭐ | 8813 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | 8690 |
| `pgl_yoyo_adservers` | 8690 |
| `cercatrova21_blocklist` | 8573 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | 8568 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8135 |
| `serp07_dude_blacklist` | 7840 |
| `tweetfeed_ips.txt` | 7807 |
| `cbuijs_accomplist_adblock_ip_v2` | 7713 |
| `infosec_tr_usom_ioc_sync` | 7616 |
| `dataplane_sipquery` ⭐ | 7409 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | 7306 |
| `zikmadol_trapline_ioc` ⭐ | 7268 |
| `zikmadol_trapline_ioc_indicators` | 7191 |
| `ustc_blacklist` | 7149 |
| `neo_wabow_security_blocklist` | 6788 |
| `1birdo_lyrebird_intel` ⭐ | 6547 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6341 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5663 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `configserverapps_service_blocklists_all_1d` | 5539 |
| `configserverapps_service_blocklists_level4_v2` | 5340 |
| `configserverapps_service_blocklists_blacklist_today` | 5304 |
| `fadouse_rat` | 4897 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | 4875 |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4843 |
| `ciphercortex_artex_iocs` | 4772 |
| `dataplane_ntpmode3` | 4753 |
| `interserver` | 4244 |
| `blocklist_de_ssh` ⭐ | 4108 |
| `dshield_daily_sources` | 4101 |
| `firehol_abusers_1d` ⭐ | 3883 |
| `romainmarcoux_misc_ip_lists` | 3584 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | 3532 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3413 |
| `configserverapps_service_blocklists_http_1d` | 3212 |
| `bsdly_pop3` | 3144 |
| `dataplane_vncrfb` ⭐ | 3046 |
| `f3csystems` | 2982 |
| `configserverapps_service_blocklists_telnet_1d` | 2948 |
| `blawoblowa_blackened_ip_list` | 2611 |
| `greensnow` ⭐ | 2444 |
| `ipsum_level5` ⭐ | 2436 |
| `lelabtechnique_listes` ⭐ | 1983 |
| `fadouse_stealer` | 1908 |
| `rutgers_drop` ⭐ | 1826 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1752 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1721 |
| `olizimmermann_decoyra_threatfeed` | 1680 |
| `configserverapps_service_blocklists_blocklist_v3` | 1538 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1474 |
| `infosecuniversity_block_list` | 1448 |
| `realizelol_torblocklist` | 1371 |
| `dataplane_dnstcp` ⭐ | 1357 |
| `fadouse_loader` | 1288 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1249 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `configserverapps_service_blocklists_blocklist_v2` | 1146 |
| `myip_ms` | 1099 |
| `verkombr_block_list_firewalls` | 1009 |
| `firehol_webserver` ⭐ | 845 |
| `dataplane_ntpmode7` ⭐ | 742 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 741 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 736 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 726 |
| `binary_defense` ⭐ | 726 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 655 |
| `danger_bruteforce` ⭐ | 630 |
| `et_compromised` ⭐ | 622 |
| `dataplane_ntpmode6` ⭐ | 621 |
| `bsdly_traplist` | 599 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 554 |
| `yanivil_home_threat_feed` | 554 |
| `dataplane_sipregistration` ⭐ | 410 |
| `dataplane_smtpdata` ⭐ | 405 |
| `fadouse_ransomware` | 356 |
| `ddrimus_http_threats` | 355 |
| `hezhidong_scanguard` ⭐ | 323 |
| `brandontroidl_blocklist_all_90d_v2` | 283 |
| `blocklist_de_strongips` ⭐ | 278 |
| `fadouse_worm` | 190 |
| `edanwong_ip_list` | 189 |
| `yuexuan_hfish` | 159 |
| `mannan_adnan_c2_honeypot` | 152 |
| `c2_iplist` ⭐ | 118 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `ipsum_level7` ⭐ | 113 |
| `securitylist1568_fortigate` | 74 |
| `dataplane_sipinvitation` ⭐ | 66 |
| `turntuptechnologies_iocs` | 30 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
