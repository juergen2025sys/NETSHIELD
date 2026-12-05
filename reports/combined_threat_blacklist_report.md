# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-05 09:13 CET (Europe/Berlin)**
- Feeds gesamt: **123** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11297955** IPs
- Stufe 2 (active, 30T + Conf≥60): **472960** IPs | herausgefiltert: 6726247 zu alt, 604027 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **19**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `anaveragebeing_openshield_blocklists` = `blocklist_net_ua` = `configserverapps_service_blocklists_level4` = `firehol_level4`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `bitwire_outbound` = `configserverapps_service_blocklists_outbound` = `feezony_feezony_ip_outbound_blocklist_split`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `cinsarmy` = `cinsscore`
  - `configserverapps_service_blocklists_all` = `firehol_level2`
  - `configserverapps_service_blocklists_blocklist` = `hagezi_tif_cdn`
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
| `firehol_webserver` | eingefroren seit 23 Tagen | https://iplists.firehol.org/files/firehol_webserver.netset |
| `myip_ms` | eingefroren seit 23 Tagen | https://myip.ms/files/blacklist/general/latest_blacklist.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3757768 |
| `firehol_anonymous` ⭐ | 2789956 |
| `honeypot_ips.txt` | 2133950 |
| `magicteamc_bad_ips` | 1570321 |
| `bot_detector_blacklist_ipv4.txt` | 1474151 |
| `aptwatcher_aptwatch` | 596892 |
| `ankaboot_source_email_open_data` | 498703 |
| `nerd_bl_scan` | 435144 |
| `isc_webscanner` | 369195 |
| `gazpitchy92_ip_blocklist` | 353210 |
| `configserverapps_service_blocklists_http_365d` | 330520 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299992 |
| `romainmarcoux_ab` | 299983 |
| `ufukart_blacklist` | 288318 |
| `configserverapps_service_blocklists_ftp_365d` | 277406 |
| `configserverapps_service_blocklists_telnet_365d` | 247349 |
| `sefinek_malicious` | 231252 |
| `threathive_blocklist` | 203321 |
| `netapi_compromised` | 194859 |
| `blocklist_net_ua` ⭐ | 193095 |
| `anaveragebeing_openshield_blocklists` | 192760 |
| `klonet_it_ip_threat_lists` | 189175 |
| `kraloveckey_ipsets_blocklist_ipsum` | 184367 |
| `ipsum_master` | 182153 |
| `configserverapps_service_blocklists_abusers_30d` | 173375 |
| `abuseipdb_s100_30d` ⭐ | 172809 |
| `nuug_pop3gropers` | 157658 |
| `configserverapps_service_blocklists_ssh_365d` | 156933 |
| `configserverapps_service_blocklists_level4` | 156297 |
| `firehol_level4` | 155923 |
| `armor_64_rosenritter` | 152359 |
| `ultimate_hosts_ips0` | 144542 |
| `cbuijs_accomplist_adblock_ip` | 143020 |
| `bsdly_bruteforcers` | 135489 |
| `configserverapps_service_blocklists_level1` | 119253 |
| `abuseipdb_s100_7d` ⭐ | 118202 |
| `voipbl` | 111976 |
| `romainmarcoux_outgoing_aa` | 110717 |
| `cbuijs_accomplist` | 110703 |
| `maximewewer_heimdallblocklists` | 109941 |
| `data_shield_full` | 108554 |
| `nerd_bad_ips_med_conf` | 105112 |
| `configserverapps_service_blocklists_outbound` | 101773 |
| `bitwire_outbound` ⭐ | 101773 |
| `sky_poppy_recent` | 101235 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | 97012 |
| `feezony_feezony_ip_outbound_blocklist_split` | 96028 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | 92834 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | 89759 |
| `abuseipdb_axllent` | 85283 |
| `nerd_bl_login` | 84686 |
| `configserverapps_service_blocklists_blacklist_all` | 79265 |
| `fadouse_malware` | 76619 |
| `shadowwhisperer_threats_uncl` | 75948 |
| `shadowwhisperer_scanners` | 69801 |
| `4ip_high_security` | 69163 |
| `configserverapps_service_blocklists_master` | 68425 |
| `netmountains_blocklist` | 66551 |
| `scriptzteam_tor_snowflake_collector` | 60931 |
| `kyos0109_bad_bad_ips` | 55012 |
| `threat_live` ⭐ | 52918 |
| `idleadmin_threatfeed` | 51897 |
| `dataplane_proto41` ⭐ | 50616 |
| `dataplane_telnetlogin` ⭐ | 47937 |
| `claudiusdecimius_threatfox` | 47924 |
| `dataplane_dnsrd` ⭐ | 46700 |
| `rtbh_com_tr` ⭐ | 42925 |
| `cve_exploit_ips.txt` | 40528 |
| `romain_marcoux` | 40000 |
| `kennybayram_soc_feeds` | 39200 |
| `shadowwhisperer_probes` | 39172 |
| `threatslist_paloalto_edl` ⭐ | 38837 |
| `dataplane_dnsrdany` ⭐ | 36778 |
| `hagezi_tif_cdn` | 34974 |
| `oktayalver_siberkapan_list` | 34841 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `configserverapps_service_blocklists_sip_365d` | 32745 |
| `cypher139_ipblacklist` | 31716 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31447 |
| `configserverapps_service_blocklists_rdp_365d` | 31019 |
| `cbuijs_hagezi` | 29119 |
| `configserverapps_service_blocklists_blocklist` | 28772 |
| `zerof_ipextractor` | 26160 |
| `configserverapps_service_blocklists_level2` | 25718 |
| `freakuency_threatfeed` | 24345 |
| `obarve_rr37_malicious_ip_blocklist` | 23776 |
| `agent6_6_6_wordpress_login_blocklist` | 23427 |
| `dataplane_sshclient` ⭐ | 23407 |
| `alsyundawy_mikrotik_blacklist_blocklist` | 22876 |
| `blocklist_de_export` ⭐ | 22627 |
| `blocklist_de_all` ⭐ | 22600 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21372 |
| `blessedrebus_krawl` | 20944 |
| `nawabs11_terrarium` ⭐ | 20517 |
| `claudiusdecimius_ics_ip` | 19092 |
| `shadowwhisperer_threats` | 19059 |
| `fadouse_c2` | 18618 |
| `alsyundawy_mikrotik_blacklist_ipsum` | 18078 |
| `configserverapps_service_blocklists_vnc_365d` | 17617 |
| `c2intel_unverified_30d` | 17594 |
| `urlhaus_agh` ⭐ | 17369 |
| `fadouse_botnet` | 17332 |
| `usom_ips` | 17075 |
| `honigtopf_ips.txt` | 16842 |
| `theseuss_usom_siber_edl` | 16299 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | 15869 |
| `configserverapps_service_blocklists_smtp_365d` | 15294 |
| `offensiveaihunter_offensiveaihunter_github_io` | 15263 |
| `firehol_level2` ⭐ | 15016 |
| `threatview_high_conf` ⭐ | 15009 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `configserverapps_service_blocklists_level2_v2` | 14957 |
| `enendugodwin_threat_intelligence_platform` | 14366 |
| `emth361h_honeypot_iocs` | 14005 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13884 |
| `configserverapps_service_blocklists_all` | 13813 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | 12534 |
| `configserverapps_service_blocklists_level3` | 12477 |
| `dataplane_sshpwauth` ⭐ | 12119 |
| `firehol_level3` ⭐ | 12070 |
| `configserverapps_service_blocklists_level3_v2` | 11454 |
| `herrbischoff_ipbl` | 10999 |
| `fontaine_cloud` | 10650 |
| `dataplane_smtpgreet` | 10181 |
| `reputation_blacklist.txt` | 9983 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `abuseipdb_score100` ⭐ | 9058 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9046 |
| `dataplane_dnsversion` ⭐ | 9039 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `cercatrova21_blocklist` | 8863 |
| `configserverapps_service_blocklists_greylist` | 8790 |
| `crowdsec_ssh` ⭐ | 8708 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | 8690 |
| `pgl_yoyo_adservers` | 8671 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8135 |
| `serp07_dude_blacklist` | 7881 |
| `tweetfeed_ips.txt` | 7807 |
| `infosec_tr_usom_ioc_sync` | 7641 |
| `dataplane_sipquery` ⭐ | 7512 |
| `zikmadol_trapline_ioc` ⭐ | 7362 |
| `zikmadol_trapline_ioc_indicators` | 7287 |
| `neo_wabow_security_blocklist` | 6801 |
| `ustc_blacklist` | 6391 |
| `cbuijs_accomplist_adblock_ip_v2` | 6360 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `1birdo_lyrebird_intel` ⭐ | 6286 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | 5745 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5701 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `configserverapps_service_blocklists_level4_v2` | 5140 |
| `fadouse_rat` | 4918 |
| `dataplane_ntpmode3` | 4885 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | 4849 |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4843 |
| `configserverapps_service_blocklists_all_1d` | 4803 |
| `ciphercortex_artex_iocs` | 4773 |
| `blocklist_de_ssh` ⭐ | 4478 |
| `interserver` | 4211 |
| `firehol_abusers_1d` ⭐ | 4129 |
| `dshield_daily_sources` | 3897 |
| `romainmarcoux_misc_ip_lists` | 3584 |
| `bsdly_pop3` | 3377 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | 3365 |
| `configserverapps_service_blocklists_http_1d` | 3257 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3245 |
| `configserverapps_service_blocklists_telnet_1d` | 3235 |
| `dataplane_vncrfb` ⭐ | 3134 |
| `f3csystems` | 2976 |
| `blawoblowa_blackened_ip_list` | 2684 |
| `greensnow` ⭐ | 2289 |
| `ipsum_level5` ⭐ | 2113 |
| `rutgers_drop` ⭐ | 1974 |
| `fadouse_stealer` | 1911 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1765 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1752 |
| `configserverapps_service_blocklists_blocklist_v3` | 1706 |
| `lelabtechnique_listes` ⭐ | 1687 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1469 |
| `infosecuniversity_block_list` | 1450 |
| `dataplane_dnstcp` ⭐ | 1427 |
| `olizimmermann_decoyra_threatfeed` | 1404 |
| `fadouse_loader` | 1395 |
| `realizelol_torblocklist` | 1375 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `myip_ms` | 1099 |
| `verkombr_block_list_firewalls` | 1053 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 876 |
| `firehol_webserver` ⭐ | 845 |
| `dataplane_ntpmode7` ⭐ | 745 |
| `danger_bruteforce` ⭐ | 723 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `dataplane_ntpmode6` ⭐ | 631 |
| `et_compromised` ⭐ | 630 |
| `bsdly_traplist` | 612 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `configserverapps_service_blocklists_blacklist_today` | 581 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `yanivil_home_threat_feed` | 555 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 511 |
| `binary_defense` ⭐ | 511 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `configserverapps_service_blocklists_blocklist_v2` | 471 |
| `dataplane_sipregistration` ⭐ | 421 |
| `dataplane_smtpdata` ⭐ | 411 |
| `brandontroidl_blocklist_all_90d_v2` | 390 |
| `fadouse_ransomware` | 356 |
| `ddrimus_http_threats` | 349 |
| `gennadii75_sml_network_v2` | 344 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 282 |
| `yuexuan_hfish` | 221 |
| `edanwong_ip_list` | 196 |
| `fadouse_worm` | 190 |
| `mannan_adnan_c2_honeypot` | 152 |
| `c2_iplist` ⭐ | 116 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `ipsum_level7` ⭐ | 108 |
| `securitylist1568_fortigate` | 74 |
| `dataplane_sipinvitation` ⭐ | 65 |
| `turntuptechnologies_iocs` | 4 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
