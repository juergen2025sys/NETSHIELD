# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-02 12:31 CET (Europe/Berlin)**
- Feeds gesamt: **123** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11448141** IPs
- Stufe 2 (active, 30T + Conf≥60): **475773** IPs | herausgefiltert: 6727389 zu alt, 623287 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **21**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `alsyundawy_mikrotik_blacklist_blocklist` = `blocklist_de_all` = `blocklist_de_export`
  - `anaveragebeing_openshield_blocklists` = `blocklist_net_ua` = `claudiusdecimius_ioc_ipsets_firehol_level4` = `configserverapps_service_blocklists_level4` = `firehol_level4` = `kraloveckey_ipsets_blocklist_blocklist_net_ua`
  - `bilsectr_sgb_api_bridge` = `theseuss_usom_siber_edl` = `usom_ips`
  - `binary_defense` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `cinsarmy` = `cinsscore`
  - `configserverapps_service_blocklists_blocklist_full` = `kraloveckey_ipsets_blocklist_myip_full`
  - `danger_bruteforce` = `et_compromised`
  - `data_shield_full` = `maximewewer_heimdallblocklists`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `klonet_it_ip_threat_lists` = `kraloveckey_ipsets_blocklist_ipsum`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
  - `kraloveckey_ipsets_blocklist_threatview_high_conf` = `threatview_high_conf`
  - `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` = `ultimate_hosts_ips0`
  - `kraloveckey_ipsets_blocklist_yoyo_adservers` = `pgl_yoyo_adservers`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `sky_poppy_fwfeed` = `sky_poppy_recent`
  - `taylored_itmail_blacklists` = `voipbl`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `firehol_webserver` | eingefroren seit 21 Tagen | https://iplists.firehol.org/files/firehol_webserver.netset |
| `myip_ms` | eingefroren seit 21 Tagen | https://myip.ms/files/blacklist/general/latest_blacklist.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3744494 |
| `firehol_anonymous` ⭐ | 2783565 |
| `honeypot_ips.txt` | 2114533 |
| `magicteamc_bad_ips` | 1562956 |
| `bot_detector_blacklist_ipv4.txt` | 1467966 |
| `aptwatcher_aptwatch` | 591584 |
| `ankaboot_source_email_open_data` | 499767 |
| `nerd_bl_scan` | 465470 |
| `gazpitchy92_ip_blocklist` | 386243 |
| `configserverapps_service_blocklists_http_365d` | 327777 |
| `isc_webscanner` | 324989 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299991 |
| `romainmarcoux_ab` | 299983 |
| `ufukart_blacklist` | 289842 |
| `configserverapps_service_blocklists_ftp_365d` | 277215 |
| `configserverapps_service_blocklists_telnet_365d` | 242967 |
| `sefinek_malicious` | 230983 |
| `threathive_blocklist` | 200089 |
| `kraloveckey_ipsets_blocklist_myip_full` | 197992 |
| `netapi_compromised` | 195386 |
| `blocklist_net_ua` ⭐ | 194531 |
| `anaveragebeing_openshield_blocklists` | 194501 |
| `kraloveckey_ipsets_blocklist_blocklist_net_ua` | 194315 |
| `ipsum_master` | 183860 |
| `klonet_it_ip_threat_lists` | 183569 |
| `kraloveckey_ipsets_blocklist_ipsum` | 178905 |
| `configserverapps_service_blocklists_blocklist_full` | 174799 |
| `configserverapps_service_blocklists_abusers_30d` | 173036 |
| `abuseipdb_s100_30d` ⭐ | 169270 |
| `nuug_pop3gropers` | 157622 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | 157192 |
| `firehol_level4` | 157192 |
| `configserverapps_service_blocklists_level4` | 156475 |
| `configserverapps_service_blocklists_ssh_365d` | 152996 |
| `ultimate_hosts_ips0` | 144541 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | 144539 |
| `cbuijs_accomplist_adblock_ip` | 141484 |
| `bsdly_bruteforcers` | 135042 |
| `armor_64_rosenritter` | 116894 |
| `configserverapps_service_blocklists_level1` | 116569 |
| `abuseipdb_s100_7d` ⭐ | 116567 |
| `taylored_itmail_blacklists` | 111426 |
| `voipbl` | 111425 |
| `cbuijs_accomplist` | 110696 |
| `romainmarcoux_outgoing_aa` | 110335 |
| `maximewewer_heimdallblocklists` | 109899 |
| `data_shield_full` | 109871 |
| `nerd_bl_login` | 107120 |
| `bitwire_outbound` ⭐ | 103927 |
| `configserverapps_service_blocklists_outbound` | 102164 |
| `sky_poppy_recent` | 101235 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | 97241 |
| `feezony_feezony_ip_outbound_blocklist_split` | 95836 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | 95743 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | 94542 |
| `feezony_feezony_ip_inbound_blocklist_split` | 94116 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | 93892 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | 93477 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | 93232 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | 92979 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | 92887 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | 90190 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | 89784 |
| `abuseipdb_axllent` | 85561 |
| `nerd_bad_ips_med_conf` | 85112 |
| `configserverapps_service_blocklists_blacklist_all` | 80919 |
| `fadouse_malware` | 76293 |
| `shadowwhisperer_threats_uncl` | 74786 |
| `4ip_high_security` | 74079 |
| `netmountains_blocklist` | 70599 |
| `shadowwhisperer_scanners` | 68822 |
| `configserverapps_service_blocklists_master` | 68473 |
| `scriptzteam_tor_snowflake_collector` | 51820 |
| `threat_live` ⭐ | 51267 |
| `dataplane_proto41` ⭐ | 50931 |
| `idleadmin_threatfeed` | 50865 |
| `dataplane_telnetlogin` ⭐ | 47657 |
| `dataplane_dnsrd` ⭐ | 46878 |
| `claudiusdecimius_threatfox` | 46228 |
| `rtbh_com_tr` ⭐ | 42470 |
| `kennybayram_soc_feeds` | 42468 |
| `romain_marcoux` | 40000 |
| `shadowwhisperer_probes` | 39133 |
| `cve_exploit_ips.txt` | 39057 |
| `threatslist_paloalto_edl` ⭐ | 38145 |
| `dataplane_dnsrdany` ⭐ | 36783 |
| `oktayalver_siberkapan_list` | 34833 |
| `hagezi_tif_cdn` | 34723 |
| `zgzyh_malicious_website_detection` | 33747 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31935 |
| `configserverapps_service_blocklists_sip_365d` | 31797 |
| `cypher139_ipblacklist` | 31621 |
| `configserverapps_service_blocklists_rdp_365d` | 30535 |
| `configserverapps_service_blocklists_blocklist` | 29161 |
| `cbuijs_hagezi` | 29014 |
| `zerof_ipextractor` | 27867 |
| `blocklist_de_export` ⭐ | 26279 |
| `blocklist_de_all` ⭐ | 26279 |
| `alsyundawy_mikrotik_blacklist_blocklist` | 26064 |
| `configserverapps_service_blocklists_level2` | 25616 |
| `dataplane_sshclient` ⭐ | 24404 |
| `freakuency_threatfeed` | 24253 |
| `obarve_rr37_malicious_ip_blocklist` | 23476 |
| `agent6_6_6_wordpress_login_blocklist` | 23425 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21242 |
| `blessedrebus_krawl` | 20944 |
| `nawabs11_terrarium` ⭐ | 19841 |
| `shadowwhisperer_threats` | 19261 |
| `claudiusdecimius_ics_ip` | 19067 |
| `fadouse_c2` | 18401 |
| `alsyundawy_mikrotik_blacklist_ipsum` | 18078 |
| `firehol_level2` ⭐ | 17981 |
| `c2intel_unverified_30d` | 17393 |
| `configserverapps_service_blocklists_vnc_365d` | 17348 |
| `fadouse_botnet` | 17101 |
| `urlhaus_agh` ⭐ | 17028 |
| `bilsectr_sgb_api_bridge` | 16973 |
| `usom_ips` | 16973 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | 16590 |
| `threatview_high_conf` ⭐ | 16590 |
| `theseuss_usom_siber_edl` | 16379 |
| `honigtopf_ips.txt` | 15946 |
| `configserverapps_service_blocklists_forums` | 15774 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | 15417 |
| `offensiveaihunter_offensiveaihunter_github_io` | 15236 |
| `configserverapps_service_blocklists_smtp_365d` | 15055 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `enendugodwin_threat_intelligence_platform` | 14444 |
| `kotivahdit_blocklist` ⭐ | 13965 |
| `emth361h_honeypot_iocs` | 13637 |
| `configserverapps_service_blocklists_level2_v2` | 13589 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13514 |
| `configserverapps_service_blocklists_all` | 12671 |
| `configserverapps_service_blocklists_level3` | 12506 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | 12486 |
| `dataplane_sshpwauth` ⭐ | 12408 |
| `firehol_level3` ⭐ | 12138 |
| `configserverapps_service_blocklists_level3_v2` | 11456 |
| `herrbischoff_ipbl` | 11110 |
| `cercatrova21_blocklist` | 10915 |
| `kraloveckey_ipsets_blocklist_c2intel_unverified` | 10518 |
| `dataplane_smtpgreet` | 10506 |
| `reputation_blacklist.txt` | 9987 |
| `fontaine_cloud` | 9961 |
| `dataplane_dnsversion` ⭐ | 9285 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9132 |
| `abuseipdb_score100` ⭐ | 9014 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `configserverapps_service_blocklists_greylist` | 8929 |
| `crowdsec_ssh` ⭐ | 8866 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 8808 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | 8690 |
| `pgl_yoyo_adservers` | 8690 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8135 |
| `ustc_blacklist` | 8055 |
| `serp07_dude_blacklist` | 7778 |
| `dataplane_sipquery` ⭐ | 7773 |
| `tweetfeed_ips.txt` | 7773 |
| `infosec_tr_usom_ioc_sync` | 7539 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | 7306 |
| `zikmadol_trapline_ioc` ⭐ | 7154 |
| `zikmadol_trapline_ioc_indicators` | 7083 |
| `cbuijs_accomplist_adblock_ip_v2` | 7082 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | 6805 |
| `neo_wabow_security_blocklist` | 6772 |
| `1birdo_lyrebird_intel` ⭐ | 6382 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6341 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5585 |
| `configserverapps_service_blocklists_level4_v2` | 5332 |
| `configserverapps_service_blocklists_all_1d` | 4892 |
| `fadouse_rat` | 4874 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | 4857 |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4843 |
| `ciphercortex_artex_iocs` | 4753 |
| `dataplane_ntpmode3` | 4690 |
| `firehol_abusers_1d` ⭐ | 4504 |
| `blocklist_de_ssh` ⭐ | 4456 |
| `dshield_daily_sources` | 4063 |
| `interserver` | 3990 |
| `configserverapps_service_blocklists_http_1d` | 3918 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | 3660 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3601 |
| `romainmarcoux_misc_ip_lists` | 3584 |
| `configserverapps_service_blocklists_abusers_1d` | 3090 |
| `configserverapps_service_blocklists_telnet_1d` | 2963 |
| `f3csystems` | 2957 |
| `dataplane_vncrfb` ⭐ | 2925 |
| `bsdly_pop3` | 2770 |
| `ipsum_level5` ⭐ | 2592 |
| `blawoblowa_blackened_ip_list` | 2395 |
| `lelabtechnique_listes` ⭐ | 2006 |
| `fadouse_stealer` | 1903 |
| `configserverapps_service_blocklists_blacklist_today` | 1857 |
| `configserverapps_service_blocklists_blocklist_v3` | 1835 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1750 |
| `greensnow` ⭐ | 1720 |
| `tn3w_opendata` ⭐ | 1695 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1667 |
| `olizimmermann_decoyra_threatfeed` | 1616 |
| `rutgers_drop` ⭐ | 1496 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1474 |
| `infosecuniversity_block_list` | 1445 |
| `dataplane_dnstcp` ⭐ | 1421 |
| `realizelol_torblocklist` | 1369 |
| `helio4k_bad_ip` | 1310 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1284 |
| `fadouse_loader` | 1219 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `myip_ms` | 1099 |
| `verkombr_block_list_firewalls` | 971 |
| `configserverapps_service_blocklists_blocklist_v2` | 893 |
| `firehol_webserver` ⭐ | 845 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 828 |
| `binary_defense` ⭐ | 828 |
| `dataplane_ntpmode7` ⭐ | 755 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 741 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 736 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 655 |
| `dataplane_ntpmode6` ⭐ | 623 |
| `danger_bruteforce` ⭐ | 617 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `bsdly_traplist` | 582 |
| `et_compromised` ⭐ | 577 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 554 |
| `yanivil_home_threat_feed` | 553 |
| `dataplane_smtpdata` ⭐ | 426 |
| `dataplane_sipregistration` ⭐ | 402 |
| `ddrimus_http_threats` | 361 |
| `fadouse_ransomware` | 356 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 281 |
| `yuexuan_hfish` | 204 |
| `fadouse_worm` | 189 |
| `ipsum_level7` ⭐ | 181 |
| `edanwong_ip_list` | 179 |
| `mannan_adnan_c2_honeypot` | 152 |
| `c2_iplist` ⭐ | 134 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `securitylist1568_fortigate` | 71 |
| `dataplane_sipinvitation` ⭐ | 71 |
| `brandontroidl_blocklist_all_90d_v2` | 70 |
| `turntuptechnologies_iocs` | 52 |
| `greedybear_recur` ⭐ | 0 |
