# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-02 09:32 CET (Europe/Berlin)**
- Feeds gesamt: **123** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11444861** IPs
- Stufe 2 (active, 30T + Conf≥60): **472996** IPs | herausgefiltert: 6727696 zu alt, 623348 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **19**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `anaveragebeing_openshield_blocklists` = `blocklist_net_ua` = `claudiusdecimius_ioc_ipsets_firehol_level4` = `configserverapps_service_blocklists_level4` = `firehol_level4` = `kraloveckey_ipsets_blocklist_blocklist_net_ua`
  - `bilsectr_sgb_api_bridge` = `theseuss_usom_siber_edl` = `usom_ips`
  - `binary_defense` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cbuijs_hagezi` = `hagezi_tif_cdn`
  - `configserverapps_service_blocklists_blocklist_full` = `kraloveckey_ipsets_blocklist_myip_full`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `klonet_it_ip_threat_lists` = `kraloveckey_ipsets_blocklist_ipsum`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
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
| `honeypot_ips.txt` | 2114120 |
| `magicteamc_bad_ips` | 1562956 |
| `bot_detector_blacklist_ipv4.txt` | 1466901 |
| `aptwatcher_aptwatch` | 591584 |
| `ankaboot_source_email_open_data` | 499767 |
| `nerd_bl_scan` | 465193 |
| `gazpitchy92_ip_blocklist` | 386243 |
| `configserverapps_service_blocklists_http_365d` | 327777 |
| `isc_webscanner` | 324983 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299991 |
| `romainmarcoux_ab` | 299983 |
| `ufukart_blacklist` | 287099 |
| `configserverapps_service_blocklists_ftp_365d` | 277215 |
| `configserverapps_service_blocklists_telnet_365d` | 242967 |
| `sefinek_malicious` | 230983 |
| `threathive_blocklist` | 198772 |
| `kraloveckey_ipsets_blocklist_myip_full` | 197992 |
| `netapi_compromised` | 195125 |
| `kraloveckey_ipsets_blocklist_blocklist_net_ua` | 194519 |
| `anaveragebeing_openshield_blocklists` | 194501 |
| `blocklist_net_ua` ⭐ | 194439 |
| `ipsum_master` | 183860 |
| `klonet_it_ip_threat_lists` | 183569 |
| `kraloveckey_ipsets_blocklist_ipsum` | 178905 |
| `configserverapps_service_blocklists_blocklist_full` | 174799 |
| `configserverapps_service_blocklists_abusers_30d` | 173036 |
| `abuseipdb_s100_30d` ⭐ | 168974 |
| `nuug_pop3gropers` | 157621 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | 157192 |
| `firehol_level4` | 157192 |
| `configserverapps_service_blocklists_level4` | 156475 |
| `configserverapps_service_blocklists_ssh_365d` | 152996 |
| `ultimate_hosts_ips0` | 144541 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | 144539 |
| `cbuijs_accomplist_adblock_ip` | 137978 |
| `bsdly_bruteforcers` | 135023 |
| `armor_64_rosenritter` | 116894 |
| `configserverapps_service_blocklists_level1` | 116569 |
| `abuseipdb_s100_7d` ⭐ | 116188 |
| `taylored_itmail_blacklists` | 111426 |
| `voipbl` | 111425 |
| `cbuijs_accomplist` | 110696 |
| `romainmarcoux_outgoing_aa` | 110321 |
| `data_shield_full` | 109944 |
| `maximewewer_heimdallblocklists` | 108897 |
| `nerd_bl_login` | 107217 |
| `bitwire_outbound` ⭐ | 103927 |
| `configserverapps_service_blocklists_outbound` | 102164 |
| `sky_poppy_recent` | 101235 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | 97241 |
| `feezony_feezony_ip_outbound_blocklist_split` | 95836 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | 95743 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | 94542 |
| `feezony_feezony_ip_inbound_blocklist_split` | 94116 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | 93892 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | 93232 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | 92979 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | 92887 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | 92619 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | 90190 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | 89784 |
| `nerd_bad_ips_med_conf` | 87885 |
| `abuseipdb_axllent` | 85561 |
| `configserverapps_service_blocklists_blacklist_all` | 80919 |
| `fadouse_malware` | 76263 |
| `shadowwhisperer_threats_uncl` | 74758 |
| `4ip_high_security` | 73860 |
| `netmountains_blocklist` | 71072 |
| `shadowwhisperer_scanners` | 68821 |
| `configserverapps_service_blocklists_master` | 68473 |
| `scriptzteam_tor_snowflake_collector` | 51820 |
| `threat_live` ⭐ | 51204 |
| `dataplane_proto41` ⭐ | 50912 |
| `idleadmin_threatfeed` | 50865 |
| `dataplane_telnetlogin` ⭐ | 46987 |
| `dataplane_dnsrd` ⭐ | 46878 |
| `claudiusdecimius_threatfox` | 46106 |
| `rtbh_com_tr` ⭐ | 42293 |
| `kennybayram_soc_feeds` | 40870 |
| `romain_marcoux` | 40000 |
| `shadowwhisperer_probes` | 39134 |
| `cve_exploit_ips.txt` | 38560 |
| `threatslist_paloalto_edl` ⭐ | 38145 |
| `dataplane_dnsrdany` ⭐ | 36783 |
| `oktayalver_siberkapan_list` | 34833 |
| `hagezi_tif_cdn` | 34524 |
| `zgzyh_malicious_website_detection` | 33747 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31935 |
| `configserverapps_service_blocklists_sip_365d` | 31797 |
| `cypher139_ipblacklist` | 31621 |
| `configserverapps_service_blocklists_rdp_365d` | 30535 |
| `configserverapps_service_blocklists_blocklist` | 29161 |
| `cbuijs_hagezi` | 29014 |
| `zerof_ipextractor` | 27867 |
| `blocklist_de_export` ⭐ | 26411 |
| `blocklist_de_all` ⭐ | 26411 |
| `configserverapps_service_blocklists_level2` | 25616 |
| `alsyundawy_mikrotik_blacklist_blocklist` | 25069 |
| `freakuency_threatfeed` | 24248 |
| `dataplane_sshclient` ⭐ | 24108 |
| `obarve_rr37_malicious_ip_blocklist` | 23476 |
| `agent6_6_6_wordpress_login_blocklist` | 23425 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21231 |
| `blessedrebus_krawl` | 20944 |
| `nawabs11_terrarium` ⭐ | 19841 |
| `shadowwhisperer_threats` | 19220 |
| `claudiusdecimius_ics_ip` | 19052 |
| `fadouse_c2` | 18386 |
| `alsyundawy_mikrotik_blacklist_ipsum` | 18078 |
| `firehol_level2` ⭐ | 17857 |
| `configserverapps_service_blocklists_vnc_365d` | 17348 |
| `c2intel_unverified_30d` | 17325 |
| `fadouse_botnet` | 17087 |
| `urlhaus_agh` ⭐ | 17028 |
| `bilsectr_sgb_api_bridge` | 16973 |
| `usom_ips` | 16973 |
| `honigtopf_ips.txt` | 16887 |
| `threatview_high_conf` ⭐ | 16590 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | 16420 |
| `theseuss_usom_siber_edl` | 16379 |
| `configserverapps_service_blocklists_forums` | 15774 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | 15417 |
| `offensiveaihunter_offensiveaihunter_github_io` | 15114 |
| `configserverapps_service_blocklists_smtp_365d` | 15055 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `enendugodwin_threat_intelligence_platform` | 14444 |
| `kotivahdit_blocklist` ⭐ | 13819 |
| `emth361h_honeypot_iocs` | 13637 |
| `configserverapps_service_blocklists_level2_v2` | 13589 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13514 |
| `configserverapps_service_blocklists_all` | 12671 |
| `configserverapps_service_blocklists_level3` | 12506 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | 12486 |
| `dataplane_sshpwauth` ⭐ | 12335 |
| `firehol_level3` ⭐ | 12233 |
| `configserverapps_service_blocklists_level3_v2` | 11456 |
| `herrbischoff_ipbl` | 11072 |
| `cercatrova21_blocklist` | 10590 |
| `kraloveckey_ipsets_blocklist_c2intel_unverified` | 10518 |
| `dataplane_smtpgreet` | 10456 |
| `reputation_blacklist.txt` | 9979 |
| `fontaine_cloud` | 9961 |
| `dataplane_dnsversion` ⭐ | 9294 |
| `abuseipdb_score100` ⭐ | 9014 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `configserverapps_service_blocklists_greylist` | 8929 |
| `kotivahdit_blocklist_ipv4_high_7d` | 8899 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 8808 |
| `crowdsec_ssh` ⭐ | 8740 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | 8690 |
| `pgl_yoyo_adservers` | 8690 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8135 |
| `ustc_blacklist` | 8055 |
| `dataplane_sipquery` ⭐ | 7857 |
| `tweetfeed_ips.txt` | 7773 |
| `serp07_dude_blacklist` | 7769 |
| `cbuijs_accomplist_adblock_ip_v2` | 7750 |
| `infosec_tr_usom_ioc_sync` | 7539 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | 7306 |
| `zikmadol_trapline_ioc` ⭐ | 7148 |
| `zikmadol_trapline_ioc_indicators` | 7068 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | 6805 |
| `neo_wabow_security_blocklist` | 6769 |
| `1birdo_lyrebird_intel` ⭐ | 6382 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6341 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `brandontroidl_blocklist_all_90d_v2` | 5727 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5585 |
| `configserverapps_service_blocklists_level4_v2` | 5332 |
| `dataplane_ntpmode3` | 4897 |
| `configserverapps_service_blocklists_all_1d` | 4892 |
| `fadouse_rat` | 4863 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | 4857 |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4843 |
| `ciphercortex_artex_iocs` | 4753 |
| `blocklist_de_ssh` ⭐ | 4657 |
| `firehol_abusers_1d` ⭐ | 4504 |
| `dshield_daily_sources` | 4063 |
| `interserver` | 3971 |
| `configserverapps_service_blocklists_http_1d` | 3918 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | 3762 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3598 |
| `romainmarcoux_misc_ip_lists` | 3584 |
| `configserverapps_service_blocklists_abusers_1d` | 3090 |
| `configserverapps_service_blocklists_telnet_1d` | 2963 |
| `f3csystems` | 2956 |
| `dataplane_vncrfb` ⭐ | 2904 |
| `greensnow` ⭐ | 2834 |
| `bsdly_pop3` | 2770 |
| `ipsum_level5` ⭐ | 2592 |
| `lelabtechnique_listes` ⭐ | 2006 |
| `blawoblowa_blackened_ip_list` | 1982 |
| `fadouse_stealer` | 1894 |
| `rutgers_drop` ⭐ | 1862 |
| `configserverapps_service_blocklists_blacklist_today` | 1857 |
| `configserverapps_service_blocklists_blocklist_v3` | 1835 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1721 |
| `tn3w_opendata` ⭐ | 1695 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1667 |
| `olizimmermann_decoyra_threatfeed` | 1616 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1464 |
| `infosecuniversity_block_list` | 1445 |
| `dataplane_dnstcp` ⭐ | 1425 |
| `realizelol_torblocklist` | 1369 |
| `helio4k_bad_ip` | 1300 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1290 |
| `fadouse_loader` | 1203 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `myip_ms` | 1099 |
| `verkombr_block_list_firewalls` | 971 |
| `configserverapps_service_blocklists_blocklist_v2` | 893 |
| `firehol_webserver` ⭐ | 845 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 828 |
| `binary_defense` ⭐ | 828 |
| `dataplane_ntpmode7` ⭐ | 753 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 737 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 732 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 655 |
| `dataplane_ntpmode6` ⭐ | 624 |
| `danger_bruteforce` ⭐ | 617 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `et_compromised` ⭐ | 577 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 554 |
| `yanivil_home_threat_feed` | 553 |
| `dataplane_smtpdata` ⭐ | 430 |
| `dataplane_sipregistration` ⭐ | 395 |
| `ddrimus_http_threats` | 361 |
| `fadouse_ransomware` | 356 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 280 |
| `yuexuan_hfish` | 207 |
| `fadouse_worm` | 189 |
| `ipsum_level7` ⭐ | 181 |
| `edanwong_ip_list` | 175 |
| `mannan_adnan_c2_honeypot` | 152 |
| `c2_iplist` ⭐ | 134 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `securitylist1568_fortigate` | 74 |
| `dataplane_sipinvitation` ⭐ | 73 |
| `turntuptechnologies_iocs` | 52 |
| `bsdly_traplist` | 0 |
| `greedybear_recur` ⭐ | 0 |
