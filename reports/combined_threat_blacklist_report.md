# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-02 23:12 CET (Europe/Berlin)**
- Feeds gesamt: **123** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11461700** IPs
- Stufe 2 (active, 30T + Conf≥60): **486889** IPs | herausgefiltert: 6726596 zu alt, 623122 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **20**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `anaveragebeing_openshield_blocklists` = `blocklist_net_ua`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `bitwire_outbound` = `configserverapps_service_blocklists_outbound`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `cinsarmy` = `cinsscore`
  - `configserverapps_service_blocklists_blocklist` = `hagezi_tif_cdn`
  - `configserverapps_service_blocklists_level4` = `firehol_level4`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `ipsum_master` = `klonet_it_ip_threat_lists`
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
| `firehol_webserver` | eingefroren seit 21 Tagen | https://iplists.firehol.org/files/firehol_webserver.netset |
| `myip_ms` | eingefroren seit 21 Tagen | https://myip.ms/files/blacklist/general/latest_blacklist.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3744494 |
| `firehol_anonymous` ⭐ | 2783888 |
| `honeypot_ips.txt` | 2114562 |
| `magicteamc_bad_ips` | 1562956 |
| `bot_detector_blacklist_ipv4.txt` | 1467756 |
| `aptwatcher_aptwatch` | 601189 |
| `ankaboot_source_email_open_data` | 498951 |
| `nerd_bl_scan` | 468909 |
| `gazpitchy92_ip_blocklist` | 386243 |
| `configserverapps_service_blocklists_http_365d` | 328442 |
| `isc_webscanner` | 324989 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299991 |
| `romainmarcoux_ab` | 299983 |
| `ufukart_blacklist` | 292222 |
| `configserverapps_service_blocklists_ftp_365d` | 277257 |
| `configserverapps_service_blocklists_telnet_365d` | 244461 |
| `sefinek_malicious` | 230983 |
| `threathive_blocklist` | 200879 |
| `netapi_compromised` | 195690 |
| `anaveragebeing_openshield_blocklists` | 194501 |
| `blocklist_net_ua` ⭐ | 193722 |
| `klonet_it_ip_threat_lists` | 187765 |
| `ipsum_master` | 183860 |
| `kraloveckey_ipsets_blocklist_ipsum` | 178905 |
| `configserverapps_service_blocklists_abusers_30d` | 173432 |
| `abuseipdb_s100_30d` ⭐ | 170239 |
| `nuug_pop3gropers` | 157624 |
| `firehol_level4` | 157411 |
| `configserverapps_service_blocklists_level4` | 157255 |
| `configserverapps_service_blocklists_ssh_365d` | 154165 |
| `ultimate_hosts_ips0` | 144541 |
| `cbuijs_accomplist_adblock_ip` | 141484 |
| `bsdly_bruteforcers` | 135092 |
| `configserverapps_service_blocklists_level1` | 119700 |
| `abuseipdb_s100_7d` ⭐ | 117870 |
| `armor_64_rosenritter` | 116894 |
| `voipbl` | 111507 |
| `cbuijs_accomplist` | 110696 |
| `romainmarcoux_outgoing_aa` | 110364 |
| `maximewewer_heimdallblocklists` | 109899 |
| `data_shield_full` | 109024 |
| `nerd_bl_login` | 105883 |
| `configserverapps_service_blocklists_outbound` | 103927 |
| `bitwire_outbound` ⭐ | 103927 |
| `sky_poppy_recent` | 101235 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | 97241 |
| `feezony_feezony_ip_outbound_blocklist_split` | 95836 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | 93477 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | 90190 |
| `abuseipdb_axllent` | 85561 |
| `nerd_bad_ips_med_conf` | 84284 |
| `configserverapps_service_blocklists_blacklist_all` | 80015 |
| `fadouse_malware` | 76321 |
| `shadowwhisperer_threats_uncl` | 74896 |
| `4ip_high_security` | 74834 |
| `netmountains_blocklist` | 71178 |
| `configserverapps_service_blocklists_master` | 71157 |
| `shadowwhisperer_scanners` | 68838 |
| `scriptzteam_tor_snowflake_collector` | 53506 |
| `idleadmin_threatfeed` | 52101 |
| `threat_live` ⭐ | 51487 |
| `dataplane_proto41` ⭐ | 50837 |
| `dataplane_telnetlogin` ⭐ | 48129 |
| `dataplane_dnsrd` ⭐ | 46685 |
| `claudiusdecimius_threatfox` | 46360 |
| `rtbh_com_tr` ⭐ | 42773 |
| `kennybayram_soc_feeds` | 42468 |
| `romain_marcoux` | 40000 |
| `shadowwhisperer_probes` | 39176 |
| `cve_exploit_ips.txt` | 39059 |
| `threatslist_paloalto_edl` ⭐ | 38145 |
| `dataplane_dnsrdany` ⭐ | 36773 |
| `oktayalver_siberkapan_list` | 34833 |
| `hagezi_tif_cdn` | 34725 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `configserverapps_service_blocklists_sip_365d` | 31950 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31935 |
| `cypher139_ipblacklist` | 31621 |
| `configserverapps_service_blocklists_rdp_365d` | 30686 |
| `zerof_ipextractor` | 29581 |
| `configserverapps_service_blocklists_blocklist` | 29289 |
| `cbuijs_hagezi` | 29014 |
| `alsyundawy_mikrotik_blacklist_blocklist` | 26255 |
| `configserverapps_service_blocklists_level2` | 26220 |
| `blocklist_de_export` ⭐ | 25915 |
| `blocklist_de_all` ⭐ | 25915 |
| `freakuency_threatfeed` | 24277 |
| `dataplane_sshclient` ⭐ | 24047 |
| `obarve_rr37_malicious_ip_blocklist` | 23476 |
| `agent6_6_6_wordpress_login_blocklist` | 23426 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21268 |
| `blessedrebus_krawl` | 20944 |
| `nawabs11_terrarium` ⭐ | 20118 |
| `claudiusdecimius_ics_ip` | 19067 |
| `shadowwhisperer_threats` | 18759 |
| `fadouse_c2` | 18411 |
| `alsyundawy_mikrotik_blacklist_ipsum` | 18078 |
| `configserverapps_service_blocklists_level2_v2` | 17981 |
| `c2intel_unverified_30d` | 17483 |
| `configserverapps_service_blocklists_vnc_365d` | 17417 |
| `firehol_level2` ⭐ | 17413 |
| `fadouse_botnet` | 17115 |
| `usom_ips` | 17050 |
| `urlhaus_agh` ⭐ | 17042 |
| `configserverapps_service_blocklists_all` | 16718 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | 16590 |
| `threatview_high_conf` ⭐ | 16590 |
| `theseuss_usom_siber_edl` | 16379 |
| `honigtopf_ips.txt` | 15639 |
| `offensiveaihunter_offensiveaihunter_github_io` | 15265 |
| `configserverapps_service_blocklists_smtp_365d` | 15116 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `enendugodwin_threat_intelligence_platform` | 14444 |
| `kotivahdit_blocklist` ⭐ | 14248 |
| `emth361h_honeypot_iocs` | 13637 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13514 |
| `dataplane_sshpwauth` ⭐ | 12498 |
| `configserverapps_service_blocklists_level3` | 12271 |
| `firehol_level3` ⭐ | 12244 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | 12138 |
| `configserverapps_service_blocklists_level3_v2` | 11916 |
| `cercatrova21_blocklist` | 11275 |
| `herrbischoff_ipbl` | 11091 |
| `dataplane_smtpgreet` | 10600 |
| `fontaine_cloud` | 10007 |
| `reputation_blacklist.txt` | 9981 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9486 |
| `dataplane_dnsversion` ⭐ | 9102 |
| `abuseipdb_score100` ⭐ | 9014 |
| `mutebefehl_honeypot_blocklist` | 8966 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 8874 |
| `crowdsec_ssh` ⭐ | 8866 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | 8690 |
| `pgl_yoyo_adservers` | 8690 |
| `configserverapps_service_blocklists_greylist` | 8603 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | 8504 |
| `viriback_c2` | 8135 |
| `ustc_blacklist` | 7808 |
| `serp07_dude_blacklist` | 7793 |
| `tweetfeed_ips.txt` | 7773 |
| `infosec_tr_usom_ioc_sync` | 7539 |
| `dataplane_sipquery` ⭐ | 7474 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | 7306 |
| `zikmadol_trapline_ioc` ⭐ | 7186 |
| `zikmadol_trapline_ioc_indicators` | 7112 |
| `cbuijs_accomplist_adblock_ip_v2` | 7082 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | 6805 |
| `neo_wabow_security_blocklist` | 6774 |
| `1birdo_lyrebird_intel` ⭐ | 6534 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6341 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5585 |
| `configserverapps_service_blocklists_level4_v2` | 5382 |
| `configserverapps_service_blocklists_all_1d` | 5217 |
| `fadouse_rat` | 4883 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | 4860 |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4843 |
| `dataplane_ntpmode3` | 4822 |
| `ciphercortex_artex_iocs` | 4765 |
| `configserverapps_service_blocklists_blacklist_today` | 4460 |
| `firehol_abusers_1d` ⭐ | 4276 |
| `blocklist_de_ssh` ⭐ | 4181 |
| `interserver` | 4080 |
| `dshield_daily_sources` | 4063 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | 3660 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3603 |
| `romainmarcoux_misc_ip_lists` | 3584 |
| `configserverapps_service_blocklists_telnet_1d` | 3247 |
| `f3csystems` | 2961 |
| `dataplane_vncrfb` ⭐ | 2929 |
| `bsdly_pop3` | 2821 |
| `ipsum_level5` ⭐ | 2592 |
| `blawoblowa_blackened_ip_list` | 2582 |
| `configserverapps_service_blocklists_http_1d` | 2305 |
| `greensnow` ⭐ | 2137 |
| `lelabtechnique_listes` ⭐ | 2006 |
| `fadouse_stealer` | 1903 |
| `rutgers_drop` ⭐ | 1758 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1750 |
| `olizimmermann_decoyra_threatfeed` | 1719 |
| `tn3w_opendata` ⭐ | 1695 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1676 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1474 |
| `infosecuniversity_block_list` | 1447 |
| `dataplane_dnstcp` ⭐ | 1431 |
| `configserverapps_service_blocklists_blocklist_v3` | 1382 |
| `realizelol_torblocklist` | 1369 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1302 |
| `fadouse_loader` | 1223 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `myip_ms` | 1099 |
| `verkombr_block_list_firewalls` | 973 |
| `firehol_webserver` ⭐ | 845 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 828 |
| `binary_defense` ⭐ | 828 |
| `configserverapps_service_blocklists_blocklist_v2` | 790 |
| `dataplane_ntpmode7` ⭐ | 754 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 741 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 736 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 655 |
| `danger_bruteforce` ⭐ | 624 |
| `dataplane_ntpmode6` ⭐ | 621 |
| `bsdly_traplist` | 595 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `et_compromised` ⭐ | 577 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 554 |
| `yanivil_home_threat_feed` | 553 |
| `dataplane_smtpdata` ⭐ | 426 |
| `dataplane_sipregistration` ⭐ | 383 |
| `ddrimus_http_threats` | 361 |
| `fadouse_ransomware` | 356 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 281 |
| `yuexuan_hfish` | 200 |
| `fadouse_worm` | 189 |
| `edanwong_ip_list` | 184 |
| `ipsum_level7` ⭐ | 181 |
| `mannan_adnan_c2_honeypot` | 152 |
| `brandontroidl_blocklist_all_90d_v2` | 119 |
| `c2_iplist` ⭐ | 118 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `securitylist1568_fortigate` | 73 |
| `dataplane_sipinvitation` ⭐ | 69 |
| `turntuptechnologies_iocs` | 52 |
| `greedybear_recur` ⭐ | 0 |
