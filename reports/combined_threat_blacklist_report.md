# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-04 14:41 CET (Europe/Berlin)**
- Feeds gesamt: **123** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11358415** IPs
- Stufe 2 (active, 30T + Conf≥60): **483234** IPs | herausgefiltert: 6728559 zu alt, 607015 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **21**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `anaveragebeing_openshield_blocklists` = `blocklist_net_ua` = `configserverapps_service_blocklists_level4` = `firehol_level4`
  - `binary_defense` = `configserverapps_service_blocklists_blocklist_v2` = `criticalpathsecurity_zeek_intelligence_feeds`
  - `bitwire_outbound` = `configserverapps_service_blocklists_outbound` = `feezony_feezony_ip_outbound_blocklist_split`
  - `blocklist_de_all` = `blocklist_de_export`
  - `cinsarmy` = `cinsscore`
  - `configserverapps_service_blocklists_all` = `configserverapps_service_blocklists_level2_v2` = `firehol_level2`
  - `configserverapps_service_blocklists_blocklist` = `hagezi_tif_cdn`
  - `danger_bruteforce` = `et_compromised`
  - `data_shield_full` = `maximewewer_heimdallblocklists`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `ipsum_master` = `kraloveckey_ipsets_blocklist_ipsum`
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
| `bitwire_ipblocklist` | 3751860 |
| `firehol_anonymous` ⭐ | 2789956 |
| `honeypot_ips.txt` | 2100148 |
| `magicteamc_bad_ips` | 1567064 |
| `bot_detector_blacklist_ipv4.txt` | 1473674 |
| `aptwatcher_aptwatch` | 599242 |
| `ankaboot_source_email_open_data` | 498676 |
| `nerd_bl_scan` | 429250 |
| `isc_webscanner` | 405407 |
| `gazpitchy92_ip_blocklist` | 353210 |
| `configserverapps_service_blocklists_http_365d` | 329849 |
| `sky_poppy_fwfeed` | 308217 |
| `romainmarcoux_aa` | 299992 |
| `romainmarcoux_ab` | 299983 |
| `ufukart_blacklist` | 290623 |
| `configserverapps_service_blocklists_ftp_365d` | 277370 |
| `configserverapps_service_blocklists_telnet_365d` | 246536 |
| `sefinek_malicious` | 231183 |
| `threathive_blocklist` | 204905 |
| `netapi_compromised` | 196795 |
| `anaveragebeing_openshield_blocklists` | 192963 |
| `blocklist_net_ua` ⭐ | 192760 |
| `klonet_it_ip_threat_lists` | 189092 |
| `kraloveckey_ipsets_blocklist_ipsum` | 184367 |
| `ipsum_master` | 184367 |
| `configserverapps_service_blocklists_abusers_30d` | 173402 |
| `abuseipdb_s100_30d` ⭐ | 171400 |
| `nuug_pop3gropers` | 157645 |
| `configserverapps_service_blocklists_level4` | 156156 |
| `configserverapps_service_blocklists_ssh_365d` | 156109 |
| `firehol_level4` | 155923 |
| `armor_64_rosenritter` | 146388 |
| `ultimate_hosts_ips0` | 144542 |
| `cbuijs_accomplist_adblock_ip` | 143020 |
| `bsdly_bruteforcers` | 135420 |
| `nerd_bad_ips_med_conf` | 120726 |
| `configserverapps_service_blocklists_level1` | 120319 |
| `abuseipdb_s100_7d` ⭐ | 118061 |
| `voipbl` | 111822 |
| `romainmarcoux_outgoing_aa` | 111502 |
| `cbuijs_accomplist` | 110703 |
| `maximewewer_heimdallblocklists` | 108314 |
| `data_shield_full` | 108313 |
| `configserverapps_service_blocklists_outbound` | 104073 |
| `bitwire_outbound` ⭐ | 104073 |
| `sky_poppy_recent` | 101235 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | 96983 |
| `feezony_feezony_ip_outbound_blocklist_split` | 95890 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | 92948 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | 89781 |
| `abuseipdb_axllent` | 84262 |
| `nerd_bl_login` | 82647 |
| `configserverapps_service_blocklists_blacklist_all` | 80144 |
| `fadouse_malware` | 76537 |
| `shadowwhisperer_threats_uncl` | 75608 |
| `4ip_high_security` | 70788 |
| `configserverapps_service_blocklists_master` | 70773 |
| `shadowwhisperer_scanners` | 68859 |
| `netmountains_blocklist` | 68545 |
| `scriptzteam_tor_snowflake_collector` | 58223 |
| `threat_live` ⭐ | 52451 |
| `idleadmin_threatfeed` | 52101 |
| `dataplane_proto41` ⭐ | 50535 |
| `dataplane_telnetlogin` ⭐ | 48477 |
| `claudiusdecimius_threatfox` | 47672 |
| `dataplane_dnsrd` ⭐ | 46891 |
| `rtbh_com_tr` ⭐ | 43069 |
| `cve_exploit_ips.txt` | 40246 |
| `romain_marcoux` | 40000 |
| `kennybayram_soc_feeds` | 39305 |
| `shadowwhisperer_probes` | 39136 |
| `threatslist_paloalto_edl` ⭐ | 38837 |
| `dataplane_dnsrdany` ⭐ | 36774 |
| `hagezi_tif_cdn` | 34970 |
| `oktayalver_siberkapan_list` | 34588 |
| `criticalpathsecurity_public_intelligence_feeds` | 32773 |
| `configserverapps_service_blocklists_sip_365d` | 32491 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 31735 |
| `cypher139_ipblacklist` | 31690 |
| `configserverapps_service_blocklists_rdp_365d` | 30936 |
| `cbuijs_hagezi` | 29119 |
| `configserverapps_service_blocklists_blocklist` | 28770 |
| `zerof_ipextractor` | 28184 |
| `configserverapps_service_blocklists_level2` | 25789 |
| `freakuency_threatfeed` | 24331 |
| `dataplane_sshclient` ⭐ | 23739 |
| `agent6_6_6_wordpress_login_blocklist` | 23427 |
| `obarve_rr37_malicious_ip_blocklist` | 23378 |
| `alsyundawy_mikrotik_blacklist_blocklist` | 22954 |
| `blocklist_de_all` ⭐ | 22867 |
| `blocklist_de_export` ⭐ | 22835 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `runtechx_dns_runtech_ao` | 21336 |
| `blessedrebus_krawl` | 20944 |
| `nawabs11_terrarium` ⭐ | 20517 |
| `shadowwhisperer_threats` | 19352 |
| `claudiusdecimius_ics_ip` | 19092 |
| `fadouse_c2` | 18561 |
| `alsyundawy_mikrotik_blacklist_ipsum` | 18078 |
| `c2intel_unverified_30d` | 17556 |
| `configserverapps_service_blocklists_vnc_365d` | 17548 |
| `urlhaus_agh` ⭐ | 17314 |
| `fadouse_botnet` | 17271 |
| `usom_ips` | 17069 |
| `honigtopf_ips.txt` | 16667 |
| `theseuss_usom_siber_edl` | 16419 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | 15869 |
| `threatview_high_conf` ⭐ | 15869 |
| `offensiveaihunter_offensiveaihunter_github_io` | 15265 |
| `configserverapps_service_blocklists_smtp_365d` | 15248 |
| `configserverapps_service_blocklists_level2_v2` | 15193 |
| `firehol_level2` ⭐ | 15099 |
| `cinsarmy` ⭐ | 15000 |
| `cinsscore` ⭐ | 15000 |
| `enendugodwin_threat_intelligence_platform` | 14532 |
| `emth361h_honeypot_iocs` | 13895 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13859 |
| `configserverapps_service_blocklists_all` | 13806 |
| `kotivahdit_blocklist` ⭐ | 12979 |
| `firehol_level3` ⭐ | 12534 |
| `configserverapps_service_blocklists_level3` | 12494 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | 12360 |
| `dataplane_sshpwauth` ⭐ | 12336 |
| `configserverapps_service_blocklists_level3_v2` | 11343 |
| `herrbischoff_ipbl` | 10781 |
| `dataplane_smtpgreet` | 10680 |
| `fontaine_cloud` | 10304 |
| `reputation_blacklist.txt` | 9978 |
| `dataplane_dnsversion` ⭐ | 9326 |
| `cercatrova21_blocklist` | 9227 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9131 |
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
| `serp07_dude_blacklist` | 7851 |
| `tweetfeed_ips.txt` | 7807 |
| `infosec_tr_usom_ioc_sync` | 7632 |
| `dataplane_sipquery` ⭐ | 7516 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | 7377 |
| `zikmadol_trapline_ioc` ⭐ | 7295 |
| `zikmadol_trapline_ioc_indicators` | 7213 |
| `neo_wabow_security_blocklist` | 6795 |
| `ustc_blacklist` | 6739 |
| `1birdo_lyrebird_intel` ⭐ | 6373 |
| `cbuijs_accomplist_adblock_ip_v2` | 6360 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 6332 |
| `mutebefehl_honeypot_blocklist_medium` | 5843 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 5663 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `configserverapps_service_blocklists_level4_v2` | 5308 |
| `configserverapps_service_blocklists_all_1d` | 5293 |
| `dataplane_ntpmode3` | 4995 |
| `fadouse_rat` | 4909 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | 4868 |
| `navaneethkrishnan1_tw_threatfox_iocs` | 4843 |
| `ciphercortex_artex_iocs` | 4772 |
| `interserver` | 4251 |
| `blocklist_de_ssh` ⭐ | 4172 |
| `firehol_abusers_1d` ⭐ | 4129 |
| `dshield_daily_sources` | 4101 |
| `configserverapps_service_blocklists_blacklist_today` | 3695 |
| `romainmarcoux_misc_ip_lists` | 3584 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | 3440 |
| `neo_wabow_security_blocklist_waf_blocklist` | 3420 |
| `bsdly_pop3` | 3303 |
| `dataplane_vncrfb` ⭐ | 3072 |
| `configserverapps_service_blocklists_telnet_1d` | 3037 |
| `f3csystems` | 2962 |
| `configserverapps_service_blocklists_http_1d` | 2763 |
| `blawoblowa_blackened_ip_list` | 2620 |
| `ipsum_level5` ⭐ | 2436 |
| `greensnow` ⭐ | 1946 |
| `lelabtechnique_listes` ⭐ | 1930 |
| `fadouse_stealer` | 1908 |
| `rutgers_drop` ⭐ | 1771 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | 1753 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 1729 |
| `olizimmermann_decoyra_threatfeed` | 1722 |
| `configserverapps_service_blocklists_blocklist_v3` | 1475 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | 1469 |
| `infosecuniversity_block_list` | 1448 |
| `realizelol_torblocklist` | 1374 |
| `fadouse_loader` | 1374 |
| `dataplane_dnstcp` ⭐ | 1371 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1166 |
| `kraloveckey_ipsets_blocklist_sblam` | 1162 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `myip_ms` | 1099 |
| `verkombr_block_list_firewalls` | 1021 |
| `firehol_webserver` ⭐ | 845 |
| `dataplane_ntpmode7` ⭐ | 747 |
| `criticalpathsecurity_zeek_intelligence_feeds` | 726 |
| `binary_defense` ⭐ | 726 |
| `configserverapps_service_blocklists_blocklist_v2` | 686 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 656 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 653 |
| `danger_bruteforce` ⭐ | 630 |
| `et_compromised` ⭐ | 622 |
| `dataplane_ntpmode6` ⭐ | 619 |
| `bsdly_traplist` | 609 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | 584 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 576 |
| `yanivil_home_threat_feed` | 555 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 500 |
| `dataplane_sipregistration` ⭐ | 412 |
| `dataplane_smtpdata` ⭐ | 403 |
| `fadouse_ransomware` | 356 |
| `ddrimus_http_threats` | 355 |
| `hezhidong_scanguard` ⭐ | 323 |
| `brandontroidl_blocklist_all_90d_v2` | 297 |
| `blocklist_de_strongips` ⭐ | 280 |
| `edanwong_ip_list` | 191 |
| `fadouse_worm` | 190 |
| `yuexuan_hfish` | 166 |
| `mannan_adnan_c2_honeypot` | 152 |
| `c2_iplist` ⭐ | 119 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `ipsum_level7` ⭐ | 113 |
| `securitylist1568_fortigate` | 73 |
| `dataplane_sipinvitation` ⭐ | 66 |
| `turntuptechnologies_iocs` | 30 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
