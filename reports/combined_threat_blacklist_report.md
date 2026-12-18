# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-18 01:02 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11338131** IPs
- Stufe 2 (active, 30T + Conf≥60): **584391** IPs | herausgefiltert: 6810954 zu alt, 497033 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export` = `zerof_ipextractor`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsversion`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `kotivahdit_blocklist` = `kotivahdit_blocklist_ipv4_high_7d`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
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
| `bitwire_ipblocklist` | 3762086 |
| `firehol_anonymous` ⭐ | 2831771 |
| `honeypot_ips.txt` | 2094377 |
| `magicteamc_bad_ips` | 1613874 |
| `bot_detector_blacklist_ipv4.txt` | 1123856 |
| `socwexler_iocswexler` | 1007279 |
| `aptwatcher_aptwatch` | 595184 |
| `ankaboot_source_email_open_data` | 495900 |
| `risaro_checkrkn` | 482900 |
| `honigtopf_2` | 456761 |
| `isc_webscanner` | 432416 |
| `risaro_checkrkn_blocklist` | 431883 |
| `arnsec_cti_feed_black_list` | 419248 |
| `gazpitchy92_ip_blocklist` | 385398 |
| `nerd_bl_scan` | 376479 |
| `lokadns_tik` | 361457 |
| `configserverapps_service_blocklists_http_365d` | 353976 |
| `threathive_blocklist` | 320397 |
| `sky_poppy_fwfeed` | 320076 |
| `romainmarcoux_aa` | 299996 |
| `romainmarcoux_ab` | 299988 |
| `configserverapps_service_blocklists_ftp_365d` | 278423 |
| `ufukart_blacklist` | 270531 |
| `configserverapps_service_blocklists_telnet_365d` | 257420 |
| `sefinek_malicious` | 232144 |
| `stamparm_c2_ips` | 211430 |
| `netapi_compromised` | 204292 |
| `blocklist_net_ua` ⭐ | 202010 |
| `armor_64_rosenritter` | 198147 |
| `abuseipdb_s100_30d` ⭐ | 190630 |
| `configserverapps_service_blocklists_ssh_365d` | 175263 |
| `configserverapps_service_blocklists_blocklist_full` | 174798 |
| `configserverapps_service_blocklists_abusers_30d` | 169622 |
| `firehol_level4` | 162521 |
| `nuug_pop3gropers` | 157855 |
| `nerd_bl_login` | 153465 |
| `ipsum_master` | 150467 |
| `nerd_bad_ips_med_conf` | 145942 |
| `ultimate_hosts_ips0` | 144534 |
| `bsdly_bruteforcers` | 137492 |
| `abuseipdb_s100_7d` ⭐ | 125993 |
| `romainmarcoux_outgoing_aa` | 122576 |
| `voipbl` | 117918 |
| `bitwire_outbound` ⭐ | 115740 |
| `cbuijs_accomplist` | 110726 |
| `data_shield_full` | 109596 |
| `shadowwhisperer_threats_uncl` | 98358 |
| `scriptzteam_tor_snowflake_collector` | 96298 |
| `sky_poppy_recent` | 86435 |
| `abuseipdb_axllent` | 85119 |
| `fadouse_malware` | 78646 |
| `4ip_high_security` | 77019 |
| `configserverapps_service_blocklists_blacklist_all` | 74460 |
| `shadowwhisperer_scanners` | 70433 |
| `netmountains_blocklist` | 69696 |
| `claudiusdecimius_threatfox` | 59591 |
| `dhrinkino_honeysec` | 59442 |
| `mead_informatica_ioc` | 56744 |
| `webgenium_blacklist` | 54536 |
| `cve_exploit_ips.txt` | 51722 |
| `akedasbt_ioc` | 51579 |
| `dataplane_proto41` ⭐ | 50072 |
| `liderredcro_ip_black_list` | 46950 |
| `rtbh_com_tr` ⭐ | 44801 |
| `razorlabs_blacklist` | 43513 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `threatslist_paloalto_edl` ⭐ | 42105 |
| `dataplane_telnetlogin` ⭐ | 41644 |
| `romain_marcoux` | 40000 |
| `knock_knock_month` | 38327 |
| `hagezi_tif_cdn` | 37052 |
| `configserverapps_service_blocklists_sip_365d` | 36839 |
| `shadowwhisperer_probes` | 36113 |
| `bancodebogotaint_blacklist` | 35848 |
| `oktayalver_siberkapan_list` | 34773 |
| `configserverapps_service_blocklists_rdp_365d` | 33508 |
| `criticalpathsecurity_public_intelligence_feeds` | 32797 |
| `cypher139_ipblacklist` | 32185 |
| `zerof_ipextractor` | 30841 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `threat_live` ⭐ | 30583 |
| `blocklist_de_export` ⭐ | 26272 |
| `blocklist_de_all` ⭐ | 26263 |
| `bgrimm_github_cybersec_ioc` | 26121 |
| `freakuency_threatfeed` | 25478 |
| `dataplane_sshclient` ⭐ | 24358 |
| `agent6_6_6_wordpress_login_blocklist` | 23478 |
| `agp_inf_rst_public` | 22854 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `beartester34_bearbuilds_honeynet` | 22129 |
| `c2intel_unverified_30d` | 22065 |
| `offensiveaihunter_offensiveaihunter_github_io` | 21677 |
| `runtechx_dns_runtech_ao` | 21372 |
| `honigtopf_ips.txt` | 21049 |
| `fadouse_c2` | 20275 |
| `shadowwhisperer_threats` | 19961 |
| `claudiusdecimius_ics_ip` | 19324 |
| `usom_ips` | 19098 |
| `fadouse_botnet` | 18835 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18730 |
| `firehol_level2` ⭐ | 18694 |
| `configserverapps_service_blocklists_vnc_365d` | 18648 |
| `urlhaus_agh` ⭐ | 17929 |
| `threatview_high_conf` ⭐ | 17070 |
| `configserverapps_service_blocklists_smtp_365d` | 17010 |
| `secopsovl_ioc` | 16850 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `jmobastos_bug_free_broccoli` | 15430 |
| `emth361h_honeypot_iocs` | 15329 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `firehol_level3` ⭐ | 14776 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13936 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `tuckernet_blocklists_tor_ip` | 12717 |
| `enapor_fortigate_feeds` | 12695 |
| `dataplane_dnsrd` ⭐ | 12485 |
| `dataplane_smtpgreet` | 12188 |
| `auss_knf_ioc_blocklist` | 11840 |
| `cercatrova21_blocklist` | 11709 |
| `dataplane_sshpwauth` ⭐ | 11566 |
| `redinheaven_ssh_tarpit_blocklist` | 11501 |
| `herrbischoff_ipbl` | 11139 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11080 |
| `reputation_blacklist.txt` | 9991 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `reportedip_reportedip_blacklist` | 9847 |
| `dataplane_dnsversion` ⭐ | 9768 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9457 |
| `blu_teams_bloqueos` | 9205 |
| `kotivahdit_blocklist_ipv4_high_7d` | 9072 |
| `lycosa9527_mindgraph` | 8930 |
| `abuseipdb_score100` ⭐ | 8878 |
| `si_infra_blocklist` | 8812 |
| `fontaine_cloud` | 8792 |
| `crowdsec_ssh` ⭐ | 8739 |
| `pgl_yoyo_adservers` | 8664 |
| `zikmadol_trapline_ioc` ⭐ | 8476 |
| `serp07_dude_blacklist` | 8374 |
| `zikmadol_trapline_ioc_indicators` | 8311 |
| `interserver` | 8306 |
| `ustc_blacklist` | 8251 |
| `viriback_c2` | 8136 |
| `kpnsec_iplist` | 8100 |
| `tweetfeed_ips.txt` | 8012 |
| `proshiba_research_bench` | 7995 |
| `cbuijs_accomplist_adblock_ip_v2` | 7874 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7084 |
| `cloudlvadmin_alert_cert_il` | 7073 |
| `neo_wabow_security_blocklist` | 6845 |
| `oneoncologyit_palo_alto___blocklist` | 6792 |
| `blawoblowa_blackened_ip_list` | 6358 |
| `1birdo_lyrebird_intel` ⭐ | 6317 |
| `araskargo_ioas` | 6289 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6143 |
| `lithographic_communications_pfsense_blocklist` | 5977 |
| `ozuedu_blacklist_txt` | 5881 |
| `configserverapps_service_blocklists_highrisk` | 5631 |
| `verkombr_block_list_firewalls` | 5598 |
| `bsdly_pop3` | 5169 |
| `fadouse_rat` | 5149 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `devil6_badips` | 5051 |
| `dataplane_ntpmode3` | 5009 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 4887 |
| `zcsoc_az_zal_blocklist` | 4785 |
| `blocklist_de_ssh` ⭐ | 4609 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4321 |
| `ipsum_level5` ⭐ | 4041 |
| `dshield_daily_sources` | 4015 |
| `adriyansyah_mf_threat_intel` | 3885 |
| `f3csystems` | 3175 |
| `malwareontap_malwareontap_iocs` | 3160 |
| `firehol_abusers_1d` ⭐ | 3142 |
| `dataplane_vncrfb` ⭐ | 3049 |
| `nasbmss_nasb_ip_blocking_list` | 2785 |
| `greensnow` ⭐ | 2645 |
| `proofsoc_iocs` | 2538 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2309 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2169 |
| `tsg_netsec_public_fgt_repo` | 2139 |
| `cristianmvper_forti_blacklists` | 2122 |
| `pourih_pfs_servers_list` | 2045 |
| `fadouse_stealer` | 2009 |
| `danger_bruteforce` ⭐ | 1819 |
| `axians_support_fw_blocklist` | 1817 |
| `et_compromised` ⭐ | 1790 |
| `ssgsir_ssgs_zararl__ips` | 1741 |
| `antanagit_antana_blacklist_ip` | 1739 |
| `rutgers_drop` ⭐ | 1702 |
| `dataplane_dnsrdany` ⭐ | 1662 |
| `fadouse_loader` | 1542 |
| `binary_defense` ⭐ | 1509 |
| `infosecuniversity_block_list` | 1471 |
| `tkolaski_ans_blocked` | 1389 |
| `dataplane_dnstcp` ⭐ | 1377 |
| `raven_gt_ai_agent_attack_signatures` | 1156 |
| `secarchferraroby00_kimengine_threat_feeds` | 1034 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 922 |
| `duesky_blocklist` | 888 |
| `dataplane_ntpmode7` ⭐ | 855 |
| `infra_infinetworks_badip` | 763 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 662 |
| `vituperative_i2pplus` | 643 |
| `dataplane_ntpmode6` ⭐ | 618 |
| `bsdly_traplist` | 617 |
| `lelabtechnique_listes` ⭐ | 543 |
| `carebigon_threat_feeds_iocs` | 496 |
| `fauzan_ship_it_brengsek_ip` | 496 |
| `itsecuser1_bmblocklistioa` | 461 |
| `dataplane_smtpdata` ⭐ | 419 |
| `gennadii75_sml_network_v2` | 413 |
| `lffdll_mikrotik` | 410 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 408 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 406 |
| `inversetangent_honeypot_lab` | 404 |
| `ipsum_level7` ⭐ | 395 |
| `dataplane_sipregistration` ⭐ | 392 |
| `chawkr_iocs` | 378 |
| `fadouse_ransomware` | 362 |
| `kubehive_net_blocklists` | 357 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 346 |
| `ddrimus_http_threats` | 341 |
| `hezhidong_scanguard` ⭐ | 323 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 312 |
| `pebblehost_hunter` | 285 |
| `blocklist_de_strongips` ⭐ | 267 |
| `olizimmermann_decoyra_threatfeed` | 250 |
| `edanwong_ip_list` | 242 |
| `germanyague_blocklist` | 219 |
| `itorizinsumit01_spec_malicious_ip` | 216 |
| `ps1985sw_blocklists` | 215 |
| `yuexuan_hfish` | 210 |
| `fadouse_worm` | 202 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `mannan_adnan_c2_honeypot` | 152 |
| `redblue232_threat_feed_publisher` | 137 |
| `zabbixsti_ips` | 124 |
| `cbuijs_accomplist_adblock_ip_v3` | 113 |
| `chezokid44_ip_block_list` | 113 |
| `rohan1252030019_netizen_ram_antivirus` | 100 |
| `c2_iplist` ⭐ | 94 |
| `securitylist1568_fortigate` | 78 |
| `codingwithitrik_itrik_ip_reputation_checking` | 73 |
| `dataplane_sipinvitation` ⭐ | 68 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 63 |
| `dkt69_storage` | 58 |
| `teohumble1_teohumble` | 51 |
| `turntuptechnologies_iocs` | 18 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 0 |
