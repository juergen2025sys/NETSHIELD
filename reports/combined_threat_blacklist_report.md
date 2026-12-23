# Combined Threat Blacklist Report

- Aktualisiert: **2026-12-23 16:58 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **11477236** IPs
- Stufe 2 (active, 30T + Conf≥60): **620068** IPs | herausgefiltert: 6823491 zu alt, 556934 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **11**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `blocklist_net_ua` = `firehol_level4`
  - `cinsarmy` = `cinsscore`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `risaro_checkrkn` = `risaro_checkrkn_blocklist`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `hezhidong_scanguard` | eingefroren seit 21 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3757636 |
| `firehol_anonymous` ⭐ | 2825116 |
| `honeypot_ips.txt` | 2154248 |
| `magicteamc_bad_ips` | 1646810 |
| `bot_detector_blacklist_ipv4.txt` | 1266324 |
| `socwexler_iocswexler` | 1024903 |
| `aptwatcher_aptwatch` | 601350 |
| `risaro_checkrkn` | 539571 |
| `ankaboot_source_email_open_data` | 495706 |
| `honigtopf_2` | 483810 |
| `risaro_checkrkn_blocklist` | 469987 |
| `isc_webscanner` | 431135 |
| `arnsec_cti_feed_black_list` | 426063 |
| `gazpitchy92_ip_blocklist` | 395341 |
| `nerd_bl_scan` | 381242 |
| `configserverapps_service_blocklists_http_365d` | 368335 |
| `sky_poppy_fwfeed` | 322622 |
| `threathive_blocklist` | 303056 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299989 |
| `configserverapps_service_blocklists_ftp_365d` | 278863 |
| `ufukart_blacklist` | 278267 |
| `configserverapps_service_blocklists_telnet_365d` | 262648 |
| `sefinek_malicious` | 232798 |
| `stamparm_c2_ips` | 215487 |
| `netapi_compromised` | 212535 |
| `armor_64_rosenritter` | 212310 |
| `blocklist_net_ua` ⭐ | 204341 |
| `abuseipdb_s100_30d` ⭐ | 196427 |
| `configserverapps_service_blocklists_ssh_365d` | 184673 |
| `configserverapps_service_blocklists_abusers_30d` | 168856 |
| `firehol_level4` | 164733 |
| `nuug_pop3gropers` | 157904 |
| `ipsum_master` | 156132 |
| `nerd_bl_login` | 152604 |
| `nerd_bad_ips_med_conf` | 147634 |
| `ultimate_hosts_ips0` | 144535 |
| `bsdly_bruteforcers` | 140555 |
| `abuseipdb_s100_7d` ⭐ | 131631 |
| `romainmarcoux_outgoing_aa` | 131069 |
| `bitwire_outbound` ⭐ | 123054 |
| `voipbl` | 118814 |
| `data_shield_full` | 114015 |
| `cbuijs_accomplist` | 111065 |
| `scriptzteam_tor_snowflake_collector` | 104614 |
| `shadowwhisperer_threats_uncl` | 99924 |
| `abuseipdb_axllent` | 86117 |
| `sky_poppy_recent` | 80415 |
| `4ip_high_security` | 79313 |
| `fadouse_malware` | 79300 |
| `configserverapps_service_blocklists_blacklist_all` | 75204 |
| `netmountains_blocklist` | 73254 |
| `shadowwhisperer_scanners` | 70526 |
| `akedasbt_ioc` | 68957 |
| `claudiusdecimius_threatfox` | 63285 |
| `dhrinkino_honeysec` | 60158 |
| `kyos0109_bad_bad_ips` | 59941 |
| `mead_informatica_ioc` | 57819 |
| `cve_exploit_ips.txt` | 55792 |
| `webgenium_blacklist` | 50553 |
| `dataplane_proto41` ⭐ | 49999 |
| `rtbh_com_tr` ⭐ | 49049 |
| `safe_decision_blocked_ips` | 48495 |
| `liderredcro_ip_black_list` | 46950 |
| `threatslist_paloalto_edl` ⭐ | 45137 |
| `razorlabs_blacklist` | 44058 |
| `liderredcro_ip_black_list_argus_ips_threat` | 43484 |
| `romain_marcoux` | 40000 |
| `dataplane_telnetlogin` ⭐ | 39001 |
| `knock_knock_month` | 38008 |
| `hagezi_tif_cdn` | 37775 |
| `configserverapps_service_blocklists_sip_365d` | 37765 |
| `zerof_ipextractor` | 36672 |
| `shadowwhisperer_probes` | 36178 |
| `bancodebogotaint_blacklist` | 35907 |
| `configserverapps_service_blocklists_rdp_365d` | 34654 |
| `criticalpathsecurity_public_intelligence_feeds` | 32815 |
| `cypher139_ipblacklist` | 32579 |
| `threat_live` ⭐ | 32125 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `sykt_org_threat_ip_list` | 30316 |
| `blocklist_de_all` ⭐ | 29730 |
| `blocklist_de_export` ⭐ | 29730 |
| `interserver` | 28561 |
| `freakuency_threatfeed` | 27371 |
| `dataplane_sshclient` ⭐ | 27042 |
| `bgrimm_github_cybersec_ioc` | 26962 |
| `agent6_6_6_wordpress_login_blocklist` | 23485 |
| `agp_inf_rst_public` | 23306 |
| `offensiveaihunter_offensiveaihunter_github_io` | 23052 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `firehol_level2` ⭐ | 21166 |
| `fadouse_c2` | 20626 |
| `c2intel_unverified_30d` | 20624 |
| `oktayalver_siberkapan_list` | 20515 |
| `threatview_high_conf` ⭐ | 19688 |
| `claudiusdecimius_ics_ip` | 19500 |
| `shadowwhisperer_threats` | 19426 |
| `usom_ips` | 19334 |
| `fadouse_botnet` | 19202 |
| `configserverapps_service_blocklists_vnc_365d` | 19080 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18903 |
| `urlhaus_agh` ⭐ | 18476 |
| `honigtopf_ips.txt` | 18307 |
| `configserverapps_service_blocklists_smtp_365d` | 17365 |
| `secopsovl_ioc` | 16865 |
| `emth361h_honeypot_iocs` | 16150 |
| `jmobastos_bug_free_broccoli` | 15615 |
| `cinsarmy` ⭐ | 14999 |
| `cinsscore` ⭐ | 14999 |
| `dataplane_sshpwauth` ⭐ | 14115 |
| `firehol_level3` ⭐ | 14024 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13966 |
| `tuckernet_blocklists_tor_ip` | 13234 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `dataplane_smtpgreet` | 12812 |
| `enapor_fortigate_feeds` | 12696 |
| `auss_knf_ioc_blocklist` | 11840 |
| `heinsen_it_blocklist` | 11661 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11384 |
| `herrbischoff_ipbl` | 11283 |
| `dataplane_dnsrd` ⭐ | 11135 |
| `cercatrova21_blocklist` | 10853 |
| `dataplane_dnsversion` ⭐ | 10288 |
| `reputation_blacklist.txt` | 9990 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `cybersecuritymsip_threat_intelligence` | 9767 |
| `l4ys0n_my_public_blacklist` | 9535 |
| `blu_teams_bloqueos` | 9205 |
| `ustc_blacklist` | 9183 |
| `zikmadol_trapline_ioc` ⭐ | 9173 |
| `mutebefehl_honeypot_blocklist` | 9025 |
| `abuseipdb_score100` ⭐ | 9010 |
| `zikmadol_trapline_ioc_indicators` | 8983 |
| `araskargo_ioas` | 8971 |
| `crowdsec_ssh` ⭐ | 8830 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `pgl_yoyo_adservers` | 8664 |
| `serp07_dude_blacklist` | 8634 |
| `icdat30s_paloalto_edl` | 8528 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | 8481 |
| `tweetfeed_ips.txt` | 8238 |
| `kpnsec_iplist` | 8230 |
| `proshiba_research_bench` | 8167 |
| `viriback_c2` | 8149 |
| `cbuijs_accomplist_adblock_ip_v2` | 7883 |
| `felixforsman_honeynet_threat_hunting` | 7334 |
| `dataplane_sipquery` ⭐ | 7262 |
| `blawoblowa_blackened_ip_list` | 7090 |
| `cloudlvadmin_alert_cert_il` | 7089 |
| `neo_wabow_security_blocklist` | 6902 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6389 |
| `1birdo_lyrebird_intel` ⭐ | 6288 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5938 |
| `verkombr_block_list_firewalls` | 5710 |
| `dataplane_ntpmode3` | 5462 |
| `devil6_badips` | 5380 |
| `bsdly_pop3` | 5332 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5308 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `fadouse_rat` | 5253 |
| `itsecops_groms_external_blocklist_feeds` | 5061 |
| `blocklist_de_ssh` ⭐ | 4944 |
| `pourih_pfs_servers_list` | 4877 |
| `zcsoc_az_zal_blocklist` | 4787 |
| `globus_intr_lists` | 4589 |
| `goredhell_blacklisted_ips` | 4325 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3891 |
| `ipsum_level5` ⭐ | 3866 |
| `dshield_daily_sources` | 3539 |
| `binary_defense` ⭐ | 3534 |
| `firehol_abusers_1d` ⭐ | 3237 |
| `f3csystems` | 3185 |
| `webcor_wb_ti_repo` | 3126 |
| `dataplane_vncrfb` ⭐ | 3091 |
| `bobcom2_hestia_trap_catches` | 2979 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2567 |
| `proofsoc_iocs` | 2566 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2298 |
| `greensnow` ⭐ | 2212 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `cristianmvper_forti_blacklists` | 2135 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2052 |
| `axians_support_fw_blocklist` | 1980 |
| `rutgers_drop` ⭐ | 1932 |
| `danger_bruteforce` ⭐ | 1900 |
| `antanagit_antana_blacklist_ip` | 1869 |
| `et_compromised` ⭐ | 1845 |
| `ssgsir_ssgs_zararl__ips` | 1773 |
| `fadouse_loader` | 1723 |
| `infosecuniversity_block_list` | 1482 |
| `dataplane_dnstcp` ⭐ | 1453 |
| `tkolaski_ans_blocked` | 1396 |
| `secarchferraroby00_kimengine_threat_feeds` | 1062 |
| `duesky_blocklist` | 1002 |
| `shofu_ipfeeds_ipfeeds` | 911 |
| `dataplane_ntpmode7` ⭐ | 819 |
| `infra_infinetworks_badip` | 778 |
| `facialwash_repot` | 733 |
| `yanivil_home_threat_feed` | 725 |
| `lelabtechnique_listes` ⭐ | 645 |
| `vituperative_i2pplus` | 637 |
| `itsecuser1_bmblocklistioa` | 620 |
| `dataplane_ntpmode6` ⭐ | 600 |
| `fauzan_ship_it_brengsek_ip` | 570 |
| `bsdly_traplist` | 568 |
| `gennadii75_sml_network_v2` | 493 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 481 |
| `olizimmermann_decoyra_threatfeed` | 475 |
| `kubehive_net_blocklists` | 471 |
| `lffdll_mikrotik` | 431 |
| `dataplane_dnsrdany` ⭐ | 403 |
| `ipsum_level7` ⭐ | 402 |
| `dataplane_smtpdata` ⭐ | 394 |
| `fadouse_ransomware` | 365 |
| `dataplane_sipregistration` ⭐ | 362 |
| `ddrimus_http_threats` | 349 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `hezhidong_scanguard` ⭐ | 323 |
| `germanyague_blocklist` | 314 |
| `chezokid44_ip_block_list` | 307 |
| `blocklist_de_strongips` ⭐ | 286 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 276 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 273 |
| `edanwong_ip_list` | 270 |
| `itorizinsumit01_spec_malicious_ip` | 252 |
| `yuexuan_hfish` | 226 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 221 |
| `pebblehost_hunter` | 218 |
| `ps1985sw_blocklists` | 215 |
| `fadouse_worm` | 207 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 204 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `demonrok_fail2ban_blacklist` | 190 |
| `universalsewingsupply_ip_blocklist` | 182 |
| `redblue232_threat_feed_publisher` | 180 |
| `c2_iplist` ⭐ | 106 |
| `dataplane_sipinvitation` ⭐ | 91 |
| `securitylist1568_fortigate` | 75 |
| `teohumble1_teohumble` | 69 |
| `dkt69_storage` | 61 |
| `turntuptechnologies_iocs` | 58 |
| `carebigon_threat_feeds_iocs` | 45 |
| `bnlktm_ipblock` | 1 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
