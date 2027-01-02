# Combined Threat Blacklist Report

- Aktualisiert: **2027-01-02 12:24 CET (Europe/Berlin)**
- Feeds gesamt: **124** (davon 6 lokale Sub-Workflow-Feeds)
- Stufe 1 (combined): **12207718** IPs
- Stufe 2 (active, 30T + Conf≥60): **511362** IPs | herausgefiltert: 6843050 zu alt, 698142 Score<60
- Abgelaufen & entfernt: **0**
- Spiegel-Familien (zaehlen als 1 Quelle): **9**
  - `abuseipdb_axllent` = `abuseipdb_s100_30d` = `abuseipdb_s100_7d`
  - `blocklist_de_all` = `blocklist_de_export`
  - `danger_bruteforce` = `et_compromised`
  - `dataplane_dnsrd` = `dataplane_dnsrdany`
  - `dataplane_sshclient` = `dataplane_sshpwauth`
  - `emth361h_honeypot_iocs` = `emth361h_honeypot_iocs_blocklist_high`
  - `fadouse_botnet` = `fadouse_c2` = `fadouse_malware`
  - `nawabs11_terrarium` = `nawabs11_terrarium_ssh_bruteforce`
  - `zikmadol_trapline_ioc` = `zikmadol_trapline_ioc_indicators`

## ⚠️ Quarantaene – bitte von Hand aus SOURCES entfernen

Diese Feeds sind eingefroren (≥21 Tage unveraendert) oder tot. Ihre Treffer zaehlen automatisch nicht mehr. Taut ein Feed wieder auf, zaehlt er von selbst wieder.

| Feed | Grund | URL |
|---|---|---|
| `hezhidong_scanguard` | eingefroren seit 31 Tagen | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `kotivahdit_blocklist` | eingefroren seit 27 Tagen | https://raw.githubusercontent.com/kotivahdit/blocklist/HEAD/ipv4-all-7d.csv |
| `tn3w_opendata` | tot (Monitor: wiederholt nicht erreichbar) | https://github.com/tn3w/opendata/releases/download/data/abuse.tsv |
| `toxyl_ossh_swarm_wordlists` | eingefroren seit 24 Tagen | https://raw.githubusercontent.com/toxyl/ossh-swarm-wordlists/HEAD/hosts-3m.txt |

## Feed-Statistik

| Feed | IPs |
|---|---:|
| `bitwire_ipblocklist` | 3798374 |
| `firehol_anonymous` ⭐ | 2850932 |
| `honeypot_ips.txt` | 2172707 |
| `magicteamc_bad_ips` | 1678506 |
| `socwexler_iocswexler` | 1047404 |
| `bot_detector_blacklist_ipv4.txt` | 1023475 |
| `risaro_checkrkn` | 629417 |
| `aptwatcher_aptwatch` | 596724 |
| `hydraraptor81_blocklistv4_ip_000` | 572226 |
| `risaro_checkrkn_blocklist` | 557223 |
| `ankaboot_source_email_open_data` | 494905 |
| `isc_webscanner` | 451251 |
| `hydraraptor81_blocklistv4` | 445856 |
| `arnsec_cti_feed_black_list` | 432609 |
| `gazpitchy92_ip_blocklist` | 400515 |
| `configserverapps_service_blocklists_http_365d` | 384790 |
| `nerd_bl_scan` | 365348 |
| `threathive_blocklist` | 350145 |
| `sky_poppy_fwfeed` | 326664 |
| `honigtopf_2` | 315288 |
| `romainmarcoux_aa` | 299995 |
| `romainmarcoux_ab` | 299993 |
| `ufukart_blacklist` | 299515 |
| `configserverapps_service_blocklists_ftp_365d` | 279565 |
| `configserverapps_service_blocklists_telnet_365d` | 270680 |
| `sefinek_malicious` | 233702 |
| `blocklist_net_ua` ⭐ | 212736 |
| `abuseipdb_s100_30d` ⭐ | 203466 |
| `configserverapps_service_blocklists_ssh_365d` | 200185 |
| `netapi_compromised` | 195666 |
| `ipsum_master` | 173164 |
| `firehol_level4` | 168952 |
| `configserverapps_service_blocklists_abusers_30d` | 168947 |
| `stamparm_c2_ips` | 166999 |
| `nerd_bad_ips_med_conf` | 159642 |
| `nuug_pop3gropers` | 157991 |
| `ultimate_hosts_ips0` | 144534 |
| `nerd_bl_login` | 140298 |
| `abuseipdb_s100_7d` ⭐ | 132248 |
| `romainmarcoux_outgoing_aa` | 131070 |
| `scriptzteam_tor_snowflake_collector` | 123134 |
| `bitwire_outbound` ⭐ | 122556 |
| `voipbl` | 122188 |
| `data_shield_full` | 118269 |
| `cbuijs_accomplist` | 111717 |
| `shadowwhisperer_threats_uncl` | 108702 |
| `bsdly_bruteforcers` | 96554 |
| `abuseipdb_axllent` | 90191 |
| `fadouse_malware` | 80856 |
| `sky_poppy_recent` | 77993 |
| `rix4uni_resolvers` | 73422 |
| `4ip_high_security` | 71974 |
| `configserverapps_service_blocklists_blacklist_all` | 70757 |
| `shadowwhisperer_scanners` | 70659 |
| `claudiusdecimius_threatfox` | 69171 |
| `netmountains_blocklist` | 67241 |
| `dhrinkino_honeysec` | 61401 |
| `cve_exploit_ips.txt` | 61094 |
| `mead_informatica_ioc` | 58871 |
| `akedasbt_ioc` | 51002 |
| `dataplane_proto41` ⭐ | 49195 |
| `safe_decision_blocked_ips` | 48548 |
| `webgenium_blacklist` | 48227 |
| `rtbh_com_tr` ⭐ | 48056 |
| `threatslist_paloalto_edl` ⭐ | 44863 |
| `razorlabs_blacklist` | 44835 |
| `configserverapps_service_blocklists_sip_365d` | 41351 |
| `romain_marcoux` | 40000 |
| `hagezi_tif_cdn` | 39472 |
| `knock_knock_month` | 37058 |
| `nwiecz_c2intelfeedsfgt` | 36989 |
| `configserverapps_service_blocklists_rdp_365d` | 36689 |
| `shadowwhisperer_probes` | 36279 |
| `bancodebogotaint_blacklist` | 36021 |
| `dataplane_telnetlogin` ⭐ | 33999 |
| `cypher139_ipblacklist` | 33144 |
| `threat_live` ⭐ | 33014 |
| `criticalpathsecurity_public_intelligence_feeds` | 32813 |
| `dataplane_sshclient` ⭐ | 32698 |
| `freakuency_threatfeed` | 31689 |
| `toxyl_ossh_swarm_wordlists` ⭐ | 30614 |
| `cntmd_networksecurity_blacklisted_ip` | 30036 |
| `zerof_ipextractor` | 29621 |
| `offensiveaihunter_offensiveaihunter_github_io` | 28491 |
| `bgrimm_github_cybersec_ioc` | 27557 |
| `dataplane_dnsrd` ⭐ | 26492 |
| `sykt_org_threat_ip_list` | 25759 |
| `blocklist_de_export` ⭐ | 23829 |
| `blocklist_de_all` ⭐ | 23826 |
| `agp_inf_rst_public` | 23791 |
| `agent6_6_6_wordpress_login_blocklist` | 23504 |
| `nawabs11_terrarium` ⭐ | 22814 |
| `c2intel_unverified_30d` | 22452 |
| `araskargo_ioas` | 22082 |
| `oertle_ip_blocklist` | 22046 |
| `fadouse_c2` | 21859 |
| `auss_knf_ioc_blocklist` | 21460 |
| `shadowwhisperer_threats` | 21187 |
| `fadouse_botnet` | 20421 |
| `lokadns_tik` | 19949 |
| `dataplane_sshpwauth` ⭐ | 19893 |
| `usom_ips` | 19824 |
| `configserverapps_service_blocklists_vnc_365d` | 19658 |
| `claudiusdecimius_ics_ip` | 19617 |
| `oktayalver_siberkapan_list` | 19517 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 19169 |
| `urlhaus_agh` ⭐ | 19122 |
| `honigtopf_ips.txt` | 18937 |
| `configserverapps_service_blocklists_smtp_365d` | 17859 |
| `firehol_level2` ⭐ | 16989 |
| `emth361h_honeypot_iocs` | 16932 |
| `secopsovl_ioc` | 16794 |
| `dataplane_dnsrdany` ⭐ | 16355 |
| `jmobastos_bug_free_broccoli` | 15676 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15647 |
| `threatview_high_conf` ⭐ | 15397 |
| `cinsscore` ⭐ | 15000 |
| `cinsarmy` ⭐ | 15000 |
| `tuckernet_blocklists_tor_ip` | 13977 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | 13976 |
| `firehol_level3` ⭐ | 13841 |
| `kotivahdit_blocklist` ⭐ | 12899 |
| `herrbischoff_ipbl` | 12787 |
| `enapor_fortigate_feeds` | 12757 |
| `heinsen_it_blocklist` | 12325 |
| `cercatrova21_blocklist` | 12148 |
| `socwexler_iocswexler_ioc_no_catalogado` | 11807 |
| `redinheaven_ssh_tarpit_blocklist` | 11567 |
| `dataplane_smtpgreet` | 10837 |
| `zikmadol_trapline_ioc` ⭐ | 10616 |
| `crowdsec_ssh` ⭐ | 10220 |
| `zikmadol_trapline_ioc_indicators` | 10093 |
| `reputation_blacklist.txt` | 9985 |
| `nawabs11_terrarium_ssh_bruteforce` ⭐ | 9918 |
| `blu_teams_bloqueos` | 9672 |
| `l4ys0n_my_public_blacklist` | 9564 |
| `craneit_banned_ip_list` | 9563 |
| `dataplane_dnsversion` ⭐ | 9396 |
| `serp07_dude_blacklist` | 8960 |
| `icdat30s_paloalto_edl` | 8952 |
| `abuseipdb_score100` ⭐ | 8866 |
| `si_infra_blocklist` | 8815 |
| `fontaine_cloud` | 8800 |
| `ustc_blacklist` | 8778 |
| `pgl_yoyo_adservers` | 8622 |
| `kpnsec_iplist` | 8549 |
| `tweetfeed_ips.txt` | 8533 |
| `proshiba_research_bench` | 8212 |
| `viriback_c2` | 8187 |
| `blawoblowa_blackened_ip_list` | 8071 |
| `dataplane_sipquery` ⭐ | 7571 |
| `cbuijs_accomplist_adblock_ip_v2` | 7119 |
| `cloudlvadmin_alert_cert_il` | 7093 |
| `0x1_so_honeypot_blocklist` | 6972 |
| `neo_wabow_security_blocklist` | 6963 |
| `oneoncologyit_palo_alto___blocklist` | 6879 |
| `1birdo_lyrebird_intel` ⭐ | 6703 |
| `emth361h_honeypot_iocs_blocklist_high` ⭐ | 6484 |
| `fit_max_iplists` | 6128 |
| `verkombr_block_list_firewalls` | 6079 |
| `devil6_badips` | 6066 |
| `lithographic_communications_pfsense_blocklist` | 5978 |
| `ozuedu_blacklist_txt` | 5955 |
| `bobcom2_hestia_trap_catches` | 5821 |
| `antanagit_antana_blacklist_ip` | 5443 |
| `blocklist_de_ssh` ⭐ | 5408 |
| `fadouse_rat` | 5381 |
| `csms750_debug_fortigate_ip_blacklist` | 5306 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | 5251 |
| `dataplane_ntpmode3` | 5208 |
| `zcsoc_az_zal_blocklist` | 4825 |
| `ipsum_level5` ⭐ | 4749 |
| `bsdly_pop3` | 4595 |
| `goredhell_blacklisted_ips` | 4330 |
| `sroel0fs_syn_ip_blocklist` | 4112 |
| `s3nm_block_list` | 4078 |
| `adriyansyah_mf_threat_intel` | 3887 |
| `dshield_daily_sources` | 3772 |
| `interserver` | 3581 |
| `kusa_it_ban_list` | 3491 |
| `pourih_pfs_servers_list` | 3360 |
| `dataplane_vncrfb` ⭐ | 3348 |
| `f3csystems` | 3213 |
| `firehol_abusers_1d` ⭐ | 3211 |
| `webcor_wb_ti_repo` | 3136 |
| `jotaqc_fail2ban_ip_observations` ⭐ | 2983 |
| `proofsoc_iocs` | 2582 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | 2359 |
| `cristianmvper_forti_blacklists` | 2191 |
| `tsg_netsec_public_fgt_repo` | 2140 |
| `nethub_tech_10_nor_malicious_blockips` | 2128 |
| `fadouse_stealer` | 2092 |
| `ssgsir_ssgs_zararl__ips` | 1985 |
| `axians_support_fw_blocklist` | 1983 |
| `et_compromised` ⭐ | 1972 |
| `danger_bruteforce` ⭐ | 1944 |
| `rix_it_fg_internal_blocklist` | 1896 |
| `fadouse_loader` | 1886 |
| `rutgers_drop` ⭐ | 1811 |
| `dataplane_dnstcp` ⭐ | 1540 |
| `infosecuniversity_block_list` | 1482 |
| `greensnow` ⭐ | 1467 |
| `tkolaski_ans_blocked` | 1437 |
| `trontech_inc_cyberspf_blocklists` ⭐ | 1171 |
| `duesky_blocklist` | 1115 |
| `secarchferraroby00_kimengine_threat_feeds` | 1092 |
| `kubehive_net_blocklists` | 1000 |
| `bsdly_traplist` | 995 |
| `shofu_ipfeeds_ipfeeds` | 964 |
| `pebblehost_hunter` | 902 |
| `infra_infinetworks_badip` | 900 |
| `yanivil_home_threat_feed` | 834 |
| `chezokid44_ip_block_list` | 772 |
| `dataplane_ntpmode7` ⭐ | 702 |
| `itsecuser1_bmblocklistioa` | 684 |
| `fauzan_ship_it_brengsek_ip` | 655 |
| `olizimmermann_decoyra_threatfeed` | 645 |
| `vituperative_i2pplus` | 637 |
| `lelabtechnique_listes` ⭐ | 626 |
| `dataplane_ntpmode6` ⭐ | 606 |
| `gennadii75_sml_network_v2` | 565 |
| `ipsum_level7` ⭐ | 519 |
| `haydoso77_honeypot_project` | 516 |
| `project_ut_intellicious` | 510 |
| `germanyague_blocklist` | 478 |
| `lffdll_mikrotik` | 431 |
| `c2_iplist` ⭐ | 407 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | 387 |
| `binary_defense` ⭐ | 382 |
| `fadouse_ransomware` | 376 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | 374 |
| `dataplane_sipregistration` ⭐ | 361 |
| `7r3y_hup_abusers_ip_blocklist` | 347 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | 343 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | 328 |
| `ddrimus_http_threats` | 324 |
| `hezhidong_scanguard` ⭐ | 323 |
| `blocklist_de_strongips` ⭐ | 314 |
| `itorizinsumit01_spec_malicious_ip` | 289 |
| `dataplane_smtpdata` ⭐ | 273 |
| `edanwong_ip_list` | 269 |
| `demonrok_fail2ban_blacklist` | 252 |
| `fadouse_worm` | 218 |
| `monitorapp_aicc_feed_attacker_ip` | 200 |
| `redblue232_threat_feed_publisher` | 134 |
| `dataplane_sipinvitation` ⭐ | 124 |
| `securitylist1568_fortigate` | 73 |
| `teohumble1_teohumble` | 69 |
| `carebigon_threat_feeds_iocs` | 67 |
| `dkt69_storage` | 63 |
| `yuexuan_hfish` | 51 |
| `turntuptechnologies_iocs` | 46 |
| `tn3w_opendata` ⭐ | 0 |
| `greedybear_recur` ⭐ | 0 |
