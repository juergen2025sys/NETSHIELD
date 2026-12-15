# Workflow Health Checker – Report
**Aktualisiert:** 2026-12-15 15:38 CET (Europe/Berlin)

**Workflows:** 37 | ✅ 35 OK | ⚠️ 3 Warnung | ❌ 1 Fehler

---
## Regressionstests

✅ Commit: `8aa542399b6c5d1dccbd920ce57781de64e4ab8b`

507 Tests; 0 Fehlschlaege, 0 Ausfuehrungsfehler, 0 uebersprungen, 0 unerwartete Testerfolge, 0 fehlende Pflichtpruefungen, 0 Pflichtpruefungen nicht bestanden.

Diese Pruefung meldet nur Warnungen. Sie prueft bekannte Fehlerfaelle; sie garantiert keine vollstaendige Fehlerfreiheit.

## ❌ Fehler (kritisch)

| Datei | Check | Detail |
|---|---|---|
| `auto_feed_discovery.yml` | Dict-Mutation in Schleife | Block 0: 'del' in for-Schleife ohne list()-Kopie (approved_feeds) – RuntimeError bei Dict-Größenänderung |

## ⚠️ Warnungen

| Datei | Check | Detail |
|---|---|---|
| `auto_feed_discovery.yml` | Doppelter Import | Block 0: Doppelte Imports: random as _random(3x), threading as _threading(2x), Counter as _Counter(2x) – moeglicherweise Copy-Paste-Artefakt |
| `update_combined_blacklist.yml` | Untrusted Feed hq=True | 10 Feed(s) mit hq=True ohne bekannten Betreiber – IPs bleiben dauerhaft in active_blacklist ohne Score-Altern: "nawabs11_terrarium" (https://raw.githubusercontent.com/nawabs11/terrarium/HEAD/to); "1birdo_lyrebird_intel" (https://raw.githubusercontent.com/1Birdo/lyrebird-intel/HEAD); "jotaqc_fail2ban_ip_observations" (https://raw.githubusercontent.com/JotaQC/fail2ban-ip-observa); "kotivahdit_blocklist" (https://raw.githubusercontent.com/kotivahdit/blocklist/HEAD/); "tn3w_opendata" (https://github.com/tn3w/opendata/releases/download/data/abus); "trontech_inc_cyberspf_blocklists" (https://raw.githubusercontent.com/Trontech-Inc/cyberspf-bloc) |
| `Cross-Workflow` | Doppelte Feed-URLs | 1 URL(s) in mehreren Workflows – today_count Aufblaehung moeglich: ip-blocklist-month.txt in honeypot_monitor.yml+update_combined_blacklist.yml |
| `Production Health` | seen_db Aktualität | state/seen_db_meta.json ist 6h alt (letztes Update: 2026-12-15 09:24 CET (Europe/Berlin)) – mindestens 1 Combined-Run verpasst |
| `Production Health` | Aktualität: Active Blacklist (Stufe 2) | active_blacklist_ipv4.txt ist 6h alt (WARN-Schwelle: 6h) |
| `Production Health` | Aktualität: Combined Blacklist (Stufe 1, Part 1) | combined_threat_blacklist_ipv4_part1.txt ist 6h alt (WARN-Schwelle: 6h) |
| `Production Health` | Aktualität: Confidence-40 Blacklist | blacklist_confidence40_ipv4_part1.txt ist 6h alt (WARN-Schwelle: 6h) |

## 🏥 Production Health

**Status:** 🔴 0 CRITICAL | 🟡 4 WARN

| Level | Check | Detail |
|---|---|---|
| 🟡 WARN | seen_db Aktualität | state/seen_db_meta.json ist 6h alt (letztes Update: 2026-12-15 09:24 CET (Europe/Berlin)) – mindestens 1 Combined-Run verpasst |
| 🟡 WARN | Aktualität: Active Blacklist (Stufe 2) | active_blacklist_ipv4.txt ist 6h alt (WARN-Schwelle: 6h) |
| 🟡 WARN | Aktualität: Combined Blacklist (Stufe 1, Part 1) | combined_threat_blacklist_ipv4_part1.txt ist 6h alt (WARN-Schwelle: 6h) |
| 🟡 WARN | Aktualität: Confidence-40 Blacklist | blacklist_confidence40_ipv4_part1.txt ist 6h alt (WARN-Schwelle: 6h) |

## Übersicht

| Workflow | Status | Fehler | Warnungen | Cron |
|---|---|---|---|---|
| `asn_drop.yml` | ✅ OK | 0 | 0 | `15 4 * * *`, `15 6 * * *` |
| `auto_feed_discovery.yml` | ❌ | 1 | 1 | `37 4 * * 0`, `23 7 * * 0`, `47 11 * * 0` |
| `auto_feed_refresh.yml` | ✅ OK | 0 | 0 | `15 2 * * *` |
| `codeql.yml` | ✅ OK | 0 | 0 | `0 3 * * 0` |
| `cve_to_ip_mapper.yml` | ✅ OK | 0 | 0 | `0 4 * * *` |
| `dependabot-auto-merge.yml` | ✅ OK | 0 | 0 | – |
| `dependabot-heal-conflicts.yml` | ✅ OK | 0 | 0 | `17 4 * * *` |
| `dns_blocklist_finder.yml` | ✅ OK | 0 | 0 | `40 4 * * *` |
| `dns_list_mirror.yml` | ✅ OK | 0 | 0 | `35 */2 * * *` |
| `false_positive_checker.yml` | ✅ OK | 0 | 0 | `0 5 * * *`, `0 13 * * *`, `0 20 * * *` |
| `feed_health_monitor.yml` | ✅ OK | 0 | 0 | `0 1 * * *` |
| `feed_ip_finder.yml` | ✅ OK | 0 | 0 | – |
| `feed_overlap_report.yml` | ✅ OK | 0 | 0 | `25 3 * * 0` |
| `force_cancel_stuck_runs.yml` | ✅ OK | 0 | 0 | – |
| `history_fresh_start.yml` | ✅ OK | 0 | 0 | `20 5 1 * *`, `20 10 1 * *`, `20 16 1 * *`, `20 5 2 * *`, `20 5 3 * *` |
| `honeypot_monitor.yml` | ✅ OK | 0 | 0 | `0 5,11,17,23 * * *` |
| `honigtopf.yml` | ✅ OK | 0 | 0 | `17 */2 * * *` |
| `honigtopf2.yml` | ✅ OK | 0 | 0 | `23 * * * *` |
| `ip_ablauf.yml` | ✅ OK | 0 | 0 | `30 6 * * 1`, `55 */3 * * *` |
| `ledger_diagnose.yml` | ✅ OK | 0 | 0 | – |
| `netshield_report_generator.yml` | ✅ OK | 0 | 0 | `30 * * * *`, `45 * * * *`, `55 * * * *` |
| `open_proxies.yml` | ✅ OK | 0 | 0 | `40 */2 * * *` |
| `repo_size_check.yml` | ✅ OK | 0 | 0 | – |
| `run_tests.yml` | ✅ OK | 0 | 0 | – |
| `runner_image_watch.yml` | ✅ OK | 0 | 0 | `0 2 * * 0` |
| `score_decay_monitor.yml` | ✅ OK | 0 | 0 | `0 7 * * 0` |
| `sniffcat_fetch.yml` | ✅ OK | 0 | 0 | – |
| `tweetfeed_monitor.yml` | ✅ OK | 0 | 0 | `45 2 * * *` |
| `update-blocklist.yml` | ✅ OK | 0 | 0 | `30 1 * * 1`, `30 1 * * 3` |
| `update_bot_detector.yml` | ✅ OK | 0 | 0 | `35 22 * * *` |
| `update_combined_blacklist.yml` | ✅ OK | 0 | 0 | `7 */3 * * *`, `27 */3 * * *`, `47 */3 * * *` |
| `update_confidence_blacklist.yml` | ✅ OK | 0 | 0 | `47 1,4,7,10,13,16,19,22 * * *` |
| `watchdog_combined.yml` | ✅ OK | 0 | 0 | `*/15 * * * *` |
| `watchdog_ip_ablauf.yml` | ✅ OK | 0 | 0 | `*/30 * * * *` |
| `wireguard_test.yml` | ✅ OK | 0 | 0 | – |
| `workflow_health_checker.yml` | ✅ OK | 0 | 0 | – |
| `workflow_health_dashboard.yml` | ✅ OK | 0 | 0 | `5 */6 * * *` |

---
*Generiert: 2026-12-15 15:38 CET (Europe/Berlin) | 37 Workflow-Dateien geprüft*