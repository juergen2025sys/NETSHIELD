# 🛡 NETSHIELD Report
**Aktualisiert:** 2027-01-02 17:09 CET (Europe/Berlin)

---
## 📊 Listen-Übersicht

| Datei | Beschreibung | IPs | Letzte Änderung |
|---|---|---:|---|
| ✅ [combined_threat_blacklist_ipv4_part1.txt](../combined_threat_blacklist_ipv4_part1.txt) + [combined_threat_blacklist_ipv4_part2.txt](../combined_threat_blacklist_ipv4_part2.txt) | Stufe 1 – Alle IPs (180 Tage) | **12,212,099** | 2027-01-02 16:55 CET (Europe/Berlin) |
| ✅ [active_blacklist_ipv4.txt](../active_blacklist_ipv4.txt) | Stufe 2 – Aktiv (30 Tage + Conf≥60) | **514,553** | 2027-01-02 16:55 CET (Europe/Berlin) |
| ✅ [blacklist_confidence40_ipv4_part1.txt](../blacklist_confidence40_ipv4_part1.txt) + [blacklist_confidence40_ipv4_part2.txt](../blacklist_confidence40_ipv4_part2.txt) | Mittleres/Hohes Vertrauen (≥40/100) → OPNsense | **8,055,417** | 2027-01-02 17:03 CET (Europe/Berlin) |
| ✅ [watchlist_confidence25to39_ipv4.txt](../watchlist_confidence25to39_ipv4.txt) | Watchlist (Score 25-39/100) | **4,156,682** | 2027-01-02 17:03 CET (Europe/Berlin) |
| ✅ [cve_exploit_ips.txt](../cve_exploit_ips.txt) | CVE Exploit IPs | **61,097** | 2027-01-02 15:30 CET (Europe/Berlin) |
| ✅ [bot_detector_blacklist_ipv4.txt](../bot_detector_blacklist_ipv4.txt) | Bot-Detector Blacklist | **1,024,314** | 2027-01-02 16:28 CET (Europe/Berlin) |
| ✅ [honeypot_ips.txt](../honeypot_ips.txt) | Honeypot IPs | **2,175,650** | 2027-01-02 16:28 CET (Europe/Berlin) |
| ✅ [honigtopf_ips.txt](../honigtopf_ips.txt) | Honigtopf Community Honeypot (API) | **18,850** | 2027-01-02 16:23 CET (Europe/Berlin) |

---
## 🔍 Feed Health: ✅ 115 OK | ⚠️ 2 leer | ❌ 1 Fehler

**❌ Ausgefallen:** `tn3w_opendata`

**⚠️ Leer:** `greedybear_recur`, `greensnow`

**🧊 Eingefroren (6):** `hezhidong_scanguard` 31T, `kotivahdit_blocklist` 27T, `toxyl_ossh_swarm_wordlists` 24T, `nawabs11_terrarium` 19T, `nawabs11_terrarium_ssh_bruteforce` 19T, `fontaine_cloud` 14T

*3 davon ≥21 Tage → im Combined automatisch in Quarantäne (eingefrorene HQ-Feeds zählen nicht mehr als frische Bestätigung, betroffene IPs altern normal aus). Details: [reports/stale_feed_report.md](reports/stale_feed_report.md)*

*Letzter Check: 2027-01-02 08:24 CET (Europe/Berlin) – Details: [reports/feed_health_report.md](reports/feed_health_report.md)*

---
## ⚙️ Workflow Health

*Details: [reports/workflow_health_report.md](reports/workflow_health_report.md)*

---
*Automatisch generiert von NETSHIELD Report Generator · 2027-01-02 17:09 CET (Europe/Berlin)*