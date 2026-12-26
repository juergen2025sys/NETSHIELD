# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-27 00:14 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 143 |
| Erfolgreich frisch geladen | 103 |
| Aus vorherigem Snapshot erhalten | 24 |
| Ohne Daten/Fallback | 6 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 10 |
| Proxy/Bot/Scanner ausgeschlossen | 33 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 7,314,977 |
| Eindeutige IP/CIDR-Eintraege | 4,712,967 |
| Neu ggü. vorherigem Snapshot | 1,923 |
| Entfernt ggü. vorherigem Snapshot | 1,842 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`globus_intr_lists`, `inversetangent_honeypot_lab`, `lokadns_tik`, `mannan_adnan_c2_honeypot`, `raven_gt_ai_agent_attack_signatures`, `zabbixsti_ips`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 27 | 113 |
| `configserverapps_service_blocklists_highrisk` | 27 | 5,631 |
| `beartester34_bearbuilds_honeynet` | 25 | 22,129 |
| `kotivahdit_blocklist_ipv4_high_7d` | 22 | 9,072 |
| `runtechx_dns_runtech_ao` | 21 | 21,372 |
| `codingwithitrik_itrik_ip_reputation_checking` | 21 | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 21 | 63 |
| `configserverapps_service_blocklists_blocklist_full` | 20 | 174,798 |
| `chawkr_iocs` | 19 | 378 |
| `malwareontap_malwareontap_iocs` | 18 | 3,160 |
