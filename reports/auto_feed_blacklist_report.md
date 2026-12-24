# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-24 03:12 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 143 |
| Erfolgreich frisch geladen | 128 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 2 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 13 |
| Proxy/Bot/Scanner ausgeschlossen | 33 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 7,359,194 |
| Eindeutige IP/CIDR-Eintraege | 4,704,789 |
| Neu ggü. vorherigem Snapshot | 2,661 |
| Entfernt ggü. vorherigem Snapshot | 1,962 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`inversetangent_honeypot_lab`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 24 | 113 |
| `configserverapps_service_blocklists_highrisk` | 24 | 5,631 |
| `mannan_adnan_c2_honeypot` | 23 | 152 |
| `beartester34_bearbuilds_honeynet` | 22 | 22,129 |
| `raven_gt_ai_agent_attack_signatures` | 20 | 1,156 |
| `runtechx_dns_runtech_ao` | 19 | 21,372 |
| `kotivahdit_blocklist_ipv4_high_7d` | 19 | 9,072 |
| `codingwithitrik_itrik_ip_reputation_checking` | 18 | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 18 | 63 |
| `configserverapps_service_blocklists_blocklist_full` | 17 | 174,798 |
| `zabbixsti_ips` | 16 | 124 |
| `chawkr_iocs` | 16 | 378 |
| `malwareontap_malwareontap_iocs` | 15 | 3,160 |
