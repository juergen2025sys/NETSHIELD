# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-21 05:00 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 143 |
| Erfolgreich frisch geladen | 131 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 2 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 10 |
| Proxy/Bot/Scanner ausgeschlossen | 33 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 7,254,371 |
| Eindeutige IP/CIDR-Eintraege | 4,652,913 |
| Neu ggü. vorherigem Snapshot | 1,724 |
| Entfernt ggü. vorherigem Snapshot | 76,734 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`inversetangent_honeypot_lab`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 21 | 113 |
| `configserverapps_service_blocklists_highrisk` | 21 | 5,631 |
| `mannan_adnan_c2_honeypot` | 20 | 152 |
| `beartester34_bearbuilds_honeynet` | 19 | 22,129 |
| `raven_gt_ai_agent_attack_signatures` | 17 | 1,156 |
| `runtechx_dns_runtech_ao` | 16 | 21,372 |
| `kotivahdit_blocklist_ipv4_high_7d` | 16 | 9,072 |
| `codingwithitrik_itrik_ip_reputation_checking` | 15 | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 15 | 63 |
| `configserverapps_service_blocklists_blocklist_full` | 14 | 174,798 |
