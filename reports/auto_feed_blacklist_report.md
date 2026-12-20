# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-20 09:11 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 136 |
| Erfolgreich frisch geladen | 124 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 2 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 10 |
| Proxy/Bot/Scanner ausgeschlossen | 31 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 7,029,970 |
| Eindeutige IP/CIDR-Eintraege | 4,582,916 |
| Neu ggü. vorherigem Snapshot | 2,601 |
| Entfernt ggü. vorherigem Snapshot | 160,136 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`inversetangent_honeypot_lab`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 20 | 113 |
| `configserverapps_service_blocklists_highrisk` | 20 | 5,631 |
| `mannan_adnan_c2_honeypot` | 19 | 152 |
| `beartester34_bearbuilds_honeynet` | 18 | 22,129 |
| `raven_gt_ai_agent_attack_signatures` | 16 | 1,156 |
| `runtechx_dns_runtech_ao` | 15 | 21,372 |
| `kotivahdit_blocklist_ipv4_high_7d` | 15 | 9,072 |
| `configserverapps_service_blocklists_blocklist_full` | 14 | 174,798 |
| `codingwithitrik_itrik_ip_reputation_checking` | 14 | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 14 | 63 |
