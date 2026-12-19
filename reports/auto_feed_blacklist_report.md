# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-19 16:44 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 136 |
| Erfolgreich frisch geladen | 127 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 2 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 7 |
| Proxy/Bot/Scanner ausgeschlossen | 31 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 7,194,694 |
| Eindeutige IP/CIDR-Eintraege | 4,732,864 |
| Neu ggü. vorherigem Snapshot | 677 |
| Entfernt ggü. vorherigem Snapshot | 528 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`inversetangent_honeypot_lab`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 20 | 113 |
| `configserverapps_service_blocklists_highrisk` | 20 | 5,631 |
| `mannan_adnan_c2_honeypot` | 18 | 152 |
| `beartester34_bearbuilds_honeynet` | 17 | 22,129 |
| `kotivahdit_blocklist_ipv4_high_7d` | 15 | 9,072 |
| `raven_gt_ai_agent_attack_signatures` | 15 | 1,156 |
| `runtechx_dns_runtech_ao` | 14 | 21,372 |
