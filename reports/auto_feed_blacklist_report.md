# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-19 02:51 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 131 |
| Erfolgreich frisch geladen | 121 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 3 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 7 |
| Proxy/Bot/Scanner ausgeschlossen | 30 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 7,170,639 |
| Eindeutige IP/CIDR-Eintraege | 4,715,014 |
| Neu ggü. vorherigem Snapshot | 240 |
| Entfernt ggü. vorherigem Snapshot | 2,667 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`inversetangent_honeypot_lab`, `journeyover_ip_blacklists_projecthoneypot_blacklist_ip`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 19 | 113 |
| `configserverapps_service_blocklists_highrisk` | 19 | 5,631 |
| `mannan_adnan_c2_honeypot` | 18 | 152 |
| `beartester34_bearbuilds_honeynet` | 17 | 22,129 |
| `raven_gt_ai_agent_attack_signatures` | 15 | 1,156 |
| `runtechx_dns_runtech_ao` | 14 | 21,372 |
| `kotivahdit_blocklist_ipv4_high_7d` | 14 | 9,072 |
