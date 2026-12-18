# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-18 07:02 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 134 |
| Erfolgreich frisch geladen | 126 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 3 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 5 |
| Proxy/Bot/Scanner ausgeschlossen | 31 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 7,155,030 |
| Eindeutige IP/CIDR-Eintraege | 4,703,051 |
| Neu ggü. vorherigem Snapshot | 5,040 |
| Entfernt ggü. vorherigem Snapshot | 23,360 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`inversetangent_honeypot_lab`, `journeyover_ip_blacklists_projecthoneypot_blacklist_ip`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 18 | 113 |
| `configserverapps_service_blocklists_highrisk` | 18 | 5,631 |
| `mannan_adnan_c2_honeypot` | 17 | 152 |
| `beartester34_bearbuilds_honeynet` | 16 | 22,129 |
| `raven_gt_ai_agent_attack_signatures` | 14 | 1,156 |
