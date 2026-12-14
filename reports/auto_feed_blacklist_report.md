# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-14 04:00 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 134 |
| Erfolgreich frisch geladen | 130 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 2 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 2 |
| Proxy/Bot/Scanner ausgeschlossen | 31 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 7,020,207 |
| Eindeutige IP/CIDR-Eintraege | 4,638,869 |
| Neu ggü. vorherigem Snapshot | 11,920 |
| Entfernt ggü. vorherigem Snapshot | 1,157 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`inversetangent_honeypot_lab`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 14 | 113 |
| `configserverapps_service_blocklists_highrisk` | 14 | 5,631 |
