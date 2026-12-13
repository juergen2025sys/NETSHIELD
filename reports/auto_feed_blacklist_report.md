# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-13 22:20 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 133 |
| Erfolgreich frisch geladen | 127 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 2 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 4 |
| Proxy/Bot/Scanner ausgeschlossen | 31 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 6,971,786 |
| Eindeutige IP/CIDR-Eintraege | 4,615,141 |
| Neu ggü. vorherigem Snapshot | 21,281 |
| Entfernt ggü. vorherigem Snapshot | 1,407 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`inversetangent_honeypot_lab`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 14 | 113 |
| `configserverapps_service_blocklists_highrisk` | 14 | 5,631 |
| `mutebefehl_honeypot_blocklist` | 14 | 8,966 |
| `mutebefehl_honeypot_blocklist_medium` | 14 | 5,843 |
