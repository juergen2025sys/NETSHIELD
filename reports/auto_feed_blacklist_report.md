# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2027-01-03 00:07 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 145 |
| Erfolgreich frisch geladen | 127 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 1 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 17 |
| Proxy/Bot/Scanner ausgeschlossen | 34 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 8,442,390 |
| Eindeutige IP/CIDR-Eintraege | 5,823,432 |
| Neu ggü. vorherigem Snapshot | 182 |
| Entfernt ggü. vorherigem Snapshot | 79,050 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`dewdmadbro_ip_blocklist_dewd`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 34 | 113 |
| `configserverapps_service_blocklists_highrisk` | 34 | 5,631 |
| `configserverapps_service_blocklists_blocklist_full` | 27 | 174,798 |
| `zabbixsti_ips` | 26 | 124 |
| `itsecops_groms_external_blocklist_feeds` | 20 | 5,061 |
| `liderredcro_ip_black_list` | 20 | 46,950 |
| `liderredcro_ip_black_list_argus_ips_threat` | 20 | 43,484 |
| `felixforsman_honeynet_threat_hunting` | 20 | 7,334 |
| `cybersecuritymsip_threat_intelligence` | 19 | 9,767 |
| `universalsewingsupply_ip_blocklist` | 18 | 182 |
| `facialwash_repot` | 17 | 733 |
| `bnlktm_ipblock` | 17 | 1 |
| `ps1985sw_blocklists` | 17 | 215 |
| `mutebefehl_honeypot_blocklist` | 15 | 9,025 |
| `redinheaven_ssh_tarpit_blocklist` | 14 | 11,567 |
| `nethub_tech_10_nor_malicious_blockips` | 14 | 2,128 |
| `s3nm_block_list` | 14 | 4,078 |
