# Auto-Feed Live Refresh – Report

**Aktualisiert:** 2026-12-26 14:20 CET (Europe/Berlin)

| Metrik | Wert |
|---|---:|
| Registry-Feeds ausgewaehlt | 143 |
| Erfolgreich frisch geladen | 126 |
| Aus vorherigem Snapshot erhalten | 0 |
| Ohne Daten/Fallback | 3 |
| Eingefroren (≥14 Tage unveraendert, nicht uebernommen) | 14 |
| Proxy/Bot/Scanner ausgeschlossen | 33 |
| I-BlockList ausgeschlossen | 5 |
| Feed-Treffer (IP/CIDR × Feed) | 6,591,222 |
| Eindeutige IP/CIDR-Eintraege | 4,450,796 |
| Neu ggü. vorherigem Snapshot | 2,559 |
| Entfernt ggü. vorherigem Snapshot | 1,503 |

**Semantik:** Der Snapshot behaelt jeden originalen Feed-Namen. Eine IP in fünf Auto-Feeds wird in Combined weiterhin als fünf Feed-Treffer verarbeitet.

## Feeds ohne aktuelle oder vorherige Daten

`gazpitchy92_ip_blocklist`, `inversetangent_honeypot_lab`, `lokadns_tik`

## ⚠️ Eingefrorene Auto-Feeds (≥14 Tage identischer Inhalt)

Diese Feeds antworten noch, liefern aber seit langem exakt dieselben IPs. Ihre Treffer gehen nicht mehr in Combined ein; aendert sich der Inhalt, zaehlen sie automatisch wieder. Entfernt werden sie von Auto Feed Discovery.

| Feed | Tage unveraendert | Eintraege |
|---|---:|---:|
| `cbuijs_accomplist_adblock_ip_v3` | 27 | 113 |
| `configserverapps_service_blocklists_highrisk` | 27 | 5,631 |
| `mannan_adnan_c2_honeypot` | 25 | 152 |
| `beartester34_bearbuilds_honeynet` | 24 | 22,129 |
| `raven_gt_ai_agent_attack_signatures` | 22 | 1,156 |
| `runtechx_dns_runtech_ao` | 21 | 21,372 |
| `kotivahdit_blocklist_ipv4_high_7d` | 21 | 9,072 |
| `configserverapps_service_blocklists_blocklist_full` | 20 | 174,798 |
| `codingwithitrik_itrik_ip_reputation_checking` | 20 | 73 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | 20 | 63 |
| `zabbixsti_ips` | 18 | 124 |
| `chawkr_iocs` | 18 | 378 |
| `malwareontap_malwareontap_iocs` | 17 | 3,160 |
| `globus_intr_lists` | 15 | 4,589 |
