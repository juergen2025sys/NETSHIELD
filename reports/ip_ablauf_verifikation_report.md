# IP-Ablauf-Verifikationsbericht

Lauf: 2026-12-07 01:49 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 687572 |
| Active (180-Tage-Pfad) | 4794184 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2026-12-07 (heute) | 100,000 | 100,000 | 100% |
| 2026-12-08 | 100,000 | 0 | 0% |
| 2026-12-09 | 100,000 | 0 | 0% |
| 2026-12-10 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2026-12-07 (heute) | 23,603 | 23,603 | – | regulaerer Tagesstand |
| 2026-12-08 | 39,178 | 0 | – | noch nicht faellig |
| 2026-12-09 | 54,479 | 0 | – | noch nicht faellig |
| 2026-12-10 | 24,944 | 0 | – | noch nicht faellig |

**Active heute:** 23,603 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 0 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

❌ **1 Problem(e) erkannt:**

- ❌ **Rückfall:** 23603 eingefrorene IP(s) stehen trotzdem in aktuellen Output-Dateien - der Anti-Churn-Fix greift hier NICHT wie erwartet.

## Wiederauftauch-Prüfung

ℹ️ **101,994 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 2,488,744 noch wartende 30-Tage-Kandidaten (State-Tag: 2026-12-07). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

❌ **23603 IP(s) gefunden, die laut Ablauf-Liste dauerhaft draussen sein sollten, aber trotzdem in einer aktuellen Output-Datei stehen - der Fix greift hier NICHT wie erwartet (Issue-Alarm ausgeloest, Schwelle 300):**

| Datei | Anzahl Rückfälle | Beispiele |
|---|---:|---|
| combined_threat_blacklist_ipv4_part1.txt | 11148 | 1.0.210.171, 1.1.245.246, 1.127.111.169, 1.14.69.66, 1.140.109.53, ... |
| combined_threat_blacklist_ipv4_part2.txt | 12455 | 114.143.242.79, 114.143.247.247, 114.202.1.160, 114.218.179.52, 114.220.176.118, ... |
| blacklist_confidence40_ipv4_part1.txt | 17415 | 1.0.210.171, 1.1.245.246, 1.127.111.169, 1.14.69.66, 1.140.109.53, ... |
| blacklist_confidence40_ipv4_part2.txt | 6188 | 223.181.100.42, 223.181.115.176, 223.181.120.210, 223.181.124.162, 223.181.125.179, ... |

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-11-23 | 2,000 | 2,000 | – (Tagesdeckel) | – |
| 2026-11-24 | 2,000 | 2,000 | – (Tagesdeckel) | – |
| 2026-11-25 | 2,000 | 2,000 | – (Tagesdeckel) | – |
| 2026-11-26 | 2,000 | 1,999 | – (Tagesdeckel) | – |
| 2026-11-27 | 2,000 | 2,000 | – (Tagesdeckel) | – |
| 2026-11-28 | 2,000 | 2,000 | – (Tagesdeckel) | – |
| 2026-11-29 | 2,000 | 2,000 | – (Tagesdeckel) | – |
| 2026-11-30 | 100,000 | 2,000 | – (Tagesdeckel) | – |
| 2026-12-01 | 100,000 | 98,494 | – (Tagesdeckel) | – |
| 2026-12-02 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-03 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-04 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-05 | 100,000 | 99,997 | – (Tagesdeckel) | – |
| 2026-12-06 | 100,000 | 100,000 | – (Tagesdeckel) | – |

_30 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-11-23 | 25,500 | 25,498 | 2 | 0.0% |
| 2026-11-24 | 26,303 | 26,299 | 4 | 0.0% |
| 2026-11-25 | 27,323 | 27,323 | 0 | 0.0% |
| 2026-11-26 | 28,508 | 28,507 | 1 | 0.0% |
| 2026-11-27 | 27,695 | 27,692 | 3 | 0.0% |
| 2026-11-28 | 108,938 | 108,935 | 3 | 0.0% |
| 2026-11-29 | 28,027 | 28,025 | 2 | 0.0% |
| 2026-11-30 | 25,382 | 25,381 | 1 | 0.0% |
| 2026-12-01 | 26,404 | 26,402 | 2 | 0.0% |
| 2026-12-02 | 26,015 | 26,011 | 4 | 0.0% |
| 2026-12-03 | 25,826 | 25,818 | 8 | 0.0% |
| 2026-12-04 | 27,773 | 27,769 | 4 | 0.0% |
| 2026-12-05 | 25,807 | 25,802 | 5 | 0.0% |
| 2026-12-06 | 29,946 | 29,942 | 4 | 0.0% |

_60 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: ➡️ unverändert (jetzt 11,382,517 IPs)
- Seit Zyklus-Start (2026-11-21): 📈 +110,307 (Anstieg)
- Letzter combined-Cleanup-Pass: 0 IPs durch Ablauf entfernt (davon 0 Watchlist/30T, 0 Active/180T), 2,021,163 neue IPs hinzugekommen (davon 2,159,941 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 422 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 19 Whitelist-Bereinigung, 103,600 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 10,060,125 (Summe 5 verschiedene Combined-Läufe in den letzten 8 Prüfläufen / ~24h; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 123,603 | gestern 129,942 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 100,000 | gestern 100,000
  - davon Active/180 Tage: heute 23,603 | gestern 29,942
- Netto-Wachstum (~24h): 📈 +23,386 (~24h)
- Erfolgsquote letzte 16 combined-Läufe: 15/15 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt) | 1 sonstige, Zeitraum 2026-12-06T13:24 bis 2026-12-07T00:39 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
| 2026-12-02 04:49 CET (Europe/Berlin) | 11,408,388 | 210670 | 4663015 | 0 |
| 2026-12-02 12:17 CET (Europe/Berlin) | 11,444,861 | 210669 | 4662956 | 0 |
| 2026-12-03 04:20 CET (Europe/Berlin) | 11,352,602 | 306058 | 4688532 | 0 |
| 2026-12-03 14:50 CET (Europe/Berlin) | 11,399,572 | 306053 | 4688344 | 0 |
| 2026-12-04 05:55 CET (Europe/Berlin) | 11,282,536 | 401541 | 4715878 | 0 |
| 2026-12-04 09:35 CET (Europe/Berlin) | 11,343,863 | 401536 | 4715800 | 0 |
| 2026-12-04 16:34 CET (Europe/Berlin) | 11,360,474 | 401529 | 4715627 | 0 |
| 2026-12-04 18:57 CET (Europe/Berlin) | 11,360,474 | 401529 | 4715627 | 0 |
| 2026-12-04 23:56 CET (Europe/Berlin) | 11,365,616 | 401526 | 4715539 | 0 |
| 2026-12-05 09:40 CET (Europe/Berlin) | 11,297,955 | 496907 | 4741238 | 0 |
| 2026-12-05 18:58 CET (Europe/Berlin) | 11,341,641 | 496901 | 4741106 | 0 |
| 2026-12-05 19:32 CET (Europe/Berlin) | 11,341,641 | 496901 | 4741106 | 0 |
| 2026-12-06 01:02 CET (Europe/Berlin) | 11,359,131 | 496898 | 4741036 | 0 |
| 2026-12-06 01:42 CET (Europe/Berlin) | 11,236,865 | 592191 | 4770942 | 29946 |
| 2026-12-06 08:18 CET (Europe/Berlin) | 11,303,486 | 592183 | 4770874 | 0 |
| 2026-12-06 09:25 CET (Europe/Berlin) | 11,303,486 | 592183 | 4770874 | 0 |
| 2026-12-06 17:35 CET (Europe/Berlin) | 11,377,595 | 592169 | 4770708 | 0 |
| 2026-12-06 19:25 CET (Europe/Berlin) | 11,377,595 | 592169 | 4770708 | 0 |
| 2026-12-07 00:16 CET (Europe/Berlin) | 11,382,517 | 592161 | 4770604 | 0 |
| 2026-12-07 01:49 CET (Europe/Berlin) | 11,382,517 | 687572 | 4794184 | 23603 |
