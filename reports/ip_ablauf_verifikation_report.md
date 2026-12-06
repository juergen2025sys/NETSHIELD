# IP-Ablauf-Verifikationsbericht

Lauf: 2026-12-06 01:42 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 592191 |
| Active (180-Tage-Pfad) | 4770942 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2026-12-06 (heute) | 100,000 | 100,000 | 100% |
| 2026-12-07 | 100,000 | 0 | 0% |
| 2026-12-08 | 100,000 | 0 | 0% |
| 2026-12-09 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2026-12-06 (heute) | 29,946 | 29,946 | 29,946 | regulaerer Tagesstand |
| 2026-12-07 | 23,603 | 0 | – | noch nicht faellig |
| 2026-12-08 | 39,184 | 0 | – | noch nicht faellig |
| 2026-12-09 | 54,493 | 0 | – | noch nicht faellig |

**Active heute:** 29,946 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 29,946 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

❌ **1 Problem(e) erkannt:**

- ❌ **Rückfall:** 29946 eingefrorene IP(s) stehen trotzdem in aktuellen Output-Dateien - der Anti-Churn-Fix greift hier NICHT wie erwartet.

## Wiederauftauch-Prüfung

ℹ️ **100,867 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 2,576,610 noch wartende 30-Tage-Kandidaten (State-Tag: 2026-12-06). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

❌ **29946 IP(s) gefunden, die laut Ablauf-Liste dauerhaft draussen sein sollten, aber trotzdem in einer aktuellen Output-Datei stehen - der Fix greift hier NICHT wie erwartet (Issue-Alarm ausgeloest, Schwelle 300):**

| Datei | Anzahl Rückfälle | Beispiele |
|---|---:|---|
| blacklist_confidence40_ipv4_part1.txt | 19182 | 1.0.239.185, 1.0.247.176, 1.0.248.82, 1.0.250.70, 1.10.132.147, ... |
| blacklist_confidence40_ipv4_part2.txt | 10764 | 223.199.170.145, 223.199.172.35, 223.199.173.122, 223.199.174.189, 223.199.174.60, ... |

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-11-22 | 2,000 | 2,000 | – (Tagesdeckel) | – |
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

_30 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-11-22 | 30,223 | 30,215 | 8 | 0.0% |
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

_60 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: 📉 -122,266 (Rückgang) (jetzt 11,236,865 IPs)
- Seit Zyklus-Start (2026-11-21): 📉 -35,345 (Rückgang)
- Letzter combined-Cleanup-Pass: 129,946 IPs durch Ablauf entfernt (davon 100,000 Watchlist/30T, 29,946 Active/180T), 1,982,457 neue IPs hinzugekommen (davon 2,016,582 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 139 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 103,633 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 11,564,030 (Summe 6 verschiedene Combined-Läufe in den letzten 8 Prüfläufen / ~24h; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 129,946 | gestern 122,721 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 100,000 | gestern 96,920
  - davon Active/180 Tage: heute 29,946 | gestern 25,801
- Netto-Wachstum (~24h): 📉 -123,609 (~24h) ⚠️ **schrumpft aktuell netto** - mehr entfernt als neu aufgenommen
- Erfolgsquote letzte 16 combined-Läufe: 16/16 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt), Zeitraum 2026-12-05T13:41 bis 2026-12-06T00:34 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
| 2026-11-30 04:04 CET (Europe/Berlin) | 11,410,644 | 16750 | 4586428 | 0 |
| 2026-11-30 10:48 CET (Europe/Berlin) | 11,440,312 | 16084 | 4611723 | 0 |
| 2026-11-30 15:45 CET (Europe/Berlin) | 11,446,898 | 16082 | 4611619 | 0 |
| 2026-12-01 00:20 CET (Europe/Berlin) | 11,457,842 | 16081 | 4611115 | 0 |
| 2026-12-01 07:21 CET (Europe/Berlin) | 11,382,431 | 113465 | 4637406 | 0 |
| 2026-12-01 13:09 CET (Europe/Berlin) | 11,382,431 | 113465 | 4637406 | 0 |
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
