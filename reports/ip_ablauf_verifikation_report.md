# IP-Ablauf-Verifikationsbericht

Lauf: 2026-12-24 17:26 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 1068077 |
| Active (180-Tage-Pfad) | 5224332 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2026-12-24 (heute) | 100,000 | 100,000 | 100% |
| 2026-12-25 | 100,000 | 0 | 0% |
| 2026-12-26 | 100,000 | 0 | 0% |
| 2026-12-27 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2026-12-24 (heute) | 20,244 | 20,241 | 0 | regulaerer Tagesstand |
| 2026-12-25 | 21,454 | 0 | – | noch nicht faellig |
| 2026-12-26 | 17,651 | 0 | – | noch nicht faellig |
| 2026-12-27 | 24,444 | 0 | – | noch nicht faellig |

**Active heute:** 20,241 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 0 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

✅ Keine Probleme erkannt (Rückfälle, Ledger-Konsistenz, Datenaktualität).

## Wiederauftauch-Prüfung

ℹ️ **61,082 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 1,401,986 noch wartende 30-Tage-Kandidaten (State-Tag: 2026-12-24). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

✅ 0 echte Rückfälle nach Bereinigung - 61,082 erklaerte Watchlist-Cap-Backlog-Treffer. Sonst keine Auffaelligkeit. Der Fix haelt.

ℹ️ In diesem Lauf übersprungen (noch nicht nach dem letzten Combined-Lauf neu geschrieben, wird beim nächsten Lauf geprüft): `blacklist_confidence40_ipv4_part1.txt` (Stand 24.12. 13:18), `blacklist_confidence40_ipv4_part2.txt` (Stand 24.12. 13:18), `watchlist_confidence25to39_ipv4.txt` (Stand 24.12. 13:18)

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-12-10 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-11 | 100,000 | 94,542 | – (Tagesdeckel) | – |
| 2026-12-12 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-13 | 100,000 | 92,355 | – (Tagesdeckel) | – |
| 2026-12-14 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-15 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-16 | 100,000 | 99,978 | – (Tagesdeckel) | – |
| 2026-12-17 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-18 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-19 | 100,000 | 99,995 | – (Tagesdeckel) | – |
| 2026-12-20 | 100,000 | 99,961 | – (Tagesdeckel) | – |
| 2026-12-21 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-22 | 100,000 | 99,971 | – (Tagesdeckel) | – |
| 2026-12-23 | 100,000 | 100,000 | – (Tagesdeckel) | – |

_31 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-12-10 | 24,941 | 24,937 | 4 | 0.0% |
| 2026-12-11 | 27,586 | 27,583 | 3 | 0.0% |
| 2026-12-12 | 24,217 | 24,211 | 6 | 0.0% |
| 2026-12-13 | 23,657 | 23,654 | 3 | 0.0% |
| 2026-12-14 | 23,273 | 23,269 | 4 | 0.0% |
| 2026-12-15 | 26,036 | 26,035 | 1 | 0.0% |
| 2026-12-16 | 16,461 | 16,454 | 7 | 0.0% |
| 2026-12-17 | 24,821 | 24,818 | 3 | 0.0% |
| 2026-12-18 | 22,341 | 22,339 | 2 | 0.0% |
| 2026-12-19 | 25,377 | 25,371 | 6 | 0.0% |
| 2026-12-20 | 14,173 | 14,172 | 1 | 0.0% |
| 2026-12-21 | 27,111 | 27,107 | 4 | 0.0% |
| 2026-12-22 | 23,879 | 23,873 | 6 | 0.0% |
| 2026-12-23 | 20,929 | 20,928 | 1 | 0.0% |

_61 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: 📈 +23,690 (Anstieg) (jetzt 11,590,906 IPs)
- Seit Zyklus-Start (2026-12-21): 📈 +77,043 (Anstieg)
- Letzter combined-Cleanup-Pass: 0 IPs durch Ablauf entfernt (davon 0 Watchlist/30T, 0 Active/180T), 2,323,031 neue IPs hinzugekommen (davon 2,571,569 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 319 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 1 geschützt entfernt, 102,022 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 15,912,690 (Summe 7 verschiedene Combined-Läufe in den letzten 8 Prüfläufen / ~24h; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 120,241 | gestern 120,928 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 100,000 | gestern 100,000
  - davon Active/180 Tage: heute 20,241 | gestern 20,928
- Netto-Wachstum (~24h): 📈 +33,311 (~24h)
- Erfolgsquote letzte 16 combined-Läufe: 16/16 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt), Zeitraum 2026-12-24T00:28 bis 2026-12-24T16:03 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
| 2026-12-21 01:56 CET (Europe/Berlin) | 11,390,747 | 1221418 | 5161412 | 0 |
| 2026-12-21 07:46 CET (Europe/Berlin) | 11,489,722 | 1221375 | 5161254 | 0 |
| 2026-12-21 17:29 CET (Europe/Berlin) | 11,512,136 | 1221352 | 5161074 | 0 |
| 2026-12-22 00:51 CET (Europe/Berlin) | 11,539,880 | 1221330 | 5160965 | 0 |
| 2026-12-22 02:08 CET (Europe/Berlin) | 11,539,880 | 1221330 | 5160965 | 0 |
| 2026-12-22 07:31 CET (Europe/Berlin) | 11,522,104 | 1172894 | 5184658 | 0 |
| 2026-12-22 11:56 CET (Europe/Berlin) | 11,532,656 | 1172873 | 5184545 | 0 |
| 2026-12-22 15:36 CET (Europe/Berlin) | 11,549,091 | 1172838 | 5184456 | 0 |
| 2026-12-22 20:45 CET (Europe/Berlin) | 11,552,995 | 1172829 | 5184397 | 0 |
| 2026-12-23 02:17 CET (Europe/Berlin) | 11,561,875 | 1172807 | 5184272 | 0 |
| 2026-12-23 02:54 CET (Europe/Berlin) | 11,471,567 | 1120141 | 5205096 | 0 |
| 2026-12-23 08:50 CET (Europe/Berlin) | 11,546,868 | 1120080 | 5205019 | 0 |
| 2026-12-23 12:05 CET (Europe/Berlin) | 11,557,595 | 1120059 | 5204954 | 0 |
| 2026-12-23 16:46 CET (Europe/Berlin) | 11,572,430 | 1120042 | 5204826 | 0 |
| 2026-12-23 20:25 CET (Europe/Berlin) | 11,477,236 | 1120037 | 5204757 | 0 |
| 2026-12-24 02:51 CET (Europe/Berlin) | 11,475,338 | 1068142 | 5224801 | 0 |
| 2026-12-24 03:06 CET (Europe/Berlin) | 11,475,338 | 1068142 | 5224801 | 0 |
| 2026-12-24 09:43 CET (Europe/Berlin) | 11,561,381 | 1068121 | 5224701 | 0 |
| 2026-12-24 12:05 CET (Europe/Berlin) | 11,567,216 | 1068110 | 5224636 | 0 |
| 2026-12-24 17:26 CET (Europe/Berlin) | 11,590,906 | 1068077 | 5224332 | 0 |
