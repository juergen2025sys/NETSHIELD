# IP-Ablauf-Verifikationsbericht

Lauf: 2026-12-26 02:46 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 964872 |
| Active (180-Tage-Pfad) | 5262314 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2026-12-26 (heute) | 100,000 | 100,000 | 100% |
| 2026-12-27 | 100,000 | 0 | 0% |
| 2026-12-28 | 100,000 | 0 | 0% |
| 2026-12-29 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2026-12-26 (heute) | 17,644 | 17,644 | 17,644 | regulaerer Tagesstand |
| 2026-12-27 | 24,440 | 0 | – | noch nicht faellig |
| 2026-12-28 | 21,524 | 0 | – | noch nicht faellig |
| 2026-12-29 | 22,401 | 0 | – | noch nicht faellig |

**Active heute:** 17,644 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 17,644 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

✅ Keine Probleme erkannt (Rückfälle, Ledger-Konsistenz, Datenaktualität).

## Wiederauftauch-Prüfung

ℹ️ **2,415 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 1,349,559 noch wartende 30-Tage-Kandidaten (State-Tag: 2026-12-26). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

✅ 0 echte Rückfälle nach Bereinigung - 2,415 erklaerte Watchlist-Cap-Backlog-Treffer. Sonst keine Auffaelligkeit. Der Fix haelt.

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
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
| 2026-12-24 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-25 | 100,000 | 100,000 | – (Tagesdeckel) | – |

_31 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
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
| 2026-12-24 | 20,244 | 20,237 | 7 | 0.0% |
| 2026-12-25 | 21,454 | 21,439 | 15 | 0.1% |

_61 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: 📉 -104,622 (Rückgang) (jetzt 11,509,451 IPs)
- Seit Zyklus-Start (2026-12-21): 📉 -4,412 (Rückgang)
- Letzter combined-Cleanup-Pass: 117,644 IPs durch Ablauf entfernt (davon 100,000 Watchlist/30T, 17,644 Active/180T), 2,121,492 neue IPs hinzugekommen (davon 2,361,295 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 509 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 1 geschützt entfernt, 102,205 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 15,710,561 (Summe 7 verschiedene Combined-Läufe in den letzten 8 Prüfläufen / ~24h; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 117,644 | gestern 121,439 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 100,000 | gestern 100,000
  - davon Active/180 Tage: heute 17,644 | gestern 21,439
- Netto-Wachstum (~24h): 📉 -84,924 (~24h) ⚠️ **schrumpft aktuell netto** - mehr entfernt als neu aufgenommen
- Erfolgsquote letzte 16 combined-Läufe: 16/16 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt), Zeitraum 2026-12-25T13:57 bis 2026-12-26T01:32 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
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
| 2026-12-24 20:20 CET (Europe/Berlin) | 11,594,375 | 1068067 | 5224108 | 0 |
| 2026-12-25 02:53 CET (Europe/Berlin) | 11,506,462 | 1014137 | 5245362 | 0 |
| 2026-12-25 03:00 CET (Europe/Berlin) | 11,506,462 | 1014137 | 5245362 | 0 |
| 2026-12-25 09:56 CET (Europe/Berlin) | 11,569,819 | 1014105 | 5245246 | 0 |
| 2026-12-25 12:16 CET (Europe/Berlin) | 11,590,303 | 1014100 | 5245151 | 0 |
| 2026-12-25 17:30 CET (Europe/Berlin) | 11,610,690 | 1014073 | 5244975 | 0 |
| 2026-12-25 20:08 CET (Europe/Berlin) | 11,614,073 | 1014065 | 5244883 | 0 |
| 2026-12-26 02:46 CET (Europe/Berlin) | 11,509,451 | 964872 | 5262314 | 0 |
