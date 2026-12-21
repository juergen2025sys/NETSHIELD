# IP-Ablauf-Verifikationsbericht

Lauf: 2026-12-21 01:51 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 1268502 |
| Active (180-Tage-Pfad) | 5134392 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2026-12-21 (heute) | 100,000 | 0 | 0% |
| 2026-12-22 | 100,000 | 0 | 0% |
| 2026-12-23 | 100,000 | 0 | 0% |
| 2026-12-24 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2026-12-21 (heute) | 27,111 | 0 | – | regulaerer Tagesstand |
| 2026-12-22 | 23,884 | 0 | – | noch nicht faellig |
| 2026-12-23 | 20,936 | 0 | – | noch nicht faellig |
| 2026-12-24 | 20,253 | 0 | – | noch nicht faellig |

**Active heute:** 0 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 0 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

✅ Keine Probleme erkannt (Rückfälle, Ledger-Konsistenz, Datenaktualität).

## Wiederauftauch-Prüfung

ℹ️ **62,440 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 1,504,134 noch wartende 30-Tage-Kandidaten (State-Tag: 2026-12-20). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

✅ 0 echte Rückfälle nach Bereinigung - 62,440 erklaerte Watchlist-Cap-Backlog-Treffer. Sonst keine Auffaelligkeit. Der Fix haelt.

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-12-07 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-08 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-09 | 100,000 | 97,419 | – (Tagesdeckel) | – |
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

_30 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-12-07 | 23,603 | 23,600 | 3 | 0.0% |
| 2026-12-08 | 39,175 | 39,171 | 4 | 0.0% |
| 2026-12-09 | 54,452 | 54,439 | 13 | 0.0% |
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

_60 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: 📈 +8,826 (Anstieg) (jetzt 11,513,863 IPs)
- Seit Zyklus-Start (2026-12-21): n/a (kein Vergleichswert)
- Letzter combined-Cleanup-Pass: 0 IPs durch Ablauf entfernt (davon 0 Watchlist/30T, 0 Active/180T), 2,283,069 neue IPs hinzugekommen (davon 2,525,862 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 230 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 1 geschützt entfernt, 150,677 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 2,283,069 (Summe 1 verschiedene Combined-Läufe in den letzten 1 Prüfläufen / 1 Lauf(e), noch keine 24h Historie seit Zyklus-Start; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 0 | gestern 114,133 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 0 | gestern 99,961
  - davon Active/180 Tage: heute 0 | gestern 14,172
- Netto-Wachstum (1 Lauf(e), noch keine 24h Historie seit Zyklus-Start): ➡️ unverändert
- Erfolgsquote letzte 16 combined-Läufe: 15/15 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt) | 1 sonstige, Zeitraum 2026-12-20T12:58 bis 2026-12-21T00:44 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
| 2026-12-21 01:51 CET (Europe/Berlin) | 11,513,863 | 1268502 | 5134392 | 0 |
