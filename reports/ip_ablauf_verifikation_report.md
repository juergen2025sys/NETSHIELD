# IP-Ablauf-Verifikationsbericht

Lauf: 2027-01-02 07:00 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 634674 |
| Active (180-Tage-Pfad) | 5417721 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2027-01-02 (heute) | 100,000 | 100,000 | 100% |
| 2027-01-03 | 100,000 | 0 | 0% |
| 2027-01-04 | 100,000 | 0 | 0% |
| 2027-01-05 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2027-01-02 (heute) | 25,934 | 25,934 | 25,934 | regulaerer Tagesstand |
| 2027-01-03 | 14,643 | 0 | – | noch nicht faellig |
| 2027-01-04 | 28,262 | 0 | – | noch nicht faellig |
| 2027-01-05 | 22,185 | 0 | – | noch nicht faellig |

**Active heute:** 25,934 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 25,934 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

✅ Keine Probleme erkannt (Rückfälle, Ledger-Konsistenz, Datenaktualität).

## Wiederauftauch-Prüfung

ℹ️ **14,053 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 1,636,732 noch wartende 30-Tage-Kandidaten (State-Tag: 2027-01-02). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

✅ 0 echte Rückfälle nach Bereinigung - 14,053 erklaerte Watchlist-Cap-Backlog-Treffer. Sonst keine Auffaelligkeit. Der Fix haelt.

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-12-19 | 100,000 | 99,995 | – (Tagesdeckel) | – |
| 2026-12-20 | 100,000 | 99,961 | – (Tagesdeckel) | – |
| 2026-12-21 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-22 | 100,000 | 99,971 | – (Tagesdeckel) | – |
| 2026-12-23 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-24 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-25 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-26 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-27 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-28 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-29 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-30 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-31 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2027-01-01 | 100,000 | 99,986 | – (Tagesdeckel) | – |

_31 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-12-19 | 25,377 | 25,371 | 6 | 0.0% |
| 2026-12-20 | 14,173 | 14,172 | 1 | 0.0% |
| 2026-12-21 | 27,111 | 27,107 | 4 | 0.0% |
| 2026-12-22 | 23,879 | 23,873 | 6 | 0.0% |
| 2026-12-23 | 20,929 | 20,928 | 1 | 0.0% |
| 2026-12-24 | 20,244 | 20,237 | 7 | 0.0% |
| 2026-12-25 | 21,454 | 21,439 | 15 | 0.1% |
| 2026-12-26 | 17,644 | 17,643 | 1 | 0.0% |
| 2026-12-27 | 24,440 | 24,434 | 6 | 0.0% |
| 2026-12-28 | 21,518 | 21,515 | 3 | 0.0% |
| 2026-12-29 | 22,394 | 22,392 | 2 | 0.0% |
| 2026-12-30 | 26,300 | 26,299 | 1 | 0.0% |
| 2026-12-31 | 19,995 | 19,992 | 3 | 0.0% |
| 2027-01-01 | 18,355 | 18,354 | 1 | 0.0% |

_60 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: 📉 -124,233 (Rückgang) (jetzt 12,066,076 IPs)
- Seit Zyklus-Start (2026-12-21): 📈 +552,213 (Anstieg)
- Letzter combined-Cleanup-Pass: 125,934 IPs durch Ablauf entfernt (davon 100,000 Watchlist/30T, 25,934 Active/180T), 2,740,165 neue IPs hinzugekommen (davon 2,800,504 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 220 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 101,286 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 19,013,916 (Summe 7 verschiedene Combined-Läufe in den letzten 8 Prüfläufen / ~24h; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 125,934 | gestern 55,250 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 100,000 | gestern 36,896
  - davon Active/180 Tage: heute 25,934 | gestern 18,354
- Netto-Wachstum (~24h): 📈 +37,332 (~24h)
- Erfolgsquote letzte 16 combined-Läufe: 13/13 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt) | zusätzlich 2 cancelled (nicht gewertet) | 1 sonstige, Zeitraum 2027-01-01T16:48 bis 2027-01-02T05:58 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
| 2026-12-29 21:28 CET (Europe/Berlin) | 11,741,325 | 812373 | 5328900 | 0 |
| 2026-12-30 01:02 CET (Europe/Berlin) | 11,753,282 | 812349 | 5328788 | 0 |
| 2026-12-30 02:35 CET (Europe/Berlin) | 11,630,504 | 779057 | 5354993 | 0 |
| 2026-12-30 08:32 CET (Europe/Berlin) | 11,987,891 | 778862 | 5354941 | 0 |
| 2026-12-30 18:00 CET (Europe/Berlin) | 12,007,965 | 778645 | 5354706 | 0 |
| 2026-12-30 18:24 CET (Europe/Berlin) | 12,007,965 | 778645 | 5354706 | 0 |
| 2026-12-31 00:04 CET (Europe/Berlin) | 12,111,954 | 778596 | 5354569 | 0 |
| 2026-12-31 01:14 CET (Europe/Berlin) | 12,111,954 | 778596 | 5354569 | 0 |
| 2026-12-31 04:39 CET (Europe/Berlin) | 11,993,768 | 714503 | 5374530 | 0 |
| 2026-12-31 08:36 CET (Europe/Berlin) | 12,084,112 | 714474 | 5374444 | 0 |
| 2026-12-31 13:11 CET (Europe/Berlin) | 11,984,721 | 714449 | 5374385 | 0 |
| 2026-12-31 18:38 CET (Europe/Berlin) | 12,020,528 | 714385 | 5374082 | 0 |
| 2026-12-31 21:13 CET (Europe/Berlin) | 12,028,744 | 714376 | 5373915 | 0 |
| 2027-01-01 00:57 CET (Europe/Berlin) | 12,031,766 | 714368 | 5373880 | 0 |
| 2027-01-01 02:40 CET (Europe/Berlin) | 12,034,345 | 714358 | 5373844 | 0 |
| 2027-01-01 08:48 CET (Europe/Berlin) | 12,012,475 | 662325 | 5392104 | 0 |
| 2027-01-01 18:51 CET (Europe/Berlin) | 12,178,599 | 662259 | 5391907 | 0 |
| 2027-01-02 01:06 CET (Europe/Berlin) | 12,190,309 | 662231 | 5391818 | 0 |
| 2027-01-02 01:24 CET (Europe/Berlin) | 12,190,309 | 662231 | 5391818 | 0 |
| 2027-01-02 07:00 CET (Europe/Berlin) | 12,066,076 | 634674 | 5417721 | 0 |
