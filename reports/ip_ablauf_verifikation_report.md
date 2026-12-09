# IP-Ablauf-Verifikationsbericht

Lauf: 2026-12-09 17:24 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 878952 |
| Active (180-Tage-Pfad) | 4886700 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2026-12-09 (heute) | 100,000 | 100,000 | 100% |
| 2026-12-10 | 100,000 | 0 | 0% |
| 2026-12-11 | 100,000 | 0 | 0% |
| 2026-12-12 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2026-12-09 (heute) | 54,452 | 54,447 | 0 | regulaerer Tagesstand |
| 2026-12-10 | 24,941 | 0 | – | noch nicht faellig |
| 2026-12-11 | 27,589 | 0 | – | noch nicht faellig |
| 2026-12-12 | 24,221 | 0 | – | noch nicht faellig |

**Active heute:** 54,447 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 0 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

✅ Keine Probleme erkannt (Rückfälle, Ledger-Konsistenz, Datenaktualität).

## Wiederauftauch-Prüfung

ℹ️ **8,249 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 2,311,753 noch wartende 30-Tage-Kandidaten (State-Tag: 2026-12-09). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

✅ 0 echte Rückfälle nach Bereinigung - 8,249 erklaerte Watchlist-Cap-Backlog-Treffer. Sonst keine Auffaelligkeit. Der Fix haelt.

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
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
| 2026-12-07 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-08 | 100,000 | 100,000 | – (Tagesdeckel) | – |

_31 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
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
| 2026-12-07 | 23,603 | 23,600 | 3 | 0.0% |
| 2026-12-08 | 39,175 | 39,171 | 4 | 0.0% |

_61 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: 📈 +9,908 (Anstieg) (jetzt 11,282,367 IPs)
- Seit Zyklus-Start (2026-11-21): 📈 +10,157 (Anstieg)
- Letzter combined-Cleanup-Pass: 0 IPs durch Ablauf entfernt (davon 0 Watchlist/30T, 0 Active/180T), 2,136,685 neue IPs hinzugekommen (davon 2,390,213 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 544 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 113,076 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 14,166,227 (Summe 7 verschiedene Combined-Läufe in den letzten 8 Prüfläufen / ~24h; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 154,447 | gestern 137,051 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 100,000 | gestern 97,880
  - davon Active/180 Tage: heute 54,447 | gestern 39,171
- Netto-Wachstum (~24h): 📉 -83,488 (~24h) ⚠️ **schrumpft aktuell netto** - mehr entfernt als neu aufgenommen
- Erfolgsquote letzte 16 combined-Läufe: 14/14 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt) | zusätzlich 1 cancelled (nicht gewertet) | 1 sonstige, Zeitraum 2026-12-08T18:53 bis 2026-12-09T16:22 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
| 2026-12-05 19:32 CET (Europe/Berlin) | 11,341,641 | 496901 | 4741106 | 0 |
| 2026-12-06 01:02 CET (Europe/Berlin) | 11,359,131 | 496898 | 4741036 | 0 |
| 2026-12-06 01:42 CET (Europe/Berlin) | 11,236,865 | 592191 | 4770942 | 29946 |
| 2026-12-06 08:18 CET (Europe/Berlin) | 11,303,486 | 592183 | 4770874 | 0 |
| 2026-12-06 09:25 CET (Europe/Berlin) | 11,303,486 | 592183 | 4770874 | 0 |
| 2026-12-06 17:35 CET (Europe/Berlin) | 11,377,595 | 592169 | 4770708 | 0 |
| 2026-12-06 19:25 CET (Europe/Berlin) | 11,377,595 | 592169 | 4770708 | 0 |
| 2026-12-07 00:16 CET (Europe/Berlin) | 11,382,517 | 592161 | 4770604 | 0 |
| 2026-12-07 01:49 CET (Europe/Berlin) | 11,382,517 | 687572 | 4794184 | 23603 |
| 2026-12-07 05:34 CET (Europe/Berlin) | 11,322,258 | 687561 | 4794125 | 0 |
| 2026-12-07 10:17 CET (Europe/Berlin) | 11,325,956 | 687558 | 4794051 | 0 |
| 2026-12-07 17:14 CET (Europe/Berlin) | 11,344,834 | 687545 | 4793872 | 0 |
| 2026-12-08 00:29 CET (Europe/Berlin) | 11,365,855 | 687543 | 4793784 | 0 |
| 2026-12-08 06:26 CET (Europe/Berlin) | 11,265,507 | 782924 | 4832889 | 0 |
| 2026-12-08 12:32 CET (Europe/Berlin) | 11,272,363 | 782912 | 4832835 | 0 |
| 2026-12-08 18:07 CET (Europe/Berlin) | 11,290,075 | 782887 | 4832596 | 0 |
| 2026-12-09 00:52 CET (Europe/Berlin) | 11,363,111 | 782879 | 4832476 | 0 |
| 2026-12-09 03:56 CET (Europe/Berlin) | 11,363,111 | 782879 | 4832476 | 0 |
| 2026-12-09 13:13 CET (Europe/Berlin) | 11,272,459 | 878957 | 4886785 | 0 |
| 2026-12-09 17:24 CET (Europe/Berlin) | 11,282,367 | 878952 | 4886700 | 0 |
