# IP-Ablauf-Verifikationsbericht

Lauf: 2026-12-16 22:29 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 1388415 |
| Active (180-Tage-Pfad) | 5049465 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2026-12-16 (heute) | 100,000 | 100,000 | 100% |
| 2026-12-17 | 100,000 | 0 | 0% |
| 2026-12-18 | 100,000 | 0 | 0% |
| 2026-12-19 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2026-12-16 (heute) | 16,461 | 16,454 | 0 | regulaerer Tagesstand |
| 2026-12-17 | 24,821 | 0 | – | noch nicht faellig |
| 2026-12-18 | 22,347 | 0 | – | noch nicht faellig |
| 2026-12-19 | 25,384 | 0 | – | noch nicht faellig |

**Active heute:** 16,454 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 0 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

✅ Keine Probleme erkannt (Rückfälle, Ledger-Konsistenz, Datenaktualität).

## Wiederauftauch-Prüfung

ℹ️ **39,461 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 1,736,827 noch wartende 30-Tage-Kandidaten (State-Tag: 2026-12-16). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

✅ 0 echte Rückfälle nach Bereinigung - 39,461 erklaerte Watchlist-Cap-Backlog-Treffer. Sonst keine Auffaelligkeit. Der Fix haelt.

ℹ️ In diesem Lauf übersprungen (noch nicht nach dem letzten Combined-Lauf neu geschrieben, wird beim nächsten Lauf geprüft): `blacklist_confidence40_ipv4_part1.txt` (Stand 16.12. 19:16), `blacklist_confidence40_ipv4_part2.txt` (Stand 16.12. 19:16), `watchlist_confidence25to39_ipv4.txt` (Stand 16.12. 19:16)

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-12-02 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-03 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-04 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-05 | 100,000 | 99,997 | – (Tagesdeckel) | – |
| 2026-12-06 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-07 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-08 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-09 | 100,000 | 97,419 | – (Tagesdeckel) | – |
| 2026-12-10 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-11 | 100,000 | 94,542 | – (Tagesdeckel) | – |
| 2026-12-12 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-13 | 100,000 | 92,355 | – (Tagesdeckel) | – |
| 2026-12-14 | 100,000 | 100,000 | – (Tagesdeckel) | – |
| 2026-12-15 | 100,000 | 100,000 | – (Tagesdeckel) | – |

_31 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-12-02 | 26,015 | 26,011 | 4 | 0.0% |
| 2026-12-03 | 25,826 | 25,818 | 8 | 0.0% |
| 2026-12-04 | 27,773 | 27,769 | 4 | 0.0% |
| 2026-12-05 | 25,807 | 25,802 | 5 | 0.0% |
| 2026-12-06 | 29,946 | 29,942 | 4 | 0.0% |
| 2026-12-07 | 23,603 | 23,600 | 3 | 0.0% |
| 2026-12-08 | 39,175 | 39,171 | 4 | 0.0% |
| 2026-12-09 | 54,452 | 54,439 | 13 | 0.0% |
| 2026-12-10 | 24,941 | 24,937 | 4 | 0.0% |
| 2026-12-11 | 27,586 | 27,583 | 3 | 0.0% |
| 2026-12-12 | 24,217 | 24,211 | 6 | 0.0% |
| 2026-12-13 | 23,657 | 23,654 | 3 | 0.0% |
| 2026-12-14 | 23,273 | 23,269 | 4 | 0.0% |
| 2026-12-15 | 26,036 | 26,035 | 1 | 0.0% |

_61 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: 📈 +13,056 (Anstieg) (jetzt 11,329,801 IPs)
- Seit Zyklus-Start (2026-11-21): 📈 +57,591 (Anstieg)
- Letzter combined-Cleanup-Pass: 0 IPs durch Ablauf entfernt (davon 0 Watchlist/30T, 0 Active/180T), 2,180,237 neue IPs hinzugekommen (davon 2,439,790 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 156 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 1 geschützt entfernt, 105,785 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 17,251,665 (Summe 8 verschiedene Combined-Läufe in den letzten 8 Prüfläufen / ~24h; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 116,454 | gestern 126,034 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 100,000 | gestern 100,000
  - davon Active/180 Tage: heute 16,454 | gestern 26,034
- Netto-Wachstum (~24h): 📈 +125,924 (~24h)
- Erfolgsquote letzte 16 combined-Läufe: 16/16 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt), Zeitraum 2026-12-16T02:29 bis 2026-12-16T21:24 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
| 2026-12-10 07:29 CET (Europe/Berlin) | 11,203,471 | 975410 | 4911384 | 0 |
| 2026-12-10 20:08 CET (Europe/Berlin) | 11,253,824 | 975378 | 4911088 | 0 |
| 2026-12-11 00:34 CET (Europe/Berlin) | 11,264,082 | 975372 | 4910921 | 0 |
| 2026-12-11 12:17 CET (Europe/Berlin) | 11,212,884 | 1067425 | 4938299 | 0 |
| 2026-12-12 07:09 CET (Europe/Berlin) | 11,114,898 | 1160891 | 4962280 | 0 |
| 2026-12-12 07:17 CET (Europe/Berlin) | 11,114,898 | 1160891 | 4962280 | 0 |
| 2026-12-12 23:43 CET (Europe/Berlin) | 11,173,124 | 1160845 | 4962057 | 0 |
| 2026-12-12 23:51 CET (Europe/Berlin) | 11,173,124 | 1160845 | 4962057 | 0 |
| 2026-12-13 11:03 CET (Europe/Berlin) | 11,130,660 | 1253491 | 4985430 | 0 |
| 2026-12-13 15:01 CET (Europe/Berlin) | 11,204,012 | 1253468 | 4985335 | 0 |
| 2026-12-14 02:51 CET (Europe/Berlin) | 11,133,170 | 1343278 | 5008315 | 0 |
| 2026-12-14 07:00 CET (Europe/Berlin) | 11,158,070 | 1343269 | 5008269 | 0 |
| 2026-12-14 18:15 CET (Europe/Berlin) | 11,203,877 | 1343229 | 5008034 | 0 |
| 2026-12-15 04:02 CET (Europe/Berlin) | 11,195,118 | 1419016 | 5033912 | 0 |
| 2026-12-15 14:31 CET (Europe/Berlin) | 11,258,278 | 1419003 | 5033793 | 0 |
| 2026-12-16 00:57 CET (Europe/Berlin) | 11,291,870 | 1418944 | 5033437 | 0 |
| 2026-12-16 07:59 CET (Europe/Berlin) | 11,299,912 | 1388481 | 5049764 | 0 |
| 2026-12-16 13:00 CET (Europe/Berlin) | 11,304,989 | 1388470 | 5049668 | 0 |
| 2026-12-16 18:56 CET (Europe/Berlin) | 11,316,745 | 1388451 | 5049568 | 0 |
| 2026-12-16 22:29 CET (Europe/Berlin) | 11,329,801 | 1388415 | 5049465 | 0 |
