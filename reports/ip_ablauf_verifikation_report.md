# IP-Ablauf-Verifikationsbericht

Lauf: 2026-12-04 05:55 CET (Europe/Berlin)

Prueft, ob IPs, die einmal ohne Zweitbestaetigung abgelaufen sind (FIX CHURN-WATCHLIST / FIX CHURN-ACTIVE), tatsaechlich dauerhaft draussen bleiben statt Stunden spaeter mit zurueckgesetzter Uhr wieder aufzutauchen.

## Größe der Ablauf-Listen (aktuell eingefrorene IPs)

| Liste | Anzahl |
|---|---:|
| Watchlist (30-Tage-Pfad) | 401541 |
| Active (180-Tage-Pfad) | 4715878 |

## Live-Fortschritt (heute + nächste Tage)

Zwischenstand, aktualisiert bei JEDEM Lauf (alle 3h) - nicht erst wenn der Tag vorbei ist. "Bisher eingefroren" zeigt die tatsaechlich an diesem Kalendertag entfernten IPs. Fuer Watchlist/30T wird zusaetzlich der persistente Tages-Cap-State verwendet, damit ein frueher 2.000er-Lauf nicht durch spaetere Combined-Laeufe mit `expired_watchlist=0` aus der Anzeige verschwindet. Active/180T wird dagegen aus dem Ledger-Feld `eingefroren_am` als eindeutige Tagesmenge gezaehlt. Der Wert des letzten Combined-Laufs wird separat angezeigt und nicht mehr ueber mehrere Laeufe aufsummiert.

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Bisher eingefroren | Fortschritt |
|---|---:|---:|---:|
| 2026-12-04 (heute) | 100,000 | 100,000 | 100% |
| 2026-12-05 | 100,000 | 0 | 0% |
| 2026-12-06 | 100,000 | 0 | 0% |
| 2026-12-07 | 100,000 | 0 | 0% |

**Active (180-Tage-Pfad):**

Beim Active-Pfad ist die Prognose die regulaer fuer diesen Tag erwartete Faelligkeits-Kohorte. Wenn gleichzeitig ein alter 180T-Rueckstau abgearbeitet wird, kann die reale Tagesmenge deutlich hoeher sein; deshalb wird in diesem Fall bewusst kein irrefuehrender Prozentwert berechnet.

| Datum | Prognose regulaer faellig | Heute eindeutig neu eingefroren | Letzter Combined-Cleanup | Einordnung |
|---|---:|---:|---:|---|
| 2026-12-04 (heute) | 27,773 | 27,770 | 27,770 | regulaerer Tagesstand |
| 2026-12-05 | 25,807 | 0 | – | noch nicht faellig |
| 2026-12-06 | 29,957 | 0 | – | noch nicht faellig |
| 2026-12-07 | 23,608 | 0 | – | noch nicht faellig |

**Active heute:** 27,770 eindeutige IPs neu im 180T-Ledger eingefroren; letzter Combined-Lauf: 27,770 Active-IP(s) als Ablauf entfernt.

## Diagnose-Status

✅ Keine Probleme erkannt (Rückfälle, Ledger-Konsistenz, Datenaktualität).

## Wiederauftauch-Prüfung

ℹ️ **234 Treffer sind ein legitimer Watchlist-Tages-Cap-Backlog und kein Anti-Churn-Rückfall.** Der aktuelle Combined-State meldet 2,761,001 noch wartende 30-Tage-Kandidaten (State-Tag: 2026-12-04). Diese IPs stehen im Watchlist-Ledger, aber nicht in `active_blacklist_ipv4.txt`; sie duerfen bis zu einem spaeteren 2.000er-Tages-Slot voruebergehend im Output bleiben.

✅ 0 echte Rückfälle nach Bereinigung - 234 erklaerte Watchlist-Cap-Backlog-Treffer. Sonst keine Auffaelligkeit. Der Fix haelt.

## Prognose-Genauigkeit (Vorhersage vs. Realität)

Gleicht die Tages-Vorhersagen aus reports/ip_ablauf.md (Job "prognose") gegen die tatsaechlichen Ledger-Eintraege ab (nach Anker-Datum + Fenster gruppiert, dieselbe Formel wie die jeweilige Prognose: `first`+31 Tage fuer Watchlist, `last`+181 Tage fuer Active), sobald das jeweilige Datum erreicht ist. "Gerettet" = per Zweitbestaetigung (5+ Feeds oder 2+ HQ-Familien) doch nicht abgelaufen. **Ausnahme Watchlist mit Tagesdeckel:** Vorhersage und Ist sind hier die am Kalendertag entfernte Menge (max. 2.000, "Muell zuerst" aus dem Rueckstau); eine Rettungsquote ist dann nicht bestimmbar ("–").

**Watchlist (30-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-11-20 | 2,000 | 2,000 | – (Tagesdeckel) | – |
| 2026-11-21 | 2,000 | 1,117 | – (Tagesdeckel) | – |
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

_30 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

**Active (180-Tage-Pfad):**

| Datum | Vorhergesagt | Tatsächlich | Gerettet | Rettungsquote |
|---|---:|---:|---:|---:|
| 2026-11-20 | 25,980 | 25,979 | 1 | 0.0% |
| 2026-11-21 | 61,068 | 61,066 | 2 | 0.0% |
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

_60 Tag(e) noch ausstehend (Ablaufdatum liegt noch in der Zukunft)._

## seen_db-Trend

- Seit letztem Lauf: 📉 -117,036 (Rückgang) (jetzt 11,282,536 IPs)
- Seit Zyklus-Start (2026-11-21): 📈 +10,326 (Anstieg)
- Letzter combined-Cleanup-Pass: 127,770 IPs durch Ablauf entfernt (davon 100,000 Watchlist/30T, 27,770 Active/180T), 1,708,216 neue IPs hinzugekommen (davon 1,663,996 direkt wieder durch Aufnahme-Filter entfernt: <2 Feeds & kein HQ) | 335 IPs heute per Kreuzbestätigung (2. Feed innerhalb 7 Tage) doch aufgenommen (zusätzlich: 103,160 CIDR-Aggregate)
- Neue IPs (Summe letzter Läufe): 12,688,220 (Summe 7 verschiedene Combined-Läufe in den letzten 8 Prüfläufen / ~24h; vor dem Aufnahme-Filter gezählt)
- Entfernte IPs (abgelaufen): heute 127,770 | gestern 125,818 (Kalendertag, aus Ablauf-Ledgern)
  - davon Watchlist/30 Tage: heute 100,000 | gestern 100,000
  - davon Active/180 Tage: heute 27,770 | gestern 25,818
- Netto-Wachstum (~24h): 📉 -175,306 (~24h) ⚠️ **schrumpft aktuell netto** - mehr entfernt als neu aufgenommen
- Erfolgsquote letzte 16 combined-Läufe: 15/15 erfolgreich (100%, nur echte Erfolge/Fehlschläge gezählt) | 1 sonstige, Zeitraum 2026-12-03T03:09 bis 2026-12-04T04:49 UTC

## Verlauf (letzte 20 Läufe)

| Zeitpunkt | seen_db gesamt | Watchlist-Liste | Active-Liste | Rückfälle |
|---|---:|---:|---:|---:|
| 2026-11-28 20:58 CET (Europe/Berlin) | 11,325,684 | 17126 | 4558929 | 0 |
| 2026-11-28 21:41 CET (Europe/Berlin) | 11,325,684 | 17126 | 4558929 | 0 |
| 2026-11-29 02:15 CET (Europe/Berlin) | 11,301,835 | 16767 | 4586859 | 0 |
| 2026-11-29 03:45 CET (Europe/Berlin) | 11,301,835 | 16767 | 4586859 | 0 |
| 2026-11-29 10:23 CET (Europe/Berlin) | 11,347,987 | 16766 | 4586796 | 0 |
| 2026-11-29 13:49 CET (Europe/Berlin) | 11,385,048 | 16766 | 4586715 | 0 |
| 2026-11-29 19:13 CET (Europe/Berlin) | 11,402,869 | 16763 | 4586554 | 0 |
| 2026-11-29 22:03 CET (Europe/Berlin) | 11,401,247 | 16753 | 4586471 | 0 |
| 2026-11-30 01:44 CET (Europe/Berlin) | 11,410,644 | 16750 | 4586428 | 0 |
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
