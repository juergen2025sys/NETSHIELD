# Seen-DB Expiry Forecast

Lauf: 2026-12-22 00:47 CET (Europe/Berlin)
Gesamt: 11,539,880 IPs in seen_db.json (7,999,006 aktiv/180-Tage-Pfad, 3,540,874 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 150,181 |
| 8-14 Tage | 156,065 |
| 15-30 Tage | 384,735 |
| 31-60 Tage | 1,452,318 |
| 61-90 Tage | 1,526,405 |
| 91-180 Tage | 4,329,302 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,517,076 |
| 0-3 Tage | 70,794 |
| 4-7 Tage | 141,200 |
| 8-14 Tage | 464,130 |
| 15-30 Tage | 1,347,674 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-21 | 7,672 |
| 2026-12-22 | 29,581 |
| 2026-12-23 | 14,606 |
| 2026-12-24 | 18,935 |
| 2026-12-25 | 15,006 |
| 2026-12-26 | 17,115 |
| 2026-12-27 | 28,434 |
| 2026-12-28 | 80,645 |
| 2026-12-29 | 31,769 |
| 2026-12-30 | 66,204 |
| 2026-12-31 | 53,008 |
| 2027-01-01 | 144,307 |
| 2027-01-02 | 58,432 |
| 2027-01-03 | 46,535 |
| 2027-01-04 | 63,875 |
| 2027-01-05 | 86,653 |
| 2027-01-06 | 124,460 |
| 2027-01-07 | 75,531 |
| 2027-01-08 | 106,155 |
| 2027-01-09 | 62,736 |
| 2027-01-10 | 63,853 |
| 2027-01-11 | 70,793 |
| 2027-01-12 | 36,834 |
| 2027-01-13 | 69,565 |
| 2027-01-14 | 143,288 |
| 2027-01-15 | 60,995 |
| 2027-01-16 | 61,303 |
| 2027-01-17 | 70,982 |
| 2027-01-18 | 59,215 |
| 2027-01-19 | 63,882 |
| 2027-01-20 | 112,254 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,517,076** IPs. Brutto faellig in den naechsten 30 Tagen: **1,944,623**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **361,699**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-21 | 7,672 | 100,000 |
| 2026-12-22 | 29,581 | 100,000 |
| 2026-12-23 | 14,606 | 100,000 |
| 2026-12-24 | 18,935 | 100,000 |
| 2026-12-25 | 15,006 | 100,000 |
| 2026-12-26 | 17,115 | 100,000 |
| 2026-12-27 | 28,434 | 100,000 |
| 2026-12-28 | 80,645 | 100,000 |
| 2026-12-29 | 31,769 | 100,000 |
| 2026-12-30 | 66,204 | 100,000 |
| 2026-12-31 | 53,008 | 100,000 |
| 2027-01-01 | 144,307 | 100,000 |
| 2027-01-02 | 58,432 | 100,000 |
| 2027-01-03 | 46,535 | 100,000 |
| 2027-01-04 | 63,875 | 100,000 |
| 2027-01-05 | 86,653 | 100,000 |
| 2027-01-06 | 124,460 | 100,000 |
| 2027-01-07 | 75,531 | 100,000 |
| 2027-01-08 | 106,155 | 100,000 |
| 2027-01-09 | 62,736 | 100,000 |
| 2027-01-10 | 63,853 | 100,000 |
| 2027-01-11 | 70,793 | 100,000 |
| 2027-01-12 | 36,834 | 100,000 |
| 2027-01-13 | 69,565 | 100,000 |
| 2027-01-14 | 143,288 | 100,000 |
| 2027-01-15 | 60,995 | 100,000 |
| 2027-01-16 | 61,303 | 100,000 |
| 2027-01-17 | 70,982 | 100,000 |
| 2027-01-18 | 59,215 | 100,000 |
| 2027-01-19 | 63,882 | 100,000 |
| 2027-01-20 | 112,254 | 100,000 |

> Hinweis: Der Rueckstau von 361,699 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-22 | 23,879 |
| 2026-12-23 | 20,933 |
| 2026-12-24 | 20,248 |
| 2026-12-25 | 21,458 |
| 2026-12-26 | 17,662 |
| 2026-12-27 | 24,451 |
| 2026-12-28 | 21,550 |
| 2026-12-29 | 22,415 |
| 2026-12-30 | 26,331 |
| 2026-12-31 | 20,018 |
| 2027-01-01 | 18,372 |
| 2027-01-02 | 25,960 |
| 2027-01-03 | 14,675 |
| 2027-01-04 | 28,294 |
| 2027-01-05 | 22,225 |
| 2027-01-06 | 35,352 |
| 2027-01-07 | 23,813 |
| 2027-01-08 | 25,693 |
| 2027-01-09 | 21,468 |
| 2027-01-10 | 24,581 |
| 2027-01-11 | 24,003 |
| 2027-01-12 | 22,856 |
| 2027-01-13 | 23,145 |
| 2027-01-14 | 21,749 |
| 2027-01-15 | 22,585 |
| 2027-01-16 | 26,633 |
| 2027-01-17 | 20,435 |
| 2027-01-18 | 24,727 |
| 2027-01-19 | 22,391 |
| 2027-01-20 | 23,079 |
| 2027-01-21 | 45,304 |
| 2027-01-22 | 28,419 |
| 2027-01-23 | 25,705 |
| 2027-01-24 | 25,016 |
| 2027-01-25 | 41,762 |
| 2027-01-26 | 63,271 |
| 2027-01-27 | 46,778 |
| 2027-01-28 | 49,072 |
| 2027-01-29 | 47,366 |
| 2027-01-30 | 26,373 |
| 2027-01-31 | 21,155 |
| 2027-02-01 | 23,046 |
| 2027-02-02 | 38,628 |
| 2027-02-03 | 13,494 |
| 2027-02-04 | 35,233 |
| 2027-02-05 | 262,890 |
| 2027-02-06 | 34,633 |
| 2027-02-07 | 34,049 |
| 2027-02-08 | 37,324 |
| 2027-02-09 | 31,138 |
| 2027-02-10 | 35,896 |
| 2027-02-11 | 50,879 |
| 2027-02-12 | 177,068 |
| 2027-02-13 | 36,118 |
| 2027-02-14 | 42,893 |
| 2027-02-15 | 34,993 |
| 2027-02-16 | 34,646 |
| 2027-02-17 | 43,355 |
| 2027-02-18 | 33,204 |
| 2027-02-19 | 32,610 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
