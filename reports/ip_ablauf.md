# Seen-DB Expiry Forecast

Lauf: 2026-12-04 18:52 CET (Europe/Berlin)
Gesamt: 11,360,474 IPs in seen_db.json (7,820,029 aktiv/180-Tage-Pfad, 3,540,445 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 225,602 |
| 8-14 Tage | 160,991 |
| 15-30 Tage | 345,372 |
| 31-60 Tage | 896,800 |
| 61-90 Tage | 1,505,562 |
| 91-180 Tage | 4,685,702 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,758,702 |
| 0-3 Tage | 21,619 |
| 4-7 Tage | 23,507 |
| 8-14 Tage | 44,411 |
| 15-30 Tage | 692,206 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-04 | 5,705 |
| 2026-12-05 | 5,357 |
| 2026-12-06 | 3,057 |
| 2026-12-07 | 7,500 |
| 2026-12-08 | 4,232 |
| 2026-12-09 | 8,976 |
| 2026-12-10 | 5,710 |
| 2026-12-11 | 4,589 |
| 2026-12-12 | 2,559 |
| 2026-12-13 | 2,959 |
| 2026-12-14 | 7,300 |
| 2026-12-15 | 7,782 |
| 2026-12-16 | 7,194 |
| 2026-12-17 | 7,589 |
| 2026-12-18 | 9,028 |
| 2026-12-19 | 1,602 |
| 2026-12-20 | 10,035 |
| 2026-12-21 | 8,952 |
| 2026-12-22 | 29,707 |
| 2026-12-23 | 14,658 |
| 2026-12-24 | 19,031 |
| 2026-12-25 | 15,084 |
| 2026-12-26 | 17,887 |
| 2026-12-27 | 28,529 |
| 2026-12-28 | 81,010 |
| 2026-12-29 | 31,950 |
| 2026-12-30 | 67,444 |
| 2026-12-31 | 53,289 |
| 2027-01-01 | 144,678 |
| 2027-01-02 | 58,661 |
| 2027-01-03 | 46,791 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,758,702** IPs. Brutto faellig in den naechsten 30 Tagen: **718,845**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **377,547**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-04 | 5,705 | 100,000 |
| 2026-12-05 | 5,357 | 100,000 |
| 2026-12-06 | 3,057 | 100,000 |
| 2026-12-07 | 7,500 | 100,000 |
| 2026-12-08 | 4,232 | 100,000 |
| 2026-12-09 | 8,976 | 100,000 |
| 2026-12-10 | 5,710 | 100,000 |
| 2026-12-11 | 4,589 | 100,000 |
| 2026-12-12 | 2,559 | 100,000 |
| 2026-12-13 | 2,959 | 100,000 |
| 2026-12-14 | 7,300 | 100,000 |
| 2026-12-15 | 7,782 | 100,000 |
| 2026-12-16 | 7,194 | 100,000 |
| 2026-12-17 | 7,589 | 100,000 |
| 2026-12-18 | 9,028 | 100,000 |
| 2026-12-19 | 1,602 | 100,000 |
| 2026-12-20 | 10,035 | 100,000 |
| 2026-12-21 | 8,952 | 100,000 |
| 2026-12-22 | 29,707 | 100,000 |
| 2026-12-23 | 14,658 | 100,000 |
| 2026-12-24 | 19,031 | 100,000 |
| 2026-12-25 | 15,084 | 100,000 |
| 2026-12-26 | 17,887 | 100,000 |
| 2026-12-27 | 28,529 | 100,000 |
| 2026-12-28 | 81,010 | 100,000 |
| 2026-12-29 | 31,950 | 100,000 |
| 2026-12-30 | 67,444 | 100,000 |
| 2026-12-31 | 53,289 | 100,000 |
| 2027-01-01 | 144,678 | 100,000 |
| 2027-01-02 | 58,661 | 100,000 |
| 2027-01-03 | 46,791 | 100,000 |

> Hinweis: Der Rueckstau von 377,547 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-05 | 25,807 |
| 2026-12-06 | 29,953 |
| 2026-12-07 | 23,605 |
| 2026-12-08 | 39,184 |
| 2026-12-09 | 54,502 |
| 2026-12-10 | 24,948 |
| 2026-12-11 | 27,603 |
| 2026-12-12 | 24,237 |
| 2026-12-13 | 23,674 |
| 2026-12-14 | 23,304 |
| 2026-12-15 | 26,065 |
| 2026-12-16 | 16,493 |
| 2026-12-17 | 24,850 |
| 2026-12-18 | 22,368 |
| 2026-12-19 | 25,422 |
| 2026-12-20 | 14,199 |
| 2026-12-21 | 27,168 |
| 2026-12-22 | 23,930 |
| 2026-12-23 | 20,984 |
| 2026-12-24 | 20,292 |
| 2026-12-25 | 21,508 |
| 2026-12-26 | 17,692 |
| 2026-12-27 | 24,513 |
| 2026-12-28 | 21,608 |
| 2026-12-29 | 22,455 |
| 2026-12-30 | 26,398 |
| 2026-12-31 | 20,065 |
| 2027-01-01 | 18,414 |
| 2027-01-02 | 26,001 |
| 2027-01-03 | 14,723 |
| 2027-01-04 | 28,359 |
| 2027-01-05 | 22,279 |
| 2027-01-06 | 35,452 |
| 2027-01-07 | 23,859 |
| 2027-01-08 | 25,746 |
| 2027-01-09 | 21,508 |
| 2027-01-10 | 24,632 |
| 2027-01-11 | 24,043 |
| 2027-01-12 | 22,901 |
| 2027-01-13 | 23,207 |
| 2027-01-14 | 21,803 |
| 2027-01-15 | 22,650 |
| 2027-01-16 | 26,694 |
| 2027-01-17 | 20,479 |
| 2027-01-18 | 24,790 |
| 2027-01-19 | 22,445 |
| 2027-01-20 | 23,123 |
| 2027-01-21 | 45,418 |
| 2027-01-22 | 28,489 |
| 2027-01-23 | 25,787 |
| 2027-01-24 | 25,081 |
| 2027-01-25 | 41,818 |
| 2027-01-26 | 63,354 |
| 2027-01-27 | 46,837 |
| 2027-01-28 | 49,139 |
| 2027-01-29 | 47,431 |
| 2027-01-30 | 26,460 |
| 2027-01-31 | 21,210 |
| 2027-02-01 | 23,107 |
| 2027-02-02 | 38,699 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
