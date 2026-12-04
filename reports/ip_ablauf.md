# Seen-DB Expiry Forecast

Lauf: 2026-12-04 09:32 CET (Europe/Berlin)
Gesamt: 11,343,863 IPs in seen_db.json (7,811,871 aktiv/180-Tage-Pfad, 3,531,992 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 225,612 |
| 8-14 Tage | 160,999 |
| 15-30 Tage | 345,395 |
| 31-60 Tage | 896,844 |
| 61-90 Tage | 1,505,699 |
| 91-180 Tage | 4,677,322 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,758,752 |
| 0-3 Tage | 21,627 |
| 4-7 Tage | 23,514 |
| 8-14 Tage | 44,422 |
| 15-30 Tage | 683,677 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-04 | 5,712 |
| 2026-12-05 | 5,357 |
| 2026-12-06 | 3,057 |
| 2026-12-07 | 7,501 |
| 2026-12-08 | 4,232 |
| 2026-12-09 | 8,977 |
| 2026-12-10 | 5,713 |
| 2026-12-11 | 4,592 |
| 2026-12-12 | 2,562 |
| 2026-12-13 | 2,960 |
| 2026-12-14 | 7,304 |
| 2026-12-15 | 7,783 |
| 2026-12-16 | 7,195 |
| 2026-12-17 | 7,589 |
| 2026-12-18 | 9,029 |
| 2026-12-19 | 1,608 |
| 2026-12-20 | 10,035 |
| 2026-12-21 | 8,952 |
| 2026-12-22 | 29,712 |
| 2026-12-23 | 14,658 |
| 2026-12-24 | 19,037 |
| 2026-12-25 | 15,098 |
| 2026-12-26 | 17,904 |
| 2026-12-27 | 28,544 |
| 2026-12-28 | 81,029 |
| 2026-12-29 | 31,968 |
| 2026-12-30 | 67,461 |
| 2026-12-31 | 53,298 |
| 2027-01-01 | 144,704 |
| 2027-01-02 | 58,672 |
| 2027-01-03 | 46,835 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,758,752** IPs. Brutto faellig in den naechsten 30 Tagen: **719,078**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **377,830**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-04 | 5,712 | 100,000 |
| 2026-12-05 | 5,357 | 100,000 |
| 2026-12-06 | 3,057 | 100,000 |
| 2026-12-07 | 7,501 | 100,000 |
| 2026-12-08 | 4,232 | 100,000 |
| 2026-12-09 | 8,977 | 100,000 |
| 2026-12-10 | 5,713 | 100,000 |
| 2026-12-11 | 4,592 | 100,000 |
| 2026-12-12 | 2,562 | 100,000 |
| 2026-12-13 | 2,960 | 100,000 |
| 2026-12-14 | 7,304 | 100,000 |
| 2026-12-15 | 7,783 | 100,000 |
| 2026-12-16 | 7,195 | 100,000 |
| 2026-12-17 | 7,589 | 100,000 |
| 2026-12-18 | 9,029 | 100,000 |
| 2026-12-19 | 1,608 | 100,000 |
| 2026-12-20 | 10,035 | 100,000 |
| 2026-12-21 | 8,952 | 100,000 |
| 2026-12-22 | 29,712 | 100,000 |
| 2026-12-23 | 14,658 | 100,000 |
| 2026-12-24 | 19,037 | 100,000 |
| 2026-12-25 | 15,098 | 100,000 |
| 2026-12-26 | 17,904 | 100,000 |
| 2026-12-27 | 28,544 | 100,000 |
| 2026-12-28 | 81,029 | 100,000 |
| 2026-12-29 | 31,968 | 100,000 |
| 2026-12-30 | 67,461 | 100,000 |
| 2026-12-31 | 53,298 | 100,000 |
| 2027-01-01 | 144,704 | 100,000 |
| 2027-01-02 | 58,672 | 100,000 |
| 2027-01-03 | 46,835 | 100,000 |

> Hinweis: Der Rueckstau von 377,830 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-05 | 25,807 |
| 2026-12-06 | 29,954 |
| 2026-12-07 | 23,605 |
| 2026-12-08 | 39,187 |
| 2026-12-09 | 54,506 |
| 2026-12-10 | 24,948 |
| 2026-12-11 | 27,605 |
| 2026-12-12 | 24,238 |
| 2026-12-13 | 23,675 |
| 2026-12-14 | 23,305 |
| 2026-12-15 | 26,068 |
| 2026-12-16 | 16,493 |
| 2026-12-17 | 24,851 |
| 2026-12-18 | 22,369 |
| 2026-12-19 | 25,422 |
| 2026-12-20 | 14,200 |
| 2026-12-21 | 27,168 |
| 2026-12-22 | 23,932 |
| 2026-12-23 | 20,984 |
| 2026-12-24 | 20,293 |
| 2026-12-25 | 21,512 |
| 2026-12-26 | 17,693 |
| 2026-12-27 | 24,517 |
| 2026-12-28 | 21,609 |
| 2026-12-29 | 22,458 |
| 2026-12-30 | 26,400 |
| 2026-12-31 | 20,065 |
| 2027-01-01 | 18,415 |
| 2027-01-02 | 26,004 |
| 2027-01-03 | 14,723 |
| 2027-01-04 | 28,359 |
| 2027-01-05 | 22,279 |
| 2027-01-06 | 35,452 |
| 2027-01-07 | 23,859 |
| 2027-01-08 | 25,747 |
| 2027-01-09 | 21,510 |
| 2027-01-10 | 24,632 |
| 2027-01-11 | 24,044 |
| 2027-01-12 | 22,902 |
| 2027-01-13 | 23,207 |
| 2027-01-14 | 21,806 |
| 2027-01-15 | 22,652 |
| 2027-01-16 | 26,695 |
| 2027-01-17 | 20,479 |
| 2027-01-18 | 24,790 |
| 2027-01-19 | 22,446 |
| 2027-01-20 | 23,123 |
| 2027-01-21 | 45,419 |
| 2027-01-22 | 28,491 |
| 2027-01-23 | 25,790 |
| 2027-01-24 | 25,086 |
| 2027-01-25 | 41,820 |
| 2027-01-26 | 63,357 |
| 2027-01-27 | 46,839 |
| 2027-01-28 | 49,141 |
| 2027-01-29 | 47,433 |
| 2027-01-30 | 26,462 |
| 2027-01-31 | 21,210 |
| 2027-02-01 | 23,112 |
| 2027-02-02 | 38,702 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
