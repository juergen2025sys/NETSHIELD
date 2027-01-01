# Seen-DB Expiry Forecast

Lauf: 2027-01-01 02:36 CET (Europe/Berlin)
Gesamt: 12,034,345 IPs in seen_db.json (8,072,409 aktiv/180-Tage-Pfad, 3,961,936 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 194,090 |
| 8-14 Tage | 160,164 |
| 15-30 Tage | 536,849 |
| 31-60 Tage | 1,497,341 |
| 61-90 Tage | 1,707,861 |
| 91-180 Tage | 3,976,104 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,565,825 |
| 0-3 Tage | 312,763 |
| 4-7 Tage | 391,940 |
| 8-14 Tage | 431,649 |
| 15-30 Tage | 1,259,759 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2027-01-01 | 144,166 |
| 2027-01-02 | 58,333 |
| 2027-01-03 | 46,482 |
| 2027-01-04 | 63,782 |
| 2027-01-05 | 86,550 |
| 2027-01-06 | 124,113 |
| 2027-01-07 | 75,324 |
| 2027-01-08 | 105,953 |
| 2027-01-09 | 62,602 |
| 2027-01-10 | 63,737 |
| 2027-01-11 | 70,628 |
| 2027-01-12 | 36,771 |
| 2027-01-13 | 69,363 |
| 2027-01-14 | 70,000 |
| 2027-01-15 | 58,548 |
| 2027-01-16 | 56,627 |
| 2027-01-17 | 67,395 |
| 2027-01-18 | 57,155 |
| 2027-01-19 | 60,049 |
| 2027-01-20 | 108,989 |
| 2027-01-21 | 75,614 |
| 2027-01-22 | 56,861 |
| 2027-01-23 | 71,425 |
| 2027-01-24 | 51,413 |
| 2027-01-25 | 48,423 |
| 2027-01-26 | 48,432 |
| 2027-01-27 | 50,184 |
| 2027-01-28 | 67,909 |
| 2027-01-29 | 49,564 |
| 2027-01-30 | 331,039 |
| 2027-01-31 | 58,680 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,565,825** IPs. Brutto faellig in den naechsten 30 Tagen: **2,396,111**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **861,936**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2027-01-01 | 144,166 | 100,000 |
| 2027-01-02 | 58,333 | 100,000 |
| 2027-01-03 | 46,482 | 100,000 |
| 2027-01-04 | 63,782 | 100,000 |
| 2027-01-05 | 86,550 | 100,000 |
| 2027-01-06 | 124,113 | 100,000 |
| 2027-01-07 | 75,324 | 100,000 |
| 2027-01-08 | 105,953 | 100,000 |
| 2027-01-09 | 62,602 | 100,000 |
| 2027-01-10 | 63,737 | 100,000 |
| 2027-01-11 | 70,628 | 100,000 |
| 2027-01-12 | 36,771 | 100,000 |
| 2027-01-13 | 69,363 | 100,000 |
| 2027-01-14 | 70,000 | 100,000 |
| 2027-01-15 | 58,548 | 100,000 |
| 2027-01-16 | 56,627 | 100,000 |
| 2027-01-17 | 67,395 | 100,000 |
| 2027-01-18 | 57,155 | 100,000 |
| 2027-01-19 | 60,049 | 100,000 |
| 2027-01-20 | 108,989 | 100,000 |
| 2027-01-21 | 75,614 | 100,000 |
| 2027-01-22 | 56,861 | 100,000 |
| 2027-01-23 | 71,425 | 100,000 |
| 2027-01-24 | 51,413 | 100,000 |
| 2027-01-25 | 48,423 | 100,000 |
| 2027-01-26 | 48,432 | 100,000 |
| 2027-01-27 | 50,184 | 100,000 |
| 2027-01-28 | 67,909 | 100,000 |
| 2027-01-29 | 49,564 | 100,000 |
| 2027-01-30 | 331,039 | 100,000 |
| 2027-01-31 | 58,680 | 100,000 |

> Hinweis: Der Rueckstau von 861,936 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2027-01-01 | 18,355 |
| 2027-01-02 | 25,936 |
| 2027-01-03 | 14,644 |
| 2027-01-04 | 28,264 |
| 2027-01-05 | 22,185 |
| 2027-01-06 | 35,284 |
| 2027-01-07 | 23,769 |
| 2027-01-08 | 25,653 |
| 2027-01-09 | 21,439 |
| 2027-01-10 | 24,549 |
| 2027-01-11 | 23,975 |
| 2027-01-12 | 22,828 |
| 2027-01-13 | 23,119 |
| 2027-01-14 | 21,686 |
| 2027-01-15 | 22,568 |
| 2027-01-16 | 26,570 |
| 2027-01-17 | 20,405 |
| 2027-01-18 | 24,693 |
| 2027-01-19 | 22,349 |
| 2027-01-20 | 23,049 |
| 2027-01-21 | 45,253 |
| 2027-01-22 | 28,386 |
| 2027-01-23 | 25,661 |
| 2027-01-24 | 24,981 |
| 2027-01-25 | 41,729 |
| 2027-01-26 | 63,230 |
| 2027-01-27 | 46,737 |
| 2027-01-28 | 49,034 |
| 2027-01-29 | 47,321 |
| 2027-01-30 | 26,324 |
| 2027-01-31 | 21,127 |
| 2027-02-01 | 22,969 |
| 2027-02-02 | 38,594 |
| 2027-02-03 | 13,458 |
| 2027-02-04 | 35,194 |
| 2027-02-05 | 262,578 |
| 2027-02-06 | 34,527 |
| 2027-02-07 | 33,949 |
| 2027-02-08 | 37,247 |
| 2027-02-09 | 31,084 |
| 2027-02-10 | 35,824 |
| 2027-02-11 | 50,787 |
| 2027-02-12 | 176,864 |
| 2027-02-13 | 36,029 |
| 2027-02-14 | 42,802 |
| 2027-02-15 | 34,892 |
| 2027-02-16 | 34,550 |
| 2027-02-17 | 43,224 |
| 2027-02-18 | 33,109 |
| 2027-02-19 | 32,537 |
| 2027-02-20 | 34,006 |
| 2027-02-21 | 158,108 |
| 2027-02-22 | 29,147 |
| 2027-02-23 | 35,536 |
| 2027-02-24 | 34,281 |
| 2027-02-25 | 19,946 |
| 2027-02-27 | 61,836 |
| 2027-02-28 | 31,142 |
| 2027-03-01 | 32,692 |
| 2027-03-02 | 30,429 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
