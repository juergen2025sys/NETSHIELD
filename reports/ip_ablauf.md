# Seen-DB Expiry Forecast

Lauf: 2026-12-12 07:04 CET (Europe/Berlin)
Gesamt: 11,114,898 IPs in seen_db.json (7,750,658 aktiv/180-Tage-Pfad, 3,364,240 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 162,057 |
| 8-14 Tage | 145,652 |
| 15-30 Tage | 379,734 |
| 31-60 Tage | 1,175,752 |
| 61-90 Tage | 1,483,984 |
| 91-180 Tage | 4,403,479 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,036,160 |
| 0-3 Tage | 19,284 |
| 4-7 Tage | 25,371 |
| 8-14 Tage | 114,784 |
| 15-30 Tage | 1,168,641 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-12 | 1,275 |
| 2026-12-13 | 2,955 |
| 2026-12-14 | 7,283 |
| 2026-12-15 | 7,771 |
| 2026-12-16 | 7,186 |
| 2026-12-17 | 7,578 |
| 2026-12-18 | 9,015 |
| 2026-12-19 | 1,592 |
| 2026-12-20 | 10,021 |
| 2026-12-21 | 8,938 |
| 2026-12-22 | 29,647 |
| 2026-12-23 | 14,637 |
| 2026-12-24 | 18,983 |
| 2026-12-25 | 15,049 |
| 2026-12-26 | 17,509 |
| 2026-12-27 | 28,468 |
| 2026-12-28 | 80,831 |
| 2026-12-29 | 31,837 |
| 2026-12-30 | 66,351 |
| 2026-12-31 | 53,163 |
| 2027-01-01 | 144,488 |
| 2027-01-02 | 58,533 |
| 2027-01-03 | 46,621 |
| 2027-01-04 | 64,240 |
| 2027-01-05 | 87,110 |
| 2027-01-06 | 124,903 |
| 2027-01-07 | 75,768 |
| 2027-01-08 | 106,491 |
| 2027-01-09 | 63,043 |
| 2027-01-10 | 64,230 |
| 2027-01-11 | 71,490 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,036,160** IPs. Brutto faellig in den naechsten 30 Tagen: **1,327,006**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **263,166**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-12 | 1,275 | 100,000 |
| 2026-12-13 | 2,955 | 100,000 |
| 2026-12-14 | 7,283 | 100,000 |
| 2026-12-15 | 7,771 | 100,000 |
| 2026-12-16 | 7,186 | 100,000 |
| 2026-12-17 | 7,578 | 100,000 |
| 2026-12-18 | 9,015 | 100,000 |
| 2026-12-19 | 1,592 | 100,000 |
| 2026-12-20 | 10,021 | 100,000 |
| 2026-12-21 | 8,938 | 100,000 |
| 2026-12-22 | 29,647 | 100,000 |
| 2026-12-23 | 14,637 | 100,000 |
| 2026-12-24 | 18,983 | 100,000 |
| 2026-12-25 | 15,049 | 100,000 |
| 2026-12-26 | 17,509 | 100,000 |
| 2026-12-27 | 28,468 | 100,000 |
| 2026-12-28 | 80,831 | 100,000 |
| 2026-12-29 | 31,837 | 100,000 |
| 2026-12-30 | 66,351 | 100,000 |
| 2026-12-31 | 53,163 | 100,000 |
| 2027-01-01 | 144,488 | 100,000 |
| 2027-01-02 | 58,533 | 100,000 |
| 2027-01-03 | 46,621 | 100,000 |
| 2027-01-04 | 64,240 | 100,000 |
| 2027-01-05 | 87,110 | 100,000 |
| 2027-01-06 | 124,903 | 100,000 |
| 2027-01-07 | 75,768 | 100,000 |
| 2027-01-08 | 106,491 | 100,000 |
| 2027-01-09 | 63,043 | 100,000 |
| 2027-01-10 | 64,230 | 100,000 |
| 2027-01-11 | 71,490 | 100,000 |

> Hinweis: Der Rueckstau von 263,166 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-13 | 23,657 |
| 2026-12-14 | 23,282 |
| 2026-12-15 | 26,046 |
| 2026-12-16 | 16,476 |
| 2026-12-17 | 24,830 |
| 2026-12-18 | 22,359 |
| 2026-12-19 | 25,407 |
| 2026-12-20 | 14,186 |
| 2026-12-21 | 27,144 |
| 2026-12-22 | 23,911 |
| 2026-12-23 | 20,966 |
| 2026-12-24 | 20,277 |
| 2026-12-25 | 21,490 |
| 2026-12-26 | 17,678 |
| 2026-12-27 | 24,491 |
| 2026-12-28 | 21,593 |
| 2026-12-29 | 22,441 |
| 2026-12-30 | 26,367 |
| 2026-12-31 | 20,046 |
| 2027-01-01 | 18,401 |
| 2027-01-02 | 25,986 |
| 2027-01-03 | 14,704 |
| 2027-01-04 | 28,339 |
| 2027-01-05 | 22,259 |
| 2027-01-06 | 35,409 |
| 2027-01-07 | 23,838 |
| 2027-01-08 | 25,724 |
| 2027-01-09 | 21,497 |
| 2027-01-10 | 24,610 |
| 2027-01-11 | 24,029 |
| 2027-01-12 | 22,879 |
| 2027-01-13 | 23,171 |
| 2027-01-14 | 21,789 |
| 2027-01-15 | 22,623 |
| 2027-01-16 | 26,658 |
| 2027-01-17 | 20,462 |
| 2027-01-18 | 24,763 |
| 2027-01-19 | 22,415 |
| 2027-01-20 | 23,111 |
| 2027-01-21 | 45,379 |
| 2027-01-22 | 28,465 |
| 2027-01-23 | 25,745 |
| 2027-01-24 | 25,060 |
| 2027-01-25 | 41,798 |
| 2027-01-26 | 63,323 |
| 2027-01-27 | 46,814 |
| 2027-01-28 | 49,115 |
| 2027-01-29 | 47,400 |
| 2027-01-30 | 26,429 |
| 2027-01-31 | 21,185 |
| 2027-02-01 | 23,085 |
| 2027-02-02 | 38,674 |
| 2027-02-03 | 13,517 |
| 2027-02-04 | 35,290 |
| 2027-02-05 | 263,215 |
| 2027-02-06 | 34,717 |
| 2027-02-07 | 34,116 |
| 2027-02-08 | 37,396 |
| 2027-02-09 | 31,197 |
| 2027-02-10 | 35,961 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
