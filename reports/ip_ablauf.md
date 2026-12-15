# Seen-DB Expiry Forecast

Lauf: 2026-12-15 03:36 CET (Europe/Berlin)
Gesamt: 11,195,118 IPs in seen_db.json (7,821,829 aktiv/180-Tage-Pfad, 3,373,289 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 154,241 |
| 8-14 Tage | 148,865 |
| 15-30 Tage | 378,885 |
| 31-60 Tage | 1,371,783 |
| 61-90 Tage | 1,421,800 |
| 91-180 Tage | 4,346,255 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,790,326 |
| 0-3 Tage | 30,038 |
| 4-7 Tage | 50,145 |
| 8-14 Tage | 207,098 |
| 15-30 Tage | 1,295,682 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-15 | 6,271 |
| 2026-12-16 | 7,180 |
| 2026-12-17 | 7,575 |
| 2026-12-18 | 9,012 |
| 2026-12-19 | 1,590 |
| 2026-12-20 | 10,014 |
| 2026-12-21 | 8,915 |
| 2026-12-22 | 29,626 |
| 2026-12-23 | 14,625 |
| 2026-12-24 | 18,966 |
| 2026-12-25 | 15,034 |
| 2026-12-26 | 17,441 |
| 2026-12-27 | 28,462 |
| 2026-12-28 | 80,766 |
| 2026-12-29 | 31,804 |
| 2026-12-30 | 66,303 |
| 2026-12-31 | 53,096 |
| 2027-01-01 | 144,422 |
| 2027-01-02 | 58,510 |
| 2027-01-03 | 46,594 |
| 2027-01-04 | 64,162 |
| 2027-01-05 | 87,024 |
| 2027-01-06 | 124,737 |
| 2027-01-07 | 75,653 |
| 2027-01-08 | 106,364 |
| 2027-01-09 | 62,910 |
| 2027-01-10 | 64,009 |
| 2027-01-11 | 71,083 |
| 2027-01-12 | 37,044 |
| 2027-01-13 | 69,905 |
| 2027-01-14 | 143,843 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,790,326** IPs. Brutto faellig in den naechsten 30 Tagen: **1,562,940**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **253,266**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-15 | 6,271 | 100,000 |
| 2026-12-16 | 7,180 | 100,000 |
| 2026-12-17 | 7,575 | 100,000 |
| 2026-12-18 | 9,012 | 100,000 |
| 2026-12-19 | 1,590 | 100,000 |
| 2026-12-20 | 10,014 | 100,000 |
| 2026-12-21 | 8,915 | 100,000 |
| 2026-12-22 | 29,626 | 100,000 |
| 2026-12-23 | 14,625 | 100,000 |
| 2026-12-24 | 18,966 | 100,000 |
| 2026-12-25 | 15,034 | 100,000 |
| 2026-12-26 | 17,441 | 100,000 |
| 2026-12-27 | 28,462 | 100,000 |
| 2026-12-28 | 80,766 | 100,000 |
| 2026-12-29 | 31,804 | 100,000 |
| 2026-12-30 | 66,303 | 100,000 |
| 2026-12-31 | 53,096 | 100,000 |
| 2027-01-01 | 144,422 | 100,000 |
| 2027-01-02 | 58,510 | 100,000 |
| 2027-01-03 | 46,594 | 100,000 |
| 2027-01-04 | 64,162 | 100,000 |
| 2027-01-05 | 87,024 | 100,000 |
| 2027-01-06 | 124,737 | 100,000 |
| 2027-01-07 | 75,653 | 100,000 |
| 2027-01-08 | 106,364 | 100,000 |
| 2027-01-09 | 62,910 | 100,000 |
| 2027-01-10 | 64,009 | 100,000 |
| 2027-01-11 | 71,083 | 100,000 |
| 2027-01-12 | 37,044 | 100,000 |
| 2027-01-13 | 69,905 | 100,000 |
| 2027-01-14 | 143,843 | 100,000 |

> Hinweis: Der Rueckstau von 253,266 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-16 | 16,463 |
| 2026-12-17 | 24,823 |
| 2026-12-18 | 22,352 |
| 2026-12-19 | 25,392 |
| 2026-12-20 | 14,179 |
| 2026-12-21 | 27,134 |
| 2026-12-22 | 23,898 |
| 2026-12-23 | 20,954 |
| 2026-12-24 | 20,267 |
| 2026-12-25 | 21,476 |
| 2026-12-26 | 17,673 |
| 2026-12-27 | 24,481 |
| 2026-12-28 | 21,581 |
| 2026-12-29 | 22,433 |
| 2026-12-30 | 26,356 |
| 2026-12-31 | 20,040 |
| 2027-01-01 | 18,394 |
| 2027-01-02 | 25,976 |
| 2027-01-03 | 14,693 |
| 2027-01-04 | 28,327 |
| 2027-01-05 | 22,248 |
| 2027-01-06 | 35,387 |
| 2027-01-07 | 23,830 |
| 2027-01-08 | 25,716 |
| 2027-01-09 | 21,487 |
| 2027-01-10 | 24,599 |
| 2027-01-11 | 24,019 |
| 2027-01-12 | 22,873 |
| 2027-01-13 | 23,165 |
| 2027-01-14 | 21,775 |
| 2027-01-15 | 22,607 |
| 2027-01-16 | 26,648 |
| 2027-01-17 | 20,455 |
| 2027-01-18 | 24,752 |
| 2027-01-19 | 22,408 |
| 2027-01-20 | 23,105 |
| 2027-01-21 | 45,359 |
| 2027-01-22 | 28,452 |
| 2027-01-23 | 25,736 |
| 2027-01-24 | 25,049 |
| 2027-01-25 | 41,790 |
| 2027-01-26 | 63,306 |
| 2027-01-27 | 46,805 |
| 2027-01-28 | 49,105 |
| 2027-01-29 | 47,395 |
| 2027-01-30 | 26,411 |
| 2027-01-31 | 21,178 |
| 2027-02-01 | 23,075 |
| 2027-02-02 | 38,659 |
| 2027-02-03 | 13,514 |
| 2027-02-04 | 35,266 |
| 2027-02-05 | 263,147 |
| 2027-02-06 | 34,688 |
| 2027-02-07 | 34,098 |
| 2027-02-08 | 37,372 |
| 2027-02-09 | 31,180 |
| 2027-02-10 | 35,936 |
| 2027-02-11 | 50,934 |
| 2027-02-12 | 177,164 |
| 2027-02-13 | 36,189 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
