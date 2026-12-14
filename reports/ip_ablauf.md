# Seen-DB Expiry Forecast

Lauf: 2026-12-14 18:11 CET (Europe/Berlin)
Gesamt: 11,203,877 IPs in seen_db.json (7,838,583 aktiv/180-Tage-Pfad, 3,365,294 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 156,388 |
| 8-14 Tage | 150,339 |
| 15-30 Tage | 379,554 |
| 31-60 Tage | 1,357,427 |
| 61-90 Tage | 1,363,987 |
| 91-180 Tage | 4,430,888 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,883,281 |
| 0-3 Tage | 27,120 |
| 4-7 Tage | 29,531 |
| 8-14 Tage | 204,949 |
| 15-30 Tage | 1,220,413 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-14 | 4,598 |
| 2026-12-15 | 7,765 |
| 2026-12-16 | 7,182 |
| 2026-12-17 | 7,575 |
| 2026-12-18 | 9,012 |
| 2026-12-19 | 1,590 |
| 2026-12-20 | 10,014 |
| 2026-12-21 | 8,915 |
| 2026-12-22 | 29,628 |
| 2026-12-23 | 14,625 |
| 2026-12-24 | 18,969 |
| 2026-12-25 | 15,037 |
| 2026-12-26 | 17,455 |
| 2026-12-27 | 28,462 |
| 2026-12-28 | 80,773 |
| 2026-12-29 | 31,809 |
| 2026-12-30 | 66,306 |
| 2026-12-31 | 53,104 |
| 2027-01-01 | 144,434 |
| 2027-01-02 | 58,512 |
| 2027-01-03 | 46,599 |
| 2027-01-04 | 64,171 |
| 2027-01-05 | 87,031 |
| 2027-01-06 | 124,750 |
| 2027-01-07 | 75,669 |
| 2027-01-08 | 106,380 |
| 2027-01-09 | 62,927 |
| 2027-01-10 | 64,036 |
| 2027-01-11 | 71,111 |
| 2027-01-12 | 37,080 |
| 2027-01-13 | 69,968 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,883,281** IPs. Brutto faellig in den naechsten 30 Tagen: **1,425,487**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **208,768**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-14 | 4,598 | 100,000 |
| 2026-12-15 | 7,765 | 100,000 |
| 2026-12-16 | 7,182 | 100,000 |
| 2026-12-17 | 7,575 | 100,000 |
| 2026-12-18 | 9,012 | 100,000 |
| 2026-12-19 | 1,590 | 100,000 |
| 2026-12-20 | 10,014 | 100,000 |
| 2026-12-21 | 8,915 | 100,000 |
| 2026-12-22 | 29,628 | 100,000 |
| 2026-12-23 | 14,625 | 100,000 |
| 2026-12-24 | 18,969 | 100,000 |
| 2026-12-25 | 15,037 | 100,000 |
| 2026-12-26 | 17,455 | 100,000 |
| 2026-12-27 | 28,462 | 100,000 |
| 2026-12-28 | 80,773 | 100,000 |
| 2026-12-29 | 31,809 | 100,000 |
| 2026-12-30 | 66,306 | 100,000 |
| 2026-12-31 | 53,104 | 100,000 |
| 2027-01-01 | 144,434 | 100,000 |
| 2027-01-02 | 58,512 | 100,000 |
| 2027-01-03 | 46,599 | 100,000 |
| 2027-01-04 | 64,171 | 100,000 |
| 2027-01-05 | 87,031 | 100,000 |
| 2027-01-06 | 124,750 | 100,000 |
| 2027-01-07 | 75,669 | 100,000 |
| 2027-01-08 | 106,380 | 100,000 |
| 2027-01-09 | 62,927 | 100,000 |
| 2027-01-10 | 64,036 | 100,000 |
| 2027-01-11 | 71,111 | 100,000 |
| 2027-01-12 | 37,080 | 100,000 |
| 2027-01-13 | 69,968 | 100,000 |

> Hinweis: Der Rueckstau von 208,768 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-15 | 26,036 |
| 2026-12-16 | 16,465 |
| 2026-12-17 | 24,824 |
| 2026-12-18 | 22,354 |
| 2026-12-19 | 25,393 |
| 2026-12-20 | 14,180 |
| 2026-12-21 | 27,136 |
| 2026-12-22 | 23,899 |
| 2026-12-23 | 20,955 |
| 2026-12-24 | 20,269 |
| 2026-12-25 | 21,477 |
| 2026-12-26 | 17,675 |
| 2026-12-27 | 24,482 |
| 2026-12-28 | 21,582 |
| 2026-12-29 | 22,433 |
| 2026-12-30 | 26,356 |
| 2026-12-31 | 20,040 |
| 2027-01-01 | 18,394 |
| 2027-01-02 | 25,977 |
| 2027-01-03 | 14,693 |
| 2027-01-04 | 28,328 |
| 2027-01-05 | 22,249 |
| 2027-01-06 | 35,387 |
| 2027-01-07 | 23,831 |
| 2027-01-08 | 25,717 |
| 2027-01-09 | 21,490 |
| 2027-01-10 | 24,600 |
| 2027-01-11 | 24,019 |
| 2027-01-12 | 22,873 |
| 2027-01-13 | 23,167 |
| 2027-01-14 | 21,778 |
| 2027-01-15 | 22,609 |
| 2027-01-16 | 26,649 |
| 2027-01-17 | 20,455 |
| 2027-01-18 | 24,753 |
| 2027-01-19 | 22,410 |
| 2027-01-20 | 23,105 |
| 2027-01-21 | 45,363 |
| 2027-01-22 | 28,453 |
| 2027-01-23 | 25,736 |
| 2027-01-24 | 25,050 |
| 2027-01-25 | 41,790 |
| 2027-01-26 | 63,309 |
| 2027-01-27 | 46,807 |
| 2027-01-28 | 49,106 |
| 2027-01-29 | 47,395 |
| 2027-01-30 | 26,412 |
| 2027-01-31 | 21,180 |
| 2027-02-01 | 23,075 |
| 2027-02-02 | 38,662 |
| 2027-02-03 | 13,515 |
| 2027-02-04 | 35,266 |
| 2027-02-05 | 263,155 |
| 2027-02-06 | 34,690 |
| 2027-02-07 | 34,099 |
| 2027-02-08 | 37,379 |
| 2027-02-09 | 31,183 |
| 2027-02-10 | 35,938 |
| 2027-02-11 | 50,936 |
| 2027-02-12 | 177,169 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
