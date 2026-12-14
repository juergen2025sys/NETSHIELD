# Seen-DB Expiry Forecast

Lauf: 2026-12-14 02:47 CET (Europe/Berlin)
Gesamt: 11,133,170 IPs in seen_db.json (7,821,823 aktiv/180-Tage-Pfad, 3,311,347 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 156,399 |
| 8-14 Tage | 150,354 |
| 15-30 Tage | 379,585 |
| 31-60 Tage | 1,357,513 |
| 61-90 Tage | 1,364,145 |
| 91-180 Tage | 4,413,827 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,861,702 |
| 0-3 Tage | 27,114 |
| 4-7 Tage | 29,534 |
| 8-14 Tage | 204,988 |
| 15-30 Tage | 1,188,009 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-14 | 4,591 |
| 2026-12-15 | 7,766 |
| 2026-12-16 | 7,182 |
| 2026-12-17 | 7,575 |
| 2026-12-18 | 9,012 |
| 2026-12-19 | 1,591 |
| 2026-12-20 | 10,015 |
| 2026-12-21 | 8,916 |
| 2026-12-22 | 29,634 |
| 2026-12-23 | 14,627 |
| 2026-12-24 | 18,973 |
| 2026-12-25 | 15,037 |
| 2026-12-26 | 17,473 |
| 2026-12-27 | 28,462 |
| 2026-12-28 | 80,782 |
| 2026-12-29 | 31,815 |
| 2026-12-30 | 66,312 |
| 2026-12-31 | 53,120 |
| 2027-01-01 | 144,443 |
| 2027-01-02 | 58,516 |
| 2027-01-03 | 46,606 |
| 2027-01-04 | 64,199 |
| 2027-01-05 | 87,061 |
| 2027-01-06 | 124,777 |
| 2027-01-07 | 75,686 |
| 2027-01-08 | 106,407 |
| 2027-01-09 | 62,951 |
| 2027-01-10 | 64,090 |
| 2027-01-11 | 71,182 |
| 2027-01-12 | 37,169 |
| 2027-01-13 | 70,101 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,861,702** IPs. Brutto faellig in den naechsten 30 Tagen: **1,426,071**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **187,773**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-14 | 4,591 | 100,000 |
| 2026-12-15 | 7,766 | 100,000 |
| 2026-12-16 | 7,182 | 100,000 |
| 2026-12-17 | 7,575 | 100,000 |
| 2026-12-18 | 9,012 | 100,000 |
| 2026-12-19 | 1,591 | 100,000 |
| 2026-12-20 | 10,015 | 100,000 |
| 2026-12-21 | 8,916 | 100,000 |
| 2026-12-22 | 29,634 | 100,000 |
| 2026-12-23 | 14,627 | 100,000 |
| 2026-12-24 | 18,973 | 100,000 |
| 2026-12-25 | 15,037 | 100,000 |
| 2026-12-26 | 17,473 | 100,000 |
| 2026-12-27 | 28,462 | 100,000 |
| 2026-12-28 | 80,782 | 100,000 |
| 2026-12-29 | 31,815 | 100,000 |
| 2026-12-30 | 66,312 | 100,000 |
| 2026-12-31 | 53,120 | 100,000 |
| 2027-01-01 | 144,443 | 100,000 |
| 2027-01-02 | 58,516 | 100,000 |
| 2027-01-03 | 46,606 | 100,000 |
| 2027-01-04 | 64,199 | 100,000 |
| 2027-01-05 | 87,061 | 100,000 |
| 2027-01-06 | 124,777 | 100,000 |
| 2027-01-07 | 75,686 | 100,000 |
| 2027-01-08 | 106,407 | 100,000 |
| 2027-01-09 | 62,951 | 100,000 |
| 2027-01-10 | 64,090 | 100,000 |
| 2027-01-11 | 71,182 | 100,000 |
| 2027-01-12 | 37,169 | 100,000 |
| 2027-01-13 | 70,101 | 100,000 |

> Hinweis: Der Rueckstau von 187,773 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-15 | 26,037 |
| 2026-12-16 | 16,466 |
| 2026-12-17 | 24,826 |
| 2026-12-18 | 22,354 |
| 2026-12-19 | 25,395 |
| 2026-12-20 | 14,180 |
| 2026-12-21 | 27,141 |
| 2026-12-22 | 23,902 |
| 2026-12-23 | 20,957 |
| 2026-12-24 | 20,272 |
| 2026-12-25 | 21,478 |
| 2026-12-26 | 17,677 |
| 2026-12-27 | 24,483 |
| 2026-12-28 | 21,585 |
| 2026-12-29 | 22,434 |
| 2026-12-30 | 26,359 |
| 2026-12-31 | 20,041 |
| 2027-01-01 | 18,395 |
| 2027-01-02 | 25,978 |
| 2027-01-03 | 14,698 |
| 2027-01-04 | 28,331 |
| 2027-01-05 | 22,250 |
| 2027-01-06 | 35,390 |
| 2027-01-07 | 23,835 |
| 2027-01-08 | 25,720 |
| 2027-01-09 | 21,491 |
| 2027-01-10 | 24,602 |
| 2027-01-11 | 24,020 |
| 2027-01-12 | 22,873 |
| 2027-01-13 | 23,168 |
| 2027-01-14 | 21,780 |
| 2027-01-15 | 22,610 |
| 2027-01-16 | 26,650 |
| 2027-01-17 | 20,457 |
| 2027-01-18 | 24,755 |
| 2027-01-19 | 22,410 |
| 2027-01-20 | 23,106 |
| 2027-01-21 | 45,370 |
| 2027-01-22 | 28,453 |
| 2027-01-23 | 25,738 |
| 2027-01-24 | 25,051 |
| 2027-01-25 | 41,791 |
| 2027-01-26 | 63,313 |
| 2027-01-27 | 46,811 |
| 2027-01-28 | 49,107 |
| 2027-01-29 | 47,395 |
| 2027-01-30 | 26,416 |
| 2027-01-31 | 21,182 |
| 2027-02-01 | 23,076 |
| 2027-02-02 | 38,666 |
| 2027-02-03 | 13,515 |
| 2027-02-04 | 35,268 |
| 2027-02-05 | 263,172 |
| 2027-02-06 | 34,695 |
| 2027-02-07 | 34,104 |
| 2027-02-08 | 37,383 |
| 2027-02-09 | 31,185 |
| 2027-02-10 | 35,943 |
| 2027-02-11 | 50,939 |
| 2027-02-12 | 177,172 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
