# Seen-DB Expiry Forecast

Lauf: 2026-12-12 23:40 CET (Europe/Berlin)
Gesamt: 11,173,124 IPs in seen_db.json (7,767,572 aktiv/180-Tage-Pfad, 3,405,552 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 162,048 |
| 8-14 Tage | 145,641 |
| 15-30 Tage | 379,699 |
| 31-60 Tage | 1,175,659 |
| 61-90 Tage | 1,483,830 |
| 91-180 Tage | 4,420,695 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,042,171 |
| 0-3 Tage | 19,282 |
| 4-7 Tage | 25,370 |
| 8-14 Tage | 114,758 |
| 15-30 Tage | 1,203,971 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-12 | 1,277 |
| 2026-12-13 | 2,952 |
| 2026-12-14 | 7,282 |
| 2026-12-15 | 7,771 |
| 2026-12-16 | 7,185 |
| 2026-12-17 | 7,578 |
| 2026-12-18 | 9,015 |
| 2026-12-19 | 1,592 |
| 2026-12-20 | 10,018 |
| 2026-12-21 | 8,934 |
| 2026-12-22 | 29,643 |
| 2026-12-23 | 14,636 |
| 2026-12-24 | 18,979 |
| 2026-12-25 | 15,048 |
| 2026-12-26 | 17,500 |
| 2026-12-27 | 28,465 |
| 2026-12-28 | 80,820 |
| 2026-12-29 | 31,833 |
| 2026-12-30 | 66,346 |
| 2026-12-31 | 53,155 |
| 2027-01-01 | 144,474 |
| 2027-01-02 | 58,527 |
| 2027-01-03 | 46,616 |
| 2027-01-04 | 64,227 |
| 2027-01-05 | 87,095 |
| 2027-01-06 | 124,877 |
| 2027-01-07 | 75,745 |
| 2027-01-08 | 106,466 |
| 2027-01-09 | 63,014 |
| 2027-01-10 | 64,181 |
| 2027-01-11 | 71,374 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,042,171** IPs. Brutto faellig in den naechsten 30 Tagen: **1,326,625**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **268,796**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-12 | 1,277 | 100,000 |
| 2026-12-13 | 2,952 | 100,000 |
| 2026-12-14 | 7,282 | 100,000 |
| 2026-12-15 | 7,771 | 100,000 |
| 2026-12-16 | 7,185 | 100,000 |
| 2026-12-17 | 7,578 | 100,000 |
| 2026-12-18 | 9,015 | 100,000 |
| 2026-12-19 | 1,592 | 100,000 |
| 2026-12-20 | 10,018 | 100,000 |
| 2026-12-21 | 8,934 | 100,000 |
| 2026-12-22 | 29,643 | 100,000 |
| 2026-12-23 | 14,636 | 100,000 |
| 2026-12-24 | 18,979 | 100,000 |
| 2026-12-25 | 15,048 | 100,000 |
| 2026-12-26 | 17,500 | 100,000 |
| 2026-12-27 | 28,465 | 100,000 |
| 2026-12-28 | 80,820 | 100,000 |
| 2026-12-29 | 31,833 | 100,000 |
| 2026-12-30 | 66,346 | 100,000 |
| 2026-12-31 | 53,155 | 100,000 |
| 2027-01-01 | 144,474 | 100,000 |
| 2027-01-02 | 58,527 | 100,000 |
| 2027-01-03 | 46,616 | 100,000 |
| 2027-01-04 | 64,227 | 100,000 |
| 2027-01-05 | 87,095 | 100,000 |
| 2027-01-06 | 124,877 | 100,000 |
| 2027-01-07 | 75,745 | 100,000 |
| 2027-01-08 | 106,466 | 100,000 |
| 2027-01-09 | 63,014 | 100,000 |
| 2027-01-10 | 64,181 | 100,000 |
| 2027-01-11 | 71,374 | 100,000 |

> Hinweis: Der Rueckstau von 268,796 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-13 | 23,657 |
| 2026-12-14 | 23,282 |
| 2026-12-15 | 26,045 |
| 2026-12-16 | 16,472 |
| 2026-12-17 | 24,830 |
| 2026-12-18 | 22,358 |
| 2026-12-19 | 25,404 |
| 2026-12-20 | 14,184 |
| 2026-12-21 | 27,144 |
| 2026-12-22 | 23,910 |
| 2026-12-23 | 20,962 |
| 2026-12-24 | 20,274 |
| 2026-12-25 | 21,489 |
| 2026-12-26 | 17,678 |
| 2026-12-27 | 24,489 |
| 2026-12-28 | 21,591 |
| 2026-12-29 | 22,440 |
| 2026-12-30 | 26,364 |
| 2026-12-31 | 20,044 |
| 2027-01-01 | 18,398 |
| 2027-01-02 | 25,983 |
| 2027-01-03 | 14,703 |
| 2027-01-04 | 28,336 |
| 2027-01-05 | 22,257 |
| 2027-01-06 | 35,409 |
| 2027-01-07 | 23,837 |
| 2027-01-08 | 25,722 |
| 2027-01-09 | 21,493 |
| 2027-01-10 | 24,607 |
| 2027-01-11 | 24,026 |
| 2027-01-12 | 22,876 |
| 2027-01-13 | 23,169 |
| 2027-01-14 | 21,788 |
| 2027-01-15 | 22,619 |
| 2027-01-16 | 26,655 |
| 2027-01-17 | 20,461 |
| 2027-01-18 | 24,763 |
| 2027-01-19 | 22,414 |
| 2027-01-20 | 23,110 |
| 2027-01-21 | 45,377 |
| 2027-01-22 | 28,462 |
| 2027-01-23 | 25,742 |
| 2027-01-24 | 25,057 |
| 2027-01-25 | 41,796 |
| 2027-01-26 | 63,319 |
| 2027-01-27 | 46,814 |
| 2027-01-28 | 49,112 |
| 2027-01-29 | 47,400 |
| 2027-01-30 | 26,424 |
| 2027-01-31 | 21,182 |
| 2027-02-01 | 23,082 |
| 2027-02-02 | 38,669 |
| 2027-02-03 | 13,517 |
| 2027-02-04 | 35,289 |
| 2027-02-05 | 263,198 |
| 2027-02-06 | 34,712 |
| 2027-02-07 | 34,111 |
| 2027-02-08 | 37,393 |
| 2027-02-09 | 31,194 |
| 2027-02-10 | 35,954 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
