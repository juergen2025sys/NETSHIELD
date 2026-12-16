# Seen-DB Expiry Forecast

Lauf: 2026-12-17 00:57 CET (Europe/Berlin)
Gesamt: 11,329,801 IPs in seen_db.json (7,888,437 aktiv/180-Tage-Pfad, 3,441,364 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 158,691 |
| 8-14 Tage | 154,223 |
| 15-30 Tage | 375,034 |
| 31-60 Tage | 1,391,753 |
| 61-90 Tage | 1,431,712 |
| 91-180 Tage | 4,377,024 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,764,816 |
| 0-3 Tage | 24,191 |
| 4-7 Tage | 63,154 |
| 8-14 Tage | 258,443 |
| 15-30 Tage | 1,330,760 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-16 | 6,017 |
| 2026-12-17 | 7,574 |
| 2026-12-18 | 9,011 |
| 2026-12-19 | 1,589 |
| 2026-12-20 | 10,011 |
| 2026-12-21 | 8,910 |
| 2026-12-22 | 29,614 |
| 2026-12-23 | 14,619 |
| 2026-12-24 | 18,960 |
| 2026-12-25 | 15,021 |
| 2026-12-26 | 17,223 |
| 2026-12-27 | 28,453 |
| 2026-12-28 | 80,720 |
| 2026-12-29 | 31,792 |
| 2026-12-30 | 66,274 |
| 2026-12-31 | 53,065 |
| 2027-01-01 | 144,387 |
| 2027-01-02 | 58,483 |
| 2027-01-03 | 46,576 |
| 2027-01-04 | 64,010 |
| 2027-01-05 | 86,820 |
| 2027-01-06 | 124,639 |
| 2027-01-07 | 75,611 |
| 2027-01-08 | 106,295 |
| 2027-01-09 | 62,862 |
| 2027-01-10 | 63,949 |
| 2027-01-11 | 70,960 |
| 2027-01-12 | 36,930 |
| 2027-01-13 | 69,788 |
| 2027-01-14 | 143,551 |
| 2027-01-15 | 61,190 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,764,816** IPs. Brutto faellig in den naechsten 30 Tagen: **1,614,904**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **279,720**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-16 | 6,017 | 100,000 |
| 2026-12-17 | 7,574 | 100,000 |
| 2026-12-18 | 9,011 | 100,000 |
| 2026-12-19 | 1,589 | 100,000 |
| 2026-12-20 | 10,011 | 100,000 |
| 2026-12-21 | 8,910 | 100,000 |
| 2026-12-22 | 29,614 | 100,000 |
| 2026-12-23 | 14,619 | 100,000 |
| 2026-12-24 | 18,960 | 100,000 |
| 2026-12-25 | 15,021 | 100,000 |
| 2026-12-26 | 17,223 | 100,000 |
| 2026-12-27 | 28,453 | 100,000 |
| 2026-12-28 | 80,720 | 100,000 |
| 2026-12-29 | 31,792 | 100,000 |
| 2026-12-30 | 66,274 | 100,000 |
| 2026-12-31 | 53,065 | 100,000 |
| 2027-01-01 | 144,387 | 100,000 |
| 2027-01-02 | 58,483 | 100,000 |
| 2027-01-03 | 46,576 | 100,000 |
| 2027-01-04 | 64,010 | 100,000 |
| 2027-01-05 | 86,820 | 100,000 |
| 2027-01-06 | 124,639 | 100,000 |
| 2027-01-07 | 75,611 | 100,000 |
| 2027-01-08 | 106,295 | 100,000 |
| 2027-01-09 | 62,862 | 100,000 |
| 2027-01-10 | 63,949 | 100,000 |
| 2027-01-11 | 70,960 | 100,000 |
| 2027-01-12 | 36,930 | 100,000 |
| 2027-01-13 | 69,788 | 100,000 |
| 2027-01-14 | 143,551 | 100,000 |
| 2027-01-15 | 61,190 | 100,000 |

> Hinweis: Der Rueckstau von 279,720 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-17 | 24,821 |
| 2026-12-18 | 22,345 |
| 2026-12-19 | 25,383 |
| 2026-12-20 | 14,179 |
| 2026-12-21 | 27,125 |
| 2026-12-22 | 23,894 |
| 2026-12-23 | 20,944 |
| 2026-12-24 | 20,260 |
| 2026-12-25 | 21,472 |
| 2026-12-26 | 17,670 |
| 2026-12-27 | 24,470 |
| 2026-12-28 | 21,576 |
| 2026-12-29 | 22,426 |
| 2026-12-30 | 26,349 |
| 2026-12-31 | 20,032 |
| 2027-01-01 | 18,388 |
| 2027-01-02 | 25,970 |
| 2027-01-03 | 14,687 |
| 2027-01-04 | 28,312 |
| 2027-01-05 | 22,242 |
| 2027-01-06 | 35,380 |
| 2027-01-07 | 23,825 |
| 2027-01-08 | 25,711 |
| 2027-01-09 | 21,482 |
| 2027-01-10 | 24,597 |
| 2027-01-11 | 24,014 |
| 2027-01-12 | 22,866 |
| 2027-01-13 | 23,160 |
| 2027-01-14 | 21,767 |
| 2027-01-15 | 22,601 |
| 2027-01-16 | 26,644 |
| 2027-01-17 | 20,449 |
| 2027-01-18 | 24,748 |
| 2027-01-19 | 22,402 |
| 2027-01-20 | 23,094 |
| 2027-01-21 | 45,343 |
| 2027-01-22 | 28,446 |
| 2027-01-23 | 25,727 |
| 2027-01-24 | 25,034 |
| 2027-01-25 | 41,785 |
| 2027-01-26 | 63,300 |
| 2027-01-27 | 46,794 |
| 2027-01-28 | 49,095 |
| 2027-01-29 | 47,386 |
| 2027-01-30 | 26,400 |
| 2027-01-31 | 21,169 |
| 2027-02-01 | 23,066 |
| 2027-02-02 | 38,652 |
| 2027-02-03 | 13,511 |
| 2027-02-04 | 35,262 |
| 2027-02-05 | 263,086 |
| 2027-02-06 | 34,675 |
| 2027-02-07 | 34,077 |
| 2027-02-08 | 37,357 |
| 2027-02-09 | 31,168 |
| 2027-02-10 | 35,927 |
| 2027-02-11 | 50,918 |
| 2027-02-12 | 177,139 |
| 2027-02-13 | 36,163 |
| 2027-02-14 | 42,936 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
