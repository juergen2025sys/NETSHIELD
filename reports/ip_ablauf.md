# Seen-DB Expiry Forecast

Lauf: 2026-12-06 08:14 CET (Europe/Berlin)
Gesamt: 11,303,486 IPs in seen_db.json (7,807,464 aktiv/180-Tage-Pfad, 3,496,022 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 217,729 |
| 8-14 Tage | 152,681 |
| 15-30 Tage | 356,321 |
| 31-60 Tage | 894,877 |
| 61-90 Tage | 1,568,867 |
| 91-180 Tage | 4,616,989 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,577,383 |
| 0-3 Tage | 23,760 |
| 4-7 Tage | 15,811 |
| 8-14 Tage | 50,509 |
| 15-30 Tage | 828,559 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-06 | 3,056 |
| 2026-12-07 | 7,498 |
| 2026-12-08 | 4,231 |
| 2026-12-09 | 8,975 |
| 2026-12-10 | 5,708 |
| 2026-12-11 | 4,586 |
| 2026-12-12 | 2,558 |
| 2026-12-13 | 2,959 |
| 2026-12-14 | 7,298 |
| 2026-12-15 | 7,779 |
| 2026-12-16 | 7,188 |
| 2026-12-17 | 7,585 |
| 2026-12-18 | 9,025 |
| 2026-12-19 | 1,602 |
| 2026-12-20 | 10,032 |
| 2026-12-21 | 8,948 |
| 2026-12-22 | 29,688 |
| 2026-12-23 | 14,651 |
| 2026-12-24 | 19,018 |
| 2026-12-25 | 15,067 |
| 2026-12-26 | 17,779 |
| 2026-12-27 | 28,502 |
| 2026-12-28 | 80,955 |
| 2026-12-29 | 31,895 |
| 2026-12-30 | 66,445 |
| 2026-12-31 | 53,247 |
| 2027-01-01 | 144,632 |
| 2027-01-02 | 58,626 |
| 2027-01-03 | 46,733 |
| 2027-01-04 | 64,434 |
| 2027-01-05 | 87,341 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,577,383** IPs. Brutto faellig in den naechsten 30 Tagen: **858,041**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **335,424**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-06 | 3,056 | 100,000 |
| 2026-12-07 | 7,498 | 100,000 |
| 2026-12-08 | 4,231 | 100,000 |
| 2026-12-09 | 8,975 | 100,000 |
| 2026-12-10 | 5,708 | 100,000 |
| 2026-12-11 | 4,586 | 100,000 |
| 2026-12-12 | 2,558 | 100,000 |
| 2026-12-13 | 2,959 | 100,000 |
| 2026-12-14 | 7,298 | 100,000 |
| 2026-12-15 | 7,779 | 100,000 |
| 2026-12-16 | 7,188 | 100,000 |
| 2026-12-17 | 7,585 | 100,000 |
| 2026-12-18 | 9,025 | 100,000 |
| 2026-12-19 | 1,602 | 100,000 |
| 2026-12-20 | 10,032 | 100,000 |
| 2026-12-21 | 8,948 | 100,000 |
| 2026-12-22 | 29,688 | 100,000 |
| 2026-12-23 | 14,651 | 100,000 |
| 2026-12-24 | 19,018 | 100,000 |
| 2026-12-25 | 15,067 | 100,000 |
| 2026-12-26 | 17,779 | 100,000 |
| 2026-12-27 | 28,502 | 100,000 |
| 2026-12-28 | 80,955 | 100,000 |
| 2026-12-29 | 31,895 | 100,000 |
| 2026-12-30 | 66,445 | 100,000 |
| 2026-12-31 | 53,247 | 100,000 |
| 2027-01-01 | 144,632 | 100,000 |
| 2027-01-02 | 58,626 | 100,000 |
| 2027-01-03 | 46,733 | 100,000 |
| 2027-01-04 | 64,434 | 100,000 |
| 2027-01-05 | 87,341 | 100,000 |

> Hinweis: Der Rueckstau von 335,424 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-07 | 23,603 |
| 2026-12-08 | 39,182 |
| 2026-12-09 | 54,488 |
| 2026-12-10 | 24,948 |
| 2026-12-11 | 27,601 |
| 2026-12-12 | 24,233 |
| 2026-12-13 | 23,674 |
| 2026-12-14 | 23,300 |
| 2026-12-15 | 26,061 |
| 2026-12-16 | 16,491 |
| 2026-12-17 | 24,848 |
| 2026-12-18 | 22,366 |
| 2026-12-19 | 25,420 |
| 2026-12-20 | 14,195 |
| 2026-12-21 | 27,160 |
| 2026-12-22 | 23,926 |
| 2026-12-23 | 20,981 |
| 2026-12-24 | 20,290 |
| 2026-12-25 | 21,502 |
| 2026-12-26 | 17,689 |
| 2026-12-27 | 24,510 |
| 2026-12-28 | 21,603 |
| 2026-12-29 | 22,450 |
| 2026-12-30 | 26,390 |
| 2026-12-31 | 20,061 |
| 2027-01-01 | 18,411 |
| 2027-01-02 | 25,998 |
| 2027-01-03 | 14,718 |
| 2027-01-04 | 28,356 |
| 2027-01-05 | 22,276 |
| 2027-01-06 | 35,447 |
| 2027-01-07 | 23,857 |
| 2027-01-08 | 25,740 |
| 2027-01-09 | 21,507 |
| 2027-01-10 | 24,626 |
| 2027-01-11 | 24,041 |
| 2027-01-12 | 22,898 |
| 2027-01-13 | 23,200 |
| 2027-01-14 | 21,800 |
| 2027-01-15 | 22,645 |
| 2027-01-16 | 26,692 |
| 2027-01-17 | 20,474 |
| 2027-01-18 | 24,785 |
| 2027-01-19 | 22,438 |
| 2027-01-20 | 23,120 |
| 2027-01-21 | 45,401 |
| 2027-01-22 | 28,484 |
| 2027-01-23 | 25,781 |
| 2027-01-24 | 25,076 |
| 2027-01-25 | 41,810 |
| 2027-01-26 | 63,346 |
| 2027-01-27 | 46,834 |
| 2027-01-28 | 49,134 |
| 2027-01-29 | 47,424 |
| 2027-01-30 | 26,454 |
| 2027-01-31 | 21,205 |
| 2027-02-01 | 23,100 |
| 2027-02-02 | 38,694 |
| 2027-02-03 | 13,532 |
| 2027-02-04 | 35,332 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
