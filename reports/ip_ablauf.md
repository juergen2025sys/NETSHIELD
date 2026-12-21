# Seen-DB Expiry Forecast

Lauf: 2026-12-21 17:00 CET (Europe/Berlin)
Gesamt: 11,512,136 IPs in seen_db.json (7,992,056 aktiv/180-Tage-Pfad, 3,520,080 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 150,183 |
| 8-14 Tage | 156,069 |
| 15-30 Tage | 384,746 |
| 31-60 Tage | 1,452,364 |
| 61-90 Tage | 1,526,470 |
| 91-180 Tage | 4,322,224 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,515,931 |
| 0-3 Tage | 70,794 |
| 4-7 Tage | 141,210 |
| 8-14 Tage | 464,141 |
| 15-30 Tage | 1,328,004 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-21 | 7,671 |
| 2026-12-22 | 29,581 |
| 2026-12-23 | 14,606 |
| 2026-12-24 | 18,936 |
| 2026-12-25 | 15,007 |
| 2026-12-26 | 17,116 |
| 2026-12-27 | 28,435 |
| 2026-12-28 | 80,652 |
| 2026-12-29 | 31,771 |
| 2026-12-30 | 66,205 |
| 2026-12-31 | 53,010 |
| 2027-01-01 | 144,309 |
| 2027-01-02 | 58,433 |
| 2027-01-03 | 46,535 |
| 2027-01-04 | 63,878 |
| 2027-01-05 | 86,655 |
| 2027-01-06 | 124,462 |
| 2027-01-07 | 75,534 |
| 2027-01-08 | 106,159 |
| 2027-01-09 | 62,737 |
| 2027-01-10 | 63,856 |
| 2027-01-11 | 70,794 |
| 2027-01-12 | 36,839 |
| 2027-01-13 | 69,568 |
| 2027-01-14 | 143,294 |
| 2027-01-15 | 60,997 |
| 2027-01-16 | 61,313 |
| 2027-01-17 | 71,001 |
| 2027-01-18 | 59,223 |
| 2027-01-19 | 63,906 |
| 2027-01-20 | 112,285 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,515,931** IPs. Brutto faellig in den naechsten 30 Tagen: **1,944,768**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **360,699**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-21 | 7,671 | 100,000 |
| 2026-12-22 | 29,581 | 100,000 |
| 2026-12-23 | 14,606 | 100,000 |
| 2026-12-24 | 18,936 | 100,000 |
| 2026-12-25 | 15,007 | 100,000 |
| 2026-12-26 | 17,116 | 100,000 |
| 2026-12-27 | 28,435 | 100,000 |
| 2026-12-28 | 80,652 | 100,000 |
| 2026-12-29 | 31,771 | 100,000 |
| 2026-12-30 | 66,205 | 100,000 |
| 2026-12-31 | 53,010 | 100,000 |
| 2027-01-01 | 144,309 | 100,000 |
| 2027-01-02 | 58,433 | 100,000 |
| 2027-01-03 | 46,535 | 100,000 |
| 2027-01-04 | 63,878 | 100,000 |
| 2027-01-05 | 86,655 | 100,000 |
| 2027-01-06 | 124,462 | 100,000 |
| 2027-01-07 | 75,534 | 100,000 |
| 2027-01-08 | 106,159 | 100,000 |
| 2027-01-09 | 62,737 | 100,000 |
| 2027-01-10 | 63,856 | 100,000 |
| 2027-01-11 | 70,794 | 100,000 |
| 2027-01-12 | 36,839 | 100,000 |
| 2027-01-13 | 69,568 | 100,000 |
| 2027-01-14 | 143,294 | 100,000 |
| 2027-01-15 | 60,997 | 100,000 |
| 2027-01-16 | 61,313 | 100,000 |
| 2027-01-17 | 71,001 | 100,000 |
| 2027-01-18 | 59,223 | 100,000 |
| 2027-01-19 | 63,906 | 100,000 |
| 2027-01-20 | 112,285 | 100,000 |

> Hinweis: Der Rueckstau von 360,699 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-22 | 23,880 |
| 2026-12-23 | 20,933 |
| 2026-12-24 | 20,248 |
| 2026-12-25 | 21,458 |
| 2026-12-26 | 17,662 |
| 2026-12-27 | 24,451 |
| 2026-12-28 | 21,551 |
| 2026-12-29 | 22,415 |
| 2026-12-30 | 26,332 |
| 2026-12-31 | 20,018 |
| 2027-01-01 | 18,374 |
| 2027-01-02 | 25,961 |
| 2027-01-03 | 14,675 |
| 2027-01-04 | 28,294 |
| 2027-01-05 | 22,226 |
| 2027-01-06 | 35,352 |
| 2027-01-07 | 23,814 |
| 2027-01-08 | 25,693 |
| 2027-01-09 | 21,470 |
| 2027-01-10 | 24,582 |
| 2027-01-11 | 24,003 |
| 2027-01-12 | 22,856 |
| 2027-01-13 | 23,145 |
| 2027-01-14 | 21,751 |
| 2027-01-15 | 22,585 |
| 2027-01-16 | 26,633 |
| 2027-01-17 | 20,436 |
| 2027-01-18 | 24,728 |
| 2027-01-19 | 22,393 |
| 2027-01-20 | 23,079 |
| 2027-01-21 | 45,304 |
| 2027-01-22 | 28,419 |
| 2027-01-23 | 25,706 |
| 2027-01-24 | 25,018 |
| 2027-01-25 | 41,762 |
| 2027-01-26 | 63,272 |
| 2027-01-27 | 46,778 |
| 2027-01-28 | 49,072 |
| 2027-01-29 | 47,366 |
| 2027-01-30 | 26,375 |
| 2027-01-31 | 21,156 |
| 2027-02-01 | 23,047 |
| 2027-02-02 | 38,630 |
| 2027-02-03 | 13,494 |
| 2027-02-04 | 35,236 |
| 2027-02-05 | 262,893 |
| 2027-02-06 | 34,638 |
| 2027-02-07 | 34,051 |
| 2027-02-08 | 37,329 |
| 2027-02-09 | 31,139 |
| 2027-02-10 | 35,897 |
| 2027-02-11 | 50,879 |
| 2027-02-12 | 177,071 |
| 2027-02-13 | 36,121 |
| 2027-02-14 | 42,894 |
| 2027-02-15 | 34,994 |
| 2027-02-16 | 34,648 |
| 2027-02-17 | 43,359 |
| 2027-02-18 | 33,206 |
| 2027-02-19 | 32,610 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
