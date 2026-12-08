# Seen-DB Expiry Forecast

Lauf: 2026-12-08 18:05 CET (Europe/Berlin)
Gesamt: 11,290,075 IPs in seen_db.json (7,807,406 aktiv/180-Tage-Pfad, 3,482,669 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 204,225 |
| 8-14 Tage | 154,366 |
| 15-30 Tage | 364,434 |
| 31-60 Tage | 1,133,360 |
| 61-90 Tage | 1,407,907 |
| 91-180 Tage | 4,543,114 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,396,553 |
| 0-3 Tage | 23,490 |
| 4-7 Tage | 20,579 |
| 8-14 Tage | 74,029 |
| 15-30 Tage | 968,018 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-08 | 4,227 |
| 2026-12-09 | 8,972 |
| 2026-12-10 | 5,707 |
| 2026-12-11 | 4,584 |
| 2026-12-12 | 2,553 |
| 2026-12-13 | 2,957 |
| 2026-12-14 | 7,293 |
| 2026-12-15 | 7,776 |
| 2026-12-16 | 7,188 |
| 2026-12-17 | 7,582 |
| 2026-12-18 | 9,020 |
| 2026-12-19 | 1,596 |
| 2026-12-20 | 10,025 |
| 2026-12-21 | 8,944 |
| 2026-12-22 | 29,674 |
| 2026-12-23 | 14,645 |
| 2026-12-24 | 19,002 |
| 2026-12-25 | 15,057 |
| 2026-12-26 | 17,694 |
| 2026-12-27 | 28,489 |
| 2026-12-28 | 80,901 |
| 2026-12-29 | 31,876 |
| 2026-12-30 | 66,404 |
| 2026-12-31 | 53,204 |
| 2027-01-01 | 144,574 |
| 2027-01-02 | 58,579 |
| 2027-01-03 | 46,685 |
| 2027-01-04 | 64,358 |
| 2027-01-05 | 87,235 |
| 2027-01-06 | 125,219 |
| 2027-01-07 | 75,926 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,396,553** IPs. Brutto faellig in den naechsten 30 Tagen: **1,047,946**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **344,499**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-08 | 4,227 | 100,000 |
| 2026-12-09 | 8,972 | 100,000 |
| 2026-12-10 | 5,707 | 100,000 |
| 2026-12-11 | 4,584 | 100,000 |
| 2026-12-12 | 2,553 | 100,000 |
| 2026-12-13 | 2,957 | 100,000 |
| 2026-12-14 | 7,293 | 100,000 |
| 2026-12-15 | 7,776 | 100,000 |
| 2026-12-16 | 7,188 | 100,000 |
| 2026-12-17 | 7,582 | 100,000 |
| 2026-12-18 | 9,020 | 100,000 |
| 2026-12-19 | 1,596 | 100,000 |
| 2026-12-20 | 10,025 | 100,000 |
| 2026-12-21 | 8,944 | 100,000 |
| 2026-12-22 | 29,674 | 100,000 |
| 2026-12-23 | 14,645 | 100,000 |
| 2026-12-24 | 19,002 | 100,000 |
| 2026-12-25 | 15,057 | 100,000 |
| 2026-12-26 | 17,694 | 100,000 |
| 2026-12-27 | 28,489 | 100,000 |
| 2026-12-28 | 80,901 | 100,000 |
| 2026-12-29 | 31,876 | 100,000 |
| 2026-12-30 | 66,404 | 100,000 |
| 2026-12-31 | 53,204 | 100,000 |
| 2027-01-01 | 144,574 | 100,000 |
| 2027-01-02 | 58,579 | 100,000 |
| 2027-01-03 | 46,685 | 100,000 |
| 2027-01-04 | 64,358 | 100,000 |
| 2027-01-05 | 87,235 | 100,000 |
| 2027-01-06 | 125,219 | 100,000 |
| 2027-01-07 | 75,926 | 100,000 |

> Hinweis: Der Rueckstau von 344,499 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-09 | 54,456 |
| 2026-12-10 | 24,942 |
| 2026-12-11 | 27,592 |
| 2026-12-12 | 24,223 |
| 2026-12-13 | 23,670 |
| 2026-12-14 | 23,289 |
| 2026-12-15 | 26,053 |
| 2026-12-16 | 16,487 |
| 2026-12-17 | 24,842 |
| 2026-12-18 | 22,363 |
| 2026-12-19 | 25,412 |
| 2026-12-20 | 14,189 |
| 2026-12-21 | 27,153 |
| 2026-12-22 | 23,920 |
| 2026-12-23 | 20,973 |
| 2026-12-24 | 20,283 |
| 2026-12-25 | 21,500 |
| 2026-12-26 | 17,685 |
| 2026-12-27 | 24,498 |
| 2026-12-28 | 21,598 |
| 2026-12-29 | 22,447 |
| 2026-12-30 | 26,384 |
| 2026-12-31 | 20,056 |
| 2027-01-01 | 18,407 |
| 2027-01-02 | 25,993 |
| 2027-01-03 | 14,712 |
| 2027-01-04 | 28,347 |
| 2027-01-05 | 22,271 |
| 2027-01-06 | 35,431 |
| 2027-01-07 | 23,849 |
| 2027-01-08 | 25,732 |
| 2027-01-09 | 21,504 |
| 2027-01-10 | 24,621 |
| 2027-01-11 | 24,037 |
| 2027-01-12 | 22,888 |
| 2027-01-13 | 23,196 |
| 2027-01-14 | 21,795 |
| 2027-01-15 | 22,643 |
| 2027-01-16 | 26,681 |
| 2027-01-17 | 20,469 |
| 2027-01-18 | 24,781 |
| 2027-01-19 | 22,435 |
| 2027-01-20 | 23,118 |
| 2027-01-21 | 45,392 |
| 2027-01-22 | 28,477 |
| 2027-01-23 | 25,772 |
| 2027-01-24 | 25,068 |
| 2027-01-25 | 41,801 |
| 2027-01-26 | 63,334 |
| 2027-01-27 | 46,826 |
| 2027-01-28 | 49,128 |
| 2027-01-29 | 47,413 |
| 2027-01-30 | 26,441 |
| 2027-01-31 | 21,197 |
| 2027-02-01 | 23,094 |
| 2027-02-02 | 38,680 |
| 2027-02-03 | 13,523 |
| 2027-02-04 | 35,305 |
| 2027-02-05 | 263,273 |
| 2027-02-06 | 34,736 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
