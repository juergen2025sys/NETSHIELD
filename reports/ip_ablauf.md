# Seen-DB Expiry Forecast

Lauf: 2026-12-26 02:42 CET (Europe/Berlin)
Gesamt: 11,509,451 IPs in seen_db.json (8,003,145 aktiv/180-Tage-Pfad, 3,506,306 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 158,996 |
| 8-14 Tage | 171,380 |
| 15-30 Tage | 422,066 |
| 31-60 Tage | 1,576,391 |
| 61-90 Tage | 1,533,130 |
| 91-180 Tage | 4,141,182 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,339,341 |
| 0-3 Tage | 150,961 |
| 4-7 Tage | 321,746 |
| 8-14 Tage | 565,456 |
| 15-30 Tage | 1,128,802 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-26 | 10,218 |
| 2026-12-27 | 28,422 |
| 2026-12-28 | 80,575 |
| 2026-12-29 | 31,746 |
| 2026-12-30 | 66,158 |
| 2026-12-31 | 52,957 |
| 2027-01-01 | 144,252 |
| 2027-01-02 | 58,379 |
| 2027-01-03 | 46,511 |
| 2027-01-04 | 63,833 |
| 2027-01-05 | 86,607 |
| 2027-01-06 | 124,324 |
| 2027-01-07 | 75,457 |
| 2027-01-08 | 106,050 |
| 2027-01-09 | 62,674 |
| 2027-01-10 | 63,799 |
| 2027-01-11 | 70,724 |
| 2027-01-12 | 36,805 |
| 2027-01-13 | 69,480 |
| 2027-01-14 | 70,110 |
| 2027-01-15 | 58,612 |
| 2027-01-16 | 56,715 |
| 2027-01-17 | 67,499 |
| 2027-01-18 | 57,251 |
| 2027-01-19 | 60,156 |
| 2027-01-20 | 109,409 |
| 2027-01-21 | 75,763 |
| 2027-01-22 | 57,037 |
| 2027-01-23 | 165,580 |
| 2027-01-24 | 55,067 |
| 2027-01-25 | 51,397 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,339,341** IPs. Brutto faellig in den naechsten 30 Tagen: **2,163,567**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **402,908**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-26 | 10,218 | 100,000 |
| 2026-12-27 | 28,422 | 100,000 |
| 2026-12-28 | 80,575 | 100,000 |
| 2026-12-29 | 31,746 | 100,000 |
| 2026-12-30 | 66,158 | 100,000 |
| 2026-12-31 | 52,957 | 100,000 |
| 2027-01-01 | 144,252 | 100,000 |
| 2027-01-02 | 58,379 | 100,000 |
| 2027-01-03 | 46,511 | 100,000 |
| 2027-01-04 | 63,833 | 100,000 |
| 2027-01-05 | 86,607 | 100,000 |
| 2027-01-06 | 124,324 | 100,000 |
| 2027-01-07 | 75,457 | 100,000 |
| 2027-01-08 | 106,050 | 100,000 |
| 2027-01-09 | 62,674 | 100,000 |
| 2027-01-10 | 63,799 | 100,000 |
| 2027-01-11 | 70,724 | 100,000 |
| 2027-01-12 | 36,805 | 100,000 |
| 2027-01-13 | 69,480 | 100,000 |
| 2027-01-14 | 70,110 | 100,000 |
| 2027-01-15 | 58,612 | 100,000 |
| 2027-01-16 | 56,715 | 100,000 |
| 2027-01-17 | 67,499 | 100,000 |
| 2027-01-18 | 57,251 | 100,000 |
| 2027-01-19 | 60,156 | 100,000 |
| 2027-01-20 | 109,409 | 100,000 |
| 2027-01-21 | 75,763 | 100,000 |
| 2027-01-22 | 57,037 | 100,000 |
| 2027-01-23 | 165,580 | 100,000 |
| 2027-01-24 | 55,067 | 100,000 |
| 2027-01-25 | 51,397 | 100,000 |

> Hinweis: Der Rueckstau von 402,908 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-27 | 24,440 |
| 2026-12-28 | 21,524 |
| 2026-12-29 | 22,401 |
| 2026-12-30 | 26,312 |
| 2026-12-31 | 20,007 |
| 2027-01-01 | 18,362 |
| 2027-01-02 | 25,950 |
| 2027-01-03 | 14,660 |
| 2027-01-04 | 28,280 |
| 2027-01-05 | 22,213 |
| 2027-01-06 | 35,315 |
| 2027-01-07 | 23,789 |
| 2027-01-08 | 25,669 |
| 2027-01-09 | 21,454 |
| 2027-01-10 | 24,566 |
| 2027-01-11 | 23,994 |
| 2027-01-12 | 22,843 |
| 2027-01-13 | 23,130 |
| 2027-01-14 | 21,705 |
| 2027-01-15 | 22,580 |
| 2027-01-16 | 26,591 |
| 2027-01-17 | 20,421 |
| 2027-01-18 | 24,709 |
| 2027-01-19 | 22,365 |
| 2027-01-20 | 23,060 |
| 2027-01-21 | 45,279 |
| 2027-01-22 | 28,397 |
| 2027-01-23 | 25,681 |
| 2027-01-24 | 24,999 |
| 2027-01-25 | 41,746 |
| 2027-01-26 | 63,247 |
| 2027-01-27 | 46,766 |
| 2027-01-28 | 49,055 |
| 2027-01-29 | 47,348 |
| 2027-01-30 | 26,350 |
| 2027-01-31 | 21,138 |
| 2027-02-01 | 22,997 |
| 2027-02-02 | 38,608 |
| 2027-02-03 | 13,476 |
| 2027-02-04 | 35,210 |
| 2027-02-05 | 262,792 |
| 2027-02-06 | 34,583 |
| 2027-02-07 | 33,993 |
| 2027-02-08 | 37,284 |
| 2027-02-09 | 31,116 |
| 2027-02-10 | 35,867 |
| 2027-02-11 | 50,835 |
| 2027-02-12 | 176,958 |
| 2027-02-13 | 36,077 |
| 2027-02-14 | 42,850 |
| 2027-02-15 | 34,945 |
| 2027-02-16 | 34,600 |
| 2027-02-17 | 43,280 |
| 2027-02-18 | 33,158 |
| 2027-02-19 | 32,576 |
| 2027-02-20 | 34,044 |
| 2027-02-21 | 158,159 |
| 2027-02-22 | 29,179 |
| 2027-02-23 | 35,582 |
| 2027-02-24 | 34,318 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
