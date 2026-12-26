# Seen-DB Expiry Forecast

Lauf: 2026-12-26 09:30 CET (Europe/Berlin)
Gesamt: 11,584,285 IPs in seen_db.json (8,008,962 aktiv/180-Tage-Pfad, 3,575,323 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 158,995 |
| 8-14 Tage | 171,375 |
| 15-30 Tage | 422,060 |
| 31-60 Tage | 1,576,350 |
| 61-90 Tage | 1,533,062 |
| 91-180 Tage | 4,147,120 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,385,428 |
| 0-3 Tage | 150,998 |
| 4-7 Tage | 321,742 |
| 8-14 Tage | 565,443 |
| 15-30 Tage | 1,151,712 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-26 | 10,260 |
| 2026-12-27 | 28,420 |
| 2026-12-28 | 80,573 |
| 2026-12-29 | 31,745 |
| 2026-12-30 | 66,157 |
| 2026-12-31 | 52,956 |
| 2027-01-01 | 144,251 |
| 2027-01-02 | 58,378 |
| 2027-01-03 | 46,510 |
| 2027-01-04 | 63,830 |
| 2027-01-05 | 86,606 |
| 2027-01-06 | 124,321 |
| 2027-01-07 | 75,456 |
| 2027-01-08 | 106,047 |
| 2027-01-09 | 62,673 |
| 2027-01-10 | 63,798 |
| 2027-01-11 | 70,722 |
| 2027-01-12 | 36,804 |
| 2027-01-13 | 69,476 |
| 2027-01-14 | 70,110 |
| 2027-01-15 | 58,611 |
| 2027-01-16 | 56,710 |
| 2027-01-17 | 67,497 |
| 2027-01-18 | 57,233 |
| 2027-01-19 | 60,154 |
| 2027-01-20 | 109,127 |
| 2027-01-21 | 75,759 |
| 2027-01-22 | 57,028 |
| 2027-01-23 | 165,568 |
| 2027-01-24 | 55,048 |
| 2027-01-25 | 51,374 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,385,428** IPs. Brutto faellig in den naechsten 30 Tagen: **2,163,202**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **448,630**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-26 | 10,260 | 100,000 |
| 2026-12-27 | 28,420 | 100,000 |
| 2026-12-28 | 80,573 | 100,000 |
| 2026-12-29 | 31,745 | 100,000 |
| 2026-12-30 | 66,157 | 100,000 |
| 2026-12-31 | 52,956 | 100,000 |
| 2027-01-01 | 144,251 | 100,000 |
| 2027-01-02 | 58,378 | 100,000 |
| 2027-01-03 | 46,510 | 100,000 |
| 2027-01-04 | 63,830 | 100,000 |
| 2027-01-05 | 86,606 | 100,000 |
| 2027-01-06 | 124,321 | 100,000 |
| 2027-01-07 | 75,456 | 100,000 |
| 2027-01-08 | 106,047 | 100,000 |
| 2027-01-09 | 62,673 | 100,000 |
| 2027-01-10 | 63,798 | 100,000 |
| 2027-01-11 | 70,722 | 100,000 |
| 2027-01-12 | 36,804 | 100,000 |
| 2027-01-13 | 69,476 | 100,000 |
| 2027-01-14 | 70,110 | 100,000 |
| 2027-01-15 | 58,611 | 100,000 |
| 2027-01-16 | 56,710 | 100,000 |
| 2027-01-17 | 67,497 | 100,000 |
| 2027-01-18 | 57,233 | 100,000 |
| 2027-01-19 | 60,154 | 100,000 |
| 2027-01-20 | 109,127 | 100,000 |
| 2027-01-21 | 75,759 | 100,000 |
| 2027-01-22 | 57,028 | 100,000 |
| 2027-01-23 | 165,568 | 100,000 |
| 2027-01-24 | 55,048 | 100,000 |
| 2027-01-25 | 51,374 | 100,000 |

> Hinweis: Der Rueckstau von 448,630 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-27 | 24,440 |
| 2026-12-28 | 21,523 |
| 2026-12-29 | 22,401 |
| 2026-12-30 | 26,312 |
| 2026-12-31 | 20,007 |
| 2027-01-01 | 18,362 |
| 2027-01-02 | 25,950 |
| 2027-01-03 | 14,660 |
| 2027-01-04 | 28,279 |
| 2027-01-05 | 22,212 |
| 2027-01-06 | 35,313 |
| 2027-01-07 | 23,789 |
| 2027-01-08 | 25,668 |
| 2027-01-09 | 21,454 |
| 2027-01-10 | 24,566 |
| 2027-01-11 | 23,994 |
| 2027-01-12 | 22,843 |
| 2027-01-13 | 23,129 |
| 2027-01-14 | 21,705 |
| 2027-01-15 | 22,579 |
| 2027-01-16 | 26,589 |
| 2027-01-17 | 20,420 |
| 2027-01-18 | 24,709 |
| 2027-01-19 | 22,364 |
| 2027-01-20 | 23,060 |
| 2027-01-21 | 45,279 |
| 2027-01-22 | 28,397 |
| 2027-01-23 | 25,681 |
| 2027-01-24 | 24,999 |
| 2027-01-25 | 41,746 |
| 2027-01-26 | 63,247 |
| 2027-01-27 | 46,765 |
| 2027-01-28 | 49,055 |
| 2027-01-29 | 47,345 |
| 2027-01-30 | 26,350 |
| 2027-01-31 | 21,138 |
| 2027-02-01 | 22,997 |
| 2027-02-02 | 38,608 |
| 2027-02-03 | 13,476 |
| 2027-02-04 | 35,209 |
| 2027-02-05 | 262,789 |
| 2027-02-06 | 34,580 |
| 2027-02-07 | 33,989 |
| 2027-02-08 | 37,281 |
| 2027-02-09 | 31,116 |
| 2027-02-10 | 35,863 |
| 2027-02-11 | 50,833 |
| 2027-02-12 | 176,958 |
| 2027-02-13 | 36,075 |
| 2027-02-14 | 42,849 |
| 2027-02-15 | 34,943 |
| 2027-02-16 | 34,597 |
| 2027-02-17 | 43,279 |
| 2027-02-18 | 33,156 |
| 2027-02-19 | 32,576 |
| 2027-02-20 | 34,042 |
| 2027-02-21 | 158,158 |
| 2027-02-22 | 29,179 |
| 2027-02-23 | 35,581 |
| 2027-02-24 | 34,316 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
