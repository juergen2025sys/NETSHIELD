# Seen-DB Expiry Forecast

Lauf: 2026-12-24 02:47 CET (Europe/Berlin)
Gesamt: 11,475,338 IPs in seen_db.json (7,989,354 aktiv/180-Tage-Pfad, 3,485,984 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 153,842 |
| 8-14 Tage | 168,644 |
| 15-30 Tage | 402,658 |
| 31-60 Tage | 1,573,947 |
| 61-90 Tage | 1,482,326 |
| 91-180 Tage | 4,207,937 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,387,910 |
| 0-3 Tage | 74,619 |
| 4-7 Tage | 231,541 |
| 8-14 Tage | 599,600 |
| 15-30 Tage | 1,192,314 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-24 | 14,076 |
| 2026-12-25 | 15,004 |
| 2026-12-26 | 17,111 |
| 2026-12-27 | 28,428 |
| 2026-12-28 | 80,614 |
| 2026-12-29 | 31,757 |
| 2026-12-30 | 66,184 |
| 2026-12-31 | 52,986 |
| 2027-01-01 | 144,282 |
| 2027-01-02 | 58,404 |
| 2027-01-03 | 46,523 |
| 2027-01-04 | 63,866 |
| 2027-01-05 | 86,631 |
| 2027-01-06 | 124,393 |
| 2027-01-07 | 75,501 |
| 2027-01-08 | 106,112 |
| 2027-01-09 | 62,704 |
| 2027-01-10 | 63,820 |
| 2027-01-11 | 70,764 |
| 2027-01-12 | 36,820 |
| 2027-01-13 | 69,521 |
| 2027-01-14 | 70,145 |
| 2027-01-15 | 58,645 |
| 2027-01-16 | 56,750 |
| 2027-01-17 | 67,559 |
| 2027-01-18 | 57,302 |
| 2027-01-19 | 60,217 |
| 2027-01-20 | 109,505 |
| 2027-01-21 | 75,966 |
| 2027-01-22 | 57,224 |
| 2027-01-23 | 165,838 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,387,910** IPs. Brutto faellig in den naechsten 30 Tagen: **2,094,652**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **382,562**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-24 | 14,076 | 100,000 |
| 2026-12-25 | 15,004 | 100,000 |
| 2026-12-26 | 17,111 | 100,000 |
| 2026-12-27 | 28,428 | 100,000 |
| 2026-12-28 | 80,614 | 100,000 |
| 2026-12-29 | 31,757 | 100,000 |
| 2026-12-30 | 66,184 | 100,000 |
| 2026-12-31 | 52,986 | 100,000 |
| 2027-01-01 | 144,282 | 100,000 |
| 2027-01-02 | 58,404 | 100,000 |
| 2027-01-03 | 46,523 | 100,000 |
| 2027-01-04 | 63,866 | 100,000 |
| 2027-01-05 | 86,631 | 100,000 |
| 2027-01-06 | 124,393 | 100,000 |
| 2027-01-07 | 75,501 | 100,000 |
| 2027-01-08 | 106,112 | 100,000 |
| 2027-01-09 | 62,704 | 100,000 |
| 2027-01-10 | 63,820 | 100,000 |
| 2027-01-11 | 70,764 | 100,000 |
| 2027-01-12 | 36,820 | 100,000 |
| 2027-01-13 | 69,521 | 100,000 |
| 2027-01-14 | 70,145 | 100,000 |
| 2027-01-15 | 58,645 | 100,000 |
| 2027-01-16 | 56,750 | 100,000 |
| 2027-01-17 | 67,559 | 100,000 |
| 2027-01-18 | 57,302 | 100,000 |
| 2027-01-19 | 60,217 | 100,000 |
| 2027-01-20 | 109,505 | 100,000 |
| 2027-01-21 | 75,966 | 100,000 |
| 2027-01-22 | 57,224 | 100,000 |
| 2027-01-23 | 165,838 | 100,000 |

> Hinweis: Der Rueckstau von 382,562 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-25 | 21,454 |
| 2026-12-26 | 17,651 |
| 2026-12-27 | 24,444 |
| 2026-12-28 | 21,542 |
| 2026-12-29 | 22,411 |
| 2026-12-30 | 26,326 |
| 2026-12-31 | 20,014 |
| 2027-01-01 | 18,368 |
| 2027-01-02 | 25,959 |
| 2027-01-03 | 14,667 |
| 2027-01-04 | 28,286 |
| 2027-01-05 | 22,222 |
| 2027-01-06 | 35,336 |
| 2027-01-07 | 23,806 |
| 2027-01-08 | 25,682 |
| 2027-01-09 | 21,464 |
| 2027-01-10 | 24,572 |
| 2027-01-11 | 23,999 |
| 2027-01-12 | 22,850 |
| 2027-01-13 | 23,140 |
| 2027-01-14 | 21,733 |
| 2027-01-15 | 22,581 |
| 2027-01-16 | 26,632 |
| 2027-01-17 | 20,428 |
| 2027-01-18 | 24,721 |
| 2027-01-19 | 22,388 |
| 2027-01-20 | 23,073 |
| 2027-01-21 | 45,295 |
| 2027-01-22 | 28,411 |
| 2027-01-23 | 25,689 |
| 2027-01-24 | 25,008 |
| 2027-01-25 | 41,753 |
| 2027-01-26 | 63,257 |
| 2027-01-27 | 46,771 |
| 2027-01-28 | 49,065 |
| 2027-01-29 | 47,363 |
| 2027-01-30 | 26,367 |
| 2027-01-31 | 21,145 |
| 2027-02-01 | 23,038 |
| 2027-02-02 | 38,618 |
| 2027-02-03 | 13,485 |
| 2027-02-04 | 35,222 |
| 2027-02-05 | 262,840 |
| 2027-02-06 | 34,602 |
| 2027-02-07 | 34,031 |
| 2027-02-08 | 37,303 |
| 2027-02-09 | 31,127 |
| 2027-02-10 | 35,881 |
| 2027-02-11 | 50,868 |
| 2027-02-12 | 177,044 |
| 2027-02-13 | 36,108 |
| 2027-02-14 | 42,873 |
| 2027-02-15 | 34,976 |
| 2027-02-16 | 34,619 |
| 2027-02-17 | 43,321 |
| 2027-02-18 | 33,184 |
| 2027-02-19 | 32,586 |
| 2027-02-20 | 34,106 |
| 2027-02-21 | 158,183 |
| 2027-02-22 | 29,203 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
