# Seen-DB Expiry Forecast

Lauf: 2026-12-08 06:23 CET (Europe/Berlin)
Gesamt: 11,265,507 IPs in seen_db.json (7,789,966 aktiv/180-Tage-Pfad, 3,475,541 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 204,246 |
| 8-14 Tage | 154,378 |
| 15-30 Tage | 364,462 |
| 31-60 Tage | 1,133,431 |
| 61-90 Tage | 1,408,058 |
| 91-180 Tage | 4,525,391 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,396,584 |
| 0-3 Tage | 23,494 |
| 4-7 Tage | 20,581 |
| 8-14 Tage | 74,037 |
| 15-30 Tage | 960,845 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-08 | 4,229 |
| 2026-12-09 | 8,974 |
| 2026-12-10 | 5,707 |
| 2026-12-11 | 4,584 |
| 2026-12-12 | 2,553 |
| 2026-12-13 | 2,957 |
| 2026-12-14 | 7,293 |
| 2026-12-15 | 7,778 |
| 2026-12-16 | 7,188 |
| 2026-12-17 | 7,583 |
| 2026-12-18 | 9,021 |
| 2026-12-19 | 1,598 |
| 2026-12-20 | 10,026 |
| 2026-12-21 | 8,944 |
| 2026-12-22 | 29,677 |
| 2026-12-23 | 14,647 |
| 2026-12-24 | 19,005 |
| 2026-12-25 | 15,060 |
| 2026-12-26 | 17,757 |
| 2026-12-27 | 28,496 |
| 2026-12-28 | 80,910 |
| 2026-12-29 | 31,880 |
| 2026-12-30 | 66,413 |
| 2026-12-31 | 53,209 |
| 2027-01-01 | 144,584 |
| 2027-01-02 | 58,583 |
| 2027-01-03 | 46,697 |
| 2027-01-04 | 64,383 |
| 2027-01-05 | 87,264 |
| 2027-01-06 | 125,292 |
| 2027-01-07 | 75,978 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,396,584** IPs. Brutto faellig in den naechsten 30 Tagen: **1,048,270**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **344,854**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-08 | 4,229 | 100,000 |
| 2026-12-09 | 8,974 | 100,000 |
| 2026-12-10 | 5,707 | 100,000 |
| 2026-12-11 | 4,584 | 100,000 |
| 2026-12-12 | 2,553 | 100,000 |
| 2026-12-13 | 2,957 | 100,000 |
| 2026-12-14 | 7,293 | 100,000 |
| 2026-12-15 | 7,778 | 100,000 |
| 2026-12-16 | 7,188 | 100,000 |
| 2026-12-17 | 7,583 | 100,000 |
| 2026-12-18 | 9,021 | 100,000 |
| 2026-12-19 | 1,598 | 100,000 |
| 2026-12-20 | 10,026 | 100,000 |
| 2026-12-21 | 8,944 | 100,000 |
| 2026-12-22 | 29,677 | 100,000 |
| 2026-12-23 | 14,647 | 100,000 |
| 2026-12-24 | 19,005 | 100,000 |
| 2026-12-25 | 15,060 | 100,000 |
| 2026-12-26 | 17,757 | 100,000 |
| 2026-12-27 | 28,496 | 100,000 |
| 2026-12-28 | 80,910 | 100,000 |
| 2026-12-29 | 31,880 | 100,000 |
| 2026-12-30 | 66,413 | 100,000 |
| 2026-12-31 | 53,209 | 100,000 |
| 2027-01-01 | 144,584 | 100,000 |
| 2027-01-02 | 58,583 | 100,000 |
| 2027-01-03 | 46,697 | 100,000 |
| 2027-01-04 | 64,383 | 100,000 |
| 2027-01-05 | 87,264 | 100,000 |
| 2027-01-06 | 125,292 | 100,000 |
| 2027-01-07 | 75,978 | 100,000 |

> Hinweis: Der Rueckstau von 344,854 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-09 | 54,467 |
| 2026-12-10 | 24,942 |
| 2026-12-11 | 27,596 |
| 2026-12-12 | 24,226 |
| 2026-12-13 | 23,670 |
| 2026-12-14 | 23,291 |
| 2026-12-15 | 26,054 |
| 2026-12-16 | 16,488 |
| 2026-12-17 | 24,845 |
| 2026-12-18 | 22,364 |
| 2026-12-19 | 25,414 |
| 2026-12-20 | 14,190 |
| 2026-12-21 | 27,155 |
| 2026-12-22 | 23,922 |
| 2026-12-23 | 20,974 |
| 2026-12-24 | 20,286 |
| 2026-12-25 | 21,500 |
| 2026-12-26 | 17,686 |
| 2026-12-27 | 24,502 |
| 2026-12-28 | 21,599 |
| 2026-12-29 | 22,447 |
| 2026-12-30 | 26,386 |
| 2026-12-31 | 20,058 |
| 2027-01-01 | 18,408 |
| 2027-01-02 | 25,994 |
| 2027-01-03 | 14,713 |
| 2027-01-04 | 28,348 |
| 2027-01-05 | 22,271 |
| 2027-01-06 | 35,438 |
| 2027-01-07 | 23,852 |
| 2027-01-08 | 25,734 |
| 2027-01-09 | 21,506 |
| 2027-01-10 | 24,622 |
| 2027-01-11 | 24,040 |
| 2027-01-12 | 22,892 |
| 2027-01-13 | 23,197 |
| 2027-01-14 | 21,798 |
| 2027-01-15 | 22,643 |
| 2027-01-16 | 26,684 |
| 2027-01-17 | 20,472 |
| 2027-01-18 | 24,781 |
| 2027-01-19 | 22,436 |
| 2027-01-20 | 23,118 |
| 2027-01-21 | 45,392 |
| 2027-01-22 | 28,477 |
| 2027-01-23 | 25,775 |
| 2027-01-24 | 25,070 |
| 2027-01-25 | 41,804 |
| 2027-01-26 | 63,339 |
| 2027-01-27 | 46,828 |
| 2027-01-28 | 49,129 |
| 2027-01-29 | 47,417 |
| 2027-01-30 | 26,441 |
| 2027-01-31 | 21,198 |
| 2027-02-01 | 23,095 |
| 2027-02-02 | 38,684 |
| 2027-02-03 | 13,525 |
| 2027-02-04 | 35,306 |
| 2027-02-05 | 263,289 |
| 2027-02-06 | 34,739 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
