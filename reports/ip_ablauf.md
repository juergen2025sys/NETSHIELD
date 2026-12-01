# Seen-DB Expiry Forecast

Lauf: 2026-12-01 13:07 CET (Europe/Berlin)
Gesamt: 11,382,431 IPs in seen_db.json (7,823,213 aktiv/180-Tage-Pfad, 3,559,218 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 198,217 |
| 8-14 Tage | 204,433 |
| 15-30 Tage | 350,126 |
| 31-60 Tage | 873,291 |
| 61-90 Tage | 1,496,493 |
| 91-180 Tage | 4,700,653 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 3,029,298 |
| 0-3 Tage | 25,484 |
| 4-7 Tage | 20,161 |
| 8-14 Tage | 39,971 |
| 15-30 Tage | 444,304 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-01 | 7,825 |
| 2026-12-02 | 4,542 |
| 2026-12-03 | 7,398 |
| 2026-12-04 | 5,719 |
| 2026-12-05 | 5,359 |
| 2026-12-06 | 3,060 |
| 2026-12-07 | 7,508 |
| 2026-12-08 | 4,234 |
| 2026-12-09 | 8,979 |
| 2026-12-10 | 5,723 |
| 2026-12-11 | 4,608 |
| 2026-12-12 | 2,567 |
| 2026-12-13 | 2,967 |
| 2026-12-14 | 7,326 |
| 2026-12-15 | 7,801 |
| 2026-12-16 | 7,205 |
| 2026-12-17 | 7,595 |
| 2026-12-18 | 9,041 |
| 2026-12-19 | 1,614 |
| 2026-12-20 | 10,041 |
| 2026-12-21 | 8,964 |
| 2026-12-22 | 29,741 |
| 2026-12-23 | 14,672 |
| 2026-12-24 | 19,071 |
| 2026-12-25 | 15,129 |
| 2026-12-26 | 18,094 |
| 2026-12-27 | 28,602 |
| 2026-12-28 | 81,162 |
| 2026-12-29 | 32,057 |
| 2026-12-30 | 67,617 |
| 2026-12-31 | 53,429 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **3,029,298** IPs. Brutto faellig in den naechsten 30 Tagen: **489,650**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **418,948**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-01 | 7,825 | 100,000 |
| 2026-12-02 | 4,542 | 100,000 |
| 2026-12-03 | 7,398 | 100,000 |
| 2026-12-04 | 5,719 | 100,000 |
| 2026-12-05 | 5,359 | 100,000 |
| 2026-12-06 | 3,060 | 100,000 |
| 2026-12-07 | 7,508 | 100,000 |
| 2026-12-08 | 4,234 | 100,000 |
| 2026-12-09 | 8,979 | 100,000 |
| 2026-12-10 | 5,723 | 100,000 |
| 2026-12-11 | 4,608 | 100,000 |
| 2026-12-12 | 2,567 | 100,000 |
| 2026-12-13 | 2,967 | 100,000 |
| 2026-12-14 | 7,326 | 100,000 |
| 2026-12-15 | 7,801 | 100,000 |
| 2026-12-16 | 7,205 | 100,000 |
| 2026-12-17 | 7,595 | 100,000 |
| 2026-12-18 | 9,041 | 100,000 |
| 2026-12-19 | 1,614 | 100,000 |
| 2026-12-20 | 10,041 | 100,000 |
| 2026-12-21 | 8,964 | 100,000 |
| 2026-12-22 | 29,741 | 100,000 |
| 2026-12-23 | 14,672 | 100,000 |
| 2026-12-24 | 19,071 | 100,000 |
| 2026-12-25 | 15,129 | 100,000 |
| 2026-12-26 | 18,094 | 100,000 |
| 2026-12-27 | 28,602 | 100,000 |
| 2026-12-28 | 81,162 | 100,000 |
| 2026-12-29 | 32,057 | 100,000 |
| 2026-12-30 | 67,617 | 100,000 |
| 2026-12-31 | 53,429 | 100,000 |

> Hinweis: Der Rueckstau von 418,948 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-02 | 26,015 |
| 2026-12-03 | 25,830 |
| 2026-12-04 | 27,778 |
| 2026-12-05 | 25,816 |
| 2026-12-06 | 29,963 |
| 2026-12-07 | 23,617 |
| 2026-12-08 | 39,198 |
| 2026-12-09 | 54,543 |
| 2026-12-10 | 24,953 |
| 2026-12-11 | 27,614 |
| 2026-12-12 | 24,243 |
| 2026-12-13 | 23,684 |
| 2026-12-14 | 23,315 |
| 2026-12-15 | 26,081 |
| 2026-12-16 | 16,504 |
| 2026-12-17 | 24,861 |
| 2026-12-18 | 22,382 |
| 2026-12-19 | 25,429 |
| 2026-12-20 | 14,209 |
| 2026-12-21 | 27,187 |
| 2026-12-22 | 23,946 |
| 2026-12-23 | 20,991 |
| 2026-12-24 | 20,300 |
| 2026-12-25 | 21,517 |
| 2026-12-26 | 17,700 |
| 2026-12-27 | 24,526 |
| 2026-12-28 | 21,625 |
| 2026-12-29 | 22,469 |
| 2026-12-30 | 26,410 |
| 2026-12-31 | 20,070 |
| 2027-01-01 | 18,422 |
| 2027-01-02 | 26,018 |
| 2027-01-03 | 14,741 |
| 2027-01-04 | 28,363 |
| 2027-01-05 | 22,289 |
| 2027-01-06 | 35,464 |
| 2027-01-07 | 23,866 |
| 2027-01-08 | 25,763 |
| 2027-01-09 | 21,523 |
| 2027-01-10 | 24,641 |
| 2027-01-11 | 24,050 |
| 2027-01-12 | 22,909 |
| 2027-01-13 | 23,213 |
| 2027-01-14 | 21,814 |
| 2027-01-15 | 22,655 |
| 2027-01-16 | 26,708 |
| 2027-01-17 | 20,487 |
| 2027-01-18 | 24,809 |
| 2027-01-19 | 22,460 |
| 2027-01-20 | 23,135 |
| 2027-01-21 | 45,431 |
| 2027-01-22 | 28,504 |
| 2027-01-23 | 25,799 |
| 2027-01-24 | 25,096 |
| 2027-01-25 | 41,830 |
| 2027-01-26 | 63,367 |
| 2027-01-27 | 46,853 |
| 2027-01-28 | 49,157 |
| 2027-01-29 | 47,448 |
| 2027-01-30 | 26,476 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
