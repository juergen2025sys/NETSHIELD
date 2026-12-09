# Seen-DB Expiry Forecast

Lauf: 2026-12-09 03:54 CET (Europe/Berlin)
Gesamt: 11,363,111 IPs in seen_db.json (7,811,272 aktiv/180-Tage-Pfad, 3,551,839 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 220,699 |
| 8-14 Tage | 158,849 |
| 15-30 Tage | 369,184 |
| 31-60 Tage | 1,141,730 |
| 61-90 Tage | 1,419,367 |
| 91-180 Tage | 4,501,443 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,402,150 |
| 0-3 Tage | 21,816 |
| 4-7 Tage | 25,213 |
| 8-14 Tage | 81,480 |
| 15-30 Tage | 1,021,180 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-09 | 8,972 |
| 2026-12-10 | 5,707 |
| 2026-12-11 | 4,584 |
| 2026-12-12 | 2,553 |
| 2026-12-13 | 2,956 |
| 2026-12-14 | 7,293 |
| 2026-12-15 | 7,776 |
| 2026-12-16 | 7,188 |
| 2026-12-17 | 7,582 |
| 2026-12-18 | 9,020 |
| 2026-12-19 | 1,596 |
| 2026-12-20 | 10,024 |
| 2026-12-21 | 8,942 |
| 2026-12-22 | 29,672 |
| 2026-12-23 | 14,644 |
| 2026-12-24 | 18,998 |
| 2026-12-25 | 15,057 |
| 2026-12-26 | 17,693 |
| 2026-12-27 | 28,489 |
| 2026-12-28 | 80,894 |
| 2026-12-29 | 31,874 |
| 2026-12-30 | 66,401 |
| 2026-12-31 | 53,201 |
| 2027-01-01 | 144,569 |
| 2027-01-02 | 58,574 |
| 2027-01-03 | 46,679 |
| 2027-01-04 | 64,347 |
| 2027-01-05 | 87,227 |
| 2027-01-06 | 125,173 |
| 2027-01-07 | 75,906 |
| 2027-01-08 | 106,098 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,402,150** IPs. Brutto faellig in den naechsten 30 Tagen: **1,149,689**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **451,839**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-09 | 8,972 | 100,000 |
| 2026-12-10 | 5,707 | 100,000 |
| 2026-12-11 | 4,584 | 100,000 |
| 2026-12-12 | 2,553 | 100,000 |
| 2026-12-13 | 2,956 | 100,000 |
| 2026-12-14 | 7,293 | 100,000 |
| 2026-12-15 | 7,776 | 100,000 |
| 2026-12-16 | 7,188 | 100,000 |
| 2026-12-17 | 7,582 | 100,000 |
| 2026-12-18 | 9,020 | 100,000 |
| 2026-12-19 | 1,596 | 100,000 |
| 2026-12-20 | 10,024 | 100,000 |
| 2026-12-21 | 8,942 | 100,000 |
| 2026-12-22 | 29,672 | 100,000 |
| 2026-12-23 | 14,644 | 100,000 |
| 2026-12-24 | 18,998 | 100,000 |
| 2026-12-25 | 15,057 | 100,000 |
| 2026-12-26 | 17,693 | 100,000 |
| 2026-12-27 | 28,489 | 100,000 |
| 2026-12-28 | 80,894 | 100,000 |
| 2026-12-29 | 31,874 | 100,000 |
| 2026-12-30 | 66,401 | 100,000 |
| 2026-12-31 | 53,201 | 100,000 |
| 2027-01-01 | 144,569 | 100,000 |
| 2027-01-02 | 58,574 | 100,000 |
| 2027-01-03 | 46,679 | 100,000 |
| 2027-01-04 | 64,347 | 100,000 |
| 2027-01-05 | 87,227 | 100,000 |
| 2027-01-06 | 125,173 | 100,000 |
| 2027-01-07 | 75,906 | 100,000 |
| 2027-01-08 | 106,098 | 100,000 |

> Hinweis: Der Rueckstau von 451,839 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-09 | 54,452 |
| 2026-12-10 | 24,941 |
| 2026-12-11 | 27,591 |
| 2026-12-12 | 24,222 |
| 2026-12-13 | 23,669 |
| 2026-12-14 | 23,288 |
| 2026-12-15 | 26,051 |
| 2026-12-16 | 16,485 |
| 2026-12-17 | 24,842 |
| 2026-12-18 | 22,361 |
| 2026-12-19 | 25,412 |
| 2026-12-20 | 14,189 |
| 2026-12-21 | 27,152 |
| 2026-12-22 | 23,920 |
| 2026-12-23 | 20,973 |
| 2026-12-24 | 20,283 |
| 2026-12-25 | 21,500 |
| 2026-12-26 | 17,685 |
| 2026-12-27 | 24,498 |
| 2026-12-28 | 21,597 |
| 2026-12-29 | 22,447 |
| 2026-12-30 | 26,384 |
| 2026-12-31 | 20,054 |
| 2027-01-01 | 18,406 |
| 2027-01-02 | 25,993 |
| 2027-01-03 | 14,711 |
| 2027-01-04 | 28,346 |
| 2027-01-05 | 22,270 |
| 2027-01-06 | 35,430 |
| 2027-01-07 | 23,849 |
| 2027-01-08 | 25,731 |
| 2027-01-09 | 21,503 |
| 2027-01-10 | 24,620 |
| 2027-01-11 | 24,035 |
| 2027-01-12 | 22,887 |
| 2027-01-13 | 23,195 |
| 2027-01-14 | 21,794 |
| 2027-01-15 | 22,642 |
| 2027-01-16 | 26,679 |
| 2027-01-17 | 20,468 |
| 2027-01-18 | 24,781 |
| 2027-01-19 | 22,435 |
| 2027-01-20 | 23,118 |
| 2027-01-21 | 45,390 |
| 2027-01-22 | 28,477 |
| 2027-01-23 | 25,771 |
| 2027-01-24 | 25,067 |
| 2027-01-25 | 41,801 |
| 2027-01-26 | 63,333 |
| 2027-01-27 | 46,822 |
| 2027-01-28 | 49,128 |
| 2027-01-29 | 47,413 |
| 2027-01-30 | 26,441 |
| 2027-01-31 | 21,195 |
| 2027-02-01 | 23,093 |
| 2027-02-02 | 38,680 |
| 2027-02-03 | 13,522 |
| 2027-02-04 | 35,304 |
| 2027-02-05 | 263,266 |
| 2027-02-06 | 34,735 |
| 2027-02-07 | 34,135 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
