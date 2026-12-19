# Seen-DB Expiry Forecast

Lauf: 2026-12-19 10:02 CET (Europe/Berlin)
Gesamt: 11,387,067 IPs in seen_db.json (7,979,888 aktiv/180-Tage-Pfad, 3,407,179 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 145,504 |
| 8-14 Tage | 159,142 |
| 15-30 Tage | 382,361 |
| 31-60 Tage | 1,432,537 |
| 61-90 Tage | 1,506,676 |
| 91-180 Tage | 4,353,668 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,591,468 |
| 0-3 Tage | 49,835 |
| 4-7 Tage | 65,710 |
| 8-14 Tage | 462,980 |
| 15-30 Tage | 1,237,186 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-19 | 1,324 |
| 2026-12-20 | 10,006 |
| 2026-12-21 | 8,907 |
| 2026-12-22 | 29,598 |
| 2026-12-23 | 14,610 |
| 2026-12-24 | 18,950 |
| 2026-12-25 | 15,015 |
| 2026-12-26 | 17,135 |
| 2026-12-27 | 28,441 |
| 2026-12-28 | 80,681 |
| 2026-12-29 | 31,781 |
| 2026-12-30 | 66,240 |
| 2026-12-31 | 53,033 |
| 2027-01-01 | 144,344 |
| 2027-01-02 | 58,460 |
| 2027-01-03 | 46,555 |
| 2027-01-04 | 63,910 |
| 2027-01-05 | 86,676 |
| 2027-01-06 | 124,549 |
| 2027-01-07 | 75,581 |
| 2027-01-08 | 106,237 |
| 2027-01-09 | 62,806 |
| 2027-01-10 | 63,894 |
| 2027-01-11 | 70,881 |
| 2027-01-12 | 36,865 |
| 2027-01-13 | 69,678 |
| 2027-01-14 | 143,383 |
| 2027-01-15 | 61,080 |
| 2027-01-16 | 61,416 |
| 2027-01-17 | 71,148 |
| 2027-01-18 | 59,361 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,591,468** IPs. Brutto faellig in den naechsten 30 Tagen: **1,782,545**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **274,013**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-19 | 1,324 | 100,000 |
| 2026-12-20 | 10,006 | 100,000 |
| 2026-12-21 | 8,907 | 100,000 |
| 2026-12-22 | 29,598 | 100,000 |
| 2026-12-23 | 14,610 | 100,000 |
| 2026-12-24 | 18,950 | 100,000 |
| 2026-12-25 | 15,015 | 100,000 |
| 2026-12-26 | 17,135 | 100,000 |
| 2026-12-27 | 28,441 | 100,000 |
| 2026-12-28 | 80,681 | 100,000 |
| 2026-12-29 | 31,781 | 100,000 |
| 2026-12-30 | 66,240 | 100,000 |
| 2026-12-31 | 53,033 | 100,000 |
| 2027-01-01 | 144,344 | 100,000 |
| 2027-01-02 | 58,460 | 100,000 |
| 2027-01-03 | 46,555 | 100,000 |
| 2027-01-04 | 63,910 | 100,000 |
| 2027-01-05 | 86,676 | 100,000 |
| 2027-01-06 | 124,549 | 100,000 |
| 2027-01-07 | 75,581 | 100,000 |
| 2027-01-08 | 106,237 | 100,000 |
| 2027-01-09 | 62,806 | 100,000 |
| 2027-01-10 | 63,894 | 100,000 |
| 2027-01-11 | 70,881 | 100,000 |
| 2027-01-12 | 36,865 | 100,000 |
| 2027-01-13 | 69,678 | 100,000 |
| 2027-01-14 | 143,383 | 100,000 |
| 2027-01-15 | 61,080 | 100,000 |
| 2027-01-16 | 61,416 | 100,000 |
| 2027-01-17 | 71,148 | 100,000 |
| 2027-01-18 | 59,361 | 100,000 |

> Hinweis: Der Rueckstau von 274,013 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-20 | 14,173 |
| 2026-12-21 | 27,116 |
| 2026-12-22 | 23,887 |
| 2026-12-23 | 20,938 |
| 2026-12-24 | 20,255 |
| 2026-12-25 | 21,466 |
| 2026-12-26 | 17,669 |
| 2026-12-27 | 24,456 |
| 2026-12-28 | 21,562 |
| 2026-12-29 | 22,419 |
| 2026-12-30 | 26,339 |
| 2026-12-31 | 20,024 |
| 2027-01-01 | 18,378 |
| 2027-01-02 | 25,964 |
| 2027-01-03 | 14,680 |
| 2027-01-04 | 28,302 |
| 2027-01-05 | 22,231 |
| 2027-01-06 | 35,371 |
| 2027-01-07 | 23,820 |
| 2027-01-08 | 25,704 |
| 2027-01-09 | 21,477 |
| 2027-01-10 | 24,588 |
| 2027-01-11 | 24,005 |
| 2027-01-12 | 22,861 |
| 2027-01-13 | 23,153 |
| 2027-01-14 | 21,762 |
| 2027-01-15 | 22,590 |
| 2027-01-16 | 26,638 |
| 2027-01-17 | 20,443 |
| 2027-01-18 | 24,736 |
| 2027-01-19 | 22,396 |
| 2027-01-20 | 23,086 |
| 2027-01-21 | 45,317 |
| 2027-01-22 | 28,434 |
| 2027-01-23 | 25,718 |
| 2027-01-24 | 25,026 |
| 2027-01-25 | 41,772 |
| 2027-01-26 | 63,284 |
| 2027-01-27 | 46,787 |
| 2027-01-28 | 49,084 |
| 2027-01-29 | 47,377 |
| 2027-01-30 | 26,386 |
| 2027-01-31 | 21,163 |
| 2027-02-01 | 23,058 |
| 2027-02-02 | 38,647 |
| 2027-02-03 | 13,506 |
| 2027-02-04 | 35,248 |
| 2027-02-05 | 262,994 |
| 2027-02-06 | 34,660 |
| 2027-02-07 | 34,062 |
| 2027-02-08 | 37,343 |
| 2027-02-09 | 31,155 |
| 2027-02-10 | 35,906 |
| 2027-02-11 | 50,898 |
| 2027-02-12 | 177,103 |
| 2027-02-13 | 36,138 |
| 2027-02-14 | 42,910 |
| 2027-02-15 | 35,021 |
| 2027-02-16 | 34,672 |
| 2027-02-17 | 43,386 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
