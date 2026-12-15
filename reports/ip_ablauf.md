# Seen-DB Expiry Forecast

Lauf: 2026-12-15 14:28 CET (Europe/Berlin)
Gesamt: 11,258,278 IPs in seen_db.json (7,825,668 aktiv/180-Tage-Pfad, 3,432,610 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 154,237 |
| 8-14 Tage | 148,861 |
| 15-30 Tage | 378,879 |
| 31-60 Tage | 1,371,749 |
| 61-90 Tage | 1,421,756 |
| 91-180 Tage | 4,350,186 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,823,159 |
| 0-3 Tage | 30,073 |
| 4-7 Tage | 50,141 |
| 8-14 Tage | 207,076 |
| 15-30 Tage | 1,322,161 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-15 | 6,307 |
| 2026-12-16 | 7,179 |
| 2026-12-17 | 7,575 |
| 2026-12-18 | 9,012 |
| 2026-12-19 | 1,590 |
| 2026-12-20 | 10,012 |
| 2026-12-21 | 8,915 |
| 2026-12-22 | 29,624 |
| 2026-12-23 | 14,624 |
| 2026-12-24 | 18,965 |
| 2026-12-25 | 15,031 |
| 2026-12-26 | 17,430 |
| 2026-12-27 | 28,462 |
| 2026-12-28 | 80,761 |
| 2026-12-29 | 31,803 |
| 2026-12-30 | 66,303 |
| 2026-12-31 | 53,095 |
| 2027-01-01 | 144,417 |
| 2027-01-02 | 58,507 |
| 2027-01-03 | 46,590 |
| 2027-01-04 | 64,154 |
| 2027-01-05 | 87,010 |
| 2027-01-06 | 124,725 |
| 2027-01-07 | 75,649 |
| 2027-01-08 | 106,358 |
| 2027-01-09 | 62,905 |
| 2027-01-10 | 64,000 |
| 2027-01-11 | 71,064 |
| 2027-01-12 | 37,032 |
| 2027-01-13 | 69,888 |
| 2027-01-14 | 143,799 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,823,159** IPs. Brutto faellig in den naechsten 30 Tagen: **1,562,786**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **285,945**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-15 | 6,307 | 100,000 |
| 2026-12-16 | 7,179 | 100,000 |
| 2026-12-17 | 7,575 | 100,000 |
| 2026-12-18 | 9,012 | 100,000 |
| 2026-12-19 | 1,590 | 100,000 |
| 2026-12-20 | 10,012 | 100,000 |
| 2026-12-21 | 8,915 | 100,000 |
| 2026-12-22 | 29,624 | 100,000 |
| 2026-12-23 | 14,624 | 100,000 |
| 2026-12-24 | 18,965 | 100,000 |
| 2026-12-25 | 15,031 | 100,000 |
| 2026-12-26 | 17,430 | 100,000 |
| 2026-12-27 | 28,462 | 100,000 |
| 2026-12-28 | 80,761 | 100,000 |
| 2026-12-29 | 31,803 | 100,000 |
| 2026-12-30 | 66,303 | 100,000 |
| 2026-12-31 | 53,095 | 100,000 |
| 2027-01-01 | 144,417 | 100,000 |
| 2027-01-02 | 58,507 | 100,000 |
| 2027-01-03 | 46,590 | 100,000 |
| 2027-01-04 | 64,154 | 100,000 |
| 2027-01-05 | 87,010 | 100,000 |
| 2027-01-06 | 124,725 | 100,000 |
| 2027-01-07 | 75,649 | 100,000 |
| 2027-01-08 | 106,358 | 100,000 |
| 2027-01-09 | 62,905 | 100,000 |
| 2027-01-10 | 64,000 | 100,000 |
| 2027-01-11 | 71,064 | 100,000 |
| 2027-01-12 | 37,032 | 100,000 |
| 2027-01-13 | 69,888 | 100,000 |
| 2027-01-14 | 143,799 | 100,000 |

> Hinweis: Der Rueckstau von 285,945 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-16 | 16,461 |
| 2026-12-17 | 24,822 |
| 2026-12-18 | 22,351 |
| 2026-12-19 | 25,392 |
| 2026-12-20 | 14,179 |
| 2026-12-21 | 27,134 |
| 2026-12-22 | 23,898 |
| 2026-12-23 | 20,953 |
| 2026-12-24 | 20,267 |
| 2026-12-25 | 21,476 |
| 2026-12-26 | 17,672 |
| 2026-12-27 | 24,481 |
| 2026-12-28 | 21,580 |
| 2026-12-29 | 22,432 |
| 2026-12-30 | 26,354 |
| 2026-12-31 | 20,040 |
| 2027-01-01 | 18,394 |
| 2027-01-02 | 25,976 |
| 2027-01-03 | 14,692 |
| 2027-01-04 | 28,327 |
| 2027-01-05 | 22,248 |
| 2027-01-06 | 35,387 |
| 2027-01-07 | 23,830 |
| 2027-01-08 | 25,716 |
| 2027-01-09 | 21,487 |
| 2027-01-10 | 24,599 |
| 2027-01-11 | 24,017 |
| 2027-01-12 | 22,873 |
| 2027-01-13 | 23,164 |
| 2027-01-14 | 21,775 |
| 2027-01-15 | 22,606 |
| 2027-01-16 | 26,648 |
| 2027-01-17 | 20,455 |
| 2027-01-18 | 24,752 |
| 2027-01-19 | 22,408 |
| 2027-01-20 | 23,105 |
| 2027-01-21 | 45,358 |
| 2027-01-22 | 28,450 |
| 2027-01-23 | 25,734 |
| 2027-01-24 | 25,046 |
| 2027-01-25 | 41,789 |
| 2027-01-26 | 63,306 |
| 2027-01-27 | 46,805 |
| 2027-01-28 | 49,105 |
| 2027-01-29 | 47,392 |
| 2027-01-30 | 26,410 |
| 2027-01-31 | 21,177 |
| 2027-02-01 | 23,073 |
| 2027-02-02 | 38,659 |
| 2027-02-03 | 13,514 |
| 2027-02-04 | 35,264 |
| 2027-02-05 | 263,142 |
| 2027-02-06 | 34,687 |
| 2027-02-07 | 34,095 |
| 2027-02-08 | 37,371 |
| 2027-02-09 | 31,179 |
| 2027-02-10 | 35,936 |
| 2027-02-11 | 50,934 |
| 2027-02-12 | 177,161 |
| 2027-02-13 | 36,188 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
