# Seen-DB Expiry Forecast

Lauf: 2026-12-18 02:41 CET (Europe/Berlin)
Gesamt: 11,338,131 IPs in seen_db.json (7,892,378 aktiv/180-Tage-Pfad, 3,445,753 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 175,573 |
| 8-14 Tage | 150,870 |
| 15-30 Tage | 383,648 |
| 31-60 Tage | 1,414,176 |
| 61-90 Tage | 1,482,035 |
| 91-180 Tage | 4,286,076 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,712,524 |
| 0-3 Tage | 29,514 |
| 4-7 Tage | 78,190 |
| 8-14 Tage | 421,740 |
| 15-30 Tage | 1,203,785 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-18 | 9,009 |
| 2026-12-19 | 1,587 |
| 2026-12-20 | 10,008 |
| 2026-12-21 | 8,910 |
| 2026-12-22 | 29,606 |
| 2026-12-23 | 14,612 |
| 2026-12-24 | 18,954 |
| 2026-12-25 | 15,018 |
| 2026-12-26 | 17,138 |
| 2026-12-27 | 28,446 |
| 2026-12-28 | 80,699 |
| 2026-12-29 | 31,784 |
| 2026-12-30 | 66,257 |
| 2026-12-31 | 53,052 |
| 2027-01-01 | 144,364 |
| 2027-01-02 | 58,470 |
| 2027-01-03 | 46,563 |
| 2027-01-04 | 63,920 |
| 2027-01-05 | 86,688 |
| 2027-01-06 | 124,592 |
| 2027-01-07 | 75,596 |
| 2027-01-08 | 106,265 |
| 2027-01-09 | 62,832 |
| 2027-01-10 | 63,919 |
| 2027-01-11 | 70,923 |
| 2027-01-12 | 36,898 |
| 2027-01-13 | 69,727 |
| 2027-01-14 | 143,459 |
| 2027-01-15 | 61,130 |
| 2027-01-16 | 61,501 |
| 2027-01-17 | 71,302 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,712,524** IPs. Brutto faellig in den naechsten 30 Tagen: **1,733,229**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **345,753**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-18 | 9,009 | 100,000 |
| 2026-12-19 | 1,587 | 100,000 |
| 2026-12-20 | 10,008 | 100,000 |
| 2026-12-21 | 8,910 | 100,000 |
| 2026-12-22 | 29,606 | 100,000 |
| 2026-12-23 | 14,612 | 100,000 |
| 2026-12-24 | 18,954 | 100,000 |
| 2026-12-25 | 15,018 | 100,000 |
| 2026-12-26 | 17,138 | 100,000 |
| 2026-12-27 | 28,446 | 100,000 |
| 2026-12-28 | 80,699 | 100,000 |
| 2026-12-29 | 31,784 | 100,000 |
| 2026-12-30 | 66,257 | 100,000 |
| 2026-12-31 | 53,052 | 100,000 |
| 2027-01-01 | 144,364 | 100,000 |
| 2027-01-02 | 58,470 | 100,000 |
| 2027-01-03 | 46,563 | 100,000 |
| 2027-01-04 | 63,920 | 100,000 |
| 2027-01-05 | 86,688 | 100,000 |
| 2027-01-06 | 124,592 | 100,000 |
| 2027-01-07 | 75,596 | 100,000 |
| 2027-01-08 | 106,265 | 100,000 |
| 2027-01-09 | 62,832 | 100,000 |
| 2027-01-10 | 63,919 | 100,000 |
| 2027-01-11 | 70,923 | 100,000 |
| 2027-01-12 | 36,898 | 100,000 |
| 2027-01-13 | 69,727 | 100,000 |
| 2027-01-14 | 143,459 | 100,000 |
| 2027-01-15 | 61,130 | 100,000 |
| 2027-01-16 | 61,501 | 100,000 |
| 2027-01-17 | 71,302 | 100,000 |

> Hinweis: Der Rueckstau von 345,753 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-18 | 22,341 |
| 2026-12-19 | 25,379 |
| 2026-12-20 | 14,174 |
| 2026-12-21 | 27,118 |
| 2026-12-22 | 23,892 |
| 2026-12-23 | 20,943 |
| 2026-12-24 | 20,259 |
| 2026-12-25 | 21,467 |
| 2026-12-26 | 17,669 |
| 2026-12-27 | 24,460 |
| 2026-12-28 | 21,564 |
| 2026-12-29 | 22,424 |
| 2026-12-30 | 26,345 |
| 2026-12-31 | 20,026 |
| 2027-01-01 | 18,382 |
| 2027-01-02 | 25,966 |
| 2027-01-03 | 14,683 |
| 2027-01-04 | 28,306 |
| 2027-01-05 | 22,236 |
| 2027-01-06 | 35,374 |
| 2027-01-07 | 23,824 |
| 2027-01-08 | 25,705 |
| 2027-01-09 | 21,480 |
| 2027-01-10 | 24,594 |
| 2027-01-11 | 24,009 |
| 2027-01-12 | 22,863 |
| 2027-01-13 | 23,158 |
| 2027-01-14 | 21,766 |
| 2027-01-15 | 22,597 |
| 2027-01-16 | 26,641 |
| 2027-01-17 | 20,446 |
| 2027-01-18 | 24,745 |
| 2027-01-19 | 22,399 |
| 2027-01-20 | 23,090 |
| 2027-01-21 | 45,329 |
| 2027-01-22 | 28,441 |
| 2027-01-23 | 25,725 |
| 2027-01-24 | 25,032 |
| 2027-01-25 | 41,779 |
| 2027-01-26 | 63,294 |
| 2027-01-27 | 46,789 |
| 2027-01-28 | 49,090 |
| 2027-01-29 | 47,382 |
| 2027-01-30 | 26,394 |
| 2027-01-31 | 21,165 |
| 2027-02-01 | 23,062 |
| 2027-02-02 | 38,648 |
| 2027-02-03 | 13,509 |
| 2027-02-04 | 35,257 |
| 2027-02-05 | 263,047 |
| 2027-02-06 | 34,668 |
| 2027-02-07 | 34,070 |
| 2027-02-08 | 37,353 |
| 2027-02-09 | 31,164 |
| 2027-02-10 | 35,917 |
| 2027-02-11 | 50,909 |
| 2027-02-12 | 177,120 |
| 2027-02-13 | 36,153 |
| 2027-02-14 | 42,927 |
| 2027-02-15 | 35,034 |
| 2027-02-16 | 34,684 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
