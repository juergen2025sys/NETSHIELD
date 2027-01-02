# Seen-DB Expiry Forecast

Lauf: 2027-01-02 01:01 CET (Europe/Berlin)
Gesamt: 12,190,309 IPs in seen_db.json (8,068,774 aktiv/180-Tage-Pfad, 4,121,535 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 197,160 |
| 8-14 Tage | 165,282 |
| 15-30 Tage | 533,194 |
| 31-60 Tage | 1,507,324 |
| 61-90 Tage | 1,730,729 |
| 91-180 Tage | 3,935,085 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,678,389 |
| 0-3 Tage | 255,127 |
| 4-7 Tage | 367,937 |
| 8-14 Tage | 425,596 |
| 15-30 Tage | 1,394,486 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2027-01-02 | 58,331 |
| 2027-01-03 | 46,478 |
| 2027-01-04 | 63,776 |
| 2027-01-05 | 86,542 |
| 2027-01-06 | 124,093 |
| 2027-01-07 | 75,319 |
| 2027-01-08 | 105,937 |
| 2027-01-09 | 62,588 |
| 2027-01-10 | 63,729 |
| 2027-01-11 | 70,618 |
| 2027-01-12 | 36,762 |
| 2027-01-13 | 69,356 |
| 2027-01-14 | 69,977 |
| 2027-01-15 | 58,535 |
| 2027-01-16 | 56,619 |
| 2027-01-17 | 67,383 |
| 2027-01-18 | 57,153 |
| 2027-01-19 | 60,040 |
| 2027-01-20 | 108,975 |
| 2027-01-21 | 75,607 |
| 2027-01-22 | 56,848 |
| 2027-01-23 | 71,405 |
| 2027-01-24 | 51,389 |
| 2027-01-25 | 48,406 |
| 2027-01-26 | 48,417 |
| 2027-01-27 | 50,156 |
| 2027-01-28 | 67,868 |
| 2027-01-29 | 49,498 |
| 2027-01-30 | 330,904 |
| 2027-01-31 | 58,969 |
| 2027-02-01 | 191,468 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,678,389** IPs. Brutto faellig in den naechsten 30 Tagen: **2,443,146**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **1,021,535**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2027-01-02 | 58,331 | 100,000 |
| 2027-01-03 | 46,478 | 100,000 |
| 2027-01-04 | 63,776 | 100,000 |
| 2027-01-05 | 86,542 | 100,000 |
| 2027-01-06 | 124,093 | 100,000 |
| 2027-01-07 | 75,319 | 100,000 |
| 2027-01-08 | 105,937 | 100,000 |
| 2027-01-09 | 62,588 | 100,000 |
| 2027-01-10 | 63,729 | 100,000 |
| 2027-01-11 | 70,618 | 100,000 |
| 2027-01-12 | 36,762 | 100,000 |
| 2027-01-13 | 69,356 | 100,000 |
| 2027-01-14 | 69,977 | 100,000 |
| 2027-01-15 | 58,535 | 100,000 |
| 2027-01-16 | 56,619 | 100,000 |
| 2027-01-17 | 67,383 | 100,000 |
| 2027-01-18 | 57,153 | 100,000 |
| 2027-01-19 | 60,040 | 100,000 |
| 2027-01-20 | 108,975 | 100,000 |
| 2027-01-21 | 75,607 | 100,000 |
| 2027-01-22 | 56,848 | 100,000 |
| 2027-01-23 | 71,405 | 100,000 |
| 2027-01-24 | 51,389 | 100,000 |
| 2027-01-25 | 48,406 | 100,000 |
| 2027-01-26 | 48,417 | 100,000 |
| 2027-01-27 | 50,156 | 100,000 |
| 2027-01-28 | 67,868 | 100,000 |
| 2027-01-29 | 49,498 | 100,000 |
| 2027-01-30 | 330,904 | 100,000 |
| 2027-01-31 | 58,969 | 100,000 |
| 2027-02-01 | 191,468 | 100,000 |

> Hinweis: Der Rueckstau von 1,021,535 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2027-01-02 | 25,934 |
| 2027-01-03 | 14,643 |
| 2027-01-04 | 28,262 |
| 2027-01-05 | 22,185 |
| 2027-01-06 | 35,283 |
| 2027-01-07 | 23,767 |
| 2027-01-08 | 25,649 |
| 2027-01-09 | 21,437 |
| 2027-01-10 | 24,548 |
| 2027-01-11 | 23,973 |
| 2027-01-12 | 22,827 |
| 2027-01-13 | 23,118 |
| 2027-01-14 | 21,686 |
| 2027-01-15 | 22,563 |
| 2027-01-16 | 26,567 |
| 2027-01-17 | 20,400 |
| 2027-01-18 | 24,692 |
| 2027-01-19 | 22,345 |
| 2027-01-20 | 23,048 |
| 2027-01-21 | 45,248 |
| 2027-01-22 | 28,383 |
| 2027-01-23 | 25,655 |
| 2027-01-24 | 24,980 |
| 2027-01-25 | 41,728 |
| 2027-01-26 | 63,222 |
| 2027-01-27 | 46,735 |
| 2027-01-28 | 49,033 |
| 2027-01-29 | 47,314 |
| 2027-01-30 | 26,322 |
| 2027-01-31 | 21,123 |
| 2027-02-01 | 22,966 |
| 2027-02-02 | 38,589 |
| 2027-02-03 | 13,456 |
| 2027-02-04 | 35,192 |
| 2027-02-05 | 262,552 |
| 2027-02-06 | 34,521 |
| 2027-02-07 | 33,944 |
| 2027-02-08 | 37,239 |
| 2027-02-09 | 31,083 |
| 2027-02-10 | 35,823 |
| 2027-02-11 | 50,783 |
| 2027-02-12 | 176,854 |
| 2027-02-13 | 36,020 |
| 2027-02-14 | 42,799 |
| 2027-02-15 | 34,884 |
| 2027-02-16 | 34,539 |
| 2027-02-17 | 43,216 |
| 2027-02-18 | 33,102 |
| 2027-02-19 | 32,533 |
| 2027-02-20 | 33,998 |
| 2027-02-21 | 158,101 |
| 2027-02-22 | 29,140 |
| 2027-02-23 | 35,530 |
| 2027-02-24 | 34,274 |
| 2027-02-25 | 19,941 |
| 2027-02-27 | 61,831 |
| 2027-02-28 | 31,135 |
| 2027-03-01 | 32,686 |
| 2027-03-02 | 30,427 |
| 2027-03-03 | 33,132 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
