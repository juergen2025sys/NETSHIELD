# Seen-DB Expiry Forecast

Lauf: 2027-01-02 06:57 CET (Europe/Berlin)
Gesamt: 12,066,076 IPs in seen_db.json (8,044,137 aktiv/180-Tage-Pfad, 4,021,939 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 171,225 |
| 8-14 Tage | 165,281 |
| 15-30 Tage | 533,190 |
| 31-60 Tage | 1,507,305 |
| 61-90 Tage | 1,730,713 |
| 91-180 Tage | 3,936,423 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,578,402 |
| 0-3 Tage | 255,126 |
| 4-7 Tage | 367,931 |
| 8-14 Tage | 425,591 |
| 15-30 Tage | 1,394,889 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2027-01-02 | 58,330 |
| 2027-01-03 | 46,478 |
| 2027-01-04 | 63,776 |
| 2027-01-05 | 86,542 |
| 2027-01-06 | 124,091 |
| 2027-01-07 | 75,318 |
| 2027-01-08 | 105,934 |
| 2027-01-09 | 62,588 |
| 2027-01-10 | 63,728 |
| 2027-01-11 | 70,617 |
| 2027-01-12 | 36,762 |
| 2027-01-13 | 69,354 |
| 2027-01-14 | 69,976 |
| 2027-01-15 | 58,535 |
| 2027-01-16 | 56,619 |
| 2027-01-17 | 67,382 |
| 2027-01-18 | 57,153 |
| 2027-01-19 | 60,040 |
| 2027-01-20 | 108,974 |
| 2027-01-21 | 75,607 |
| 2027-01-22 | 56,847 |
| 2027-01-23 | 71,405 |
| 2027-01-24 | 51,387 |
| 2027-01-25 | 48,405 |
| 2027-01-26 | 48,417 |
| 2027-01-27 | 50,156 |
| 2027-01-28 | 67,868 |
| 2027-01-29 | 49,495 |
| 2027-01-30 | 330,890 |
| 2027-01-31 | 58,968 |
| 2027-02-01 | 191,452 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,578,402** IPs. Brutto faellig in den naechsten 30 Tagen: **2,443,094**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **921,496**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2027-01-02 | 58,330 | 100,000 |
| 2027-01-03 | 46,478 | 100,000 |
| 2027-01-04 | 63,776 | 100,000 |
| 2027-01-05 | 86,542 | 100,000 |
| 2027-01-06 | 124,091 | 100,000 |
| 2027-01-07 | 75,318 | 100,000 |
| 2027-01-08 | 105,934 | 100,000 |
| 2027-01-09 | 62,588 | 100,000 |
| 2027-01-10 | 63,728 | 100,000 |
| 2027-01-11 | 70,617 | 100,000 |
| 2027-01-12 | 36,762 | 100,000 |
| 2027-01-13 | 69,354 | 100,000 |
| 2027-01-14 | 69,976 | 100,000 |
| 2027-01-15 | 58,535 | 100,000 |
| 2027-01-16 | 56,619 | 100,000 |
| 2027-01-17 | 67,382 | 100,000 |
| 2027-01-18 | 57,153 | 100,000 |
| 2027-01-19 | 60,040 | 100,000 |
| 2027-01-20 | 108,974 | 100,000 |
| 2027-01-21 | 75,607 | 100,000 |
| 2027-01-22 | 56,847 | 100,000 |
| 2027-01-23 | 71,405 | 100,000 |
| 2027-01-24 | 51,387 | 100,000 |
| 2027-01-25 | 48,405 | 100,000 |
| 2027-01-26 | 48,417 | 100,000 |
| 2027-01-27 | 50,156 | 100,000 |
| 2027-01-28 | 67,868 | 100,000 |
| 2027-01-29 | 49,495 | 100,000 |
| 2027-01-30 | 330,890 | 100,000 |
| 2027-01-31 | 58,968 | 100,000 |
| 2027-02-01 | 191,452 | 100,000 |

> Hinweis: Der Rueckstau von 921,496 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2027-01-03 | 14,643 |
| 2027-01-04 | 28,262 |
| 2027-01-05 | 22,185 |
| 2027-01-06 | 35,283 |
| 2027-01-07 | 23,767 |
| 2027-01-08 | 25,648 |
| 2027-01-09 | 21,437 |
| 2027-01-10 | 24,547 |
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
| 2027-01-21 | 45,247 |
| 2027-01-22 | 28,383 |
| 2027-01-23 | 25,655 |
| 2027-01-24 | 24,979 |
| 2027-01-25 | 41,728 |
| 2027-01-26 | 63,222 |
| 2027-01-27 | 46,735 |
| 2027-01-28 | 49,033 |
| 2027-01-29 | 47,313 |
| 2027-01-30 | 26,321 |
| 2027-01-31 | 21,123 |
| 2027-02-01 | 22,966 |
| 2027-02-02 | 38,589 |
| 2027-02-03 | 13,456 |
| 2027-02-04 | 35,192 |
| 2027-02-05 | 262,551 |
| 2027-02-06 | 34,519 |
| 2027-02-07 | 33,944 |
| 2027-02-08 | 37,239 |
| 2027-02-09 | 31,083 |
| 2027-02-10 | 35,823 |
| 2027-02-11 | 50,781 |
| 2027-02-12 | 176,853 |
| 2027-02-13 | 36,018 |
| 2027-02-14 | 42,798 |
| 2027-02-15 | 34,882 |
| 2027-02-16 | 34,538 |
| 2027-02-17 | 43,215 |
| 2027-02-18 | 33,101 |
| 2027-02-19 | 32,533 |
| 2027-02-20 | 33,998 |
| 2027-02-21 | 158,101 |
| 2027-02-22 | 29,140 |
| 2027-02-23 | 35,530 |
| 2027-02-24 | 34,273 |
| 2027-02-25 | 19,941 |
| 2027-02-27 | 61,831 |
| 2027-02-28 | 31,134 |
| 2027-03-01 | 32,684 |
| 2027-03-02 | 30,427 |
| 2027-03-03 | 33,131 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
