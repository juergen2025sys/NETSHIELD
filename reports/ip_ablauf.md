# Seen-DB Expiry Forecast

Lauf: 2026-12-23 02:13 CET (Europe/Berlin)
Gesamt: 11,561,875 IPs in seen_db.json (8,004,920 aktiv/180-Tage-Pfad, 3,556,955 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 175,020 |
| 8-14 Tage | 164,874 |
| 15-30 Tage | 400,835 |
| 31-60 Tage | 1,570,673 |
| 61-90 Tage | 1,463,642 |
| 91-180 Tage | 4,229,876 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,511,101 |
| 0-3 Tage | 65,653 |
| 4-7 Tage | 207,022 |
| 8-14 Tage | 577,172 |
| 15-30 Tage | 1,196,007 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-23 | 14,601 |
| 2026-12-24 | 18,933 |
| 2026-12-25 | 15,004 |
| 2026-12-26 | 17,115 |
| 2026-12-27 | 28,432 |
| 2026-12-28 | 80,631 |
| 2026-12-29 | 31,762 |
| 2026-12-30 | 66,197 |
| 2026-12-31 | 52,993 |
| 2027-01-01 | 144,295 |
| 2027-01-02 | 58,415 |
| 2027-01-03 | 46,528 |
| 2027-01-04 | 63,869 |
| 2027-01-05 | 86,645 |
| 2027-01-06 | 124,427 |
| 2027-01-07 | 75,515 |
| 2027-01-08 | 106,135 |
| 2027-01-09 | 62,720 |
| 2027-01-10 | 63,835 |
| 2027-01-11 | 70,777 |
| 2027-01-12 | 36,826 |
| 2027-01-13 | 69,545 |
| 2027-01-14 | 143,237 |
| 2027-01-15 | 60,969 |
| 2027-01-16 | 61,256 |
| 2027-01-17 | 70,935 |
| 2027-01-18 | 59,163 |
| 2027-01-19 | 63,813 |
| 2027-01-20 | 112,141 |
| 2027-01-21 | 79,032 |
| 2027-01-22 | 60,108 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,511,101** IPs. Brutto faellig in den naechsten 30 Tagen: **2,045,854**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **456,955**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-23 | 14,601 | 100,000 |
| 2026-12-24 | 18,933 | 100,000 |
| 2026-12-25 | 15,004 | 100,000 |
| 2026-12-26 | 17,115 | 100,000 |
| 2026-12-27 | 28,432 | 100,000 |
| 2026-12-28 | 80,631 | 100,000 |
| 2026-12-29 | 31,762 | 100,000 |
| 2026-12-30 | 66,197 | 100,000 |
| 2026-12-31 | 52,993 | 100,000 |
| 2027-01-01 | 144,295 | 100,000 |
| 2027-01-02 | 58,415 | 100,000 |
| 2027-01-03 | 46,528 | 100,000 |
| 2027-01-04 | 63,869 | 100,000 |
| 2027-01-05 | 86,645 | 100,000 |
| 2027-01-06 | 124,427 | 100,000 |
| 2027-01-07 | 75,515 | 100,000 |
| 2027-01-08 | 106,135 | 100,000 |
| 2027-01-09 | 62,720 | 100,000 |
| 2027-01-10 | 63,835 | 100,000 |
| 2027-01-11 | 70,777 | 100,000 |
| 2027-01-12 | 36,826 | 100,000 |
| 2027-01-13 | 69,545 | 100,000 |
| 2027-01-14 | 143,237 | 100,000 |
| 2027-01-15 | 60,969 | 100,000 |
| 2027-01-16 | 61,256 | 100,000 |
| 2027-01-17 | 70,935 | 100,000 |
| 2027-01-18 | 59,163 | 100,000 |
| 2027-01-19 | 63,813 | 100,000 |
| 2027-01-20 | 112,141 | 100,000 |
| 2027-01-21 | 79,032 | 100,000 |
| 2027-01-22 | 60,108 | 100,000 |

> Hinweis: Der Rueckstau von 456,955 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-23 | 20,929 |
| 2026-12-24 | 20,245 |
| 2026-12-25 | 21,455 |
| 2026-12-26 | 17,657 |
| 2026-12-27 | 24,446 |
| 2026-12-28 | 21,547 |
| 2026-12-29 | 22,412 |
| 2026-12-30 | 26,329 |
| 2026-12-31 | 20,017 |
| 2027-01-01 | 18,369 |
| 2027-01-02 | 25,960 |
| 2027-01-03 | 14,672 |
| 2027-01-04 | 28,290 |
| 2027-01-05 | 22,224 |
| 2027-01-06 | 35,342 |
| 2027-01-07 | 23,812 |
| 2027-01-08 | 25,689 |
| 2027-01-09 | 21,467 |
| 2027-01-10 | 24,575 |
| 2027-01-11 | 24,003 |
| 2027-01-12 | 22,854 |
| 2027-01-13 | 23,145 |
| 2027-01-14 | 21,737 |
| 2027-01-15 | 22,584 |
| 2027-01-16 | 26,633 |
| 2027-01-17 | 20,433 |
| 2027-01-18 | 24,722 |
| 2027-01-19 | 22,389 |
| 2027-01-20 | 23,078 |
| 2027-01-21 | 45,298 |
| 2027-01-22 | 28,416 |
| 2027-01-23 | 25,698 |
| 2027-01-24 | 25,012 |
| 2027-01-25 | 41,756 |
| 2027-01-26 | 63,263 |
| 2027-01-27 | 46,773 |
| 2027-01-28 | 49,069 |
| 2027-01-29 | 47,366 |
| 2027-01-30 | 26,372 |
| 2027-01-31 | 21,150 |
| 2027-02-01 | 23,039 |
| 2027-02-02 | 38,623 |
| 2027-02-03 | 13,490 |
| 2027-02-04 | 35,226 |
| 2027-02-05 | 262,864 |
| 2027-02-06 | 34,620 |
| 2027-02-07 | 34,041 |
| 2027-02-08 | 37,312 |
| 2027-02-09 | 31,132 |
| 2027-02-10 | 35,888 |
| 2027-02-11 | 50,873 |
| 2027-02-12 | 177,054 |
| 2027-02-13 | 36,112 |
| 2027-02-14 | 42,884 |
| 2027-02-15 | 34,984 |
| 2027-02-16 | 34,631 |
| 2027-02-17 | 43,348 |
| 2027-02-18 | 33,192 |
| 2027-02-19 | 32,591 |
| 2027-02-20 | 34,118 |
| 2027-02-21 | 158,192 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
