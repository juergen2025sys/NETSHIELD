# Seen-DB Expiry Forecast

Lauf: 2026-12-23 16:41 CET (Europe/Berlin)
Gesamt: 11,572,430 IPs in seen_db.json (7,998,485 aktiv/180-Tage-Pfad, 3,573,945 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 154,077 |
| 8-14 Tage | 164,860 |
| 15-30 Tage | 400,800 |
| 31-60 Tage | 1,570,540 |
| 61-90 Tage | 1,463,415 |
| 91-180 Tage | 4,244,793 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,471,747 |
| 0-3 Tage | 62,169 |
| 4-7 Tage | 207,000 |
| 8-14 Tage | 577,117 |
| 15-30 Tage | 1,255,912 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-23 | 11,121 |
| 2026-12-24 | 18,932 |
| 2026-12-25 | 15,004 |
| 2026-12-26 | 17,112 |
| 2026-12-27 | 28,429 |
| 2026-12-28 | 80,623 |
| 2026-12-29 | 31,759 |
| 2026-12-30 | 66,189 |
| 2026-12-31 | 52,990 |
| 2027-01-01 | 144,286 |
| 2027-01-02 | 58,410 |
| 2027-01-03 | 46,525 |
| 2027-01-04 | 63,866 |
| 2027-01-05 | 86,636 |
| 2027-01-06 | 124,404 |
| 2027-01-07 | 75,504 |
| 2027-01-08 | 106,125 |
| 2027-01-09 | 62,710 |
| 2027-01-10 | 63,826 |
| 2027-01-11 | 70,771 |
| 2027-01-12 | 36,823 |
| 2027-01-13 | 69,528 |
| 2027-01-14 | 143,216 |
| 2027-01-15 | 60,958 |
| 2027-01-16 | 61,232 |
| 2027-01-17 | 70,910 |
| 2027-01-18 | 59,145 |
| 2027-01-19 | 63,789 |
| 2027-01-20 | 112,108 |
| 2027-01-21 | 78,984 |
| 2027-01-22 | 60,004 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,471,747** IPs. Brutto faellig in den naechsten 30 Tagen: **2,041,919**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **413,666**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-23 | 11,121 | 100,000 |
| 2026-12-24 | 18,932 | 100,000 |
| 2026-12-25 | 15,004 | 100,000 |
| 2026-12-26 | 17,112 | 100,000 |
| 2026-12-27 | 28,429 | 100,000 |
| 2026-12-28 | 80,623 | 100,000 |
| 2026-12-29 | 31,759 | 100,000 |
| 2026-12-30 | 66,189 | 100,000 |
| 2026-12-31 | 52,990 | 100,000 |
| 2027-01-01 | 144,286 | 100,000 |
| 2027-01-02 | 58,410 | 100,000 |
| 2027-01-03 | 46,525 | 100,000 |
| 2027-01-04 | 63,866 | 100,000 |
| 2027-01-05 | 86,636 | 100,000 |
| 2027-01-06 | 124,404 | 100,000 |
| 2027-01-07 | 75,504 | 100,000 |
| 2027-01-08 | 106,125 | 100,000 |
| 2027-01-09 | 62,710 | 100,000 |
| 2027-01-10 | 63,826 | 100,000 |
| 2027-01-11 | 70,771 | 100,000 |
| 2027-01-12 | 36,823 | 100,000 |
| 2027-01-13 | 69,528 | 100,000 |
| 2027-01-14 | 143,216 | 100,000 |
| 2027-01-15 | 60,958 | 100,000 |
| 2027-01-16 | 61,232 | 100,000 |
| 2027-01-17 | 70,910 | 100,000 |
| 2027-01-18 | 59,145 | 100,000 |
| 2027-01-19 | 63,789 | 100,000 |
| 2027-01-20 | 112,108 | 100,000 |
| 2027-01-21 | 78,984 | 100,000 |
| 2027-01-22 | 60,004 | 100,000 |

> Hinweis: Der Rueckstau von 413,666 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-24 | 20,244 |
| 2026-12-25 | 21,454 |
| 2026-12-26 | 17,654 |
| 2026-12-27 | 24,444 |
| 2026-12-28 | 21,543 |
| 2026-12-29 | 22,411 |
| 2026-12-30 | 26,327 |
| 2026-12-31 | 20,015 |
| 2027-01-01 | 18,368 |
| 2027-01-02 | 25,960 |
| 2027-01-03 | 14,670 |
| 2027-01-04 | 28,288 |
| 2027-01-05 | 22,223 |
| 2027-01-06 | 35,336 |
| 2027-01-07 | 23,807 |
| 2027-01-08 | 25,685 |
| 2027-01-09 | 21,465 |
| 2027-01-10 | 24,573 |
| 2027-01-11 | 24,001 |
| 2027-01-12 | 22,851 |
| 2027-01-13 | 23,142 |
| 2027-01-14 | 21,734 |
| 2027-01-15 | 22,581 |
| 2027-01-16 | 26,632 |
| 2027-01-17 | 20,432 |
| 2027-01-18 | 24,722 |
| 2027-01-19 | 22,388 |
| 2027-01-20 | 23,076 |
| 2027-01-21 | 45,297 |
| 2027-01-22 | 28,414 |
| 2027-01-23 | 25,692 |
| 2027-01-24 | 25,011 |
| 2027-01-25 | 41,754 |
| 2027-01-26 | 63,260 |
| 2027-01-27 | 46,771 |
| 2027-01-28 | 49,067 |
| 2027-01-29 | 47,363 |
| 2027-01-30 | 26,369 |
| 2027-01-31 | 21,146 |
| 2027-02-01 | 23,039 |
| 2027-02-02 | 38,621 |
| 2027-02-03 | 13,487 |
| 2027-02-04 | 35,225 |
| 2027-02-05 | 262,852 |
| 2027-02-06 | 34,613 |
| 2027-02-07 | 34,034 |
| 2027-02-08 | 37,308 |
| 2027-02-09 | 31,130 |
| 2027-02-10 | 35,885 |
| 2027-02-11 | 50,871 |
| 2027-02-12 | 177,050 |
| 2027-02-13 | 36,110 |
| 2027-02-14 | 42,876 |
| 2027-02-15 | 34,979 |
| 2027-02-16 | 34,625 |
| 2027-02-17 | 43,327 |
| 2027-02-18 | 33,189 |
| 2027-02-19 | 32,588 |
| 2027-02-20 | 34,111 |
| 2027-02-21 | 158,187 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
