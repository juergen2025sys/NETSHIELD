# Seen-DB Expiry Forecast

Lauf: 2026-12-25 02:49 CET (Europe/Berlin)
Gesamt: 11,506,462 IPs in seen_db.json (7,989,873 aktiv/180-Tage-Pfad, 3,516,589 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 150,703 |
| 8-14 Tage | 175,897 |
| 15-30 Tage | 401,822 |
| 31-60 Tage | 1,584,016 |
| 61-90 Tage | 1,507,111 |
| 91-180 Tage | 4,170,324 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,364,494 |
| 0-3 Tage | 136,134 |
| 4-7 Tage | 295,158 |
| 8-14 Tage | 561,297 |
| 15-30 Tage | 1,159,506 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-25 | 10,010 |
| 2026-12-26 | 17,105 |
| 2026-12-27 | 28,424 |
| 2026-12-28 | 80,595 |
| 2026-12-29 | 31,753 |
| 2026-12-30 | 66,171 |
| 2026-12-31 | 52,968 |
| 2027-01-01 | 144,266 |
| 2027-01-02 | 58,393 |
| 2027-01-03 | 46,516 |
| 2027-01-04 | 63,849 |
| 2027-01-05 | 86,621 |
| 2027-01-06 | 124,353 |
| 2027-01-07 | 75,478 |
| 2027-01-08 | 106,087 |
| 2027-01-09 | 62,688 |
| 2027-01-10 | 63,809 |
| 2027-01-11 | 70,745 |
| 2027-01-12 | 36,812 |
| 2027-01-13 | 69,504 |
| 2027-01-14 | 70,129 |
| 2027-01-15 | 58,629 |
| 2027-01-16 | 56,728 |
| 2027-01-17 | 67,527 |
| 2027-01-18 | 57,275 |
| 2027-01-19 | 60,184 |
| 2027-01-20 | 109,454 |
| 2027-01-21 | 75,851 |
| 2027-01-22 | 57,116 |
| 2027-01-23 | 165,688 |
| 2027-01-24 | 55,211 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,364,494** IPs. Brutto faellig in den naechsten 30 Tagen: **2,129,939**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **394,433**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-25 | 10,010 | 100,000 |
| 2026-12-26 | 17,105 | 100,000 |
| 2026-12-27 | 28,424 | 100,000 |
| 2026-12-28 | 80,595 | 100,000 |
| 2026-12-29 | 31,753 | 100,000 |
| 2026-12-30 | 66,171 | 100,000 |
| 2026-12-31 | 52,968 | 100,000 |
| 2027-01-01 | 144,266 | 100,000 |
| 2027-01-02 | 58,393 | 100,000 |
| 2027-01-03 | 46,516 | 100,000 |
| 2027-01-04 | 63,849 | 100,000 |
| 2027-01-05 | 86,621 | 100,000 |
| 2027-01-06 | 124,353 | 100,000 |
| 2027-01-07 | 75,478 | 100,000 |
| 2027-01-08 | 106,087 | 100,000 |
| 2027-01-09 | 62,688 | 100,000 |
| 2027-01-10 | 63,809 | 100,000 |
| 2027-01-11 | 70,745 | 100,000 |
| 2027-01-12 | 36,812 | 100,000 |
| 2027-01-13 | 69,504 | 100,000 |
| 2027-01-14 | 70,129 | 100,000 |
| 2027-01-15 | 58,629 | 100,000 |
| 2027-01-16 | 56,728 | 100,000 |
| 2027-01-17 | 67,527 | 100,000 |
| 2027-01-18 | 57,275 | 100,000 |
| 2027-01-19 | 60,184 | 100,000 |
| 2027-01-20 | 109,454 | 100,000 |
| 2027-01-21 | 75,851 | 100,000 |
| 2027-01-22 | 57,116 | 100,000 |
| 2027-01-23 | 165,688 | 100,000 |
| 2027-01-24 | 55,211 | 100,000 |

> Hinweis: Der Rueckstau von 394,433 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-26 | 17,647 |
| 2026-12-27 | 24,441 |
| 2026-12-28 | 21,526 |
| 2026-12-29 | 22,403 |
| 2026-12-30 | 26,313 |
| 2026-12-31 | 20,009 |
| 2027-01-01 | 18,364 |
| 2027-01-02 | 25,954 |
| 2027-01-03 | 14,662 |
| 2027-01-04 | 28,281 |
| 2027-01-05 | 22,216 |
| 2027-01-06 | 35,319 |
| 2027-01-07 | 23,793 |
| 2027-01-08 | 25,672 |
| 2027-01-09 | 21,454 |
| 2027-01-10 | 24,568 |
| 2027-01-11 | 23,996 |
| 2027-01-12 | 22,845 |
| 2027-01-13 | 23,133 |
| 2027-01-14 | 21,707 |
| 2027-01-15 | 22,581 |
| 2027-01-16 | 26,595 |
| 2027-01-17 | 20,425 |
| 2027-01-18 | 24,710 |
| 2027-01-19 | 22,367 |
| 2027-01-20 | 23,064 |
| 2027-01-21 | 45,288 |
| 2027-01-22 | 28,402 |
| 2027-01-23 | 25,685 |
| 2027-01-24 | 25,002 |
| 2027-01-25 | 41,749 |
| 2027-01-26 | 63,251 |
| 2027-01-27 | 46,768 |
| 2027-01-28 | 49,058 |
| 2027-01-29 | 47,352 |
| 2027-01-30 | 26,358 |
| 2027-01-31 | 21,139 |
| 2027-02-01 | 22,999 |
| 2027-02-02 | 38,609 |
| 2027-02-03 | 13,480 |
| 2027-02-04 | 35,217 |
| 2027-02-05 | 262,812 |
| 2027-02-06 | 34,590 |
| 2027-02-07 | 34,002 |
| 2027-02-08 | 37,289 |
| 2027-02-09 | 31,119 |
| 2027-02-10 | 35,869 |
| 2027-02-11 | 50,846 |
| 2027-02-12 | 176,966 |
| 2027-02-13 | 36,084 |
| 2027-02-14 | 42,856 |
| 2027-02-15 | 34,952 |
| 2027-02-16 | 34,607 |
| 2027-02-17 | 43,289 |
| 2027-02-18 | 33,165 |
| 2027-02-19 | 32,584 |
| 2027-02-20 | 34,053 |
| 2027-02-21 | 158,169 |
| 2027-02-22 | 29,187 |
| 2027-02-23 | 35,597 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
