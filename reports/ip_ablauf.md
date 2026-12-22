# Seen-DB Expiry Forecast

Lauf: 2026-12-22 07:27 CET (Europe/Berlin)
Gesamt: 11,522,104 IPs in seen_db.json (7,982,030 aktiv/180-Tage-Pfad, 3,540,074 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 148,702 |
| 8-14 Tage | 155,869 |
| 15-30 Tage | 407,786 |
| 31-60 Tage | 1,441,077 |
| 61-90 Tage | 1,544,795 |
| 91-180 Tage | 4,283,801 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,493,596 |
| 0-3 Tage | 64,881 |
| 4-7 Tage | 157,960 |
| 8-14 Tage | 518,994 |
| 15-30 Tage | 1,304,643 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-22 | 16,334 |
| 2026-12-23 | 14,606 |
| 2026-12-24 | 18,935 |
| 2026-12-25 | 15,006 |
| 2026-12-26 | 17,115 |
| 2026-12-27 | 28,433 |
| 2026-12-28 | 80,644 |
| 2026-12-29 | 31,768 |
| 2026-12-30 | 66,203 |
| 2026-12-31 | 53,004 |
| 2027-01-01 | 144,301 |
| 2027-01-02 | 58,427 |
| 2027-01-03 | 46,533 |
| 2027-01-04 | 63,874 |
| 2027-01-05 | 86,652 |
| 2027-01-06 | 124,451 |
| 2027-01-07 | 75,527 |
| 2027-01-08 | 106,150 |
| 2027-01-09 | 62,733 |
| 2027-01-10 | 63,850 |
| 2027-01-11 | 70,791 |
| 2027-01-12 | 36,831 |
| 2027-01-13 | 69,560 |
| 2027-01-14 | 143,275 |
| 2027-01-15 | 60,987 |
| 2027-01-16 | 61,291 |
| 2027-01-17 | 70,970 |
| 2027-01-18 | 59,192 |
| 2027-01-19 | 63,854 |
| 2027-01-20 | 112,219 |
| 2027-01-21 | 79,129 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,493,596** IPs. Brutto faellig in den naechsten 30 Tagen: **2,002,645**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **396,241**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-22 | 16,334 | 100,000 |
| 2026-12-23 | 14,606 | 100,000 |
| 2026-12-24 | 18,935 | 100,000 |
| 2026-12-25 | 15,006 | 100,000 |
| 2026-12-26 | 17,115 | 100,000 |
| 2026-12-27 | 28,433 | 100,000 |
| 2026-12-28 | 80,644 | 100,000 |
| 2026-12-29 | 31,768 | 100,000 |
| 2026-12-30 | 66,203 | 100,000 |
| 2026-12-31 | 53,004 | 100,000 |
| 2027-01-01 | 144,301 | 100,000 |
| 2027-01-02 | 58,427 | 100,000 |
| 2027-01-03 | 46,533 | 100,000 |
| 2027-01-04 | 63,874 | 100,000 |
| 2027-01-05 | 86,652 | 100,000 |
| 2027-01-06 | 124,451 | 100,000 |
| 2027-01-07 | 75,527 | 100,000 |
| 2027-01-08 | 106,150 | 100,000 |
| 2027-01-09 | 62,733 | 100,000 |
| 2027-01-10 | 63,850 | 100,000 |
| 2027-01-11 | 70,791 | 100,000 |
| 2027-01-12 | 36,831 | 100,000 |
| 2027-01-13 | 69,560 | 100,000 |
| 2027-01-14 | 143,275 | 100,000 |
| 2027-01-15 | 60,987 | 100,000 |
| 2027-01-16 | 61,291 | 100,000 |
| 2027-01-17 | 70,970 | 100,000 |
| 2027-01-18 | 59,192 | 100,000 |
| 2027-01-19 | 63,854 | 100,000 |
| 2027-01-20 | 112,219 | 100,000 |
| 2027-01-21 | 79,129 | 100,000 |

> Hinweis: Der Rueckstau von 396,241 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-23 | 20,932 |
| 2026-12-24 | 20,245 |
| 2026-12-25 | 21,455 |
| 2026-12-26 | 17,659 |
| 2026-12-27 | 24,448 |
| 2026-12-28 | 21,550 |
| 2026-12-29 | 22,413 |
| 2026-12-30 | 26,330 |
| 2026-12-31 | 20,017 |
| 2027-01-01 | 18,370 |
| 2027-01-02 | 25,960 |
| 2027-01-03 | 14,675 |
| 2027-01-04 | 28,292 |
| 2027-01-05 | 22,225 |
| 2027-01-06 | 35,345 |
| 2027-01-07 | 23,813 |
| 2027-01-08 | 25,692 |
| 2027-01-09 | 21,468 |
| 2027-01-10 | 24,578 |
| 2027-01-11 | 24,003 |
| 2027-01-12 | 22,856 |
| 2027-01-13 | 23,145 |
| 2027-01-14 | 21,738 |
| 2027-01-15 | 22,584 |
| 2027-01-16 | 26,633 |
| 2027-01-17 | 20,434 |
| 2027-01-18 | 24,724 |
| 2027-01-19 | 22,390 |
| 2027-01-20 | 23,079 |
| 2027-01-21 | 45,304 |
| 2027-01-22 | 28,418 |
| 2027-01-23 | 25,704 |
| 2027-01-24 | 25,013 |
| 2027-01-25 | 41,759 |
| 2027-01-26 | 63,270 |
| 2027-01-27 | 46,778 |
| 2027-01-28 | 49,072 |
| 2027-01-29 | 47,366 |
| 2027-01-30 | 26,373 |
| 2027-01-31 | 21,151 |
| 2027-02-01 | 23,044 |
| 2027-02-02 | 38,626 |
| 2027-02-03 | 13,493 |
| 2027-02-04 | 35,229 |
| 2027-02-05 | 262,888 |
| 2027-02-06 | 34,633 |
| 2027-02-07 | 34,046 |
| 2027-02-08 | 37,320 |
| 2027-02-09 | 31,136 |
| 2027-02-10 | 35,894 |
| 2027-02-11 | 50,878 |
| 2027-02-12 | 177,066 |
| 2027-02-13 | 36,116 |
| 2027-02-14 | 42,892 |
| 2027-02-15 | 34,988 |
| 2027-02-16 | 34,642 |
| 2027-02-17 | 43,353 |
| 2027-02-18 | 33,201 |
| 2027-02-19 | 32,604 |
| 2027-02-20 | 34,124 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
