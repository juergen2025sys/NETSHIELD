# Seen-DB Expiry Forecast

Lauf: 2026-12-26 16:14 CET (Europe/Berlin)
Gesamt: 11,611,260 IPs in seen_db.json (8,015,849 aktiv/180-Tage-Pfad, 3,595,411 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 158,990 |
| 8-14 Tage | 171,365 |
| 15-30 Tage | 422,047 |
| 31-60 Tage | 1,576,302 |
| 61-90 Tage | 1,532,964 |
| 91-180 Tage | 4,154,181 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,387,104 |
| 0-3 Tage | 151,013 |
| 4-7 Tage | 321,737 |
| 8-14 Tage | 565,402 |
| 15-30 Tage | 1,170,155 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-26 | 10,280 |
| 2026-12-27 | 28,419 |
| 2026-12-28 | 80,570 |
| 2026-12-29 | 31,744 |
| 2026-12-30 | 66,156 |
| 2026-12-31 | 52,956 |
| 2027-01-01 | 144,250 |
| 2027-01-02 | 58,375 |
| 2027-01-03 | 46,509 |
| 2027-01-04 | 63,828 |
| 2027-01-05 | 86,604 |
| 2027-01-06 | 124,304 |
| 2027-01-07 | 75,451 |
| 2027-01-08 | 106,036 |
| 2027-01-09 | 62,670 |
| 2027-01-10 | 63,796 |
| 2027-01-11 | 70,716 |
| 2027-01-12 | 36,802 |
| 2027-01-13 | 69,466 |
| 2027-01-14 | 70,104 |
| 2027-01-15 | 58,608 |
| 2027-01-16 | 56,701 |
| 2027-01-17 | 67,492 |
| 2027-01-18 | 57,232 |
| 2027-01-19 | 60,148 |
| 2027-01-20 | 109,116 |
| 2027-01-21 | 75,738 |
| 2027-01-22 | 57,018 |
| 2027-01-23 | 165,548 |
| 2027-01-24 | 55,008 |
| 2027-01-25 | 51,334 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,387,104** IPs. Brutto faellig in den naechsten 30 Tagen: **2,162,979**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **450,083**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-26 | 10,280 | 100,000 |
| 2026-12-27 | 28,419 | 100,000 |
| 2026-12-28 | 80,570 | 100,000 |
| 2026-12-29 | 31,744 | 100,000 |
| 2026-12-30 | 66,156 | 100,000 |
| 2026-12-31 | 52,956 | 100,000 |
| 2027-01-01 | 144,250 | 100,000 |
| 2027-01-02 | 58,375 | 100,000 |
| 2027-01-03 | 46,509 | 100,000 |
| 2027-01-04 | 63,828 | 100,000 |
| 2027-01-05 | 86,604 | 100,000 |
| 2027-01-06 | 124,304 | 100,000 |
| 2027-01-07 | 75,451 | 100,000 |
| 2027-01-08 | 106,036 | 100,000 |
| 2027-01-09 | 62,670 | 100,000 |
| 2027-01-10 | 63,796 | 100,000 |
| 2027-01-11 | 70,716 | 100,000 |
| 2027-01-12 | 36,802 | 100,000 |
| 2027-01-13 | 69,466 | 100,000 |
| 2027-01-14 | 70,104 | 100,000 |
| 2027-01-15 | 58,608 | 100,000 |
| 2027-01-16 | 56,701 | 100,000 |
| 2027-01-17 | 67,492 | 100,000 |
| 2027-01-18 | 57,232 | 100,000 |
| 2027-01-19 | 60,148 | 100,000 |
| 2027-01-20 | 109,116 | 100,000 |
| 2027-01-21 | 75,738 | 100,000 |
| 2027-01-22 | 57,018 | 100,000 |
| 2027-01-23 | 165,548 | 100,000 |
| 2027-01-24 | 55,008 | 100,000 |
| 2027-01-25 | 51,334 | 100,000 |

> Hinweis: Der Rueckstau von 450,083 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-27 | 24,440 |
| 2026-12-28 | 21,522 |
| 2026-12-29 | 22,400 |
| 2026-12-30 | 26,312 |
| 2026-12-31 | 20,006 |
| 2027-01-01 | 18,362 |
| 2027-01-02 | 25,948 |
| 2027-01-03 | 14,660 |
| 2027-01-04 | 28,277 |
| 2027-01-05 | 22,211 |
| 2027-01-06 | 35,310 |
| 2027-01-07 | 23,788 |
| 2027-01-08 | 25,667 |
| 2027-01-09 | 21,452 |
| 2027-01-10 | 24,564 |
| 2027-01-11 | 23,993 |
| 2027-01-12 | 22,843 |
| 2027-01-13 | 23,127 |
| 2027-01-14 | 21,705 |
| 2027-01-15 | 22,579 |
| 2027-01-16 | 26,588 |
| 2027-01-17 | 20,420 |
| 2027-01-18 | 24,708 |
| 2027-01-19 | 22,362 |
| 2027-01-20 | 23,060 |
| 2027-01-21 | 45,276 |
| 2027-01-22 | 28,397 |
| 2027-01-23 | 25,680 |
| 2027-01-24 | 24,999 |
| 2027-01-25 | 41,746 |
| 2027-01-26 | 63,247 |
| 2027-01-27 | 46,762 |
| 2027-01-28 | 49,054 |
| 2027-01-29 | 47,344 |
| 2027-01-30 | 26,350 |
| 2027-01-31 | 21,138 |
| 2027-02-01 | 22,997 |
| 2027-02-02 | 38,607 |
| 2027-02-03 | 13,476 |
| 2027-02-04 | 35,208 |
| 2027-02-05 | 262,785 |
| 2027-02-06 | 34,578 |
| 2027-02-07 | 33,986 |
| 2027-02-08 | 37,280 |
| 2027-02-09 | 31,114 |
| 2027-02-10 | 35,863 |
| 2027-02-11 | 50,833 |
| 2027-02-12 | 176,956 |
| 2027-02-13 | 36,074 |
| 2027-02-14 | 42,848 |
| 2027-02-15 | 34,940 |
| 2027-02-16 | 34,596 |
| 2027-02-17 | 43,276 |
| 2027-02-18 | 33,154 |
| 2027-02-19 | 32,575 |
| 2027-02-20 | 34,039 |
| 2027-02-21 | 158,154 |
| 2027-02-22 | 29,178 |
| 2027-02-23 | 35,576 |
| 2027-02-24 | 34,314 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
