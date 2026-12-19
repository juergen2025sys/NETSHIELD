# Seen-DB Expiry Forecast

Lauf: 2026-12-19 20:17 CET (Europe/Berlin)
Gesamt: 11,431,167 IPs in seen_db.json (7,994,459 aktiv/180-Tage-Pfad, 3,436,708 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 145,499 |
| 8-14 Tage | 159,138 |
| 15-30 Tage | 382,333 |
| 31-60 Tage | 1,432,403 |
| 61-90 Tage | 1,506,454 |
| 91-180 Tage | 4,368,632 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,592,767 |
| 0-3 Tage | 49,831 |
| 4-7 Tage | 65,705 |
| 8-14 Tage | 462,952 |
| 15-30 Tage | 1,265,453 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-19 | 1,324 |
| 2026-12-20 | 10,005 |
| 2026-12-21 | 8,907 |
| 2026-12-22 | 29,595 |
| 2026-12-23 | 14,609 |
| 2026-12-24 | 18,950 |
| 2026-12-25 | 15,014 |
| 2026-12-26 | 17,132 |
| 2026-12-27 | 28,440 |
| 2026-12-28 | 80,676 |
| 2026-12-29 | 31,779 |
| 2026-12-30 | 66,236 |
| 2026-12-31 | 53,030 |
| 2027-01-01 | 144,338 |
| 2027-01-02 | 58,453 |
| 2027-01-03 | 46,555 |
| 2027-01-04 | 63,903 |
| 2027-01-05 | 86,669 |
| 2027-01-06 | 124,535 |
| 2027-01-07 | 75,577 |
| 2027-01-08 | 106,228 |
| 2027-01-09 | 62,801 |
| 2027-01-10 | 63,888 |
| 2027-01-11 | 70,872 |
| 2027-01-12 | 36,860 |
| 2027-01-13 | 69,667 |
| 2027-01-14 | 143,369 |
| 2027-01-15 | 61,072 |
| 2027-01-16 | 61,387 |
| 2027-01-17 | 71,104 |
| 2027-01-18 | 59,330 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,592,767** IPs. Brutto faellig in den naechsten 30 Tagen: **1,782,305**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **275,072**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-19 | 1,324 | 100,000 |
| 2026-12-20 | 10,005 | 100,000 |
| 2026-12-21 | 8,907 | 100,000 |
| 2026-12-22 | 29,595 | 100,000 |
| 2026-12-23 | 14,609 | 100,000 |
| 2026-12-24 | 18,950 | 100,000 |
| 2026-12-25 | 15,014 | 100,000 |
| 2026-12-26 | 17,132 | 100,000 |
| 2026-12-27 | 28,440 | 100,000 |
| 2026-12-28 | 80,676 | 100,000 |
| 2026-12-29 | 31,779 | 100,000 |
| 2026-12-30 | 66,236 | 100,000 |
| 2026-12-31 | 53,030 | 100,000 |
| 2027-01-01 | 144,338 | 100,000 |
| 2027-01-02 | 58,453 | 100,000 |
| 2027-01-03 | 46,555 | 100,000 |
| 2027-01-04 | 63,903 | 100,000 |
| 2027-01-05 | 86,669 | 100,000 |
| 2027-01-06 | 124,535 | 100,000 |
| 2027-01-07 | 75,577 | 100,000 |
| 2027-01-08 | 106,228 | 100,000 |
| 2027-01-09 | 62,801 | 100,000 |
| 2027-01-10 | 63,888 | 100,000 |
| 2027-01-11 | 70,872 | 100,000 |
| 2027-01-12 | 36,860 | 100,000 |
| 2027-01-13 | 69,667 | 100,000 |
| 2027-01-14 | 143,369 | 100,000 |
| 2027-01-15 | 61,072 | 100,000 |
| 2027-01-16 | 61,387 | 100,000 |
| 2027-01-17 | 71,104 | 100,000 |
| 2027-01-18 | 59,330 | 100,000 |

> Hinweis: Der Rueckstau von 275,072 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-20 | 14,173 |
| 2026-12-21 | 27,114 |
| 2026-12-22 | 23,887 |
| 2026-12-23 | 20,938 |
| 2026-12-24 | 20,254 |
| 2026-12-25 | 21,465 |
| 2026-12-26 | 17,668 |
| 2026-12-27 | 24,456 |
| 2026-12-28 | 21,561 |
| 2026-12-29 | 22,419 |
| 2026-12-30 | 26,337 |
| 2026-12-31 | 20,023 |
| 2027-01-01 | 18,378 |
| 2027-01-02 | 25,964 |
| 2027-01-03 | 14,680 |
| 2027-01-04 | 28,300 |
| 2027-01-05 | 22,230 |
| 2027-01-06 | 35,368 |
| 2027-01-07 | 23,816 |
| 2027-01-08 | 25,703 |
| 2027-01-09 | 21,474 |
| 2027-01-10 | 24,587 |
| 2027-01-11 | 24,005 |
| 2027-01-12 | 22,859 |
| 2027-01-13 | 23,150 |
| 2027-01-14 | 21,760 |
| 2027-01-15 | 22,589 |
| 2027-01-16 | 26,637 |
| 2027-01-17 | 20,440 |
| 2027-01-18 | 24,735 |
| 2027-01-19 | 22,396 |
| 2027-01-20 | 23,085 |
| 2027-01-21 | 45,313 |
| 2027-01-22 | 28,427 |
| 2027-01-23 | 25,715 |
| 2027-01-24 | 25,025 |
| 2027-01-25 | 41,770 |
| 2027-01-26 | 63,280 |
| 2027-01-27 | 46,787 |
| 2027-01-28 | 49,082 |
| 2027-01-29 | 47,372 |
| 2027-01-30 | 26,382 |
| 2027-01-31 | 21,161 |
| 2027-02-01 | 23,056 |
| 2027-02-02 | 38,644 |
| 2027-02-03 | 13,505 |
| 2027-02-04 | 35,246 |
| 2027-02-05 | 262,963 |
| 2027-02-06 | 34,650 |
| 2027-02-07 | 34,061 |
| 2027-02-08 | 37,339 |
| 2027-02-09 | 31,152 |
| 2027-02-10 | 35,903 |
| 2027-02-11 | 50,892 |
| 2027-02-12 | 177,096 |
| 2027-02-13 | 36,134 |
| 2027-02-14 | 42,906 |
| 2027-02-15 | 35,018 |
| 2027-02-16 | 34,662 |
| 2027-02-17 | 43,381 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
