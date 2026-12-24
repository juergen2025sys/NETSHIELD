# Seen-DB Expiry Forecast

Lauf: 2026-12-24 09:40 CET (Europe/Berlin)
Gesamt: 11,561,381 IPs in seen_db.json (7,994,638 aktiv/180-Tage-Pfad, 3,566,743 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 153,840 |
| 8-14 Tage | 168,641 |
| 15-30 Tage | 402,653 |
| 31-60 Tage | 1,573,914 |
| 61-90 Tage | 1,482,282 |
| 91-180 Tage | 4,213,308 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,442,023 |
| 0-3 Tage | 74,684 |
| 4-7 Tage | 231,535 |
| 8-14 Tage | 599,582 |
| 15-30 Tage | 1,218,919 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-24 | 14,141 |
| 2026-12-25 | 15,004 |
| 2026-12-26 | 17,111 |
| 2026-12-27 | 28,428 |
| 2026-12-28 | 80,612 |
| 2026-12-29 | 31,757 |
| 2026-12-30 | 66,182 |
| 2026-12-31 | 52,984 |
| 2027-01-01 | 144,282 |
| 2027-01-02 | 58,402 |
| 2027-01-03 | 46,523 |
| 2027-01-04 | 63,863 |
| 2027-01-05 | 86,630 |
| 2027-01-06 | 124,385 |
| 2027-01-07 | 75,497 |
| 2027-01-08 | 106,109 |
| 2027-01-09 | 62,701 |
| 2027-01-10 | 63,818 |
| 2027-01-11 | 70,763 |
| 2027-01-12 | 36,816 |
| 2027-01-13 | 69,518 |
| 2027-01-14 | 70,145 |
| 2027-01-15 | 58,644 |
| 2027-01-16 | 56,748 |
| 2027-01-17 | 67,550 |
| 2027-01-18 | 57,297 |
| 2027-01-19 | 60,210 |
| 2027-01-20 | 109,500 |
| 2027-01-21 | 75,949 |
| 2027-01-22 | 57,208 |
| 2027-01-23 | 165,807 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,442,023** IPs. Brutto faellig in den naechsten 30 Tagen: **2,094,584**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **436,607**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-24 | 14,141 | 100,000 |
| 2026-12-25 | 15,004 | 100,000 |
| 2026-12-26 | 17,111 | 100,000 |
| 2026-12-27 | 28,428 | 100,000 |
| 2026-12-28 | 80,612 | 100,000 |
| 2026-12-29 | 31,757 | 100,000 |
| 2026-12-30 | 66,182 | 100,000 |
| 2026-12-31 | 52,984 | 100,000 |
| 2027-01-01 | 144,282 | 100,000 |
| 2027-01-02 | 58,402 | 100,000 |
| 2027-01-03 | 46,523 | 100,000 |
| 2027-01-04 | 63,863 | 100,000 |
| 2027-01-05 | 86,630 | 100,000 |
| 2027-01-06 | 124,385 | 100,000 |
| 2027-01-07 | 75,497 | 100,000 |
| 2027-01-08 | 106,109 | 100,000 |
| 2027-01-09 | 62,701 | 100,000 |
| 2027-01-10 | 63,818 | 100,000 |
| 2027-01-11 | 70,763 | 100,000 |
| 2027-01-12 | 36,816 | 100,000 |
| 2027-01-13 | 69,518 | 100,000 |
| 2027-01-14 | 70,145 | 100,000 |
| 2027-01-15 | 58,644 | 100,000 |
| 2027-01-16 | 56,748 | 100,000 |
| 2027-01-17 | 67,550 | 100,000 |
| 2027-01-18 | 57,297 | 100,000 |
| 2027-01-19 | 60,210 | 100,000 |
| 2027-01-20 | 109,500 | 100,000 |
| 2027-01-21 | 75,949 | 100,000 |
| 2027-01-22 | 57,208 | 100,000 |
| 2027-01-23 | 165,807 | 100,000 |

> Hinweis: Der Rueckstau von 436,607 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-25 | 21,454 |
| 2026-12-26 | 17,651 |
| 2026-12-27 | 24,444 |
| 2026-12-28 | 21,541 |
| 2026-12-29 | 22,411 |
| 2026-12-30 | 26,325 |
| 2026-12-31 | 20,014 |
| 2027-01-01 | 18,367 |
| 2027-01-02 | 25,959 |
| 2027-01-03 | 14,666 |
| 2027-01-04 | 28,286 |
| 2027-01-05 | 22,222 |
| 2027-01-06 | 35,336 |
| 2027-01-07 | 23,805 |
| 2027-01-08 | 25,682 |
| 2027-01-09 | 21,463 |
| 2027-01-10 | 24,572 |
| 2027-01-11 | 23,999 |
| 2027-01-12 | 22,849 |
| 2027-01-13 | 23,139 |
| 2027-01-14 | 21,732 |
| 2027-01-15 | 22,581 |
| 2027-01-16 | 26,632 |
| 2027-01-17 | 20,428 |
| 2027-01-18 | 24,721 |
| 2027-01-19 | 22,388 |
| 2027-01-20 | 23,073 |
| 2027-01-21 | 45,295 |
| 2027-01-22 | 28,410 |
| 2027-01-23 | 25,689 |
| 2027-01-24 | 25,008 |
| 2027-01-25 | 41,751 |
| 2027-01-26 | 63,257 |
| 2027-01-27 | 46,770 |
| 2027-01-28 | 49,065 |
| 2027-01-29 | 47,363 |
| 2027-01-30 | 26,367 |
| 2027-01-31 | 21,145 |
| 2027-02-01 | 23,038 |
| 2027-02-02 | 38,616 |
| 2027-02-03 | 13,484 |
| 2027-02-04 | 35,222 |
| 2027-02-05 | 262,836 |
| 2027-02-06 | 34,602 |
| 2027-02-07 | 34,026 |
| 2027-02-08 | 37,301 |
| 2027-02-09 | 31,125 |
| 2027-02-10 | 35,881 |
| 2027-02-11 | 50,868 |
| 2027-02-12 | 177,043 |
| 2027-02-13 | 36,108 |
| 2027-02-14 | 42,872 |
| 2027-02-15 | 34,975 |
| 2027-02-16 | 34,617 |
| 2027-02-17 | 43,319 |
| 2027-02-18 | 33,183 |
| 2027-02-19 | 32,586 |
| 2027-02-20 | 34,104 |
| 2027-02-21 | 158,180 |
| 2027-02-22 | 29,202 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
