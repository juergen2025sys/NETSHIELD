# Seen-DB Expiry Forecast

Lauf: 2026-12-10 07:25 CET (Europe/Berlin)
Gesamt: 11,203,471 IPs in seen_db.json (7,759,143 aktiv/180-Tage-Pfad, 3,444,328 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 166,125 |
| 8-14 Tage | 154,277 |
| 15-30 Tage | 370,360 |
| 31-60 Tage | 1,157,522 |
| 61-90 Tage | 1,427,686 |
| 91-180 Tage | 4,483,173 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,217,455 |
| 0-3 Tage | 15,797 |
| 4-7 Tage | 29,829 |
| 8-14 Tage | 92,875 |
| 15-30 Tage | 1,088,372 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-10 | 5,706 |
| 2026-12-11 | 4,584 |
| 2026-12-12 | 2,551 |
| 2026-12-13 | 2,956 |
| 2026-12-14 | 7,286 |
| 2026-12-15 | 7,774 |
| 2026-12-16 | 7,187 |
| 2026-12-17 | 7,582 |
| 2026-12-18 | 9,020 |
| 2026-12-19 | 1,594 |
| 2026-12-20 | 10,023 |
| 2026-12-21 | 8,941 |
| 2026-12-22 | 29,661 |
| 2026-12-23 | 14,641 |
| 2026-12-24 | 18,995 |
| 2026-12-25 | 15,052 |
| 2026-12-26 | 17,671 |
| 2026-12-27 | 28,484 |
| 2026-12-28 | 80,871 |
| 2026-12-29 | 31,861 |
| 2026-12-30 | 66,380 |
| 2026-12-31 | 53,189 |
| 2027-01-01 | 144,538 |
| 2027-01-02 | 58,558 |
| 2027-01-03 | 46,653 |
| 2027-01-04 | 64,317 |
| 2027-01-05 | 87,194 |
| 2027-01-06 | 125,055 |
| 2027-01-07 | 75,842 |
| 2027-01-08 | 106,624 |
| 2027-01-09 | 63,179 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,217,455** IPs. Brutto faellig in den naechsten 30 Tagen: **1,203,969**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **321,424**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-10 | 5,706 | 100,000 |
| 2026-12-11 | 4,584 | 100,000 |
| 2026-12-12 | 2,551 | 100,000 |
| 2026-12-13 | 2,956 | 100,000 |
| 2026-12-14 | 7,286 | 100,000 |
| 2026-12-15 | 7,774 | 100,000 |
| 2026-12-16 | 7,187 | 100,000 |
| 2026-12-17 | 7,582 | 100,000 |
| 2026-12-18 | 9,020 | 100,000 |
| 2026-12-19 | 1,594 | 100,000 |
| 2026-12-20 | 10,023 | 100,000 |
| 2026-12-21 | 8,941 | 100,000 |
| 2026-12-22 | 29,661 | 100,000 |
| 2026-12-23 | 14,641 | 100,000 |
| 2026-12-24 | 18,995 | 100,000 |
| 2026-12-25 | 15,052 | 100,000 |
| 2026-12-26 | 17,671 | 100,000 |
| 2026-12-27 | 28,484 | 100,000 |
| 2026-12-28 | 80,871 | 100,000 |
| 2026-12-29 | 31,861 | 100,000 |
| 2026-12-30 | 66,380 | 100,000 |
| 2026-12-31 | 53,189 | 100,000 |
| 2027-01-01 | 144,538 | 100,000 |
| 2027-01-02 | 58,558 | 100,000 |
| 2027-01-03 | 46,653 | 100,000 |
| 2027-01-04 | 64,317 | 100,000 |
| 2027-01-05 | 87,194 | 100,000 |
| 2027-01-06 | 125,055 | 100,000 |
| 2027-01-07 | 75,842 | 100,000 |
| 2027-01-08 | 106,624 | 100,000 |
| 2027-01-09 | 63,179 | 100,000 |

> Hinweis: Der Rueckstau von 321,424 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-11 | 27,587 |
| 2026-12-12 | 24,219 |
| 2026-12-13 | 23,666 |
| 2026-12-14 | 23,285 |
| 2026-12-15 | 26,048 |
| 2026-12-16 | 16,483 |
| 2026-12-17 | 24,837 |
| 2026-12-18 | 22,361 |
| 2026-12-19 | 25,410 |
| 2026-12-20 | 14,189 |
| 2026-12-21 | 27,148 |
| 2026-12-22 | 23,916 |
| 2026-12-23 | 20,971 |
| 2026-12-24 | 20,282 |
| 2026-12-25 | 21,495 |
| 2026-12-26 | 17,684 |
| 2026-12-27 | 24,497 |
| 2026-12-28 | 21,596 |
| 2026-12-29 | 22,445 |
| 2026-12-30 | 26,375 |
| 2026-12-31 | 20,052 |
| 2027-01-01 | 18,405 |
| 2027-01-02 | 25,990 |
| 2027-01-03 | 14,707 |
| 2027-01-04 | 28,342 |
| 2027-01-05 | 22,267 |
| 2027-01-06 | 35,426 |
| 2027-01-07 | 23,849 |
| 2027-01-08 | 25,729 |
| 2027-01-09 | 21,501 |
| 2027-01-10 | 24,619 |
| 2027-01-11 | 24,034 |
| 2027-01-12 | 22,885 |
| 2027-01-13 | 23,192 |
| 2027-01-14 | 21,791 |
| 2027-01-15 | 22,639 |
| 2027-01-16 | 26,677 |
| 2027-01-17 | 20,465 |
| 2027-01-18 | 24,777 |
| 2027-01-19 | 22,433 |
| 2027-01-20 | 23,117 |
| 2027-01-21 | 45,385 |
| 2027-01-22 | 28,472 |
| 2027-01-23 | 25,767 |
| 2027-01-24 | 25,063 |
| 2027-01-25 | 41,801 |
| 2027-01-26 | 63,330 |
| 2027-01-27 | 46,818 |
| 2027-01-28 | 49,124 |
| 2027-01-29 | 47,405 |
| 2027-01-30 | 26,437 |
| 2027-01-31 | 21,189 |
| 2027-02-01 | 23,088 |
| 2027-02-02 | 38,679 |
| 2027-02-03 | 13,520 |
| 2027-02-04 | 35,299 |
| 2027-02-05 | 263,249 |
| 2027-02-06 | 34,727 |
| 2027-02-07 | 34,129 |
| 2027-02-08 | 37,411 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
