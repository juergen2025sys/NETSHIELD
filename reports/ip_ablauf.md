# Seen-DB Expiry Forecast

Lauf: 2026-12-02 12:14 CET (Europe/Berlin)
Gesamt: 11,444,861 IPs in seen_db.json (7,824,040 aktiv/180-Tage-Pfad, 3,620,821 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 226,709 |
| 8-14 Tage | 166,372 |
| 15-30 Tage | 351,983 |
| 31-60 Tage | 875,949 |
| 61-90 Tage | 1,505,612 |
| 91-180 Tage | 4,697,415 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,940,381 |
| 0-3 Tage | 23,014 |
| 4-7 Tage | 23,775 |
| 8-14 Tage | 38,159 |
| 15-30 Tage | 595,492 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-02 | 4,541 |
| 2026-12-03 | 7,396 |
| 2026-12-04 | 5,719 |
| 2026-12-05 | 5,358 |
| 2026-12-06 | 3,059 |
| 2026-12-07 | 7,504 |
| 2026-12-08 | 4,234 |
| 2026-12-09 | 8,978 |
| 2026-12-10 | 5,721 |
| 2026-12-11 | 4,605 |
| 2026-12-12 | 2,566 |
| 2026-12-13 | 2,964 |
| 2026-12-14 | 7,314 |
| 2026-12-15 | 7,791 |
| 2026-12-16 | 7,198 |
| 2026-12-17 | 7,593 |
| 2026-12-18 | 9,039 |
| 2026-12-19 | 1,613 |
| 2026-12-20 | 10,041 |
| 2026-12-21 | 8,959 |
| 2026-12-22 | 29,733 |
| 2026-12-23 | 14,665 |
| 2026-12-24 | 19,059 |
| 2026-12-25 | 15,116 |
| 2026-12-26 | 18,074 |
| 2026-12-27 | 28,592 |
| 2026-12-28 | 81,118 |
| 2026-12-29 | 32,030 |
| 2026-12-30 | 67,556 |
| 2026-12-31 | 53,351 |
| 2027-01-01 | 144,804 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,940,381** IPs. Brutto faellig in den naechsten 30 Tagen: **626,291**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **466,672**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-02 | 4,541 | 100,000 |
| 2026-12-03 | 7,396 | 100,000 |
| 2026-12-04 | 5,719 | 100,000 |
| 2026-12-05 | 5,358 | 100,000 |
| 2026-12-06 | 3,059 | 100,000 |
| 2026-12-07 | 7,504 | 100,000 |
| 2026-12-08 | 4,234 | 100,000 |
| 2026-12-09 | 8,978 | 100,000 |
| 2026-12-10 | 5,721 | 100,000 |
| 2026-12-11 | 4,605 | 100,000 |
| 2026-12-12 | 2,566 | 100,000 |
| 2026-12-13 | 2,964 | 100,000 |
| 2026-12-14 | 7,314 | 100,000 |
| 2026-12-15 | 7,791 | 100,000 |
| 2026-12-16 | 7,198 | 100,000 |
| 2026-12-17 | 7,593 | 100,000 |
| 2026-12-18 | 9,039 | 100,000 |
| 2026-12-19 | 1,613 | 100,000 |
| 2026-12-20 | 10,041 | 100,000 |
| 2026-12-21 | 8,959 | 100,000 |
| 2026-12-22 | 29,733 | 100,000 |
| 2026-12-23 | 14,665 | 100,000 |
| 2026-12-24 | 19,059 | 100,000 |
| 2026-12-25 | 15,116 | 100,000 |
| 2026-12-26 | 18,074 | 100,000 |
| 2026-12-27 | 28,592 | 100,000 |
| 2026-12-28 | 81,118 | 100,000 |
| 2026-12-29 | 32,030 | 100,000 |
| 2026-12-30 | 67,556 | 100,000 |
| 2026-12-31 | 53,351 | 100,000 |
| 2027-01-01 | 144,804 | 100,000 |

> Hinweis: Der Rueckstau von 466,672 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-03 | 25,826 |
| 2026-12-04 | 27,775 |
| 2026-12-05 | 25,810 |
| 2026-12-06 | 29,960 |
| 2026-12-07 | 23,613 |
| 2026-12-08 | 39,195 |
| 2026-12-09 | 54,530 |
| 2026-12-10 | 24,949 |
| 2026-12-11 | 27,611 |
| 2026-12-12 | 24,241 |
| 2026-12-13 | 23,682 |
| 2026-12-14 | 23,312 |
| 2026-12-15 | 26,078 |
| 2026-12-16 | 16,499 |
| 2026-12-17 | 24,855 |
| 2026-12-18 | 22,378 |
| 2026-12-19 | 25,427 |
| 2026-12-20 | 14,204 |
| 2026-12-21 | 27,179 |
| 2026-12-22 | 23,939 |
| 2026-12-23 | 20,987 |
| 2026-12-24 | 20,299 |
| 2026-12-25 | 21,515 |
| 2026-12-26 | 17,697 |
| 2026-12-27 | 24,523 |
| 2026-12-28 | 21,620 |
| 2026-12-29 | 22,468 |
| 2026-12-30 | 26,405 |
| 2026-12-31 | 20,068 |
| 2027-01-01 | 18,419 |
| 2027-01-02 | 26,012 |
| 2027-01-03 | 14,737 |
| 2027-01-04 | 28,360 |
| 2027-01-05 | 22,285 |
| 2027-01-06 | 35,458 |
| 2027-01-07 | 23,863 |
| 2027-01-08 | 25,754 |
| 2027-01-09 | 21,516 |
| 2027-01-10 | 24,636 |
| 2027-01-11 | 24,048 |
| 2027-01-12 | 22,908 |
| 2027-01-13 | 23,208 |
| 2027-01-14 | 21,809 |
| 2027-01-15 | 22,653 |
| 2027-01-16 | 26,702 |
| 2027-01-17 | 20,485 |
| 2027-01-18 | 24,799 |
| 2027-01-19 | 22,454 |
| 2027-01-20 | 23,133 |
| 2027-01-21 | 45,425 |
| 2027-01-22 | 28,501 |
| 2027-01-23 | 25,795 |
| 2027-01-24 | 25,094 |
| 2027-01-25 | 41,825 |
| 2027-01-26 | 63,363 |
| 2027-01-27 | 46,848 |
| 2027-01-28 | 49,153 |
| 2027-01-29 | 47,441 |
| 2027-01-30 | 26,471 |
| 2027-01-31 | 21,213 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
