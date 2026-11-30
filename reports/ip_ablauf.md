# Seen-DB Expiry Forecast

Lauf: 2026-12-01 00:17 CET (Europe/Berlin)
Gesamt: 11,457,842 IPs in seen_db.json (7,840,236 aktiv/180-Tage-Pfad, 3,617,606 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 185,425 |
| 8-14 Tage | 217,553 |
| 15-30 Tage | 356,154 |
| 31-60 Tage | 866,939 |
| 61-90 Tage | 1,490,011 |
| 91-180 Tage | 4,724,154 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 3,120,793 |
| 0-3 Tage | 26,840 |
| 4-7 Tage | 21,651 |
| 8-14 Tage | 36,415 |
| 15-30 Tage | 411,907 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-11-30 | 7,075 |
| 2026-12-01 | 7,825 |
| 2026-12-02 | 4,542 |
| 2026-12-03 | 7,398 |
| 2026-12-04 | 5,719 |
| 2026-12-05 | 5,359 |
| 2026-12-06 | 3,060 |
| 2026-12-07 | 7,513 |
| 2026-12-08 | 4,237 |
| 2026-12-09 | 8,980 |
| 2026-12-10 | 5,723 |
| 2026-12-11 | 4,612 |
| 2026-12-12 | 2,567 |
| 2026-12-13 | 2,968 |
| 2026-12-14 | 7,328 |
| 2026-12-15 | 7,801 |
| 2026-12-16 | 7,208 |
| 2026-12-17 | 7,598 |
| 2026-12-18 | 9,043 |
| 2026-12-19 | 1,615 |
| 2026-12-20 | 10,043 |
| 2026-12-21 | 8,966 |
| 2026-12-22 | 29,745 |
| 2026-12-23 | 14,677 |
| 2026-12-24 | 19,073 |
| 2026-12-25 | 15,131 |
| 2026-12-26 | 18,100 |
| 2026-12-27 | 28,609 |
| 2026-12-28 | 81,166 |
| 2026-12-29 | 32,067 |
| 2026-12-30 | 67,634 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **3,120,793** IPs. Brutto faellig in den naechsten 30 Tagen: **443,382**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **464,175**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-11-30 | 7,075 | 100,000 |
| 2026-12-01 | 7,825 | 100,000 |
| 2026-12-02 | 4,542 | 100,000 |
| 2026-12-03 | 7,398 | 100,000 |
| 2026-12-04 | 5,719 | 100,000 |
| 2026-12-05 | 5,359 | 100,000 |
| 2026-12-06 | 3,060 | 100,000 |
| 2026-12-07 | 7,513 | 100,000 |
| 2026-12-08 | 4,237 | 100,000 |
| 2026-12-09 | 8,980 | 100,000 |
| 2026-12-10 | 5,723 | 100,000 |
| 2026-12-11 | 4,612 | 100,000 |
| 2026-12-12 | 2,567 | 100,000 |
| 2026-12-13 | 2,968 | 100,000 |
| 2026-12-14 | 7,328 | 100,000 |
| 2026-12-15 | 7,801 | 100,000 |
| 2026-12-16 | 7,208 | 100,000 |
| 2026-12-17 | 7,598 | 100,000 |
| 2026-12-18 | 9,043 | 100,000 |
| 2026-12-19 | 1,615 | 100,000 |
| 2026-12-20 | 10,043 | 100,000 |
| 2026-12-21 | 8,966 | 100,000 |
| 2026-12-22 | 29,745 | 100,000 |
| 2026-12-23 | 14,677 | 100,000 |
| 2026-12-24 | 19,073 | 100,000 |
| 2026-12-25 | 15,131 | 100,000 |
| 2026-12-26 | 18,100 | 100,000 |
| 2026-12-27 | 28,609 | 100,000 |
| 2026-12-28 | 81,166 | 100,000 |
| 2026-12-29 | 32,067 | 100,000 |
| 2026-12-30 | 67,634 | 100,000 |

> Hinweis: Der Rueckstau von 464,175 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-01 | 26,404 |
| 2026-12-02 | 26,017 |
| 2026-12-03 | 25,830 |
| 2026-12-04 | 27,778 |
| 2026-12-05 | 25,816 |
| 2026-12-06 | 29,963 |
| 2026-12-07 | 23,617 |
| 2026-12-08 | 39,199 |
| 2026-12-09 | 54,544 |
| 2026-12-10 | 24,953 |
| 2026-12-11 | 27,614 |
| 2026-12-12 | 24,243 |
| 2026-12-13 | 23,685 |
| 2026-12-14 | 23,315 |
| 2026-12-15 | 26,083 |
| 2026-12-16 | 16,505 |
| 2026-12-17 | 24,861 |
| 2026-12-18 | 22,383 |
| 2026-12-19 | 25,429 |
| 2026-12-20 | 14,210 |
| 2026-12-21 | 27,189 |
| 2026-12-22 | 23,950 |
| 2026-12-23 | 20,992 |
| 2026-12-24 | 20,300 |
| 2026-12-25 | 21,517 |
| 2026-12-26 | 17,701 |
| 2026-12-27 | 24,526 |
| 2026-12-28 | 21,626 |
| 2026-12-29 | 22,471 |
| 2026-12-30 | 26,411 |
| 2026-12-31 | 20,071 |
| 2027-01-01 | 18,423 |
| 2027-01-02 | 26,019 |
| 2027-01-03 | 14,742 |
| 2027-01-04 | 28,363 |
| 2027-01-05 | 22,289 |
| 2027-01-06 | 35,464 |
| 2027-01-07 | 23,869 |
| 2027-01-08 | 25,765 |
| 2027-01-09 | 21,524 |
| 2027-01-10 | 24,642 |
| 2027-01-11 | 24,051 |
| 2027-01-12 | 22,929 |
| 2027-01-13 | 23,214 |
| 2027-01-14 | 21,819 |
| 2027-01-15 | 22,655 |
| 2027-01-16 | 26,712 |
| 2027-01-17 | 20,489 |
| 2027-01-18 | 24,809 |
| 2027-01-19 | 22,460 |
| 2027-01-20 | 23,137 |
| 2027-01-21 | 45,432 |
| 2027-01-22 | 28,504 |
| 2027-01-23 | 25,799 |
| 2027-01-24 | 25,099 |
| 2027-01-25 | 41,831 |
| 2027-01-26 | 63,368 |
| 2027-01-27 | 46,853 |
| 2027-01-28 | 49,158 |
| 2027-01-29 | 47,449 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
