# Seen-DB Expiry Forecast

Lauf: 2026-12-11 00:29 CET (Europe/Berlin)
Gesamt: 11,264,082 IPs in seen_db.json (7,778,939 aktiv/180-Tage-Pfad, 3,485,143 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 166,109 |
| 8-14 Tage | 154,264 |
| 15-30 Tage | 370,316 |
| 31-60 Tage | 1,157,353 |
| 61-90 Tage | 1,427,485 |
| 91-180 Tage | 4,503,412 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,218,058 |
| 0-3 Tage | 15,793 |
| 4-7 Tage | 29,825 |
| 8-14 Tage | 92,858 |
| 15-30 Tage | 1,128,609 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-10 | 5,705 |
| 2026-12-11 | 4,581 |
| 2026-12-12 | 2,551 |
| 2026-12-13 | 2,956 |
| 2026-12-14 | 7,285 |
| 2026-12-15 | 7,773 |
| 2026-12-16 | 7,187 |
| 2026-12-17 | 7,580 |
| 2026-12-18 | 9,018 |
| 2026-12-19 | 1,593 |
| 2026-12-20 | 10,022 |
| 2026-12-21 | 8,940 |
| 2026-12-22 | 29,655 |
| 2026-12-23 | 14,639 |
| 2026-12-24 | 18,991 |
| 2026-12-25 | 15,051 |
| 2026-12-26 | 17,593 |
| 2026-12-27 | 28,473 |
| 2026-12-28 | 80,854 |
| 2026-12-29 | 31,851 |
| 2026-12-30 | 66,369 |
| 2026-12-31 | 53,179 |
| 2027-01-01 | 144,520 |
| 2027-01-02 | 58,542 |
| 2027-01-03 | 46,639 |
| 2027-01-04 | 64,272 |
| 2027-01-05 | 87,150 |
| 2027-01-06 | 124,980 |
| 2027-01-07 | 75,809 |
| 2027-01-08 | 106,550 |
| 2027-01-09 | 63,104 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,218,058** IPs. Brutto faellig in den naechsten 30 Tagen: **1,203,412**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **321,470**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-10 | 5,705 | 100,000 |
| 2026-12-11 | 4,581 | 100,000 |
| 2026-12-12 | 2,551 | 100,000 |
| 2026-12-13 | 2,956 | 100,000 |
| 2026-12-14 | 7,285 | 100,000 |
| 2026-12-15 | 7,773 | 100,000 |
| 2026-12-16 | 7,187 | 100,000 |
| 2026-12-17 | 7,580 | 100,000 |
| 2026-12-18 | 9,018 | 100,000 |
| 2026-12-19 | 1,593 | 100,000 |
| 2026-12-20 | 10,022 | 100,000 |
| 2026-12-21 | 8,940 | 100,000 |
| 2026-12-22 | 29,655 | 100,000 |
| 2026-12-23 | 14,639 | 100,000 |
| 2026-12-24 | 18,991 | 100,000 |
| 2026-12-25 | 15,051 | 100,000 |
| 2026-12-26 | 17,593 | 100,000 |
| 2026-12-27 | 28,473 | 100,000 |
| 2026-12-28 | 80,854 | 100,000 |
| 2026-12-29 | 31,851 | 100,000 |
| 2026-12-30 | 66,369 | 100,000 |
| 2026-12-31 | 53,179 | 100,000 |
| 2027-01-01 | 144,520 | 100,000 |
| 2027-01-02 | 58,542 | 100,000 |
| 2027-01-03 | 46,639 | 100,000 |
| 2027-01-04 | 64,272 | 100,000 |
| 2027-01-05 | 87,150 | 100,000 |
| 2027-01-06 | 124,980 | 100,000 |
| 2027-01-07 | 75,809 | 100,000 |
| 2027-01-08 | 106,550 | 100,000 |
| 2027-01-09 | 63,104 | 100,000 |

> Hinweis: Der Rueckstau von 321,470 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-11 | 27,586 |
| 2026-12-12 | 24,217 |
| 2026-12-13 | 23,662 |
| 2026-12-14 | 23,285 |
| 2026-12-15 | 26,046 |
| 2026-12-16 | 16,480 |
| 2026-12-17 | 24,833 |
| 2026-12-18 | 22,360 |
| 2026-12-19 | 25,410 |
| 2026-12-20 | 14,187 |
| 2026-12-21 | 27,145 |
| 2026-12-22 | 23,913 |
| 2026-12-23 | 20,968 |
| 2026-12-24 | 20,281 |
| 2026-12-25 | 21,494 |
| 2026-12-26 | 17,682 |
| 2026-12-27 | 24,492 |
| 2026-12-28 | 21,594 |
| 2026-12-29 | 22,444 |
| 2026-12-30 | 26,372 |
| 2026-12-31 | 20,047 |
| 2027-01-01 | 18,403 |
| 2027-01-02 | 25,988 |
| 2027-01-03 | 14,705 |
| 2027-01-04 | 28,341 |
| 2027-01-05 | 22,263 |
| 2027-01-06 | 35,420 |
| 2027-01-07 | 23,844 |
| 2027-01-08 | 25,728 |
| 2027-01-09 | 21,499 |
| 2027-01-10 | 24,615 |
| 2027-01-11 | 24,033 |
| 2027-01-12 | 22,881 |
| 2027-01-13 | 23,173 |
| 2027-01-14 | 21,791 |
| 2027-01-15 | 22,629 |
| 2027-01-16 | 26,661 |
| 2027-01-17 | 20,464 |
| 2027-01-18 | 24,769 |
| 2027-01-19 | 22,418 |
| 2027-01-20 | 23,113 |
| 2027-01-21 | 45,383 |
| 2027-01-22 | 28,468 |
| 2027-01-23 | 25,749 |
| 2027-01-24 | 25,063 |
| 2027-01-25 | 41,800 |
| 2027-01-26 | 63,328 |
| 2027-01-27 | 46,815 |
| 2027-01-28 | 49,119 |
| 2027-01-29 | 47,402 |
| 2027-01-30 | 26,434 |
| 2027-01-31 | 21,188 |
| 2027-02-01 | 23,087 |
| 2027-02-02 | 38,677 |
| 2027-02-03 | 13,519 |
| 2027-02-04 | 35,295 |
| 2027-02-05 | 263,229 |
| 2027-02-06 | 34,721 |
| 2027-02-07 | 34,125 |
| 2027-02-08 | 37,404 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
