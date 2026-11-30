# Seen-DB Expiry Forecast

Lauf: 2026-11-30 01:41 CET (Europe/Berlin)
Gesamt: 11,410,644 IPs in seen_db.json (7,844,718 aktiv/180-Tage-Pfad, 3,565,926 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 210,824 |
| 8-14 Tage | 217,586 |
| 15-30 Tage | 356,231 |
| 31-60 Tage | 867,081 |
| 61-90 Tage | 1,490,352 |
| 91-180 Tage | 4,702,644 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 3,122,245 |
| 0-3 Tage | 26,849 |
| 4-7 Tage | 21,663 |
| 8-14 Tage | 36,444 |
| 15-30 Tage | 358,725 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-11-30 | 7,076 |
| 2026-12-01 | 7,827 |
| 2026-12-02 | 4,544 |
| 2026-12-03 | 7,402 |
| 2026-12-04 | 5,723 |
| 2026-12-05 | 5,362 |
| 2026-12-06 | 3,060 |
| 2026-12-07 | 7,518 |
| 2026-12-08 | 4,237 |
| 2026-12-09 | 8,990 |
| 2026-12-10 | 5,725 |
| 2026-12-11 | 4,622 |
| 2026-12-12 | 2,571 |
| 2026-12-13 | 2,970 |
| 2026-12-14 | 7,329 |
| 2026-12-15 | 7,807 |
| 2026-12-16 | 7,211 |
| 2026-12-17 | 7,603 |
| 2026-12-18 | 9,049 |
| 2026-12-19 | 1,620 |
| 2026-12-20 | 10,052 |
| 2026-12-21 | 8,977 |
| 2026-12-22 | 29,760 |
| 2026-12-23 | 14,691 |
| 2026-12-24 | 19,086 |
| 2026-12-25 | 15,161 |
| 2026-12-26 | 18,140 |
| 2026-12-27 | 28,649 |
| 2026-12-28 | 81,244 |
| 2026-12-29 | 32,116 |
| 2026-12-30 | 67,559 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **2,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **3,122,245** IPs. Brutto faellig in den naechsten 30 Tagen: **443,681**, davon im selben Fenster tatsaechlich entfernbar: **62,000**. Verbleibender Rueckstau am Fensterende: **3,503,926**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-11-30 | 7,076 | 2,000 |
| 2026-12-01 | 7,827 | 2,000 |
| 2026-12-02 | 4,544 | 2,000 |
| 2026-12-03 | 7,402 | 2,000 |
| 2026-12-04 | 5,723 | 2,000 |
| 2026-12-05 | 5,362 | 2,000 |
| 2026-12-06 | 3,060 | 2,000 |
| 2026-12-07 | 7,518 | 2,000 |
| 2026-12-08 | 4,237 | 2,000 |
| 2026-12-09 | 8,990 | 2,000 |
| 2026-12-10 | 5,725 | 2,000 |
| 2026-12-11 | 4,622 | 2,000 |
| 2026-12-12 | 2,571 | 2,000 |
| 2026-12-13 | 2,970 | 2,000 |
| 2026-12-14 | 7,329 | 2,000 |
| 2026-12-15 | 7,807 | 2,000 |
| 2026-12-16 | 7,211 | 2,000 |
| 2026-12-17 | 7,603 | 2,000 |
| 2026-12-18 | 9,049 | 2,000 |
| 2026-12-19 | 1,620 | 2,000 |
| 2026-12-20 | 10,052 | 2,000 |
| 2026-12-21 | 8,977 | 2,000 |
| 2026-12-22 | 29,760 | 2,000 |
| 2026-12-23 | 14,691 | 2,000 |
| 2026-12-24 | 19,086 | 2,000 |
| 2026-12-25 | 15,161 | 2,000 |
| 2026-12-26 | 18,140 | 2,000 |
| 2026-12-27 | 28,649 | 2,000 |
| 2026-12-28 | 81,244 | 2,000 |
| 2026-12-29 | 32,116 | 2,000 |
| 2026-12-30 | 67,559 | 2,000 |

> Hinweis: Der Rueckstau von 3,503,926 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-11-30 | 25,382 |
| 2026-12-01 | 26,405 |
| 2026-12-02 | 26,022 |
| 2026-12-03 | 25,834 |
| 2026-12-04 | 27,778 |
| 2026-12-05 | 25,819 |
| 2026-12-06 | 29,963 |
| 2026-12-07 | 23,621 |
| 2026-12-08 | 39,205 |
| 2026-12-09 | 54,554 |
| 2026-12-10 | 24,954 |
| 2026-12-11 | 27,616 |
| 2026-12-12 | 24,247 |
| 2026-12-13 | 23,690 |
| 2026-12-14 | 23,320 |
| 2026-12-15 | 26,089 |
| 2026-12-16 | 16,508 |
| 2026-12-17 | 24,865 |
| 2026-12-18 | 22,386 |
| 2026-12-19 | 25,434 |
| 2026-12-20 | 14,215 |
| 2026-12-21 | 27,194 |
| 2026-12-22 | 23,956 |
| 2026-12-23 | 20,996 |
| 2026-12-24 | 20,307 |
| 2026-12-25 | 21,521 |
| 2026-12-26 | 17,705 |
| 2026-12-27 | 24,530 |
| 2026-12-28 | 21,634 |
| 2026-12-29 | 22,476 |
| 2026-12-30 | 26,415 |
| 2026-12-31 | 20,076 |
| 2027-01-01 | 18,426 |
| 2027-01-02 | 26,021 |
| 2027-01-03 | 14,745 |
| 2027-01-04 | 28,368 |
| 2027-01-05 | 22,292 |
| 2027-01-06 | 35,469 |
| 2027-01-07 | 23,875 |
| 2027-01-08 | 25,766 |
| 2027-01-09 | 21,526 |
| 2027-01-10 | 24,648 |
| 2027-01-11 | 24,055 |
| 2027-01-12 | 22,935 |
| 2027-01-13 | 23,218 |
| 2027-01-14 | 21,826 |
| 2027-01-15 | 22,661 |
| 2027-01-16 | 26,716 |
| 2027-01-17 | 20,496 |
| 2027-01-18 | 24,812 |
| 2027-01-19 | 22,461 |
| 2027-01-20 | 23,143 |
| 2027-01-21 | 45,437 |
| 2027-01-22 | 28,508 |
| 2027-01-23 | 25,803 |
| 2027-01-24 | 25,106 |
| 2027-01-25 | 41,838 |
| 2027-01-26 | 63,376 |
| 2027-01-27 | 46,858 |
| 2027-01-28 | 49,166 |
| 2027-01-29 | 47,454 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
