# Seen-DB Expiry Forecast

Lauf: 2026-12-03 14:47 CET (Europe/Berlin)
Gesamt: 11,399,572 IPs in seen_db.json (7,827,084 aktiv/180-Tage-Pfad, 3,572,488 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 225,805 |
| 8-14 Tage | 166,249 |
| 15-30 Tage | 353,078 |
| 31-60 Tage | 872,937 |
| 61-90 Tage | 1,515,512 |
| 91-180 Tage | 4,693,503 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,848,075 |
| 0-3 Tage | 21,528 |
| 4-7 Tage | 26,427 |
| 8-14 Tage | 39,997 |
| 15-30 Tage | 636,461 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-03 | 7,394 |
| 2026-12-04 | 5,718 |
| 2026-12-05 | 5,358 |
| 2026-12-06 | 3,058 |
| 2026-12-07 | 7,503 |
| 2026-12-08 | 4,232 |
| 2026-12-09 | 8,977 |
| 2026-12-10 | 5,715 |
| 2026-12-11 | 4,595 |
| 2026-12-12 | 2,564 |
| 2026-12-13 | 2,960 |
| 2026-12-14 | 7,306 |
| 2026-12-15 | 7,786 |
| 2026-12-16 | 7,196 |
| 2026-12-17 | 7,590 |
| 2026-12-18 | 9,037 |
| 2026-12-19 | 1,610 |
| 2026-12-20 | 10,038 |
| 2026-12-21 | 8,953 |
| 2026-12-22 | 29,723 |
| 2026-12-23 | 14,662 |
| 2026-12-24 | 19,043 |
| 2026-12-25 | 15,104 |
| 2026-12-26 | 18,024 |
| 2026-12-27 | 28,564 |
| 2026-12-28 | 81,060 |
| 2026-12-29 | 31,991 |
| 2026-12-30 | 67,511 |
| 2026-12-31 | 53,317 |
| 2027-01-01 | 144,732 |
| 2027-01-02 | 58,731 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,848,075** IPs. Brutto faellig in den naechsten 30 Tagen: **680,052**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **428,127**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-03 | 7,394 | 100,000 |
| 2026-12-04 | 5,718 | 100,000 |
| 2026-12-05 | 5,358 | 100,000 |
| 2026-12-06 | 3,058 | 100,000 |
| 2026-12-07 | 7,503 | 100,000 |
| 2026-12-08 | 4,232 | 100,000 |
| 2026-12-09 | 8,977 | 100,000 |
| 2026-12-10 | 5,715 | 100,000 |
| 2026-12-11 | 4,595 | 100,000 |
| 2026-12-12 | 2,564 | 100,000 |
| 2026-12-13 | 2,960 | 100,000 |
| 2026-12-14 | 7,306 | 100,000 |
| 2026-12-15 | 7,786 | 100,000 |
| 2026-12-16 | 7,196 | 100,000 |
| 2026-12-17 | 7,590 | 100,000 |
| 2026-12-18 | 9,037 | 100,000 |
| 2026-12-19 | 1,610 | 100,000 |
| 2026-12-20 | 10,038 | 100,000 |
| 2026-12-21 | 8,953 | 100,000 |
| 2026-12-22 | 29,723 | 100,000 |
| 2026-12-23 | 14,662 | 100,000 |
| 2026-12-24 | 19,043 | 100,000 |
| 2026-12-25 | 15,104 | 100,000 |
| 2026-12-26 | 18,024 | 100,000 |
| 2026-12-27 | 28,564 | 100,000 |
| 2026-12-28 | 81,060 | 100,000 |
| 2026-12-29 | 31,991 | 100,000 |
| 2026-12-30 | 67,511 | 100,000 |
| 2026-12-31 | 53,317 | 100,000 |
| 2027-01-01 | 144,732 | 100,000 |
| 2027-01-02 | 58,731 | 100,000 |

> Hinweis: Der Rueckstau von 428,127 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-04 | 27,773 |
| 2026-12-05 | 25,807 |
| 2026-12-06 | 29,957 |
| 2026-12-07 | 23,608 |
| 2026-12-08 | 39,192 |
| 2026-12-09 | 54,519 |
| 2026-12-10 | 24,949 |
| 2026-12-11 | 27,606 |
| 2026-12-12 | 24,238 |
| 2026-12-13 | 23,678 |
| 2026-12-14 | 23,309 |
| 2026-12-15 | 26,072 |
| 2026-12-16 | 16,494 |
| 2026-12-17 | 24,852 |
| 2026-12-18 | 22,369 |
| 2026-12-19 | 25,425 |
| 2026-12-20 | 14,202 |
| 2026-12-21 | 27,171 |
| 2026-12-22 | 23,936 |
| 2026-12-23 | 20,986 |
| 2026-12-24 | 20,296 |
| 2026-12-25 | 21,512 |
| 2026-12-26 | 17,694 |
| 2026-12-27 | 24,519 |
| 2026-12-28 | 21,613 |
| 2026-12-29 | 22,464 |
| 2026-12-30 | 26,402 |
| 2026-12-31 | 20,067 |
| 2027-01-01 | 18,416 |
| 2027-01-02 | 26,006 |
| 2027-01-03 | 14,735 |
| 2027-01-04 | 28,359 |
| 2027-01-05 | 22,282 |
| 2027-01-06 | 35,455 |
| 2027-01-07 | 23,863 |
| 2027-01-08 | 25,749 |
| 2027-01-09 | 21,511 |
| 2027-01-10 | 24,633 |
| 2027-01-11 | 24,045 |
| 2027-01-12 | 22,902 |
| 2027-01-13 | 23,208 |
| 2027-01-14 | 21,807 |
| 2027-01-15 | 22,652 |
| 2027-01-16 | 26,698 |
| 2027-01-17 | 20,482 |
| 2027-01-18 | 24,794 |
| 2027-01-19 | 22,446 |
| 2027-01-20 | 23,127 |
| 2027-01-21 | 45,421 |
| 2027-01-22 | 28,493 |
| 2027-01-23 | 25,793 |
| 2027-01-24 | 25,091 |
| 2027-01-25 | 41,820 |
| 2027-01-26 | 63,359 |
| 2027-01-27 | 46,842 |
| 2027-01-28 | 49,144 |
| 2027-01-29 | 47,437 |
| 2027-01-30 | 26,463 |
| 2027-01-31 | 21,212 |
| 2027-02-01 | 23,114 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
