# Seen-DB Expiry Forecast

Lauf: 2026-12-13 10:58 CET (Europe/Berlin)
Gesamt: 11,130,660 IPs in seen_db.json (7,760,019 aktiv/180-Tage-Pfad, 3,370,641 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 152,546 |
| 8-14 Tage | 155,920 |
| 15-30 Tage | 378,046 |
| 31-60 Tage | 1,203,628 |
| 61-90 Tage | 1,463,612 |
| 91-180 Tage | 4,406,267 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,953,106 |
| 0-3 Tage | 24,255 |
| 4-7 Tage | 28,196 |
| 8-14 Tage | 133,148 |
| 15-30 Tage | 1,231,936 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-13 | 2,025 |
| 2026-12-14 | 7,282 |
| 2026-12-15 | 7,766 |
| 2026-12-16 | 7,182 |
| 2026-12-17 | 7,576 |
| 2026-12-18 | 9,012 |
| 2026-12-19 | 1,591 |
| 2026-12-20 | 10,017 |
| 2026-12-21 | 8,921 |
| 2026-12-22 | 29,637 |
| 2026-12-23 | 14,631 |
| 2026-12-24 | 18,977 |
| 2026-12-25 | 15,039 |
| 2026-12-26 | 17,479 |
| 2026-12-27 | 28,464 |
| 2026-12-28 | 80,806 |
| 2026-12-29 | 31,826 |
| 2026-12-30 | 66,333 |
| 2026-12-31 | 53,150 |
| 2027-01-01 | 144,464 |
| 2027-01-02 | 58,522 |
| 2027-01-03 | 46,611 |
| 2027-01-04 | 64,210 |
| 2027-01-05 | 87,081 |
| 2027-01-06 | 124,843 |
| 2027-01-07 | 75,727 |
| 2027-01-08 | 106,437 |
| 2027-01-09 | 62,990 |
| 2027-01-10 | 64,143 |
| 2027-01-11 | 71,277 |
| 2027-01-12 | 37,243 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,953,106** IPs. Brutto faellig in den naechsten 30 Tagen: **1,361,262**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **214,368**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-13 | 2,025 | 100,000 |
| 2026-12-14 | 7,282 | 100,000 |
| 2026-12-15 | 7,766 | 100,000 |
| 2026-12-16 | 7,182 | 100,000 |
| 2026-12-17 | 7,576 | 100,000 |
| 2026-12-18 | 9,012 | 100,000 |
| 2026-12-19 | 1,591 | 100,000 |
| 2026-12-20 | 10,017 | 100,000 |
| 2026-12-21 | 8,921 | 100,000 |
| 2026-12-22 | 29,637 | 100,000 |
| 2026-12-23 | 14,631 | 100,000 |
| 2026-12-24 | 18,977 | 100,000 |
| 2026-12-25 | 15,039 | 100,000 |
| 2026-12-26 | 17,479 | 100,000 |
| 2026-12-27 | 28,464 | 100,000 |
| 2026-12-28 | 80,806 | 100,000 |
| 2026-12-29 | 31,826 | 100,000 |
| 2026-12-30 | 66,333 | 100,000 |
| 2026-12-31 | 53,150 | 100,000 |
| 2027-01-01 | 144,464 | 100,000 |
| 2027-01-02 | 58,522 | 100,000 |
| 2027-01-03 | 46,611 | 100,000 |
| 2027-01-04 | 64,210 | 100,000 |
| 2027-01-05 | 87,081 | 100,000 |
| 2027-01-06 | 124,843 | 100,000 |
| 2027-01-07 | 75,727 | 100,000 |
| 2027-01-08 | 106,437 | 100,000 |
| 2027-01-09 | 62,990 | 100,000 |
| 2027-01-10 | 64,143 | 100,000 |
| 2027-01-11 | 71,277 | 100,000 |
| 2027-01-12 | 37,243 | 100,000 |

> Hinweis: Der Rueckstau von 214,368 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-14 | 23,273 |
| 2026-12-15 | 26,040 |
| 2026-12-16 | 16,469 |
| 2026-12-17 | 24,829 |
| 2026-12-18 | 22,356 |
| 2026-12-19 | 25,398 |
| 2026-12-20 | 14,181 |
| 2026-12-21 | 27,143 |
| 2026-12-22 | 23,903 |
| 2026-12-23 | 20,958 |
| 2026-12-24 | 20,272 |
| 2026-12-25 | 21,484 |
| 2026-12-26 | 17,677 |
| 2026-12-27 | 24,483 |
| 2026-12-28 | 21,587 |
| 2026-12-29 | 22,437 |
| 2026-12-30 | 26,362 |
| 2026-12-31 | 20,044 |
| 2027-01-01 | 18,397 |
| 2027-01-02 | 25,980 |
| 2027-01-03 | 14,701 |
| 2027-01-04 | 28,334 |
| 2027-01-05 | 22,257 |
| 2027-01-06 | 35,394 |
| 2027-01-07 | 23,835 |
| 2027-01-08 | 25,720 |
| 2027-01-09 | 21,492 |
| 2027-01-10 | 24,607 |
| 2027-01-11 | 24,025 |
| 2027-01-12 | 22,874 |
| 2027-01-13 | 23,169 |
| 2027-01-14 | 21,783 |
| 2027-01-15 | 22,616 |
| 2027-01-16 | 26,651 |
| 2027-01-17 | 20,460 |
| 2027-01-18 | 24,757 |
| 2027-01-19 | 22,413 |
| 2027-01-20 | 23,107 |
| 2027-01-21 | 45,373 |
| 2027-01-22 | 28,455 |
| 2027-01-23 | 25,740 |
| 2027-01-24 | 25,055 |
| 2027-01-25 | 41,793 |
| 2027-01-26 | 63,315 |
| 2027-01-27 | 46,812 |
| 2027-01-28 | 49,112 |
| 2027-01-29 | 47,396 |
| 2027-01-30 | 26,421 |
| 2027-01-31 | 21,182 |
| 2027-02-01 | 23,081 |
| 2027-02-02 | 38,668 |
| 2027-02-03 | 13,516 |
| 2027-02-04 | 35,283 |
| 2027-02-05 | 263,187 |
| 2027-02-06 | 34,703 |
| 2027-02-07 | 34,107 |
| 2027-02-08 | 37,391 |
| 2027-02-09 | 31,191 |
| 2027-02-10 | 35,950 |
| 2027-02-11 | 50,941 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
