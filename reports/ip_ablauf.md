# Seen-DB Expiry Forecast

Lauf: 2026-12-07 17:10 CET (Europe/Berlin)
Gesamt: 11,344,834 IPs in seen_db.json (7,818,162 aktiv/180-Tage-Pfad, 3,526,672 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 217,376 |
| 8-14 Tage | 156,516 |
| 15-30 Tage | 364,549 |
| 31-60 Tage | 1,122,600 |
| 61-90 Tage | 1,378,598 |
| 91-180 Tage | 4,578,523 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,485,165 |
| 0-3 Tage | 26,407 |
| 4-7 Tage | 17,388 |
| 8-14 Tage | 52,143 |
| 15-30 Tage | 945,569 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-07 | 7,497 |
| 2026-12-08 | 4,229 |
| 2026-12-09 | 8,974 |
| 2026-12-10 | 5,707 |
| 2026-12-11 | 4,584 |
| 2026-12-12 | 2,553 |
| 2026-12-13 | 2,957 |
| 2026-12-14 | 7,294 |
| 2026-12-15 | 7,778 |
| 2026-12-16 | 7,188 |
| 2026-12-17 | 7,583 |
| 2026-12-18 | 9,023 |
| 2026-12-19 | 1,598 |
| 2026-12-20 | 10,027 |
| 2026-12-21 | 8,946 |
| 2026-12-22 | 29,681 |
| 2026-12-23 | 14,649 |
| 2026-12-24 | 19,006 |
| 2026-12-25 | 15,061 |
| 2026-12-26 | 17,771 |
| 2026-12-27 | 28,500 |
| 2026-12-28 | 80,924 |
| 2026-12-29 | 31,885 |
| 2026-12-30 | 66,419 |
| 2026-12-31 | 53,214 |
| 2027-01-01 | 144,596 |
| 2027-01-02 | 58,589 |
| 2027-01-03 | 46,703 |
| 2027-01-04 | 64,397 |
| 2027-01-05 | 87,280 |
| 2027-01-06 | 125,336 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,485,165** IPs. Brutto faellig in den naechsten 30 Tagen: **979,949**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **365,114**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-07 | 7,497 | 100,000 |
| 2026-12-08 | 4,229 | 100,000 |
| 2026-12-09 | 8,974 | 100,000 |
| 2026-12-10 | 5,707 | 100,000 |
| 2026-12-11 | 4,584 | 100,000 |
| 2026-12-12 | 2,553 | 100,000 |
| 2026-12-13 | 2,957 | 100,000 |
| 2026-12-14 | 7,294 | 100,000 |
| 2026-12-15 | 7,778 | 100,000 |
| 2026-12-16 | 7,188 | 100,000 |
| 2026-12-17 | 7,583 | 100,000 |
| 2026-12-18 | 9,023 | 100,000 |
| 2026-12-19 | 1,598 | 100,000 |
| 2026-12-20 | 10,027 | 100,000 |
| 2026-12-21 | 8,946 | 100,000 |
| 2026-12-22 | 29,681 | 100,000 |
| 2026-12-23 | 14,649 | 100,000 |
| 2026-12-24 | 19,006 | 100,000 |
| 2026-12-25 | 15,061 | 100,000 |
| 2026-12-26 | 17,771 | 100,000 |
| 2026-12-27 | 28,500 | 100,000 |
| 2026-12-28 | 80,924 | 100,000 |
| 2026-12-29 | 31,885 | 100,000 |
| 2026-12-30 | 66,419 | 100,000 |
| 2026-12-31 | 53,214 | 100,000 |
| 2027-01-01 | 144,596 | 100,000 |
| 2027-01-02 | 58,589 | 100,000 |
| 2027-01-03 | 46,703 | 100,000 |
| 2027-01-04 | 64,397 | 100,000 |
| 2027-01-05 | 87,280 | 100,000 |
| 2027-01-06 | 125,336 | 100,000 |

> Hinweis: Der Rueckstau von 365,114 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-08 | 39,175 |
| 2026-12-09 | 54,472 |
| 2026-12-10 | 24,943 |
| 2026-12-11 | 27,599 |
| 2026-12-12 | 24,226 |
| 2026-12-13 | 23,670 |
| 2026-12-14 | 23,291 |
| 2026-12-15 | 26,056 |
| 2026-12-16 | 16,488 |
| 2026-12-17 | 24,845 |
| 2026-12-18 | 22,364 |
| 2026-12-19 | 25,415 |
| 2026-12-20 | 14,192 |
| 2026-12-21 | 27,156 |
| 2026-12-22 | 23,922 |
| 2026-12-23 | 20,975 |
| 2026-12-24 | 20,287 |
| 2026-12-25 | 21,501 |
| 2026-12-26 | 17,686 |
| 2026-12-27 | 24,503 |
| 2026-12-28 | 21,600 |
| 2026-12-29 | 22,449 |
| 2026-12-30 | 26,388 |
| 2026-12-31 | 20,059 |
| 2027-01-01 | 18,409 |
| 2027-01-02 | 25,994 |
| 2027-01-03 | 14,714 |
| 2027-01-04 | 28,349 |
| 2027-01-05 | 22,271 |
| 2027-01-06 | 35,442 |
| 2027-01-07 | 23,853 |
| 2027-01-08 | 25,735 |
| 2027-01-09 | 21,506 |
| 2027-01-10 | 24,622 |
| 2027-01-11 | 24,040 |
| 2027-01-12 | 22,892 |
| 2027-01-13 | 23,198 |
| 2027-01-14 | 21,799 |
| 2027-01-15 | 22,643 |
| 2027-01-16 | 26,686 |
| 2027-01-17 | 20,474 |
| 2027-01-18 | 24,782 |
| 2027-01-19 | 22,437 |
| 2027-01-20 | 23,119 |
| 2027-01-21 | 45,393 |
| 2027-01-22 | 28,479 |
| 2027-01-23 | 25,775 |
| 2027-01-24 | 25,072 |
| 2027-01-25 | 41,804 |
| 2027-01-26 | 63,341 |
| 2027-01-27 | 46,828 |
| 2027-01-28 | 49,132 |
| 2027-01-29 | 47,421 |
| 2027-01-30 | 26,447 |
| 2027-01-31 | 21,199 |
| 2027-02-01 | 23,097 |
| 2027-02-02 | 38,686 |
| 2027-02-03 | 13,529 |
| 2027-02-04 | 35,307 |
| 2027-02-05 | 263,304 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
