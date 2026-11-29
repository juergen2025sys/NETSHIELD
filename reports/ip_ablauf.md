# Seen-DB Expiry Forecast

Lauf: 2026-11-29 19:10 CET (Europe/Berlin)
Gesamt: 11,402,869 IPs in seen_db.json (7,839,475 aktiv/180-Tage-Pfad, 3,563,394 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 187,212 |
| 8-14 Tage | 217,890 |
| 15-30 Tage | 353,148 |
| 31-60 Tage | 846,073 |
| 61-90 Tage | 1,506,503 |
| 91-180 Tage | 4,728,649 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 3,120,804 |
| 0-3 Tage | 27,793 |
| 4-7 Tage | 21,889 |
| 8-14 Tage | 37,371 |
| 15-30 Tage | 355,537 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-11-29 | 8,106 |
| 2026-11-30 | 7,085 |
| 2026-12-01 | 8,051 |
| 2026-12-02 | 4,551 |
| 2026-12-03 | 7,698 |
| 2026-12-04 | 5,737 |
| 2026-12-05 | 5,376 |
| 2026-12-06 | 3,078 |
| 2026-12-07 | 7,766 |
| 2026-12-08 | 4,437 |
| 2026-12-09 | 8,992 |
| 2026-12-10 | 5,991 |
| 2026-12-11 | 4,629 |
| 2026-12-12 | 2,572 |
| 2026-12-13 | 2,984 |
| 2026-12-14 | 7,579 |
| 2026-12-15 | 8,070 |
| 2026-12-16 | 7,475 |
| 2026-12-17 | 7,611 |
| 2026-12-18 | 9,331 |
| 2026-12-19 | 1,625 |
| 2026-12-20 | 10,057 |
| 2026-12-21 | 8,984 |
| 2026-12-22 | 31,665 |
| 2026-12-23 | 14,704 |
| 2026-12-24 | 19,412 |
| 2026-12-25 | 15,192 |
| 2026-12-26 | 18,516 |
| 2026-12-27 | 28,691 |
| 2026-12-28 | 81,275 |
| 2026-12-29 | 32,147 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **2,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **3,120,804** IPs. Brutto faellig in den naechsten 30 Tagen: **389,387**, davon im selben Fenster tatsaechlich entfernbar: **62,000**. Verbleibender Rueckstau am Fensterende: **3,448,191**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-11-29 | 8,106 | 2,000 |
| 2026-11-30 | 7,085 | 2,000 |
| 2026-12-01 | 8,051 | 2,000 |
| 2026-12-02 | 4,551 | 2,000 |
| 2026-12-03 | 7,698 | 2,000 |
| 2026-12-04 | 5,737 | 2,000 |
| 2026-12-05 | 5,376 | 2,000 |
| 2026-12-06 | 3,078 | 2,000 |
| 2026-12-07 | 7,766 | 2,000 |
| 2026-12-08 | 4,437 | 2,000 |
| 2026-12-09 | 8,992 | 2,000 |
| 2026-12-10 | 5,991 | 2,000 |
| 2026-12-11 | 4,629 | 2,000 |
| 2026-12-12 | 2,572 | 2,000 |
| 2026-12-13 | 2,984 | 2,000 |
| 2026-12-14 | 7,579 | 2,000 |
| 2026-12-15 | 8,070 | 2,000 |
| 2026-12-16 | 7,475 | 2,000 |
| 2026-12-17 | 7,611 | 2,000 |
| 2026-12-18 | 9,331 | 2,000 |
| 2026-12-19 | 1,625 | 2,000 |
| 2026-12-20 | 10,057 | 2,000 |
| 2026-12-21 | 8,984 | 2,000 |
| 2026-12-22 | 31,665 | 2,000 |
| 2026-12-23 | 14,704 | 2,000 |
| 2026-12-24 | 19,412 | 2,000 |
| 2026-12-25 | 15,192 | 2,000 |
| 2026-12-26 | 18,516 | 2,000 |
| 2026-12-27 | 28,691 | 2,000 |
| 2026-12-28 | 81,275 | 2,000 |
| 2026-12-29 | 32,147 | 2,000 |

> Hinweis: Der Rueckstau von 3,448,191 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-11-30 | 25,382 |
| 2026-12-01 | 26,405 |
| 2026-12-02 | 26,023 |
| 2026-12-03 | 25,836 |
| 2026-12-04 | 27,780 |
| 2026-12-05 | 25,820 |
| 2026-12-06 | 29,966 |
| 2026-12-07 | 23,621 |
| 2026-12-08 | 39,205 |
| 2026-12-09 | 54,556 |
| 2026-12-10 | 24,954 |
| 2026-12-11 | 27,616 |
| 2026-12-12 | 24,248 |
| 2026-12-13 | 23,690 |
| 2026-12-14 | 23,320 |
| 2026-12-15 | 26,090 |
| 2026-12-16 | 16,509 |
| 2026-12-17 | 24,865 |
| 2026-12-18 | 22,386 |
| 2026-12-19 | 25,435 |
| 2026-12-20 | 14,217 |
| 2026-12-21 | 27,194 |
| 2026-12-22 | 23,956 |
| 2026-12-23 | 20,999 |
| 2026-12-24 | 20,307 |
| 2026-12-25 | 21,522 |
| 2026-12-26 | 17,707 |
| 2026-12-27 | 24,530 |
| 2026-12-28 | 21,635 |
| 2026-12-29 | 22,476 |
| 2026-12-30 | 26,416 |
| 2026-12-31 | 20,077 |
| 2027-01-01 | 18,428 |
| 2027-01-02 | 26,021 |
| 2027-01-03 | 14,746 |
| 2027-01-04 | 28,371 |
| 2027-01-05 | 22,292 |
| 2027-01-06 | 35,470 |
| 2027-01-07 | 23,876 |
| 2027-01-08 | 25,769 |
| 2027-01-09 | 21,526 |
| 2027-01-10 | 24,648 |
| 2027-01-11 | 24,056 |
| 2027-01-12 | 22,935 |
| 2027-01-13 | 23,218 |
| 2027-01-14 | 21,827 |
| 2027-01-15 | 22,662 |
| 2027-01-16 | 26,717 |
| 2027-01-17 | 20,497 |
| 2027-01-18 | 24,813 |
| 2027-01-19 | 22,463 |
| 2027-01-20 | 23,144 |
| 2027-01-21 | 45,437 |
| 2027-01-22 | 28,510 |
| 2027-01-23 | 25,805 |
| 2027-01-24 | 25,106 |
| 2027-01-25 | 41,840 |
| 2027-01-26 | 63,378 |
| 2027-01-27 | 46,858 |
| 2027-01-28 | 49,167 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
