# Seen-DB Expiry Forecast

Lauf: 2026-12-18 09:00 CET (Europe/Berlin)
Gesamt: 11,336,327 IPs in seen_db.json (7,913,559 aktiv/180-Tage-Pfad, 3,422,768 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 153,230 |
| 8-14 Tage | 150,863 |
| 15-30 Tage | 383,642 |
| 31-60 Tage | 1,414,121 |
| 61-90 Tage | 1,481,985 |
| 91-180 Tage | 4,329,718 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,648,593 |
| 0-3 Tage | 28,500 |
| 4-7 Tage | 78,188 |
| 8-14 Tage | 421,730 |
| 15-30 Tage | 1,245,757 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-18 | 7,999 |
| 2026-12-19 | 1,586 |
| 2026-12-20 | 10,006 |
| 2026-12-21 | 8,909 |
| 2026-12-22 | 29,606 |
| 2026-12-23 | 14,611 |
| 2026-12-24 | 18,953 |
| 2026-12-25 | 15,018 |
| 2026-12-26 | 17,138 |
| 2026-12-27 | 28,445 |
| 2026-12-28 | 80,696 |
| 2026-12-29 | 31,784 |
| 2026-12-30 | 66,255 |
| 2026-12-31 | 53,049 |
| 2027-01-01 | 144,363 |
| 2027-01-02 | 58,465 |
| 2027-01-03 | 46,562 |
| 2027-01-04 | 63,919 |
| 2027-01-05 | 86,687 |
| 2027-01-06 | 124,582 |
| 2027-01-07 | 75,590 |
| 2027-01-08 | 106,258 |
| 2027-01-09 | 62,828 |
| 2027-01-10 | 63,916 |
| 2027-01-11 | 70,912 |
| 2027-01-12 | 36,893 |
| 2027-01-13 | 69,715 |
| 2027-01-14 | 143,443 |
| 2027-01-15 | 61,116 |
| 2027-01-16 | 61,485 |
| 2027-01-17 | 71,266 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,648,593** IPs. Brutto faellig in den naechsten 30 Tagen: **1,732,055**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **280,648**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-18 | 7,999 | 100,000 |
| 2026-12-19 | 1,586 | 100,000 |
| 2026-12-20 | 10,006 | 100,000 |
| 2026-12-21 | 8,909 | 100,000 |
| 2026-12-22 | 29,606 | 100,000 |
| 2026-12-23 | 14,611 | 100,000 |
| 2026-12-24 | 18,953 | 100,000 |
| 2026-12-25 | 15,018 | 100,000 |
| 2026-12-26 | 17,138 | 100,000 |
| 2026-12-27 | 28,445 | 100,000 |
| 2026-12-28 | 80,696 | 100,000 |
| 2026-12-29 | 31,784 | 100,000 |
| 2026-12-30 | 66,255 | 100,000 |
| 2026-12-31 | 53,049 | 100,000 |
| 2027-01-01 | 144,363 | 100,000 |
| 2027-01-02 | 58,465 | 100,000 |
| 2027-01-03 | 46,562 | 100,000 |
| 2027-01-04 | 63,919 | 100,000 |
| 2027-01-05 | 86,687 | 100,000 |
| 2027-01-06 | 124,582 | 100,000 |
| 2027-01-07 | 75,590 | 100,000 |
| 2027-01-08 | 106,258 | 100,000 |
| 2027-01-09 | 62,828 | 100,000 |
| 2027-01-10 | 63,916 | 100,000 |
| 2027-01-11 | 70,912 | 100,000 |
| 2027-01-12 | 36,893 | 100,000 |
| 2027-01-13 | 69,715 | 100,000 |
| 2027-01-14 | 143,443 | 100,000 |
| 2027-01-15 | 61,116 | 100,000 |
| 2027-01-16 | 61,485 | 100,000 |
| 2027-01-17 | 71,266 | 100,000 |

> Hinweis: Der Rueckstau von 280,648 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-19 | 25,379 |
| 2026-12-20 | 14,174 |
| 2026-12-21 | 27,118 |
| 2026-12-22 | 23,892 |
| 2026-12-23 | 20,943 |
| 2026-12-24 | 20,257 |
| 2026-12-25 | 21,467 |
| 2026-12-26 | 17,669 |
| 2026-12-27 | 24,458 |
| 2026-12-28 | 21,563 |
| 2026-12-29 | 22,423 |
| 2026-12-30 | 26,344 |
| 2026-12-31 | 20,024 |
| 2027-01-01 | 18,382 |
| 2027-01-02 | 25,966 |
| 2027-01-03 | 14,683 |
| 2027-01-04 | 28,305 |
| 2027-01-05 | 22,235 |
| 2027-01-06 | 35,374 |
| 2027-01-07 | 23,824 |
| 2027-01-08 | 25,705 |
| 2027-01-09 | 21,480 |
| 2027-01-10 | 24,593 |
| 2027-01-11 | 24,009 |
| 2027-01-12 | 22,862 |
| 2027-01-13 | 23,156 |
| 2027-01-14 | 21,766 |
| 2027-01-15 | 22,597 |
| 2027-01-16 | 26,641 |
| 2027-01-17 | 20,446 |
| 2027-01-18 | 24,744 |
| 2027-01-19 | 22,398 |
| 2027-01-20 | 23,090 |
| 2027-01-21 | 45,323 |
| 2027-01-22 | 28,440 |
| 2027-01-23 | 25,724 |
| 2027-01-24 | 25,031 |
| 2027-01-25 | 41,778 |
| 2027-01-26 | 63,293 |
| 2027-01-27 | 46,789 |
| 2027-01-28 | 49,088 |
| 2027-01-29 | 47,379 |
| 2027-01-30 | 26,394 |
| 2027-01-31 | 21,165 |
| 2027-02-01 | 23,061 |
| 2027-02-02 | 38,648 |
| 2027-02-03 | 13,506 |
| 2027-02-04 | 35,255 |
| 2027-02-05 | 263,039 |
| 2027-02-06 | 34,666 |
| 2027-02-07 | 34,068 |
| 2027-02-08 | 37,351 |
| 2027-02-09 | 31,164 |
| 2027-02-10 | 35,915 |
| 2027-02-11 | 50,906 |
| 2027-02-12 | 177,118 |
| 2027-02-13 | 36,151 |
| 2027-02-14 | 42,922 |
| 2027-02-15 | 35,034 |
| 2027-02-16 | 34,681 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
