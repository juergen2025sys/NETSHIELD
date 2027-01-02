# Seen-DB Expiry Forecast

Lauf: 2027-01-02 14:27 CET (Europe/Berlin)
Gesamt: 12,207,718 IPs in seen_db.json (8,052,554 aktiv/180-Tage-Pfad, 4,155,164 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 171,221 |
| 8-14 Tage | 165,278 |
| 15-30 Tage | 533,173 |
| 31-60 Tage | 1,507,225 |
| 61-90 Tage | 1,730,598 |
| 91-180 Tage | 3,945,059 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,644,259 |
| 0-3 Tage | 255,118 |
| 4-7 Tage | 367,910 |
| 8-14 Tage | 425,565 |
| 15-30 Tage | 1,462,312 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2027-01-02 | 58,327 |
| 2027-01-03 | 46,477 |
| 2027-01-04 | 63,772 |
| 2027-01-05 | 86,542 |
| 2027-01-06 | 124,082 |
| 2027-01-07 | 75,315 |
| 2027-01-08 | 105,930 |
| 2027-01-09 | 62,583 |
| 2027-01-10 | 63,725 |
| 2027-01-11 | 70,612 |
| 2027-01-12 | 36,760 |
| 2027-01-13 | 69,350 |
| 2027-01-14 | 69,972 |
| 2027-01-15 | 58,532 |
| 2027-01-16 | 56,614 |
| 2027-01-17 | 67,379 |
| 2027-01-18 | 57,152 |
| 2027-01-19 | 60,035 |
| 2027-01-20 | 108,971 |
| 2027-01-21 | 75,605 |
| 2027-01-22 | 56,841 |
| 2027-01-23 | 71,398 |
| 2027-01-24 | 51,379 |
| 2027-01-25 | 48,395 |
| 2027-01-26 | 48,410 |
| 2027-01-27 | 50,146 |
| 2027-01-28 | 67,856 |
| 2027-01-29 | 49,476 |
| 2027-01-30 | 330,859 |
| 2027-01-31 | 58,934 |
| 2027-02-01 | 191,380 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,644,259** IPs. Brutto faellig in den naechsten 30 Tagen: **2,442,809**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **987,068**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2027-01-02 | 58,327 | 100,000 |
| 2027-01-03 | 46,477 | 100,000 |
| 2027-01-04 | 63,772 | 100,000 |
| 2027-01-05 | 86,542 | 100,000 |
| 2027-01-06 | 124,082 | 100,000 |
| 2027-01-07 | 75,315 | 100,000 |
| 2027-01-08 | 105,930 | 100,000 |
| 2027-01-09 | 62,583 | 100,000 |
| 2027-01-10 | 63,725 | 100,000 |
| 2027-01-11 | 70,612 | 100,000 |
| 2027-01-12 | 36,760 | 100,000 |
| 2027-01-13 | 69,350 | 100,000 |
| 2027-01-14 | 69,972 | 100,000 |
| 2027-01-15 | 58,532 | 100,000 |
| 2027-01-16 | 56,614 | 100,000 |
| 2027-01-17 | 67,379 | 100,000 |
| 2027-01-18 | 57,152 | 100,000 |
| 2027-01-19 | 60,035 | 100,000 |
| 2027-01-20 | 108,971 | 100,000 |
| 2027-01-21 | 75,605 | 100,000 |
| 2027-01-22 | 56,841 | 100,000 |
| 2027-01-23 | 71,398 | 100,000 |
| 2027-01-24 | 51,379 | 100,000 |
| 2027-01-25 | 48,395 | 100,000 |
| 2027-01-26 | 48,410 | 100,000 |
| 2027-01-27 | 50,146 | 100,000 |
| 2027-01-28 | 67,856 | 100,000 |
| 2027-01-29 | 49,476 | 100,000 |
| 2027-01-30 | 330,859 | 100,000 |
| 2027-01-31 | 58,934 | 100,000 |
| 2027-02-01 | 191,380 | 100,000 |

> Hinweis: Der Rueckstau von 987,068 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2027-01-03 | 14,643 |
| 2027-01-04 | 28,261 |
| 2027-01-05 | 22,185 |
| 2027-01-06 | 35,283 |
| 2027-01-07 | 23,766 |
| 2027-01-08 | 25,647 |
| 2027-01-09 | 21,436 |
| 2027-01-10 | 24,546 |
| 2027-01-11 | 23,972 |
| 2027-01-12 | 22,826 |
| 2027-01-13 | 23,118 |
| 2027-01-14 | 21,686 |
| 2027-01-15 | 22,563 |
| 2027-01-16 | 26,567 |
| 2027-01-17 | 20,400 |
| 2027-01-18 | 24,691 |
| 2027-01-19 | 22,344 |
| 2027-01-20 | 23,048 |
| 2027-01-21 | 45,247 |
| 2027-01-22 | 28,383 |
| 2027-01-23 | 25,655 |
| 2027-01-24 | 24,978 |
| 2027-01-25 | 41,725 |
| 2027-01-26 | 63,221 |
| 2027-01-27 | 46,734 |
| 2027-01-28 | 49,032 |
| 2027-01-29 | 47,309 |
| 2027-01-30 | 26,319 |
| 2027-01-31 | 21,122 |
| 2027-02-01 | 22,965 |
| 2027-02-02 | 38,587 |
| 2027-02-03 | 13,456 |
| 2027-02-04 | 35,190 |
| 2027-02-05 | 262,538 |
| 2027-02-06 | 34,516 |
| 2027-02-07 | 33,941 |
| 2027-02-08 | 37,238 |
| 2027-02-09 | 31,083 |
| 2027-02-10 | 35,820 |
| 2027-02-11 | 50,777 |
| 2027-02-12 | 176,847 |
| 2027-02-13 | 36,011 |
| 2027-02-14 | 42,796 |
| 2027-02-15 | 34,880 |
| 2027-02-16 | 34,536 |
| 2027-02-17 | 43,214 |
| 2027-02-18 | 33,098 |
| 2027-02-19 | 32,533 |
| 2027-02-20 | 33,993 |
| 2027-02-21 | 158,097 |
| 2027-02-22 | 29,137 |
| 2027-02-23 | 35,528 |
| 2027-02-24 | 34,273 |
| 2027-02-25 | 19,938 |
| 2027-02-27 | 61,827 |
| 2027-02-28 | 31,134 |
| 2027-03-01 | 32,683 |
| 2027-03-02 | 30,425 |
| 2027-03-03 | 33,129 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
