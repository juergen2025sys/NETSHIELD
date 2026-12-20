# Seen-DB Expiry Forecast

Lauf: 2026-12-20 18:56 CET (Europe/Berlin)
Gesamt: 11,505,037 IPs in seen_db.json (7,999,494 aktiv/180-Tage-Pfad, 3,505,543 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 155,771 |
| 8-14 Tage | 149,349 |
| 15-30 Tage | 390,002 |
| 31-60 Tage | 1,443,023 |
| 61-90 Tage | 1,517,786 |
| 91-180 Tage | 4,343,563 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,553,478 |
| 0-3 Tage | 61,898 |
| 4-7 Tage | 79,515 |
| 8-14 Tage | 480,999 |
| 15-30 Tage | 1,329,653 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-20 | 8,798 |
| 2026-12-21 | 8,902 |
| 2026-12-22 | 29,590 |
| 2026-12-23 | 14,608 |
| 2026-12-24 | 18,943 |
| 2026-12-25 | 15,011 |
| 2026-12-26 | 17,123 |
| 2026-12-27 | 28,438 |
| 2026-12-28 | 80,666 |
| 2026-12-29 | 31,777 |
| 2026-12-30 | 66,225 |
| 2026-12-31 | 53,018 |
| 2027-01-01 | 144,323 |
| 2027-01-02 | 58,444 |
| 2027-01-03 | 46,546 |
| 2027-01-04 | 63,891 |
| 2027-01-05 | 86,659 |
| 2027-01-06 | 124,497 |
| 2027-01-07 | 75,544 |
| 2027-01-08 | 106,191 |
| 2027-01-09 | 62,750 |
| 2027-01-10 | 63,873 |
| 2027-01-11 | 70,816 |
| 2027-01-12 | 36,846 |
| 2027-01-13 | 69,604 |
| 2027-01-14 | 143,333 |
| 2027-01-15 | 61,039 |
| 2027-01-16 | 61,345 |
| 2027-01-17 | 71,049 |
| 2027-01-18 | 59,270 |
| 2027-01-19 | 64,014 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,553,478** IPs. Brutto faellig in den naechsten 30 Tagen: **1,843,133**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **296,611**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-20 | 8,798 | 100,000 |
| 2026-12-21 | 8,902 | 100,000 |
| 2026-12-22 | 29,590 | 100,000 |
| 2026-12-23 | 14,608 | 100,000 |
| 2026-12-24 | 18,943 | 100,000 |
| 2026-12-25 | 15,011 | 100,000 |
| 2026-12-26 | 17,123 | 100,000 |
| 2026-12-27 | 28,438 | 100,000 |
| 2026-12-28 | 80,666 | 100,000 |
| 2026-12-29 | 31,777 | 100,000 |
| 2026-12-30 | 66,225 | 100,000 |
| 2026-12-31 | 53,018 | 100,000 |
| 2027-01-01 | 144,323 | 100,000 |
| 2027-01-02 | 58,444 | 100,000 |
| 2027-01-03 | 46,546 | 100,000 |
| 2027-01-04 | 63,891 | 100,000 |
| 2027-01-05 | 86,659 | 100,000 |
| 2027-01-06 | 124,497 | 100,000 |
| 2027-01-07 | 75,544 | 100,000 |
| 2027-01-08 | 106,191 | 100,000 |
| 2027-01-09 | 62,750 | 100,000 |
| 2027-01-10 | 63,873 | 100,000 |
| 2027-01-11 | 70,816 | 100,000 |
| 2027-01-12 | 36,846 | 100,000 |
| 2027-01-13 | 69,604 | 100,000 |
| 2027-01-14 | 143,333 | 100,000 |
| 2027-01-15 | 61,039 | 100,000 |
| 2027-01-16 | 61,345 | 100,000 |
| 2027-01-17 | 71,049 | 100,000 |
| 2027-01-18 | 59,270 | 100,000 |
| 2027-01-19 | 64,014 | 100,000 |

> Hinweis: Der Rueckstau von 296,611 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-21 | 27,111 |
| 2026-12-22 | 23,884 |
| 2026-12-23 | 20,936 |
| 2026-12-24 | 20,253 |
| 2026-12-25 | 21,464 |
| 2026-12-26 | 17,668 |
| 2026-12-27 | 24,455 |
| 2026-12-28 | 21,558 |
| 2026-12-29 | 22,418 |
| 2026-12-30 | 26,335 |
| 2026-12-31 | 20,020 |
| 2027-01-01 | 18,376 |
| 2027-01-02 | 25,963 |
| 2027-01-03 | 14,679 |
| 2027-01-04 | 28,297 |
| 2027-01-05 | 22,227 |
| 2027-01-06 | 35,361 |
| 2027-01-07 | 23,815 |
| 2027-01-08 | 25,696 |
| 2027-01-09 | 21,472 |
| 2027-01-10 | 24,584 |
| 2027-01-11 | 24,003 |
| 2027-01-12 | 22,856 |
| 2027-01-13 | 23,147 |
| 2027-01-14 | 21,758 |
| 2027-01-15 | 22,588 |
| 2027-01-16 | 26,634 |
| 2027-01-17 | 20,439 |
| 2027-01-18 | 24,732 |
| 2027-01-19 | 22,393 |
| 2027-01-20 | 23,082 |
| 2027-01-21 | 45,308 |
| 2027-01-22 | 28,424 |
| 2027-01-23 | 25,714 |
| 2027-01-24 | 25,022 |
| 2027-01-25 | 41,764 |
| 2027-01-26 | 63,274 |
| 2027-01-27 | 46,783 |
| 2027-01-28 | 49,078 |
| 2027-01-29 | 47,370 |
| 2027-01-30 | 26,376 |
| 2027-01-31 | 21,160 |
| 2027-02-01 | 23,052 |
| 2027-02-02 | 38,640 |
| 2027-02-03 | 13,499 |
| 2027-02-04 | 35,240 |
| 2027-02-05 | 262,925 |
| 2027-02-06 | 34,644 |
| 2027-02-07 | 34,054 |
| 2027-02-08 | 37,334 |
| 2027-02-09 | 31,147 |
| 2027-02-10 | 35,898 |
| 2027-02-11 | 50,886 |
| 2027-02-12 | 177,078 |
| 2027-02-13 | 36,126 |
| 2027-02-14 | 42,902 |
| 2027-02-15 | 35,005 |
| 2027-02-16 | 34,656 |
| 2027-02-17 | 43,370 |
| 2027-02-18 | 33,212 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
