# Seen-DB Expiry Forecast

Lauf: 2026-12-17 06:39 CET (Europe/Berlin)
Gesamt: 11,208,670 IPs in seen_db.json (7,865,897 aktiv/180-Tage-Pfad, 3,342,773 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 154,127 |
| 8-14 Tage | 153,989 |
| 15-30 Tage | 381,639 |
| 31-60 Tage | 1,400,130 |
| 61-90 Tage | 1,446,781 |
| 91-180 Tage | 4,329,231 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,671,412 |
| 0-3 Tage | 27,612 |
| 4-7 Tage | 72,102 |
| 8-14 Tage | 292,504 |
| 15-30 Tage | 1,279,143 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-17 | 7,002 |
| 2026-12-18 | 9,011 |
| 2026-12-19 | 1,589 |
| 2026-12-20 | 10,010 |
| 2026-12-21 | 8,910 |
| 2026-12-22 | 29,613 |
| 2026-12-23 | 14,619 |
| 2026-12-24 | 18,960 |
| 2026-12-25 | 15,021 |
| 2026-12-26 | 17,191 |
| 2026-12-27 | 28,450 |
| 2026-12-28 | 80,717 |
| 2026-12-29 | 31,792 |
| 2026-12-30 | 66,269 |
| 2026-12-31 | 53,064 |
| 2027-01-01 | 144,384 |
| 2027-01-02 | 58,483 |
| 2027-01-03 | 46,573 |
| 2027-01-04 | 63,985 |
| 2027-01-05 | 86,760 |
| 2027-01-06 | 124,638 |
| 2027-01-07 | 75,611 |
| 2027-01-08 | 106,294 |
| 2027-01-09 | 62,858 |
| 2027-01-10 | 63,949 |
| 2027-01-11 | 70,958 |
| 2027-01-12 | 36,925 |
| 2027-01-13 | 69,778 |
| 2027-01-14 | 143,545 |
| 2027-01-15 | 61,185 |
| 2027-01-16 | 61,624 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,671,412** IPs. Brutto faellig in den naechsten 30 Tagen: **1,669,768**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **241,180**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-17 | 7,002 | 100,000 |
| 2026-12-18 | 9,011 | 100,000 |
| 2026-12-19 | 1,589 | 100,000 |
| 2026-12-20 | 10,010 | 100,000 |
| 2026-12-21 | 8,910 | 100,000 |
| 2026-12-22 | 29,613 | 100,000 |
| 2026-12-23 | 14,619 | 100,000 |
| 2026-12-24 | 18,960 | 100,000 |
| 2026-12-25 | 15,021 | 100,000 |
| 2026-12-26 | 17,191 | 100,000 |
| 2026-12-27 | 28,450 | 100,000 |
| 2026-12-28 | 80,717 | 100,000 |
| 2026-12-29 | 31,792 | 100,000 |
| 2026-12-30 | 66,269 | 100,000 |
| 2026-12-31 | 53,064 | 100,000 |
| 2027-01-01 | 144,384 | 100,000 |
| 2027-01-02 | 58,483 | 100,000 |
| 2027-01-03 | 46,573 | 100,000 |
| 2027-01-04 | 63,985 | 100,000 |
| 2027-01-05 | 86,760 | 100,000 |
| 2027-01-06 | 124,638 | 100,000 |
| 2027-01-07 | 75,611 | 100,000 |
| 2027-01-08 | 106,294 | 100,000 |
| 2027-01-09 | 62,858 | 100,000 |
| 2027-01-10 | 63,949 | 100,000 |
| 2027-01-11 | 70,958 | 100,000 |
| 2027-01-12 | 36,925 | 100,000 |
| 2027-01-13 | 69,778 | 100,000 |
| 2027-01-14 | 143,545 | 100,000 |
| 2027-01-15 | 61,185 | 100,000 |
| 2027-01-16 | 61,624 | 100,000 |

> Hinweis: Der Rueckstau von 241,180 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-18 | 22,345 |
| 2026-12-19 | 25,383 |
| 2026-12-20 | 14,179 |
| 2026-12-21 | 27,123 |
| 2026-12-22 | 23,894 |
| 2026-12-23 | 20,944 |
| 2026-12-24 | 20,259 |
| 2026-12-25 | 21,471 |
| 2026-12-26 | 17,669 |
| 2026-12-27 | 24,468 |
| 2026-12-28 | 21,576 |
| 2026-12-29 | 22,426 |
| 2026-12-30 | 26,348 |
| 2026-12-31 | 20,031 |
| 2027-01-01 | 18,388 |
| 2027-01-02 | 25,970 |
| 2027-01-03 | 14,687 |
| 2027-01-04 | 28,310 |
| 2027-01-05 | 22,240 |
| 2027-01-06 | 35,380 |
| 2027-01-07 | 23,825 |
| 2027-01-08 | 25,711 |
| 2027-01-09 | 21,482 |
| 2027-01-10 | 24,597 |
| 2027-01-11 | 24,013 |
| 2027-01-12 | 22,865 |
| 2027-01-13 | 23,160 |
| 2027-01-14 | 21,767 |
| 2027-01-15 | 22,600 |
| 2027-01-16 | 26,644 |
| 2027-01-17 | 20,449 |
| 2027-01-18 | 24,748 |
| 2027-01-19 | 22,401 |
| 2027-01-20 | 23,093 |
| 2027-01-21 | 45,343 |
| 2027-01-22 | 28,446 |
| 2027-01-23 | 25,727 |
| 2027-01-24 | 25,033 |
| 2027-01-25 | 41,784 |
| 2027-01-26 | 63,300 |
| 2027-01-27 | 46,794 |
| 2027-01-28 | 49,095 |
| 2027-01-29 | 47,386 |
| 2027-01-30 | 26,399 |
| 2027-01-31 | 21,169 |
| 2027-02-01 | 23,066 |
| 2027-02-02 | 38,652 |
| 2027-02-03 | 13,511 |
| 2027-02-04 | 35,262 |
| 2027-02-05 | 263,079 |
| 2027-02-06 | 34,675 |
| 2027-02-07 | 34,075 |
| 2027-02-08 | 37,357 |
| 2027-02-09 | 31,167 |
| 2027-02-10 | 35,925 |
| 2027-02-11 | 50,917 |
| 2027-02-12 | 177,139 |
| 2027-02-13 | 36,161 |
| 2027-02-14 | 42,935 |
| 2027-02-15 | 35,042 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
