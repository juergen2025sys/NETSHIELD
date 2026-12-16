# Seen-DB Expiry Forecast

Lauf: 2026-12-16 18:54 CET (Europe/Berlin)
Gesamt: 11,316,745 IPs in seen_db.json (7,882,320 aktiv/180-Tage-Pfad, 3,434,425 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 158,695 |
| 8-14 Tage | 154,228 |
| 15-30 Tage | 375,045 |
| 31-60 Tage | 1,391,796 |
| 61-90 Tage | 1,431,760 |
| 91-180 Tage | 4,370,796 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,764,758 |
| 0-3 Tage | 24,191 |
| 4-7 Tage | 63,155 |
| 8-14 Tage | 258,522 |
| 15-30 Tage | 1,323,799 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-16 | 6,016 |
| 2026-12-17 | 7,574 |
| 2026-12-18 | 9,011 |
| 2026-12-19 | 1,590 |
| 2026-12-20 | 10,011 |
| 2026-12-21 | 8,910 |
| 2026-12-22 | 29,614 |
| 2026-12-23 | 14,620 |
| 2026-12-24 | 18,961 |
| 2026-12-25 | 15,025 |
| 2026-12-26 | 17,282 |
| 2026-12-27 | 28,456 |
| 2026-12-28 | 80,724 |
| 2026-12-29 | 31,792 |
| 2026-12-30 | 66,282 |
| 2026-12-31 | 53,069 |
| 2027-01-01 | 144,390 |
| 2027-01-02 | 58,489 |
| 2027-01-03 | 46,579 |
| 2027-01-04 | 64,039 |
| 2027-01-05 | 86,868 |
| 2027-01-06 | 124,646 |
| 2027-01-07 | 75,614 |
| 2027-01-08 | 106,308 |
| 2027-01-09 | 62,866 |
| 2027-01-10 | 63,953 |
| 2027-01-11 | 70,965 |
| 2027-01-12 | 36,942 |
| 2027-01-13 | 69,799 |
| 2027-01-14 | 143,562 |
| 2027-01-15 | 61,205 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,764,758** IPs. Brutto faellig in den naechsten 30 Tagen: **1,615,162**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **279,920**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-16 | 6,016 | 100,000 |
| 2026-12-17 | 7,574 | 100,000 |
| 2026-12-18 | 9,011 | 100,000 |
| 2026-12-19 | 1,590 | 100,000 |
| 2026-12-20 | 10,011 | 100,000 |
| 2026-12-21 | 8,910 | 100,000 |
| 2026-12-22 | 29,614 | 100,000 |
| 2026-12-23 | 14,620 | 100,000 |
| 2026-12-24 | 18,961 | 100,000 |
| 2026-12-25 | 15,025 | 100,000 |
| 2026-12-26 | 17,282 | 100,000 |
| 2026-12-27 | 28,456 | 100,000 |
| 2026-12-28 | 80,724 | 100,000 |
| 2026-12-29 | 31,792 | 100,000 |
| 2026-12-30 | 66,282 | 100,000 |
| 2026-12-31 | 53,069 | 100,000 |
| 2027-01-01 | 144,390 | 100,000 |
| 2027-01-02 | 58,489 | 100,000 |
| 2027-01-03 | 46,579 | 100,000 |
| 2027-01-04 | 64,039 | 100,000 |
| 2027-01-05 | 86,868 | 100,000 |
| 2027-01-06 | 124,646 | 100,000 |
| 2027-01-07 | 75,614 | 100,000 |
| 2027-01-08 | 106,308 | 100,000 |
| 2027-01-09 | 62,866 | 100,000 |
| 2027-01-10 | 63,953 | 100,000 |
| 2027-01-11 | 70,965 | 100,000 |
| 2027-01-12 | 36,942 | 100,000 |
| 2027-01-13 | 69,799 | 100,000 |
| 2027-01-14 | 143,562 | 100,000 |
| 2027-01-15 | 61,205 | 100,000 |

> Hinweis: Der Rueckstau von 279,920 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-17 | 24,821 |
| 2026-12-18 | 22,347 |
| 2026-12-19 | 25,384 |
| 2026-12-20 | 14,179 |
| 2026-12-21 | 27,126 |
| 2026-12-22 | 23,894 |
| 2026-12-23 | 20,944 |
| 2026-12-24 | 20,261 |
| 2026-12-25 | 21,472 |
| 2026-12-26 | 17,671 |
| 2026-12-27 | 24,473 |
| 2026-12-28 | 21,576 |
| 2026-12-29 | 22,426 |
| 2026-12-30 | 26,349 |
| 2026-12-31 | 20,033 |
| 2027-01-01 | 18,390 |
| 2027-01-02 | 25,971 |
| 2027-01-03 | 14,689 |
| 2027-01-04 | 28,313 |
| 2027-01-05 | 22,242 |
| 2027-01-06 | 35,380 |
| 2027-01-07 | 23,825 |
| 2027-01-08 | 25,711 |
| 2027-01-09 | 21,482 |
| 2027-01-10 | 24,598 |
| 2027-01-11 | 24,015 |
| 2027-01-12 | 22,867 |
| 2027-01-13 | 23,161 |
| 2027-01-14 | 21,767 |
| 2027-01-15 | 22,601 |
| 2027-01-16 | 26,644 |
| 2027-01-17 | 20,449 |
| 2027-01-18 | 24,749 |
| 2027-01-19 | 22,402 |
| 2027-01-20 | 23,095 |
| 2027-01-21 | 45,353 |
| 2027-01-22 | 28,446 |
| 2027-01-23 | 25,728 |
| 2027-01-24 | 25,036 |
| 2027-01-25 | 41,785 |
| 2027-01-26 | 63,302 |
| 2027-01-27 | 46,796 |
| 2027-01-28 | 49,096 |
| 2027-01-29 | 47,388 |
| 2027-01-30 | 26,401 |
| 2027-01-31 | 21,169 |
| 2027-02-01 | 23,066 |
| 2027-02-02 | 38,653 |
| 2027-02-03 | 13,512 |
| 2027-02-04 | 35,262 |
| 2027-02-05 | 263,089 |
| 2027-02-06 | 34,676 |
| 2027-02-07 | 34,079 |
| 2027-02-08 | 37,361 |
| 2027-02-09 | 31,169 |
| 2027-02-10 | 35,927 |
| 2027-02-11 | 50,919 |
| 2027-02-12 | 177,142 |
| 2027-02-13 | 36,164 |
| 2027-02-14 | 42,938 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
