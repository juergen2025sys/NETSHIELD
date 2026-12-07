# Seen-DB Expiry Forecast

Lauf: 2026-12-07 05:31 CET (Europe/Berlin)
Gesamt: 11,322,258 IPs in seen_db.json (7,801,594 aktiv/180-Tage-Pfad, 3,520,664 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 217,399 |
| 8-14 Tage | 156,525 |
| 15-30 Tage | 364,574 |
| 31-60 Tage | 1,122,688 |
| 61-90 Tage | 1,378,742 |
| 91-180 Tage | 4,561,666 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,485,193 |
| 0-3 Tage | 26,410 |
| 4-7 Tage | 17,393 |
| 8-14 Tage | 52,149 |
| 15-30 Tage | 939,519 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-07 | 7,498 |
| 2026-12-08 | 4,230 |
| 2026-12-09 | 8,975 |
| 2026-12-10 | 5,707 |
| 2026-12-11 | 4,585 |
| 2026-12-12 | 2,555 |
| 2026-12-13 | 2,958 |
| 2026-12-14 | 7,295 |
| 2026-12-15 | 7,778 |
| 2026-12-16 | 7,188 |
| 2026-12-17 | 7,584 |
| 2026-12-18 | 9,023 |
| 2026-12-19 | 1,600 |
| 2026-12-20 | 10,028 |
| 2026-12-21 | 8,948 |
| 2026-12-22 | 29,686 |
| 2026-12-23 | 14,650 |
| 2026-12-24 | 19,008 |
| 2026-12-25 | 15,062 |
| 2026-12-26 | 17,776 |
| 2026-12-27 | 28,501 |
| 2026-12-28 | 80,935 |
| 2026-12-29 | 31,889 |
| 2026-12-30 | 66,428 |
| 2026-12-31 | 53,230 |
| 2027-01-01 | 144,608 |
| 2027-01-02 | 58,604 |
| 2027-01-03 | 46,714 |
| 2027-01-04 | 64,410 |
| 2027-01-05 | 87,294 |
| 2027-01-06 | 125,424 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,485,193** IPs. Brutto faellig in den naechsten 30 Tagen: **980,171**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **365,364**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-07 | 7,498 | 100,000 |
| 2026-12-08 | 4,230 | 100,000 |
| 2026-12-09 | 8,975 | 100,000 |
| 2026-12-10 | 5,707 | 100,000 |
| 2026-12-11 | 4,585 | 100,000 |
| 2026-12-12 | 2,555 | 100,000 |
| 2026-12-13 | 2,958 | 100,000 |
| 2026-12-14 | 7,295 | 100,000 |
| 2026-12-15 | 7,778 | 100,000 |
| 2026-12-16 | 7,188 | 100,000 |
| 2026-12-17 | 7,584 | 100,000 |
| 2026-12-18 | 9,023 | 100,000 |
| 2026-12-19 | 1,600 | 100,000 |
| 2026-12-20 | 10,028 | 100,000 |
| 2026-12-21 | 8,948 | 100,000 |
| 2026-12-22 | 29,686 | 100,000 |
| 2026-12-23 | 14,650 | 100,000 |
| 2026-12-24 | 19,008 | 100,000 |
| 2026-12-25 | 15,062 | 100,000 |
| 2026-12-26 | 17,776 | 100,000 |
| 2026-12-27 | 28,501 | 100,000 |
| 2026-12-28 | 80,935 | 100,000 |
| 2026-12-29 | 31,889 | 100,000 |
| 2026-12-30 | 66,428 | 100,000 |
| 2026-12-31 | 53,230 | 100,000 |
| 2027-01-01 | 144,608 | 100,000 |
| 2027-01-02 | 58,604 | 100,000 |
| 2027-01-03 | 46,714 | 100,000 |
| 2027-01-04 | 64,410 | 100,000 |
| 2027-01-05 | 87,294 | 100,000 |
| 2027-01-06 | 125,424 | 100,000 |

> Hinweis: Der Rueckstau von 365,364 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-08 | 39,177 |
| 2026-12-09 | 54,478 |
| 2026-12-10 | 24,944 |
| 2026-12-11 | 27,600 |
| 2026-12-12 | 24,231 |
| 2026-12-13 | 23,671 |
| 2026-12-14 | 23,298 |
| 2026-12-15 | 26,058 |
| 2026-12-16 | 16,489 |
| 2026-12-17 | 24,845 |
| 2026-12-18 | 22,365 |
| 2026-12-19 | 25,417 |
| 2026-12-20 | 14,192 |
| 2026-12-21 | 27,159 |
| 2026-12-22 | 23,925 |
| 2026-12-23 | 20,979 |
| 2026-12-24 | 20,287 |
| 2026-12-25 | 21,502 |
| 2026-12-26 | 17,688 |
| 2026-12-27 | 24,506 |
| 2026-12-28 | 21,601 |
| 2026-12-29 | 22,449 |
| 2026-12-30 | 26,388 |
| 2026-12-31 | 20,060 |
| 2027-01-01 | 18,409 |
| 2027-01-02 | 25,996 |
| 2027-01-03 | 14,717 |
| 2027-01-04 | 28,351 |
| 2027-01-05 | 22,273 |
| 2027-01-06 | 35,443 |
| 2027-01-07 | 23,855 |
| 2027-01-08 | 25,738 |
| 2027-01-09 | 21,507 |
| 2027-01-10 | 24,622 |
| 2027-01-11 | 24,040 |
| 2027-01-12 | 22,896 |
| 2027-01-13 | 23,199 |
| 2027-01-14 | 21,800 |
| 2027-01-15 | 22,645 |
| 2027-01-16 | 26,691 |
| 2027-01-17 | 20,474 |
| 2027-01-18 | 24,785 |
| 2027-01-19 | 22,437 |
| 2027-01-20 | 23,120 |
| 2027-01-21 | 45,395 |
| 2027-01-22 | 28,480 |
| 2027-01-23 | 25,777 |
| 2027-01-24 | 25,074 |
| 2027-01-25 | 41,807 |
| 2027-01-26 | 63,342 |
| 2027-01-27 | 46,831 |
| 2027-01-28 | 49,134 |
| 2027-01-29 | 47,421 |
| 2027-01-30 | 26,449 |
| 2027-01-31 | 21,203 |
| 2027-02-01 | 23,098 |
| 2027-02-02 | 38,690 |
| 2027-02-03 | 13,530 |
| 2027-02-04 | 35,314 |
| 2027-02-05 | 263,334 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
