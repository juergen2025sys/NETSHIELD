# Seen-DB Expiry Forecast

Lauf: 2026-12-20 02:24 CET (Europe/Berlin)
Gesamt: 11,324,193 IPs in seen_db.json (7,983,933 aktiv/180-Tage-Pfad, 3,340,260 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 155,779 |
| 8-14 Tage | 149,360 |
| 15-30 Tage | 390,040 |
| 31-60 Tage | 1,443,196 |
| 61-90 Tage | 1,518,189 |
| 91-180 Tage | 4,327,369 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,495,352 |
| 0-3 Tage | 61,892 |
| 4-7 Tage | 79,532 |
| 8-14 Tage | 481,056 |
| 15-30 Tage | 1,222,428 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-20 | 8,782 |
| 2026-12-21 | 8,906 |
| 2026-12-22 | 29,595 |
| 2026-12-23 | 14,609 |
| 2026-12-24 | 18,948 |
| 2026-12-25 | 15,014 |
| 2026-12-26 | 17,130 |
| 2026-12-27 | 28,440 |
| 2026-12-28 | 80,673 |
| 2026-12-29 | 31,779 |
| 2026-12-30 | 66,234 |
| 2026-12-31 | 53,029 |
| 2027-01-01 | 144,336 |
| 2027-01-02 | 58,450 |
| 2027-01-03 | 46,555 |
| 2027-01-04 | 63,897 |
| 2027-01-05 | 86,667 |
| 2027-01-06 | 124,531 |
| 2027-01-07 | 75,566 |
| 2027-01-08 | 106,223 |
| 2027-01-09 | 62,784 |
| 2027-01-10 | 63,884 |
| 2027-01-11 | 70,851 |
| 2027-01-12 | 36,856 |
| 2027-01-13 | 69,654 |
| 2027-01-14 | 143,355 |
| 2027-01-15 | 61,065 |
| 2027-01-16 | 61,377 |
| 2027-01-17 | 71,094 |
| 2027-01-18 | 59,320 |
| 2027-01-19 | 64,151 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,495,352** IPs. Brutto faellig in den naechsten 30 Tagen: **1,843,755**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **239,107**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-20 | 8,782 | 100,000 |
| 2026-12-21 | 8,906 | 100,000 |
| 2026-12-22 | 29,595 | 100,000 |
| 2026-12-23 | 14,609 | 100,000 |
| 2026-12-24 | 18,948 | 100,000 |
| 2026-12-25 | 15,014 | 100,000 |
| 2026-12-26 | 17,130 | 100,000 |
| 2026-12-27 | 28,440 | 100,000 |
| 2026-12-28 | 80,673 | 100,000 |
| 2026-12-29 | 31,779 | 100,000 |
| 2026-12-30 | 66,234 | 100,000 |
| 2026-12-31 | 53,029 | 100,000 |
| 2027-01-01 | 144,336 | 100,000 |
| 2027-01-02 | 58,450 | 100,000 |
| 2027-01-03 | 46,555 | 100,000 |
| 2027-01-04 | 63,897 | 100,000 |
| 2027-01-05 | 86,667 | 100,000 |
| 2027-01-06 | 124,531 | 100,000 |
| 2027-01-07 | 75,566 | 100,000 |
| 2027-01-08 | 106,223 | 100,000 |
| 2027-01-09 | 62,784 | 100,000 |
| 2027-01-10 | 63,884 | 100,000 |
| 2027-01-11 | 70,851 | 100,000 |
| 2027-01-12 | 36,856 | 100,000 |
| 2027-01-13 | 69,654 | 100,000 |
| 2027-01-14 | 143,355 | 100,000 |
| 2027-01-15 | 61,065 | 100,000 |
| 2027-01-16 | 61,377 | 100,000 |
| 2027-01-17 | 71,094 | 100,000 |
| 2027-01-18 | 59,320 | 100,000 |
| 2027-01-19 | 64,151 | 100,000 |

> Hinweis: Der Rueckstau von 239,107 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-21 | 27,113 |
| 2026-12-22 | 23,886 |
| 2026-12-23 | 20,937 |
| 2026-12-24 | 20,254 |
| 2026-12-25 | 21,465 |
| 2026-12-26 | 17,668 |
| 2026-12-27 | 24,456 |
| 2026-12-28 | 21,560 |
| 2026-12-29 | 22,419 |
| 2026-12-30 | 26,336 |
| 2026-12-31 | 20,023 |
| 2027-01-01 | 18,378 |
| 2027-01-02 | 25,964 |
| 2027-01-03 | 14,680 |
| 2027-01-04 | 28,300 |
| 2027-01-05 | 22,230 |
| 2027-01-06 | 35,368 |
| 2027-01-07 | 23,816 |
| 2027-01-08 | 25,700 |
| 2027-01-09 | 21,474 |
| 2027-01-10 | 24,587 |
| 2027-01-11 | 24,005 |
| 2027-01-12 | 22,859 |
| 2027-01-13 | 23,150 |
| 2027-01-14 | 21,759 |
| 2027-01-15 | 22,588 |
| 2027-01-16 | 26,636 |
| 2027-01-17 | 20,439 |
| 2027-01-18 | 24,733 |
| 2027-01-19 | 22,396 |
| 2027-01-20 | 23,085 |
| 2027-01-21 | 45,312 |
| 2027-01-22 | 28,427 |
| 2027-01-23 | 25,715 |
| 2027-01-24 | 25,025 |
| 2027-01-25 | 41,770 |
| 2027-01-26 | 63,280 |
| 2027-01-27 | 46,785 |
| 2027-01-28 | 49,082 |
| 2027-01-29 | 47,372 |
| 2027-01-30 | 26,379 |
| 2027-01-31 | 21,161 |
| 2027-02-01 | 23,053 |
| 2027-02-02 | 38,643 |
| 2027-02-03 | 13,505 |
| 2027-02-04 | 35,245 |
| 2027-02-05 | 262,956 |
| 2027-02-06 | 34,648 |
| 2027-02-07 | 34,061 |
| 2027-02-08 | 37,339 |
| 2027-02-09 | 31,152 |
| 2027-02-10 | 35,901 |
| 2027-02-11 | 50,890 |
| 2027-02-12 | 177,094 |
| 2027-02-13 | 36,132 |
| 2027-02-14 | 42,905 |
| 2027-02-15 | 35,015 |
| 2027-02-16 | 34,662 |
| 2027-02-17 | 43,380 |
| 2027-02-18 | 33,222 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
