# Seen-DB Expiry Forecast

Lauf: 2026-12-05 18:54 CET (Europe/Berlin)
Gesamt: 11,341,641 IPs in seen_db.json (7,823,638 aktiv/180-Tage-Pfad, 3,518,003 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 224,015 |
| 8-14 Tage | 162,164 |
| 15-30 Tage | 348,264 |
| 31-60 Tage | 881,875 |
| 61-90 Tage | 1,560,685 |
| 91-180 Tage | 4,646,635 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,668,222 |
| 0-3 Tage | 20,144 |
| 4-7 Tage | 21,828 |
| 8-14 Tage | 43,444 |
| 15-30 Tage | 764,365 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-05 | 5,356 |
| 2026-12-06 | 3,057 |
| 2026-12-07 | 7,499 |
| 2026-12-08 | 4,232 |
| 2026-12-09 | 8,975 |
| 2026-12-10 | 5,708 |
| 2026-12-11 | 4,587 |
| 2026-12-12 | 2,558 |
| 2026-12-13 | 2,959 |
| 2026-12-14 | 7,298 |
| 2026-12-15 | 7,779 |
| 2026-12-16 | 7,192 |
| 2026-12-17 | 7,588 |
| 2026-12-18 | 9,026 |
| 2026-12-19 | 1,602 |
| 2026-12-20 | 10,034 |
| 2026-12-21 | 8,948 |
| 2026-12-22 | 29,691 |
| 2026-12-23 | 14,655 |
| 2026-12-24 | 19,024 |
| 2026-12-25 | 15,072 |
| 2026-12-26 | 17,797 |
| 2026-12-27 | 28,505 |
| 2026-12-28 | 80,967 |
| 2026-12-29 | 31,902 |
| 2026-12-30 | 67,410 |
| 2026-12-31 | 53,266 |
| 2027-01-01 | 144,649 |
| 2027-01-02 | 58,633 |
| 2027-01-03 | 46,749 |
| 2027-01-04 | 64,468 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,668,222** IPs. Brutto faellig in den naechsten 30 Tagen: **777,186**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **345,408**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-05 | 5,356 | 100,000 |
| 2026-12-06 | 3,057 | 100,000 |
| 2026-12-07 | 7,499 | 100,000 |
| 2026-12-08 | 4,232 | 100,000 |
| 2026-12-09 | 8,975 | 100,000 |
| 2026-12-10 | 5,708 | 100,000 |
| 2026-12-11 | 4,587 | 100,000 |
| 2026-12-12 | 2,558 | 100,000 |
| 2026-12-13 | 2,959 | 100,000 |
| 2026-12-14 | 7,298 | 100,000 |
| 2026-12-15 | 7,779 | 100,000 |
| 2026-12-16 | 7,192 | 100,000 |
| 2026-12-17 | 7,588 | 100,000 |
| 2026-12-18 | 9,026 | 100,000 |
| 2026-12-19 | 1,602 | 100,000 |
| 2026-12-20 | 10,034 | 100,000 |
| 2026-12-21 | 8,948 | 100,000 |
| 2026-12-22 | 29,691 | 100,000 |
| 2026-12-23 | 14,655 | 100,000 |
| 2026-12-24 | 19,024 | 100,000 |
| 2026-12-25 | 15,072 | 100,000 |
| 2026-12-26 | 17,797 | 100,000 |
| 2026-12-27 | 28,505 | 100,000 |
| 2026-12-28 | 80,967 | 100,000 |
| 2026-12-29 | 31,902 | 100,000 |
| 2026-12-30 | 67,410 | 100,000 |
| 2026-12-31 | 53,266 | 100,000 |
| 2027-01-01 | 144,649 | 100,000 |
| 2027-01-02 | 58,633 | 100,000 |
| 2027-01-03 | 46,749 | 100,000 |
| 2027-01-04 | 64,468 | 100,000 |

> Hinweis: Der Rueckstau von 345,408 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-06 | 29,949 |
| 2026-12-07 | 23,604 |
| 2026-12-08 | 39,184 |
| 2026-12-09 | 54,494 |
| 2026-12-10 | 24,948 |
| 2026-12-11 | 27,602 |
| 2026-12-12 | 24,234 |
| 2026-12-13 | 23,674 |
| 2026-12-14 | 23,300 |
| 2026-12-15 | 26,063 |
| 2026-12-16 | 16,491 |
| 2026-12-17 | 24,849 |
| 2026-12-18 | 22,366 |
| 2026-12-19 | 25,421 |
| 2026-12-20 | 14,197 |
| 2026-12-21 | 27,163 |
| 2026-12-22 | 23,928 |
| 2026-12-23 | 20,983 |
| 2026-12-24 | 20,290 |
| 2026-12-25 | 21,504 |
| 2026-12-26 | 17,691 |
| 2026-12-27 | 24,511 |
| 2026-12-28 | 21,603 |
| 2026-12-29 | 22,452 |
| 2026-12-30 | 26,393 |
| 2026-12-31 | 20,062 |
| 2027-01-01 | 18,413 |
| 2027-01-02 | 25,998 |
| 2027-01-03 | 14,720 |
| 2027-01-04 | 28,356 |
| 2027-01-05 | 22,277 |
| 2027-01-06 | 35,450 |
| 2027-01-07 | 23,859 |
| 2027-01-08 | 25,740 |
| 2027-01-09 | 21,507 |
| 2027-01-10 | 24,629 |
| 2027-01-11 | 24,041 |
| 2027-01-12 | 22,900 |
| 2027-01-13 | 23,203 |
| 2027-01-14 | 21,801 |
| 2027-01-15 | 22,646 |
| 2027-01-16 | 26,693 |
| 2027-01-17 | 20,475 |
| 2027-01-18 | 24,788 |
| 2027-01-19 | 22,439 |
| 2027-01-20 | 23,121 |
| 2027-01-21 | 45,405 |
| 2027-01-22 | 28,485 |
| 2027-01-23 | 25,785 |
| 2027-01-24 | 25,078 |
| 2027-01-25 | 41,812 |
| 2027-01-26 | 63,351 |
| 2027-01-27 | 46,835 |
| 2027-01-28 | 49,136 |
| 2027-01-29 | 47,425 |
| 2027-01-30 | 26,456 |
| 2027-01-31 | 21,206 |
| 2027-02-01 | 23,103 |
| 2027-02-02 | 38,696 |
| 2027-02-03 | 13,533 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
