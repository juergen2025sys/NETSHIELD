# Seen-DB Expiry Forecast

Lauf: 2026-11-29 02:11 CET (Europe/Berlin)
Gesamt: 11,301,835 IPs in seen_db.json (7,790,538 aktiv/180-Tage-Pfad, 3,511,297 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 187,226 |
| 8-14 Tage | 217,910 |
| 15-30 Tage | 353,188 |
| 31-60 Tage | 846,145 |
| 61-90 Tage | 1,506,729 |
| 91-180 Tage | 4,679,340 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 3,119,699 |
| 0-3 Tage | 27,799 |
| 4-7 Tage | 21,893 |
| 8-14 Tage | 37,382 |
| 15-30 Tage | 304,524 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-11-29 | 8,107 |
| 2026-11-30 | 7,086 |
| 2026-12-01 | 8,054 |
| 2026-12-02 | 4,552 |
| 2026-12-03 | 7,698 |
| 2026-12-04 | 5,739 |
| 2026-12-05 | 5,378 |
| 2026-12-06 | 3,078 |
| 2026-12-07 | 7,769 |
| 2026-12-08 | 4,438 |
| 2026-12-09 | 8,992 |
| 2026-12-10 | 5,993 |
| 2026-12-11 | 4,633 |
| 2026-12-12 | 2,572 |
| 2026-12-13 | 2,985 |
| 2026-12-14 | 7,582 |
| 2026-12-15 | 8,072 |
| 2026-12-16 | 7,478 |
| 2026-12-17 | 7,613 |
| 2026-12-18 | 9,333 |
| 2026-12-19 | 1,625 |
| 2026-12-20 | 10,057 |
| 2026-12-21 | 8,988 |
| 2026-12-22 | 31,668 |
| 2026-12-23 | 14,707 |
| 2026-12-24 | 19,429 |
| 2026-12-25 | 15,194 |
| 2026-12-26 | 18,543 |
| 2026-12-27 | 28,696 |
| 2026-12-28 | 81,328 |
| 2026-12-29 | 32,197 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **2,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **3,119,699** IPs. Brutto faellig in den naechsten 30 Tagen: **389,584**, davon im selben Fenster tatsaechlich entfernbar: **62,000**. Verbleibender Rueckstau am Fensterende: **3,447,283**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-11-29 | 8,107 | 2,000 |
| 2026-11-30 | 7,086 | 2,000 |
| 2026-12-01 | 8,054 | 2,000 |
| 2026-12-02 | 4,552 | 2,000 |
| 2026-12-03 | 7,698 | 2,000 |
| 2026-12-04 | 5,739 | 2,000 |
| 2026-12-05 | 5,378 | 2,000 |
| 2026-12-06 | 3,078 | 2,000 |
| 2026-12-07 | 7,769 | 2,000 |
| 2026-12-08 | 4,438 | 2,000 |
| 2026-12-09 | 8,992 | 2,000 |
| 2026-12-10 | 5,993 | 2,000 |
| 2026-12-11 | 4,633 | 2,000 |
| 2026-12-12 | 2,572 | 2,000 |
| 2026-12-13 | 2,985 | 2,000 |
| 2026-12-14 | 7,582 | 2,000 |
| 2026-12-15 | 8,072 | 2,000 |
| 2026-12-16 | 7,478 | 2,000 |
| 2026-12-17 | 7,613 | 2,000 |
| 2026-12-18 | 9,333 | 2,000 |
| 2026-12-19 | 1,625 | 2,000 |
| 2026-12-20 | 10,057 | 2,000 |
| 2026-12-21 | 8,988 | 2,000 |
| 2026-12-22 | 31,668 | 2,000 |
| 2026-12-23 | 14,707 | 2,000 |
| 2026-12-24 | 19,429 | 2,000 |
| 2026-12-25 | 15,194 | 2,000 |
| 2026-12-26 | 18,543 | 2,000 |
| 2026-12-27 | 28,696 | 2,000 |
| 2026-12-28 | 81,328 | 2,000 |
| 2026-12-29 | 32,197 | 2,000 |

> Hinweis: Der Rueckstau von 3,447,283 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-11-30 | 25,383 |
| 2026-12-01 | 26,410 |
| 2026-12-02 | 26,023 |
| 2026-12-03 | 25,840 |
| 2026-12-04 | 27,782 |
| 2026-12-05 | 25,821 |
| 2026-12-06 | 29,967 |
| 2026-12-07 | 23,623 |
| 2026-12-08 | 39,207 |
| 2026-12-09 | 54,562 |
| 2026-12-10 | 24,955 |
| 2026-12-11 | 27,617 |
| 2026-12-12 | 24,251 |
| 2026-12-13 | 23,695 |
| 2026-12-14 | 23,322 |
| 2026-12-15 | 26,094 |
| 2026-12-16 | 16,510 |
| 2026-12-17 | 24,867 |
| 2026-12-18 | 22,388 |
| 2026-12-19 | 25,439 |
| 2026-12-20 | 14,219 |
| 2026-12-21 | 27,196 |
| 2026-12-22 | 23,959 |
| 2026-12-23 | 21,001 |
| 2026-12-24 | 20,308 |
| 2026-12-25 | 21,523 |
| 2026-12-26 | 17,709 |
| 2026-12-27 | 24,533 |
| 2026-12-28 | 21,640 |
| 2026-12-29 | 22,480 |
| 2026-12-30 | 26,420 |
| 2026-12-31 | 20,078 |
| 2027-01-01 | 18,431 |
| 2027-01-02 | 26,024 |
| 2027-01-03 | 14,746 |
| 2027-01-04 | 28,372 |
| 2027-01-05 | 22,293 |
| 2027-01-06 | 35,474 |
| 2027-01-07 | 23,878 |
| 2027-01-08 | 25,772 |
| 2027-01-09 | 21,527 |
| 2027-01-10 | 24,653 |
| 2027-01-11 | 24,057 |
| 2027-01-12 | 22,937 |
| 2027-01-13 | 23,221 |
| 2027-01-14 | 21,831 |
| 2027-01-15 | 22,665 |
| 2027-01-16 | 26,719 |
| 2027-01-17 | 20,497 |
| 2027-01-18 | 24,814 |
| 2027-01-19 | 22,464 |
| 2027-01-20 | 23,145 |
| 2027-01-21 | 45,442 |
| 2027-01-22 | 28,513 |
| 2027-01-23 | 25,807 |
| 2027-01-24 | 25,108 |
| 2027-01-25 | 41,843 |
| 2027-01-26 | 63,380 |
| 2027-01-27 | 46,862 |
| 2027-01-28 | 49,172 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
