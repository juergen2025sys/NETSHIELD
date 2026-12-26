# Seen-DB Expiry Forecast

Lauf: 2026-12-26 20:39 CET (Europe/Berlin)
Gesamt: 11,632,676 IPs in seen_db.json (8,019,611 aktiv/180-Tage-Pfad, 3,613,065 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 158,984 |
| 8-14 Tage | 171,360 |
| 15-30 Tage | 422,042 |
| 31-60 Tage | 1,576,265 |
| 61-90 Tage | 1,532,916 |
| 91-180 Tage | 4,158,044 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,401,778 |
| 0-3 Tage | 151,009 |
| 4-7 Tage | 321,730 |
| 8-14 Tage | 565,391 |
| 15-30 Tage | 1,173,157 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-26 | 10,282 |
| 2026-12-27 | 28,418 |
| 2026-12-28 | 80,566 |
| 2026-12-29 | 31,743 |
| 2026-12-30 | 66,153 |
| 2026-12-31 | 52,955 |
| 2027-01-01 | 144,248 |
| 2027-01-02 | 58,374 |
| 2027-01-03 | 46,508 |
| 2027-01-04 | 63,827 |
| 2027-01-05 | 86,603 |
| 2027-01-06 | 124,299 |
| 2027-01-07 | 75,450 |
| 2027-01-08 | 106,036 |
| 2027-01-09 | 62,668 |
| 2027-01-10 | 63,796 |
| 2027-01-11 | 70,714 |
| 2027-01-12 | 36,801 |
| 2027-01-13 | 69,463 |
| 2027-01-14 | 70,100 |
| 2027-01-15 | 58,606 |
| 2027-01-16 | 56,696 |
| 2027-01-17 | 67,491 |
| 2027-01-18 | 57,231 |
| 2027-01-19 | 60,142 |
| 2027-01-20 | 109,113 |
| 2027-01-21 | 75,732 |
| 2027-01-22 | 57,011 |
| 2027-01-23 | 165,539 |
| 2027-01-24 | 55,001 |
| 2027-01-25 | 51,324 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,401,778** IPs. Brutto faellig in den naechsten 30 Tagen: **2,162,890**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **464,668**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-26 | 10,282 | 100,000 |
| 2026-12-27 | 28,418 | 100,000 |
| 2026-12-28 | 80,566 | 100,000 |
| 2026-12-29 | 31,743 | 100,000 |
| 2026-12-30 | 66,153 | 100,000 |
| 2026-12-31 | 52,955 | 100,000 |
| 2027-01-01 | 144,248 | 100,000 |
| 2027-01-02 | 58,374 | 100,000 |
| 2027-01-03 | 46,508 | 100,000 |
| 2027-01-04 | 63,827 | 100,000 |
| 2027-01-05 | 86,603 | 100,000 |
| 2027-01-06 | 124,299 | 100,000 |
| 2027-01-07 | 75,450 | 100,000 |
| 2027-01-08 | 106,036 | 100,000 |
| 2027-01-09 | 62,668 | 100,000 |
| 2027-01-10 | 63,796 | 100,000 |
| 2027-01-11 | 70,714 | 100,000 |
| 2027-01-12 | 36,801 | 100,000 |
| 2027-01-13 | 69,463 | 100,000 |
| 2027-01-14 | 70,100 | 100,000 |
| 2027-01-15 | 58,606 | 100,000 |
| 2027-01-16 | 56,696 | 100,000 |
| 2027-01-17 | 67,491 | 100,000 |
| 2027-01-18 | 57,231 | 100,000 |
| 2027-01-19 | 60,142 | 100,000 |
| 2027-01-20 | 109,113 | 100,000 |
| 2027-01-21 | 75,732 | 100,000 |
| 2027-01-22 | 57,011 | 100,000 |
| 2027-01-23 | 165,539 | 100,000 |
| 2027-01-24 | 55,001 | 100,000 |
| 2027-01-25 | 51,324 | 100,000 |

> Hinweis: Der Rueckstau von 464,668 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-27 | 24,440 |
| 2026-12-28 | 21,520 |
| 2026-12-29 | 22,399 |
| 2026-12-30 | 26,311 |
| 2026-12-31 | 20,005 |
| 2027-01-01 | 18,362 |
| 2027-01-02 | 25,947 |
| 2027-01-03 | 14,660 |
| 2027-01-04 | 28,277 |
| 2027-01-05 | 22,209 |
| 2027-01-06 | 35,309 |
| 2027-01-07 | 23,787 |
| 2027-01-08 | 25,667 |
| 2027-01-09 | 21,451 |
| 2027-01-10 | 24,564 |
| 2027-01-11 | 23,993 |
| 2027-01-12 | 22,843 |
| 2027-01-13 | 23,127 |
| 2027-01-14 | 21,705 |
| 2027-01-15 | 22,577 |
| 2027-01-16 | 26,588 |
| 2027-01-17 | 20,420 |
| 2027-01-18 | 24,707 |
| 2027-01-19 | 22,362 |
| 2027-01-20 | 23,060 |
| 2027-01-21 | 45,276 |
| 2027-01-22 | 28,397 |
| 2027-01-23 | 25,679 |
| 2027-01-24 | 24,998 |
| 2027-01-25 | 41,746 |
| 2027-01-26 | 63,247 |
| 2027-01-27 | 46,761 |
| 2027-01-28 | 49,054 |
| 2027-01-29 | 47,343 |
| 2027-01-30 | 26,350 |
| 2027-01-31 | 21,138 |
| 2027-02-01 | 22,997 |
| 2027-02-02 | 38,607 |
| 2027-02-03 | 13,475 |
| 2027-02-04 | 35,207 |
| 2027-02-05 | 262,778 |
| 2027-02-06 | 34,575 |
| 2027-02-07 | 33,984 |
| 2027-02-08 | 37,278 |
| 2027-02-09 | 31,114 |
| 2027-02-10 | 35,861 |
| 2027-02-11 | 50,832 |
| 2027-02-12 | 176,952 |
| 2027-02-13 | 36,074 |
| 2027-02-14 | 42,847 |
| 2027-02-15 | 34,940 |
| 2027-02-16 | 34,594 |
| 2027-02-17 | 43,275 |
| 2027-02-18 | 33,153 |
| 2027-02-19 | 32,574 |
| 2027-02-20 | 34,037 |
| 2027-02-21 | 158,152 |
| 2027-02-22 | 29,178 |
| 2027-02-23 | 35,576 |
| 2027-02-24 | 34,312 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
