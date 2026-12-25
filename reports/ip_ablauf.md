# Seen-DB Expiry Forecast

Lauf: 2026-12-25 09:53 CET (Europe/Berlin)
Gesamt: 11,569,819 IPs in seen_db.json (7,995,383 aktiv/180-Tage-Pfad, 3,574,436 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 150,701 |
| 8-14 Tage | 175,893 |
| 15-30 Tage | 401,815 |
| 31-60 Tage | 1,583,972 |
| 61-90 Tage | 1,507,054 |
| 91-180 Tage | 4,175,948 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,419,843 |
| 0-3 Tage | 136,165 |
| 4-7 Tage | 295,143 |
| 8-14 Tage | 561,268 |
| 15-30 Tage | 1,162,017 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-25 | 10,044 |
| 2026-12-26 | 17,105 |
| 2026-12-27 | 28,424 |
| 2026-12-28 | 80,592 |
| 2026-12-29 | 31,749 |
| 2026-12-30 | 66,169 |
| 2026-12-31 | 52,963 |
| 2027-01-01 | 144,262 |
| 2027-01-02 | 58,390 |
| 2027-01-03 | 46,515 |
| 2027-01-04 | 63,843 |
| 2027-01-05 | 86,615 |
| 2027-01-06 | 124,347 |
| 2027-01-07 | 75,475 |
| 2027-01-08 | 106,083 |
| 2027-01-09 | 62,680 |
| 2027-01-10 | 63,805 |
| 2027-01-11 | 70,742 |
| 2027-01-12 | 36,810 |
| 2027-01-13 | 69,495 |
| 2027-01-14 | 70,121 |
| 2027-01-15 | 58,623 |
| 2027-01-16 | 56,725 |
| 2027-01-17 | 67,518 |
| 2027-01-18 | 57,272 |
| 2027-01-19 | 60,179 |
| 2027-01-20 | 109,444 |
| 2027-01-21 | 75,840 |
| 2027-01-22 | 57,095 |
| 2027-01-23 | 165,670 |
| 2027-01-24 | 55,190 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,419,843** IPs. Brutto faellig in den naechsten 30 Tagen: **2,129,785**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **449,628**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-25 | 10,044 | 100,000 |
| 2026-12-26 | 17,105 | 100,000 |
| 2026-12-27 | 28,424 | 100,000 |
| 2026-12-28 | 80,592 | 100,000 |
| 2026-12-29 | 31,749 | 100,000 |
| 2026-12-30 | 66,169 | 100,000 |
| 2026-12-31 | 52,963 | 100,000 |
| 2027-01-01 | 144,262 | 100,000 |
| 2027-01-02 | 58,390 | 100,000 |
| 2027-01-03 | 46,515 | 100,000 |
| 2027-01-04 | 63,843 | 100,000 |
| 2027-01-05 | 86,615 | 100,000 |
| 2027-01-06 | 124,347 | 100,000 |
| 2027-01-07 | 75,475 | 100,000 |
| 2027-01-08 | 106,083 | 100,000 |
| 2027-01-09 | 62,680 | 100,000 |
| 2027-01-10 | 63,805 | 100,000 |
| 2027-01-11 | 70,742 | 100,000 |
| 2027-01-12 | 36,810 | 100,000 |
| 2027-01-13 | 69,495 | 100,000 |
| 2027-01-14 | 70,121 | 100,000 |
| 2027-01-15 | 58,623 | 100,000 |
| 2027-01-16 | 56,725 | 100,000 |
| 2027-01-17 | 67,518 | 100,000 |
| 2027-01-18 | 57,272 | 100,000 |
| 2027-01-19 | 60,179 | 100,000 |
| 2027-01-20 | 109,444 | 100,000 |
| 2027-01-21 | 75,840 | 100,000 |
| 2027-01-22 | 57,095 | 100,000 |
| 2027-01-23 | 165,670 | 100,000 |
| 2027-01-24 | 55,190 | 100,000 |

> Hinweis: Der Rueckstau von 449,628 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-26 | 17,647 |
| 2026-12-27 | 24,440 |
| 2026-12-28 | 21,526 |
| 2026-12-29 | 22,403 |
| 2026-12-30 | 26,313 |
| 2026-12-31 | 20,009 |
| 2027-01-01 | 18,363 |
| 2027-01-02 | 25,953 |
| 2027-01-03 | 14,662 |
| 2027-01-04 | 28,280 |
| 2027-01-05 | 22,216 |
| 2027-01-06 | 35,318 |
| 2027-01-07 | 23,793 |
| 2027-01-08 | 25,671 |
| 2027-01-09 | 21,454 |
| 2027-01-10 | 24,568 |
| 2027-01-11 | 23,996 |
| 2027-01-12 | 22,844 |
| 2027-01-13 | 23,132 |
| 2027-01-14 | 21,707 |
| 2027-01-15 | 22,580 |
| 2027-01-16 | 26,594 |
| 2027-01-17 | 20,425 |
| 2027-01-18 | 24,710 |
| 2027-01-19 | 22,367 |
| 2027-01-20 | 23,063 |
| 2027-01-21 | 45,288 |
| 2027-01-22 | 28,401 |
| 2027-01-23 | 25,685 |
| 2027-01-24 | 25,001 |
| 2027-01-25 | 41,747 |
| 2027-01-26 | 63,250 |
| 2027-01-27 | 46,768 |
| 2027-01-28 | 49,056 |
| 2027-01-29 | 47,351 |
| 2027-01-30 | 26,356 |
| 2027-01-31 | 21,138 |
| 2027-02-01 | 22,998 |
| 2027-02-02 | 38,608 |
| 2027-02-03 | 13,480 |
| 2027-02-04 | 35,215 |
| 2027-02-05 | 262,808 |
| 2027-02-06 | 34,589 |
| 2027-02-07 | 34,000 |
| 2027-02-08 | 37,286 |
| 2027-02-09 | 31,119 |
| 2027-02-10 | 35,869 |
| 2027-02-11 | 50,844 |
| 2027-02-12 | 176,965 |
| 2027-02-13 | 36,083 |
| 2027-02-14 | 42,855 |
| 2027-02-15 | 34,951 |
| 2027-02-16 | 34,606 |
| 2027-02-17 | 43,288 |
| 2027-02-18 | 33,162 |
| 2027-02-19 | 32,583 |
| 2027-02-20 | 34,049 |
| 2027-02-21 | 158,168 |
| 2027-02-22 | 29,185 |
| 2027-02-23 | 35,595 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
