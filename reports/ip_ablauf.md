# Seen-DB Expiry Forecast

Lauf: 2026-12-23 08:47 CET (Europe/Berlin)
Gesamt: 11,546,868 IPs in seen_db.json (7,989,797 aktiv/180-Tage-Pfad, 3,557,071 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 154,083 |
| 8-14 Tage | 164,869 |
| 15-30 Tage | 400,820 |
| 31-60 Tage | 1,570,606 |
| 61-90 Tage | 1,463,537 |
| 91-180 Tage | 4,235,882 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,471,591 |
| 0-3 Tage | 62,165 |
| 4-7 Tage | 207,008 |
| 8-14 Tage | 577,143 |
| 15-30 Tage | 1,239,164 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-23 | 11,116 |
| 2026-12-24 | 18,932 |
| 2026-12-25 | 15,004 |
| 2026-12-26 | 17,113 |
| 2026-12-27 | 28,429 |
| 2026-12-28 | 80,628 |
| 2026-12-29 | 31,759 |
| 2026-12-30 | 66,192 |
| 2026-12-31 | 52,993 |
| 2027-01-01 | 144,288 |
| 2027-01-02 | 58,413 |
| 2027-01-03 | 46,526 |
| 2027-01-04 | 63,867 |
| 2027-01-05 | 86,640 |
| 2027-01-06 | 124,416 |
| 2027-01-07 | 75,510 |
| 2027-01-08 | 106,128 |
| 2027-01-09 | 62,713 |
| 2027-01-10 | 63,831 |
| 2027-01-11 | 70,774 |
| 2027-01-12 | 36,823 |
| 2027-01-13 | 69,530 |
| 2027-01-14 | 143,226 |
| 2027-01-15 | 60,964 |
| 2027-01-16 | 61,251 |
| 2027-01-17 | 70,925 |
| 2027-01-18 | 59,158 |
| 2027-01-19 | 63,802 |
| 2027-01-20 | 112,129 |
| 2027-01-21 | 79,009 |
| 2027-01-22 | 60,059 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,471,591** IPs. Brutto faellig in den naechsten 30 Tagen: **2,042,148**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **413,739**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-23 | 11,116 | 100,000 |
| 2026-12-24 | 18,932 | 100,000 |
| 2026-12-25 | 15,004 | 100,000 |
| 2026-12-26 | 17,113 | 100,000 |
| 2026-12-27 | 28,429 | 100,000 |
| 2026-12-28 | 80,628 | 100,000 |
| 2026-12-29 | 31,759 | 100,000 |
| 2026-12-30 | 66,192 | 100,000 |
| 2026-12-31 | 52,993 | 100,000 |
| 2027-01-01 | 144,288 | 100,000 |
| 2027-01-02 | 58,413 | 100,000 |
| 2027-01-03 | 46,526 | 100,000 |
| 2027-01-04 | 63,867 | 100,000 |
| 2027-01-05 | 86,640 | 100,000 |
| 2027-01-06 | 124,416 | 100,000 |
| 2027-01-07 | 75,510 | 100,000 |
| 2027-01-08 | 106,128 | 100,000 |
| 2027-01-09 | 62,713 | 100,000 |
| 2027-01-10 | 63,831 | 100,000 |
| 2027-01-11 | 70,774 | 100,000 |
| 2027-01-12 | 36,823 | 100,000 |
| 2027-01-13 | 69,530 | 100,000 |
| 2027-01-14 | 143,226 | 100,000 |
| 2027-01-15 | 60,964 | 100,000 |
| 2027-01-16 | 61,251 | 100,000 |
| 2027-01-17 | 70,925 | 100,000 |
| 2027-01-18 | 59,158 | 100,000 |
| 2027-01-19 | 63,802 | 100,000 |
| 2027-01-20 | 112,129 | 100,000 |
| 2027-01-21 | 79,009 | 100,000 |
| 2027-01-22 | 60,059 | 100,000 |

> Hinweis: Der Rueckstau von 413,739 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-24 | 20,245 |
| 2026-12-25 | 21,454 |
| 2026-12-26 | 17,656 |
| 2026-12-27 | 24,445 |
| 2026-12-28 | 21,544 |
| 2026-12-29 | 22,411 |
| 2026-12-30 | 26,328 |
| 2026-12-31 | 20,017 |
| 2027-01-01 | 18,368 |
| 2027-01-02 | 25,960 |
| 2027-01-03 | 14,671 |
| 2027-01-04 | 28,290 |
| 2027-01-05 | 22,223 |
| 2027-01-06 | 35,340 |
| 2027-01-07 | 23,810 |
| 2027-01-08 | 25,688 |
| 2027-01-09 | 21,466 |
| 2027-01-10 | 24,574 |
| 2027-01-11 | 24,001 |
| 2027-01-12 | 22,853 |
| 2027-01-13 | 23,144 |
| 2027-01-14 | 21,735 |
| 2027-01-15 | 22,583 |
| 2027-01-16 | 26,633 |
| 2027-01-17 | 20,432 |
| 2027-01-18 | 24,722 |
| 2027-01-19 | 22,389 |
| 2027-01-20 | 23,076 |
| 2027-01-21 | 45,298 |
| 2027-01-22 | 28,416 |
| 2027-01-23 | 25,695 |
| 2027-01-24 | 25,011 |
| 2027-01-25 | 41,755 |
| 2027-01-26 | 63,260 |
| 2027-01-27 | 46,772 |
| 2027-01-28 | 49,068 |
| 2027-01-29 | 47,364 |
| 2027-01-30 | 26,370 |
| 2027-01-31 | 21,148 |
| 2027-02-01 | 23,039 |
| 2027-02-02 | 38,621 |
| 2027-02-03 | 13,489 |
| 2027-02-04 | 35,225 |
| 2027-02-05 | 262,857 |
| 2027-02-06 | 34,618 |
| 2027-02-07 | 34,038 |
| 2027-02-08 | 37,309 |
| 2027-02-09 | 31,130 |
| 2027-02-10 | 35,886 |
| 2027-02-11 | 50,872 |
| 2027-02-12 | 177,052 |
| 2027-02-13 | 36,111 |
| 2027-02-14 | 42,881 |
| 2027-02-15 | 34,981 |
| 2027-02-16 | 34,628 |
| 2027-02-17 | 43,341 |
| 2027-02-18 | 33,190 |
| 2027-02-19 | 32,588 |
| 2027-02-20 | 34,116 |
| 2027-02-21 | 158,191 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
