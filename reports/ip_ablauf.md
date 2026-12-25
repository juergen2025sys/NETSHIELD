# Seen-DB Expiry Forecast

Lauf: 2026-12-25 17:26 CET (Europe/Berlin)
Gesamt: 11,610,690 IPs in seen_db.json (8,012,610 aktiv/180-Tage-Pfad, 3,598,080 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 150,695 |
| 8-14 Tage | 175,888 |
| 15-30 Tage | 401,800 |
| 31-60 Tage | 1,583,902 |
| 61-90 Tage | 1,506,955 |
| 91-180 Tage | 4,193,370 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,422,268 |
| 0-3 Tage | 136,173 |
| 4-7 Tage | 295,128 |
| 8-14 Tage | 561,225 |
| 15-30 Tage | 1,183,286 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-25 | 10,065 |
| 2026-12-26 | 17,105 |
| 2026-12-27 | 28,422 |
| 2026-12-28 | 80,581 |
| 2026-12-29 | 31,749 |
| 2026-12-30 | 66,162 |
| 2026-12-31 | 52,960 |
| 2027-01-01 | 144,257 |
| 2027-01-02 | 58,386 |
| 2027-01-03 | 46,514 |
| 2027-01-04 | 63,838 |
| 2027-01-05 | 86,613 |
| 2027-01-06 | 124,339 |
| 2027-01-07 | 75,464 |
| 2027-01-08 | 106,071 |
| 2027-01-09 | 62,678 |
| 2027-01-10 | 63,803 |
| 2027-01-11 | 70,736 |
| 2027-01-12 | 36,808 |
| 2027-01-13 | 69,491 |
| 2027-01-14 | 70,116 |
| 2027-01-15 | 58,620 |
| 2027-01-16 | 56,722 |
| 2027-01-17 | 67,512 |
| 2027-01-18 | 57,262 |
| 2027-01-19 | 60,166 |
| 2027-01-20 | 109,431 |
| 2027-01-21 | 75,800 |
| 2027-01-22 | 57,065 |
| 2027-01-23 | 165,631 |
| 2027-01-24 | 55,133 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,422,268** IPs. Brutto faellig in den naechsten 30 Tagen: **2,129,500**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **451,768**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-25 | 10,065 | 100,000 |
| 2026-12-26 | 17,105 | 100,000 |
| 2026-12-27 | 28,422 | 100,000 |
| 2026-12-28 | 80,581 | 100,000 |
| 2026-12-29 | 31,749 | 100,000 |
| 2026-12-30 | 66,162 | 100,000 |
| 2026-12-31 | 52,960 | 100,000 |
| 2027-01-01 | 144,257 | 100,000 |
| 2027-01-02 | 58,386 | 100,000 |
| 2027-01-03 | 46,514 | 100,000 |
| 2027-01-04 | 63,838 | 100,000 |
| 2027-01-05 | 86,613 | 100,000 |
| 2027-01-06 | 124,339 | 100,000 |
| 2027-01-07 | 75,464 | 100,000 |
| 2027-01-08 | 106,071 | 100,000 |
| 2027-01-09 | 62,678 | 100,000 |
| 2027-01-10 | 63,803 | 100,000 |
| 2027-01-11 | 70,736 | 100,000 |
| 2027-01-12 | 36,808 | 100,000 |
| 2027-01-13 | 69,491 | 100,000 |
| 2027-01-14 | 70,116 | 100,000 |
| 2027-01-15 | 58,620 | 100,000 |
| 2027-01-16 | 56,722 | 100,000 |
| 2027-01-17 | 67,512 | 100,000 |
| 2027-01-18 | 57,262 | 100,000 |
| 2027-01-19 | 60,166 | 100,000 |
| 2027-01-20 | 109,431 | 100,000 |
| 2027-01-21 | 75,800 | 100,000 |
| 2027-01-22 | 57,065 | 100,000 |
| 2027-01-23 | 165,631 | 100,000 |
| 2027-01-24 | 55,133 | 100,000 |

> Hinweis: Der Rueckstau von 451,768 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-26 | 17,644 |
| 2026-12-27 | 24,440 |
| 2026-12-28 | 21,526 |
| 2026-12-29 | 22,401 |
| 2026-12-30 | 26,313 |
| 2026-12-31 | 20,008 |
| 2027-01-01 | 18,363 |
| 2027-01-02 | 25,952 |
| 2027-01-03 | 14,661 |
| 2027-01-04 | 28,280 |
| 2027-01-05 | 22,215 |
| 2027-01-06 | 35,317 |
| 2027-01-07 | 23,793 |
| 2027-01-08 | 25,670 |
| 2027-01-09 | 21,454 |
| 2027-01-10 | 24,567 |
| 2027-01-11 | 23,995 |
| 2027-01-12 | 22,844 |
| 2027-01-13 | 23,132 |
| 2027-01-14 | 21,705 |
| 2027-01-15 | 22,580 |
| 2027-01-16 | 26,593 |
| 2027-01-17 | 20,424 |
| 2027-01-18 | 24,710 |
| 2027-01-19 | 22,367 |
| 2027-01-20 | 23,062 |
| 2027-01-21 | 45,285 |
| 2027-01-22 | 28,399 |
| 2027-01-23 | 25,682 |
| 2027-01-24 | 25,001 |
| 2027-01-25 | 41,746 |
| 2027-01-26 | 63,249 |
| 2027-01-27 | 46,767 |
| 2027-01-28 | 49,055 |
| 2027-01-29 | 47,349 |
| 2027-01-30 | 26,352 |
| 2027-01-31 | 21,138 |
| 2027-02-01 | 22,997 |
| 2027-02-02 | 38,608 |
| 2027-02-03 | 13,479 |
| 2027-02-04 | 35,213 |
| 2027-02-05 | 262,800 |
| 2027-02-06 | 34,588 |
| 2027-02-07 | 33,997 |
| 2027-02-08 | 37,285 |
| 2027-02-09 | 31,116 |
| 2027-02-10 | 35,868 |
| 2027-02-11 | 50,842 |
| 2027-02-12 | 176,960 |
| 2027-02-13 | 36,082 |
| 2027-02-14 | 42,853 |
| 2027-02-15 | 34,948 |
| 2027-02-16 | 34,603 |
| 2027-02-17 | 43,284 |
| 2027-02-18 | 33,161 |
| 2027-02-19 | 32,580 |
| 2027-02-20 | 34,047 |
| 2027-02-21 | 158,163 |
| 2027-02-22 | 29,182 |
| 2027-02-23 | 35,590 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
