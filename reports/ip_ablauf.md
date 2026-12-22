# Seen-DB Expiry Forecast

Lauf: 2026-12-22 15:32 CET (Europe/Berlin)
Gesamt: 11,549,091 IPs in seen_db.json (7,997,234 aktiv/180-Tage-Pfad, 3,551,857 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 148,699 |
| 8-14 Tage | 155,864 |
| 15-30 Tage | 407,773 |
| 31-60 Tage | 1,440,985 |
| 61-90 Tage | 1,544,617 |
| 91-180 Tage | 4,299,296 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,494,614 |
| 0-3 Tage | 64,907 |
| 4-7 Tage | 157,949 |
| 8-14 Tage | 518,965 |
| 15-30 Tage | 1,315,422 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-22 | 16,364 |
| 2026-12-23 | 14,605 |
| 2026-12-24 | 18,933 |
| 2026-12-25 | 15,005 |
| 2026-12-26 | 17,115 |
| 2026-12-27 | 28,432 |
| 2026-12-28 | 80,638 |
| 2026-12-29 | 31,764 |
| 2026-12-30 | 66,200 |
| 2026-12-31 | 52,998 |
| 2027-01-01 | 144,298 |
| 2027-01-02 | 58,422 |
| 2027-01-03 | 46,530 |
| 2027-01-04 | 63,870 |
| 2027-01-05 | 86,647 |
| 2027-01-06 | 124,442 |
| 2027-01-07 | 75,520 |
| 2027-01-08 | 106,141 |
| 2027-01-09 | 62,728 |
| 2027-01-10 | 63,840 |
| 2027-01-11 | 70,784 |
| 2027-01-12 | 36,829 |
| 2027-01-13 | 69,552 |
| 2027-01-14 | 143,253 |
| 2027-01-15 | 60,978 |
| 2027-01-16 | 61,270 |
| 2027-01-17 | 70,950 |
| 2027-01-18 | 59,172 |
| 2027-01-19 | 63,824 |
| 2027-01-20 | 112,175 |
| 2027-01-21 | 79,067 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,494,614** IPs. Brutto faellig in den naechsten 30 Tagen: **2,002,346**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **396,960**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-22 | 16,364 | 100,000 |
| 2026-12-23 | 14,605 | 100,000 |
| 2026-12-24 | 18,933 | 100,000 |
| 2026-12-25 | 15,005 | 100,000 |
| 2026-12-26 | 17,115 | 100,000 |
| 2026-12-27 | 28,432 | 100,000 |
| 2026-12-28 | 80,638 | 100,000 |
| 2026-12-29 | 31,764 | 100,000 |
| 2026-12-30 | 66,200 | 100,000 |
| 2026-12-31 | 52,998 | 100,000 |
| 2027-01-01 | 144,298 | 100,000 |
| 2027-01-02 | 58,422 | 100,000 |
| 2027-01-03 | 46,530 | 100,000 |
| 2027-01-04 | 63,870 | 100,000 |
| 2027-01-05 | 86,647 | 100,000 |
| 2027-01-06 | 124,442 | 100,000 |
| 2027-01-07 | 75,520 | 100,000 |
| 2027-01-08 | 106,141 | 100,000 |
| 2027-01-09 | 62,728 | 100,000 |
| 2027-01-10 | 63,840 | 100,000 |
| 2027-01-11 | 70,784 | 100,000 |
| 2027-01-12 | 36,829 | 100,000 |
| 2027-01-13 | 69,552 | 100,000 |
| 2027-01-14 | 143,253 | 100,000 |
| 2027-01-15 | 60,978 | 100,000 |
| 2027-01-16 | 61,270 | 100,000 |
| 2027-01-17 | 70,950 | 100,000 |
| 2027-01-18 | 59,172 | 100,000 |
| 2027-01-19 | 63,824 | 100,000 |
| 2027-01-20 | 112,175 | 100,000 |
| 2027-01-21 | 79,067 | 100,000 |

> Hinweis: Der Rueckstau von 396,960 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-23 | 20,932 |
| 2026-12-24 | 20,245 |
| 2026-12-25 | 21,455 |
| 2026-12-26 | 17,658 |
| 2026-12-27 | 24,446 |
| 2026-12-28 | 21,550 |
| 2026-12-29 | 22,413 |
| 2026-12-30 | 26,329 |
| 2026-12-31 | 20,017 |
| 2027-01-01 | 18,369 |
| 2027-01-02 | 25,960 |
| 2027-01-03 | 14,673 |
| 2027-01-04 | 28,291 |
| 2027-01-05 | 22,225 |
| 2027-01-06 | 35,344 |
| 2027-01-07 | 23,812 |
| 2027-01-08 | 25,691 |
| 2027-01-09 | 21,468 |
| 2027-01-10 | 24,578 |
| 2027-01-11 | 24,003 |
| 2027-01-12 | 22,855 |
| 2027-01-13 | 23,145 |
| 2027-01-14 | 21,737 |
| 2027-01-15 | 22,584 |
| 2027-01-16 | 26,633 |
| 2027-01-17 | 20,434 |
| 2027-01-18 | 24,723 |
| 2027-01-19 | 22,390 |
| 2027-01-20 | 23,078 |
| 2027-01-21 | 45,298 |
| 2027-01-22 | 28,417 |
| 2027-01-23 | 25,701 |
| 2027-01-24 | 25,012 |
| 2027-01-25 | 41,757 |
| 2027-01-26 | 63,268 |
| 2027-01-27 | 46,775 |
| 2027-01-28 | 49,071 |
| 2027-01-29 | 47,366 |
| 2027-01-30 | 26,373 |
| 2027-01-31 | 21,151 |
| 2027-02-01 | 23,043 |
| 2027-02-02 | 38,624 |
| 2027-02-03 | 13,492 |
| 2027-02-04 | 35,229 |
| 2027-02-05 | 262,873 |
| 2027-02-06 | 34,627 |
| 2027-02-07 | 34,043 |
| 2027-02-08 | 37,316 |
| 2027-02-09 | 31,132 |
| 2027-02-10 | 35,891 |
| 2027-02-11 | 50,874 |
| 2027-02-12 | 177,058 |
| 2027-02-13 | 36,113 |
| 2027-02-14 | 42,888 |
| 2027-02-15 | 34,987 |
| 2027-02-16 | 34,637 |
| 2027-02-17 | 43,351 |
| 2027-02-18 | 33,198 |
| 2027-02-19 | 32,597 |
| 2027-02-20 | 34,121 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
