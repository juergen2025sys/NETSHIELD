# Seen-DB Expiry Forecast

Lauf: 2026-12-09 17:21 CET (Europe/Berlin)
Gesamt: 11,282,367 IPs in seen_db.json (7,771,262 aktiv/180-Tage-Pfad, 3,511,105 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 166,237 |
| 8-14 Tage | 158,844 |
| 15-30 Tage | 369,165 |
| 31-60 Tage | 1,141,675 |
| 61-90 Tage | 1,419,226 |
| 91-180 Tage | 4,516,115 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 2,305,472 |
| 0-3 Tage | 21,815 |
| 4-7 Tage | 25,207 |
| 8-14 Tage | 81,468 |
| 15-30 Tage | 1,077,143 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-09 | 8,972 |
| 2026-12-10 | 5,707 |
| 2026-12-11 | 4,584 |
| 2026-12-12 | 2,552 |
| 2026-12-13 | 2,956 |
| 2026-12-14 | 7,289 |
| 2026-12-15 | 7,775 |
| 2026-12-16 | 7,187 |
| 2026-12-17 | 7,582 |
| 2026-12-18 | 9,020 |
| 2026-12-19 | 1,595 |
| 2026-12-20 | 10,023 |
| 2026-12-21 | 8,942 |
| 2026-12-22 | 29,664 |
| 2026-12-23 | 14,642 |
| 2026-12-24 | 18,998 |
| 2026-12-25 | 15,055 |
| 2026-12-26 | 17,680 |
| 2026-12-27 | 28,487 |
| 2026-12-28 | 80,885 |
| 2026-12-29 | 31,866 |
| 2026-12-30 | 66,392 |
| 2026-12-31 | 53,194 |
| 2027-01-01 | 144,554 |
| 2027-01-02 | 58,566 |
| 2027-01-03 | 46,666 |
| 2027-01-04 | 64,335 |
| 2027-01-05 | 87,209 |
| 2027-01-06 | 125,110 |
| 2027-01-07 | 75,867 |
| 2027-01-08 | 106,717 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **2,305,472** IPs. Brutto faellig in den naechsten 30 Tagen: **1,150,071**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **355,543**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-09 | 8,972 | 100,000 |
| 2026-12-10 | 5,707 | 100,000 |
| 2026-12-11 | 4,584 | 100,000 |
| 2026-12-12 | 2,552 | 100,000 |
| 2026-12-13 | 2,956 | 100,000 |
| 2026-12-14 | 7,289 | 100,000 |
| 2026-12-15 | 7,775 | 100,000 |
| 2026-12-16 | 7,187 | 100,000 |
| 2026-12-17 | 7,582 | 100,000 |
| 2026-12-18 | 9,020 | 100,000 |
| 2026-12-19 | 1,595 | 100,000 |
| 2026-12-20 | 10,023 | 100,000 |
| 2026-12-21 | 8,942 | 100,000 |
| 2026-12-22 | 29,664 | 100,000 |
| 2026-12-23 | 14,642 | 100,000 |
| 2026-12-24 | 18,998 | 100,000 |
| 2026-12-25 | 15,055 | 100,000 |
| 2026-12-26 | 17,680 | 100,000 |
| 2026-12-27 | 28,487 | 100,000 |
| 2026-12-28 | 80,885 | 100,000 |
| 2026-12-29 | 31,866 | 100,000 |
| 2026-12-30 | 66,392 | 100,000 |
| 2026-12-31 | 53,194 | 100,000 |
| 2027-01-01 | 144,554 | 100,000 |
| 2027-01-02 | 58,566 | 100,000 |
| 2027-01-03 | 46,666 | 100,000 |
| 2027-01-04 | 64,335 | 100,000 |
| 2027-01-05 | 87,209 | 100,000 |
| 2027-01-06 | 125,110 | 100,000 |
| 2027-01-07 | 75,867 | 100,000 |
| 2027-01-08 | 106,717 | 100,000 |

> Hinweis: Der Rueckstau von 355,543 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-10 | 24,941 |
| 2026-12-11 | 27,589 |
| 2026-12-12 | 24,221 |
| 2026-12-13 | 23,667 |
| 2026-12-14 | 23,286 |
| 2026-12-15 | 26,048 |
| 2026-12-16 | 16,485 |
| 2026-12-17 | 24,842 |
| 2026-12-18 | 22,361 |
| 2026-12-19 | 25,410 |
| 2026-12-20 | 14,189 |
| 2026-12-21 | 27,150 |
| 2026-12-22 | 23,920 |
| 2026-12-23 | 20,972 |
| 2026-12-24 | 20,283 |
| 2026-12-25 | 21,497 |
| 2026-12-26 | 17,685 |
| 2026-12-27 | 24,498 |
| 2026-12-28 | 21,596 |
| 2026-12-29 | 22,446 |
| 2026-12-30 | 26,377 |
| 2026-12-31 | 20,054 |
| 2027-01-01 | 18,406 |
| 2027-01-02 | 25,991 |
| 2027-01-03 | 14,710 |
| 2027-01-04 | 28,345 |
| 2027-01-05 | 22,269 |
| 2027-01-06 | 35,430 |
| 2027-01-07 | 23,849 |
| 2027-01-08 | 25,729 |
| 2027-01-09 | 21,501 |
| 2027-01-10 | 24,620 |
| 2027-01-11 | 24,034 |
| 2027-01-12 | 22,886 |
| 2027-01-13 | 23,194 |
| 2027-01-14 | 21,793 |
| 2027-01-15 | 22,641 |
| 2027-01-16 | 26,678 |
| 2027-01-17 | 20,468 |
| 2027-01-18 | 24,779 |
| 2027-01-19 | 22,434 |
| 2027-01-20 | 23,117 |
| 2027-01-21 | 45,386 |
| 2027-01-22 | 28,475 |
| 2027-01-23 | 25,769 |
| 2027-01-24 | 25,064 |
| 2027-01-25 | 41,801 |
| 2027-01-26 | 63,333 |
| 2027-01-27 | 46,821 |
| 2027-01-28 | 49,126 |
| 2027-01-29 | 47,409 |
| 2027-01-30 | 26,438 |
| 2027-01-31 | 21,192 |
| 2027-02-01 | 23,090 |
| 2027-02-02 | 38,679 |
| 2027-02-03 | 13,521 |
| 2027-02-04 | 35,299 |
| 2027-02-05 | 263,260 |
| 2027-02-06 | 34,734 |
| 2027-02-07 | 34,133 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
