# Seen-DB Expiry Forecast

Lauf: 2026-12-18 20:39 CET (Europe/Berlin)
Gesamt: 11,425,951 IPs in seen_db.json (7,987,615 aktiv/180-Tage-Pfad, 3,438,336 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 153,218 |
| 8-14 Tage | 150,855 |
| 15-30 Tage | 383,616 |
| 31-60 Tage | 1,414,021 |
| 61-90 Tage | 1,481,861 |
| 91-180 Tage | 4,404,044 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,649,023 |
| 0-3 Tage | 28,499 |
| 4-7 Tage | 78,179 |
| 8-14 Tage | 421,694 |
| 15-30 Tage | 1,260,941 |

## Konkrete Ablauftermine, Watchlist-IPs, naechste 30 Tage

Tagesgenau, im Gegensatz zu den groben Zeitfenstern oben - damit sich der Anti-Churn-Fix (eingefrorene first-Daten bei erneutem Auftauchen, siehe state/watchlist_expired_history.json) konkret nachvollziehen laesst: Faellt die IP-Zahl an einem vorhergesagten Tag tatsaechlich, und bleibt sie danach unten (pruefbar zusaetzlich mit dem Job "verifikation" in dieser Datei, der aktiv auf Rueckkehrer prueft)?

| Datum | Anzahl IPs, die an diesem Tag ihre Erstsichtungs-Frist verlieren |
|---|---:|
| 2026-12-18 | 7,999 |
| 2026-12-19 | 1,586 |
| 2026-12-20 | 10,006 |
| 2026-12-21 | 8,908 |
| 2026-12-22 | 29,602 |
| 2026-12-23 | 14,610 |
| 2026-12-24 | 18,951 |
| 2026-12-25 | 15,016 |
| 2026-12-26 | 17,136 |
| 2026-12-27 | 28,444 |
| 2026-12-28 | 80,685 |
| 2026-12-29 | 31,784 |
| 2026-12-30 | 66,248 |
| 2026-12-31 | 53,043 |
| 2027-01-01 | 144,354 |
| 2027-01-02 | 58,464 |
| 2027-01-03 | 46,560 |
| 2027-01-04 | 63,915 |
| 2027-01-05 | 86,681 |
| 2027-01-06 | 124,563 |
| 2027-01-07 | 75,589 |
| 2027-01-08 | 106,243 |
| 2027-01-09 | 62,818 |
| 2027-01-10 | 63,907 |
| 2027-01-11 | 70,894 |
| 2027-01-12 | 36,879 |
| 2027-01-13 | 69,694 |
| 2027-01-14 | 143,411 |
| 2027-01-15 | 61,096 |
| 2027-01-16 | 61,459 |
| 2027-01-17 | 71,202 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,649,023** IPs. Brutto faellig in den naechsten 30 Tagen: **1,731,747**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **280,770**.

| Datum | Brutto faellig | Erwartet entfernt (mit Deckel) |
|---|---:|---:|
| 2026-12-18 | 7,999 | 100,000 |
| 2026-12-19 | 1,586 | 100,000 |
| 2026-12-20 | 10,006 | 100,000 |
| 2026-12-21 | 8,908 | 100,000 |
| 2026-12-22 | 29,602 | 100,000 |
| 2026-12-23 | 14,610 | 100,000 |
| 2026-12-24 | 18,951 | 100,000 |
| 2026-12-25 | 15,016 | 100,000 |
| 2026-12-26 | 17,136 | 100,000 |
| 2026-12-27 | 28,444 | 100,000 |
| 2026-12-28 | 80,685 | 100,000 |
| 2026-12-29 | 31,784 | 100,000 |
| 2026-12-30 | 66,248 | 100,000 |
| 2026-12-31 | 53,043 | 100,000 |
| 2027-01-01 | 144,354 | 100,000 |
| 2027-01-02 | 58,464 | 100,000 |
| 2027-01-03 | 46,560 | 100,000 |
| 2027-01-04 | 63,915 | 100,000 |
| 2027-01-05 | 86,681 | 100,000 |
| 2027-01-06 | 124,563 | 100,000 |
| 2027-01-07 | 75,589 | 100,000 |
| 2027-01-08 | 106,243 | 100,000 |
| 2027-01-09 | 62,818 | 100,000 |
| 2027-01-10 | 63,907 | 100,000 |
| 2027-01-11 | 70,894 | 100,000 |
| 2027-01-12 | 36,879 | 100,000 |
| 2027-01-13 | 69,694 | 100,000 |
| 2027-01-14 | 143,411 | 100,000 |
| 2027-01-15 | 61,096 | 100,000 |
| 2027-01-16 | 61,459 | 100,000 |
| 2027-01-17 | 71,202 | 100,000 |

> Hinweis: Der Rueckstau von 280,770 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

## Konkrete Ablauftermine, aktive IPs, naechste 60 Tage

Zeigt einzelne Tage mit ueberdurchschnittlich vielen gleichzeitig ablaufenden IPs (z.B. durch einen einmaligen Massenimport an einem bestimmten Tag vor 180 Tagen).

| Datum | Anzahl IPs, die an diesem Tag ihre Bestaetigung verlieren |
|---|---:|
| 2026-12-19 | 25,377 |
| 2026-12-20 | 14,173 |
| 2026-12-21 | 27,117 |
| 2026-12-22 | 23,890 |
| 2026-12-23 | 20,939 |
| 2026-12-24 | 20,256 |
| 2026-12-25 | 21,466 |
| 2026-12-26 | 17,669 |
| 2026-12-27 | 24,457 |
| 2026-12-28 | 21,563 |
| 2026-12-29 | 22,421 |
| 2026-12-30 | 26,340 |
| 2026-12-31 | 20,024 |
| 2027-01-01 | 18,381 |
| 2027-01-02 | 25,964 |
| 2027-01-03 | 14,682 |
| 2027-01-04 | 28,305 |
| 2027-01-05 | 22,234 |
| 2027-01-06 | 35,373 |
| 2027-01-07 | 23,821 |
| 2027-01-08 | 25,705 |
| 2027-01-09 | 21,477 |
| 2027-01-10 | 24,590 |
| 2027-01-11 | 24,007 |
| 2027-01-12 | 22,861 |
| 2027-01-13 | 23,154 |
| 2027-01-14 | 21,765 |
| 2027-01-15 | 22,591 |
| 2027-01-16 | 26,641 |
| 2027-01-17 | 20,446 |
| 2027-01-18 | 24,740 |
| 2027-01-19 | 22,398 |
| 2027-01-20 | 23,090 |
| 2027-01-21 | 45,319 |
| 2027-01-22 | 28,437 |
| 2027-01-23 | 25,721 |
| 2027-01-24 | 25,029 |
| 2027-01-25 | 41,773 |
| 2027-01-26 | 63,289 |
| 2027-01-27 | 46,788 |
| 2027-01-28 | 49,085 |
| 2027-01-29 | 47,378 |
| 2027-01-30 | 26,391 |
| 2027-01-31 | 21,164 |
| 2027-02-01 | 23,059 |
| 2027-02-02 | 38,648 |
| 2027-02-03 | 13,506 |
| 2027-02-04 | 35,252 |
| 2027-02-05 | 263,022 |
| 2027-02-06 | 34,666 |
| 2027-02-07 | 34,066 |
| 2027-02-08 | 37,347 |
| 2027-02-09 | 31,158 |
| 2027-02-10 | 35,912 |
| 2027-02-11 | 50,900 |
| 2027-02-12 | 177,113 |
| 2027-02-13 | 36,145 |
| 2027-02-14 | 42,918 |
| 2027-02-15 | 35,030 |
| 2027-02-16 | 34,677 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
