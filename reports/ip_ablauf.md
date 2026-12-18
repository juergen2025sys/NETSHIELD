# Seen-DB Expiry Forecast

Lauf: 2026-12-19 00:31 CET (Europe/Berlin)
Gesamt: 11,432,575 IPs in seen_db.json (7,992,345 aktiv/180-Tage-Pfad, 3,440,230 Watchlist/30-Tage-Pfad)

## Aktive IPs (180-Tage-Fenster) – wann faellt die Bestaetigung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig (Cleanup-Pass sollte das entfernen) | 0 |
| 0-7 Tage | 153,218 |
| 8-14 Tage | 150,854 |
| 15-30 Tage | 383,608 |
| 31-60 Tage | 1,414,000 |
| 61-90 Tage | 1,481,839 |
| 91-180 Tage | 4,408,826 |

## Watchlist-IPs (30-Tage-Fenster) – wann faellt die Erstsichtung aus?

| Zeitfenster | Anzahl IPs |
|---|---:|
| bereits ueberfaellig | 1,649,102 |
| 0-3 Tage | 28,499 |
| 4-7 Tage | 78,179 |
| 8-14 Tage | 421,688 |
| 15-30 Tage | 1,262,762 |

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
| 2026-12-29 | 31,783 |
| 2026-12-30 | 66,245 |
| 2026-12-31 | 53,042 |
| 2027-01-01 | 144,353 |
| 2027-01-02 | 58,463 |
| 2027-01-03 | 46,559 |
| 2027-01-04 | 63,915 |
| 2027-01-05 | 86,681 |
| 2027-01-06 | 124,563 |
| 2027-01-07 | 75,587 |
| 2027-01-08 | 106,243 |
| 2027-01-09 | 62,814 |
| 2027-01-10 | 63,905 |
| 2027-01-11 | 70,891 |
| 2027-01-12 | 36,876 |
| 2027-01-13 | 69,691 |
| 2027-01-14 | 143,404 |
| 2027-01-15 | 61,094 |
| 2027-01-16 | 61,452 |
| 2027-01-17 | 71,192 |

## Erwartete tatsaechliche Watchlist-Entfernungen (mit Tagesdeckel)

update_combined_blacklist.yml entfernt ueber die 30-Tage-Regel hoechstens **100,000 IPs pro Kalendertag** (FIX WATCHLIST-DAILY-CAP, 31.08.2026). Ueberzaehlige Kandidaten bleiben in seen_db und ruecken nach hinten - es geht nichts verloren, der Abbau wird nur gestreckt. Die rechte Spalte ist deshalb die realistische Erwartung, gegen die der Job "verifikation" prueft.

Bereits ueberfaelliger Rueckstau zu Beginn: **1,649,102** IPs. Brutto faellig in den naechsten 30 Tagen: **1,731,696**, davon im selben Fenster tatsaechlich entfernbar: **3,100,000**. Verbleibender Rueckstau am Fensterende: **280,798**.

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
| 2026-12-29 | 31,783 | 100,000 |
| 2026-12-30 | 66,245 | 100,000 |
| 2026-12-31 | 53,042 | 100,000 |
| 2027-01-01 | 144,353 | 100,000 |
| 2027-01-02 | 58,463 | 100,000 |
| 2027-01-03 | 46,559 | 100,000 |
| 2027-01-04 | 63,915 | 100,000 |
| 2027-01-05 | 86,681 | 100,000 |
| 2027-01-06 | 124,563 | 100,000 |
| 2027-01-07 | 75,587 | 100,000 |
| 2027-01-08 | 106,243 | 100,000 |
| 2027-01-09 | 62,814 | 100,000 |
| 2027-01-10 | 63,905 | 100,000 |
| 2027-01-11 | 70,891 | 100,000 |
| 2027-01-12 | 36,876 | 100,000 |
| 2027-01-13 | 69,691 | 100,000 |
| 2027-01-14 | 143,404 | 100,000 |
| 2027-01-15 | 61,094 | 100,000 |
| 2027-01-16 | 61,452 | 100,000 |
| 2027-01-17 | 71,192 | 100,000 |

> Hinweis: Der Rueckstau von 280,798 IPs waechst schneller, als der Tagesdeckel ihn abbauen kann. Bei dauerhaftem Trend WATCHLIST_DAILY_CAP in update_combined_blacklist.yml anheben.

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
| 2026-12-29 | 22,420 |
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
| 2027-01-13 | 23,153 |
| 2027-01-14 | 21,763 |
| 2027-01-15 | 22,591 |
| 2027-01-16 | 26,638 |
| 2027-01-17 | 20,444 |
| 2027-01-18 | 24,739 |
| 2027-01-19 | 22,397 |
| 2027-01-20 | 23,090 |
| 2027-01-21 | 45,319 |
| 2027-01-22 | 28,437 |
| 2027-01-23 | 25,721 |
| 2027-01-24 | 25,029 |
| 2027-01-25 | 41,773 |
| 2027-01-26 | 63,289 |
| 2027-01-27 | 46,788 |
| 2027-01-28 | 49,085 |
| 2027-01-29 | 47,377 |
| 2027-01-30 | 26,391 |
| 2027-01-31 | 21,164 |
| 2027-02-01 | 23,059 |
| 2027-02-02 | 38,647 |
| 2027-02-03 | 13,506 |
| 2027-02-04 | 35,251 |
| 2027-02-05 | 263,016 |
| 2027-02-06 | 34,664 |
| 2027-02-07 | 34,066 |
| 2027-02-08 | 37,347 |
| 2027-02-09 | 31,157 |
| 2027-02-10 | 35,911 |
| 2027-02-11 | 50,899 |
| 2027-02-12 | 177,112 |
| 2027-02-13 | 36,143 |
| 2027-02-14 | 42,918 |
| 2027-02-15 | 35,028 |
| 2027-02-16 | 34,677 |

## Ledger-Konsistenz (gegen aktuelle seen_db geprüft)

✅ Keine Inkonsistenzen - eingefrorene Active-IP-Adressen bleiben komplett aus seen_db/COMB draussen, solange keine echte starke Neubestätigung (2+ HQ-Familien) den Ledger-Eintrag freigibt.

*Hinweis: Seit dem 21.09.2026 gilt fuer den Active/180T-Pfad ein harter Wiedereintrittsschutz: schwache Evidenz darf keine eingefrorene IP mehr in die COMB/Watchlist zurueckbringen. Erst 2+ unabhaengige HQ-Familien am selben Tag erlauben einen echten Wiedereintritt.*
