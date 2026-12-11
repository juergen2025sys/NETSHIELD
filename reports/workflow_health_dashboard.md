# Workflow Health Dashboard

**Stand:** 2026-12-11 15:55 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 7 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 14
- **Lucken (>210min zwischen echten Runs):** 2
  - 2026-12-10 20:20 CET (Europe/Berlin) -> 2026-12-10 23:55 CET (Europe/Berlin) (214 min)
  - 2026-12-11 00:19 CET (Europe/Berlin) -> 2026-12-11 04:46 CET (Europe/Berlin) (266 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 58
- **Skip-Runs:** 105
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 11
- **Groesste Lucke:** 2026-12-09 07:18 CET (Europe/Berlin) -> 2026-12-09 13:00 CET (Europe/Berlin) (341 min = 5h 41min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 283
- **Watchdog-Fehler:** 1
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 118

Letzte Watchdog-Eingriffe:
- 2026-12-11 10:48 CET (Europe/Berlin) (Run #48757609978, Laufzeit 10s)
- 2026-12-11 11:01 CET (Europe/Berlin) (Run #48759674212, Laufzeit 18m 19s)
- 2026-12-11 12:23 CET (Europe/Berlin) (Run #48772584442, Laufzeit 10s)
- 2026-12-11 14:10 CET (Europe/Berlin) (Run #48789337824, Laufzeit 9s)
- 2026-12-11 14:25 CET (Europe/Berlin) (Run #48791813781, Laufzeit 20m 2s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-09 17:19 CET (Europe/Berlin) - cancelled - Run #48347618806 (2m 40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
