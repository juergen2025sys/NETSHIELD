# Workflow Health Dashboard

**Stand:** 2026-12-22 14:52 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 16
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-21 16:26 CET (Europe/Berlin) -> 2026-12-21 20:23 CET (Europe/Berlin) (236 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 72
- **Skip-Runs:** 121
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 5
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 457
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 127

Letzte Watchdog-Eingriffe:
- 2026-12-22 07:59 CET (Europe/Berlin) (Run #50995532526, Laufzeit 18m 19s)
- 2026-12-22 09:56 CET (Europe/Berlin) (Run #51016046825, Laufzeit 4m 2s)
- 2026-12-22 10:33 CET (Europe/Berlin) (Run #51023288238, Laufzeit 27m 19s)
- 2026-12-22 11:14 CET (Europe/Berlin) (Run #51031418362, Laufzeit 19s)
- 2026-12-22 13:16 CET (Europe/Berlin) (Run #51055046531, Laufzeit 2m 19s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
