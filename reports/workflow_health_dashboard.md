# Workflow Health Dashboard

**Stand:** 2026-12-23 23:50 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 8 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 16
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-23 02:43 CET (Europe/Berlin) -> 2026-12-23 06:48 CET (Europe/Berlin) (244 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 72
- **Skip-Runs:** 126
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 478
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 127

Letzte Watchdog-Eingriffe:
- 2026-12-23 16:40 CET (Europe/Berlin) (Run #51371595998, Laufzeit 22m 23s)
- 2026-12-23 17:16 CET (Europe/Berlin) (Run #51379291058, Laufzeit 36s)
- 2026-12-23 19:06 CET (Europe/Berlin) (Run #51402483334, Laufzeit 16s)
- 2026-12-23 20:05 CET (Europe/Berlin) (Run #51414481440, Laufzeit 29m 16s)
- 2026-12-23 22:15 CET (Europe/Berlin) (Run #51439905320, Laufzeit 2m 2s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
