# Workflow Health Dashboard

**Stand:** 2026-12-17 13:52 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 15
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-17 03:07 CET (Europe/Berlin) -> 2026-12-17 06:38 CET (Europe/Berlin) (210 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 60
- **Skip-Runs:** 87
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 8
- **Groesste Lucke:** 2026-12-12 01:55 CET (Europe/Berlin) -> 2026-12-12 07:18 CET (Europe/Berlin) (323 min = 5h 23min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 280
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 113

Letzte Watchdog-Eingriffe:
- 2026-12-17 08:08 CET (Europe/Berlin) (Run #49997993161, Laufzeit 52s)
- 2026-12-17 09:32 CET (Europe/Berlin) (Run #50011066738, Laufzeit 10s)
- 2026-12-17 10:23 CET (Europe/Berlin) (Run #50019913780, Laufzeit 21m 29s)
- 2026-12-17 12:25 CET (Europe/Berlin) (Run #50041845816, Laufzeit 1m 18s)
- 2026-12-17 13:51 CET (Europe/Berlin) (Run #50057142263, Laufzeit 13s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
