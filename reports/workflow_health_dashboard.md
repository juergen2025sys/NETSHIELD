# Workflow Health Dashboard

**Stand:** 2026-12-20 22:29 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 19
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-20 01:30 CET (Europe/Berlin) -> 2026-12-20 05:44 CET (Europe/Berlin) (253 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 68
- **Skip-Runs:** 110
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 409
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 121

Letzte Watchdog-Eingriffe:
- 2026-12-20 17:03 CET (Europe/Berlin) (Run #50647720467, Laufzeit 29m 28s)
- 2026-12-20 19:10 CET (Europe/Berlin) (Run #50661278924, Laufzeit 1m 29s)
- 2026-12-20 20:59 CET (Europe/Berlin) (Run #50672816820, Laufzeit 13s)
- 2026-12-20 21:09 CET (Europe/Berlin) (Run #50673949582, Laufzeit 15s)
- 2026-12-20 22:29 CET (Europe/Berlin) (Run #50682366889, Laufzeit 12s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
