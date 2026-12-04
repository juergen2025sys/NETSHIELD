# Workflow Health Dashboard

**Stand:** 2026-12-04 08:49 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 7 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 10
- **Lucken (>210min zwischen echten Runs):** 2
  - 2026-12-03 08:56 CET (Europe/Berlin) -> 2026-12-03 14:01 CET (Europe/Berlin) (305 min)
  - 2026-12-03 23:08 CET (Europe/Berlin) -> 2026-12-04 03:01 CET (Europe/Berlin) (232 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 60
- **Skip-Runs:** 28
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 11
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 185
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 48

Letzte Watchdog-Eingriffe:
- 2026-12-04 03:02 CET (Europe/Berlin) (Run #47248518334, Laufzeit 9s)
- 2026-12-04 06:00 CET (Europe/Berlin) (Run #47270659783, Laufzeit 9s)
- 2026-12-04 07:29 CET (Europe/Berlin) (Run #47281703493, Laufzeit 19m 5s)
- 2026-12-04 07:32 CET (Europe/Berlin) (Run #47282131049, Laufzeit 10s)
- 2026-12-04 07:52 CET (Europe/Berlin) (Run #47284787940, Laufzeit 9s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
