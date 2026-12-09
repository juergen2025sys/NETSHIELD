# Workflow Health Dashboard

**Stand:** 2026-12-09 12:06 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 7 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 11
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-08 23:31 CET (Europe/Berlin) -> 2026-12-09 03:52 CET (Europe/Berlin) (261 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 57
- **Skip-Runs:** 91
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 10
- **Groesste Lucke:** 2026-12-03 08:56 CET (Europe/Berlin) -> 2026-12-03 14:01 CET (Europe/Berlin) (305 min = 5h 5min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 239
- **Watchdog-Fehler:** 1
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 105

Letzte Watchdog-Eingriffe:
- 2026-12-09 01:01 CET (Europe/Berlin) (Run #48192185351, Laufzeit 11s)
- 2026-12-09 03:52 CET (Europe/Berlin) (Run #48216572656, Laufzeit 28m 14s)
- 2026-12-09 03:57 CET (Europe/Berlin) (Run #48217092709, Laufzeit 9s)
- 2026-12-09 05:53 CET (Europe/Berlin) (Run #48231816370, Laufzeit 11s)
- 2026-12-09 07:03 CET (Europe/Berlin) (Run #48240714126, Laufzeit 13s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
