# Workflow Health Dashboard

**Stand:** 2026-12-05 08:32 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 16
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-04 10:49 CET (Europe/Berlin) -> 2026-12-04 14:26 CET (Europe/Berlin) (217 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 60
- **Skip-Runs:** 39
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 11
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 183
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 60

Letzte Watchdog-Eingriffe:
- 2026-12-04 23:55 CET (Europe/Berlin) (Run #47442352912, Laufzeit 11s)
- 2026-12-05 01:49 CET (Europe/Berlin) (Run #47457097853, Laufzeit 16m 18s)
- 2026-12-05 01:52 CET (Europe/Berlin) (Run #47457493430, Laufzeit 10s)
- 2026-12-05 04:15 CET (Europe/Berlin) (Run #47472223277, Laufzeit 8s)
- 2026-12-05 04:47 CET (Europe/Berlin) (Run #47475195409, Laufzeit 21m 25s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
