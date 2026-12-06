# Workflow Health Dashboard

**Stand:** 2026-12-06 08:19 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 19
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 59
- **Skip-Runs:** 55
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 12
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 211
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 75

Letzte Watchdog-Eingriffe:
- 2026-12-06 03:52 CET (Europe/Berlin) (Run #47600431518, Laufzeit 10s)
- 2026-12-06 04:19 CET (Europe/Berlin) (Run #47602630731, Laufzeit 16m 36s)
- 2026-12-06 06:36 CET (Europe/Berlin) (Run #47613905106, Laufzeit 12s)
- 2026-12-06 07:38 CET (Europe/Berlin) (Run #47618918935, Laufzeit 21m 53s)
- 2026-12-06 08:12 CET (Europe/Berlin) (Run #47621713298, Laufzeit 9s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
