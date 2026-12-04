# Workflow Health Dashboard

**Stand:** 2026-12-04 21:43 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 8 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 15
- **Lucken (>210min zwischen echten Runs):** 2
  - 2026-12-03 23:08 CET (Europe/Berlin) -> 2026-12-04 03:01 CET (Europe/Berlin) (232 min)
  - 2026-12-04 10:49 CET (Europe/Berlin) -> 2026-12-04 14:26 CET (Europe/Berlin) (217 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 58
- **Skip-Runs:** 35
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 12
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 184
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 54

Letzte Watchdog-Eingriffe:
- 2026-12-04 16:06 CET (Europe/Berlin) (Run #47361184076, Laufzeit 17m 55s)
- 2026-12-04 16:08 CET (Europe/Berlin) (Run #47361406576, Laufzeit 9s)
- 2026-12-04 18:06 CET (Europe/Berlin) (Run #47383294130, Laufzeit 9s)
- 2026-12-04 19:29 CET (Europe/Berlin) (Run #47398222969, Laufzeit 18m 14s)
- 2026-12-04 19:32 CET (Europe/Berlin) (Run #47398896549, Laufzeit 10s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
