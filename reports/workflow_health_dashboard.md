# Workflow Health Dashboard

**Stand:** 2026-12-24 23:46 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 11 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 13
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-24 02:10 CET (Europe/Berlin) -> 2026-12-24 07:00 CET (Europe/Berlin) (290 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 73
- **Skip-Runs:** 117
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-24 02:10 CET (Europe/Berlin) -> 2026-12-24 07:00 CET (Europe/Berlin) (290 min = 4h 50min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 472
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 121

Letzte Watchdog-Eingriffe:
- 2026-12-24 17:03 CET (Europe/Berlin) (Run #51620764375, Laufzeit 21m 58s)
- 2026-12-24 18:21 CET (Europe/Berlin) (Run #51633433483, Laufzeit 19s)
- 2026-12-24 20:09 CET (Europe/Berlin) (Run #51650077132, Laufzeit 29s)
- 2026-12-24 21:18 CET (Europe/Berlin) (Run #51660181599, Laufzeit 1m 11s)
- 2026-12-24 22:30 CET (Europe/Berlin) (Run #51670395432, Laufzeit 25m 1s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
