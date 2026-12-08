# Workflow Health Dashboard

**Stand:** 2026-12-08 19:07 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 8 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 12
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-08 07:49 CET (Europe/Berlin) -> 2026-12-08 12:17 CET (Europe/Berlin) (267 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 56
- **Skip-Runs:** 84
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 11
- **Groesste Lucke:** 2026-12-01 22:45 CET (Europe/Berlin) -> 2026-12-02 04:15 CET (Europe/Berlin) (329 min = 5h 29min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 229
- **Watchdog-Fehler:** 1
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 99

Letzte Watchdog-Eingriffe:
- 2026-12-08 09:38 CET (Europe/Berlin) (Run #48021583267, Laufzeit 10s)
- 2026-12-08 12:30 CET (Europe/Berlin) (Run #48050325407, Laufzeit 12s)
- 2026-12-08 13:28 CET (Europe/Berlin) (Run #48059969415, Laufzeit 20m 28s)
- 2026-12-08 17:06 CET (Europe/Berlin) (Run #48101709607, Laufzeit 21m 56s)
- 2026-12-08 17:09 CET (Europe/Berlin) (Run #48102395332, Laufzeit 9s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
