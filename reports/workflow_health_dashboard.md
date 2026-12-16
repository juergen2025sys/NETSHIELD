# Workflow Health Dashboard

**Stand:** 2026-12-16 21:59 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 12
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 58
- **Skip-Runs:** 86
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 9
- **Groesste Lucke:** 2026-12-12 01:55 CET (Europe/Berlin) -> 2026-12-12 07:18 CET (Europe/Berlin) (323 min = 5h 23min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 263
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 113

Letzte Watchdog-Eingriffe:
- 2026-12-16 10:24 CET (Europe/Berlin) (Run #49763518837, Laufzeit 12s)
- 2026-12-16 13:04 CET (Europe/Berlin) (Run #49792294725, Laufzeit 10s)
- 2026-12-16 16:02 CET (Europe/Berlin) (Run #49827167756, Laufzeit 32m 47s)
- 2026-12-16 18:20 CET (Europe/Berlin) (Run #49857771646, Laufzeit 10s)
- 2026-12-16 18:52 CET (Europe/Berlin) (Run #49864675775, Laufzeit 22m 5s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
