# Workflow Health Dashboard

**Stand:** 2026-12-19 05:58 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 19
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 64
- **Skip-Runs:** 94
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-12 10:52 CET (Europe/Berlin) -> 2026-12-12 15:54 CET (Europe/Berlin) (302 min = 5h 2min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 338
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 113

Letzte Watchdog-Eingriffe:
- 2026-12-18 21:21 CET (Europe/Berlin) (Run #50380767843, Laufzeit 1m 58s)
- 2026-12-18 23:22 CET (Europe/Berlin) (Run #50400836538, Laufzeit 29s)
- 2026-12-19 00:47 CET (Europe/Berlin) (Run #50413053032, Laufzeit 17s)
- 2026-12-19 02:05 CET (Europe/Berlin) (Run #50422780371, Laufzeit 14s)
- 2026-12-19 03:46 CET (Europe/Berlin) (Run #50433659246, Laufzeit 15s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
