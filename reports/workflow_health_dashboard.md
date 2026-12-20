# Workflow Health Dashboard

**Stand:** 2026-12-20 12:59 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 18
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-20 01:30 CET (Europe/Berlin) -> 2026-12-20 05:44 CET (Europe/Berlin) (253 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 69
- **Skip-Runs:** 104
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 390
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 119

Letzte Watchdog-Eingriffe:
- 2026-12-20 05:53 CET (Europe/Berlin) (Run #50583009900, Laufzeit 31s)
- 2026-12-20 07:48 CET (Europe/Berlin) (Run #50593059793, Laufzeit 1m 17s)
- 2026-12-20 09:16 CET (Europe/Berlin) (Run #50600826668, Laufzeit 20m 59s)
- 2026-12-20 11:14 CET (Europe/Berlin) (Run #50612060263, Laufzeit 17m 26s)
- 2026-12-20 11:17 CET (Europe/Berlin) (Run #50612420151, Laufzeit 15s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
