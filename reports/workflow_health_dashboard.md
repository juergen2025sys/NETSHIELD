# Workflow Health Dashboard

**Stand:** 2026-12-22 01:25 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 18
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-21 16:26 CET (Europe/Berlin) -> 2026-12-21 20:23 CET (Europe/Berlin) (236 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 70
- **Skip-Runs:** 117
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 5
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 443
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 124

Letzte Watchdog-Eingriffe:
- 2026-12-21 20:23 CET (Europe/Berlin) (Run #50879717240, Laufzeit 17m 23s)
- 2026-12-21 22:07 CET (Europe/Berlin) (Run #50899222254, Laufzeit 14s)
- 2026-12-21 22:42 CET (Europe/Berlin) (Run #50905976432, Laufzeit 18m 55s)
- 2026-12-21 23:14 CET (Europe/Berlin) (Run #50911986407, Laufzeit 36s)
- 2026-12-22 00:06 CET (Europe/Berlin) (Run #50921456287, Laufzeit 15s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
