# Workflow Health Dashboard

**Stand:** 2026-12-19 17:56 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 12 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 20
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-19 02:12 CET (Europe/Berlin) -> 2026-12-19 05:54 CET (Europe/Berlin) (222 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 68
- **Skip-Runs:** 99
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 354
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 118

Letzte Watchdog-Eingriffe:
- 2026-12-19 13:18 CET (Europe/Berlin) (Run #50486484565, Laufzeit 17s)
- 2026-12-19 13:43 CET (Europe/Berlin) (Run #50488831671, Laufzeit 16m 57s)
- 2026-12-19 14:12 CET (Europe/Berlin) (Run #50491618677, Laufzeit 16s)
- 2026-12-19 15:46 CET (Europe/Berlin) (Run #50500804115, Laufzeit 33s)
- 2026-12-19 16:44 CET (Europe/Berlin) (Run #50506653777, Laufzeit 56s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
