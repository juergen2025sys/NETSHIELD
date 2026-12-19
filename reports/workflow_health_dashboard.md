# Workflow Health Dashboard

**Stand:** 2026-12-19 22:10 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 11 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 20
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-19 02:12 CET (Europe/Berlin) -> 2026-12-19 05:54 CET (Europe/Berlin) (222 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 68
- **Skip-Runs:** 101
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 366
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 119

Letzte Watchdog-Eingriffe:
- 2026-12-19 16:44 CET (Europe/Berlin) (Run #50506653777, Laufzeit 56s)
- 2026-12-19 18:01 CET (Europe/Berlin) (Run #50514585235, Laufzeit 35s)
- 2026-12-19 18:15 CET (Europe/Berlin) (Run #50516008195, Laufzeit 10s)
- 2026-12-19 19:45 CET (Europe/Berlin) (Run #50525444869, Laufzeit 40s)
- 2026-12-19 19:52 CET (Europe/Berlin) (Run #50526216167, Laufzeit 17m 52s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
