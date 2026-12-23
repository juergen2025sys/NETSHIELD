# Workflow Health Dashboard

**Stand:** 2026-12-23 14:36 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 8 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 14
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-23 02:43 CET (Europe/Berlin) -> 2026-12-23 06:48 CET (Europe/Berlin) (244 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 71
- **Skip-Runs:** 123
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 479
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 125

Letzte Watchdog-Eingriffe:
- 2026-12-23 06:56 CET (Europe/Berlin) (Run #51260793181, Laufzeit 14s)
- 2026-12-23 08:55 CET (Europe/Berlin) (Run #51280764724, Laufzeit 24s)
- 2026-12-23 09:55 CET (Europe/Berlin) (Run #51291754558, Laufzeit 23m 6s)
- 2026-12-23 11:44 CET (Europe/Berlin) (Run #51312597595, Laufzeit 39s)
- 2026-12-23 14:36 CET (Europe/Berlin) (Run #51345576700, Laufzeit 0s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
