# Workflow Health Dashboard

**Stand:** 2026-12-10 03:53 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 7 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 12
- **Lucken (>210min zwischen echten Runs):** 2
  - 2026-12-09 07:18 CET (Europe/Berlin) -> 2026-12-09 13:00 CET (Europe/Berlin) (341 min)
  - 2026-12-09 13:23 CET (Europe/Berlin) -> 2026-12-09 17:22 CET (Europe/Berlin) (239 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 58
- **Skip-Runs:** 99
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 10
- **Groesste Lucke:** 2026-12-09 07:18 CET (Europe/Berlin) -> 2026-12-09 13:00 CET (Europe/Berlin) (341 min = 5h 41min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 250
- **Watchdog-Fehler:** 1
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 114

Letzte Watchdog-Eingriffe:
- 2026-12-09 22:10 CET (Europe/Berlin) (Run #48406023692, Laufzeit 13s)
- 2026-12-09 22:37 CET (Europe/Berlin) (Run #48411155241, Laufzeit 17m 11s)
- 2026-12-09 23:07 CET (Europe/Berlin) (Run #48416719266, Laufzeit 11s)
- 2026-12-10 02:14 CET (Europe/Berlin) (Run #48446691469, Laufzeit 17m 6s)
- 2026-12-10 02:17 CET (Europe/Berlin) (Run #48447106793, Laufzeit 8s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-09 17:19 CET (Europe/Berlin) - cancelled - Run #48347618806 (2m 40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
