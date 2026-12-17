# Workflow Health Dashboard

**Stand:** 2026-12-17 06:41 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 8 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 12
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 58
- **Skip-Runs:** 85
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 8
- **Groesste Lucke:** 2026-12-12 01:55 CET (Europe/Berlin) -> 2026-12-12 07:18 CET (Europe/Berlin) (323 min = 5h 23min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 272
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 111

Letzte Watchdog-Eingriffe:
- 2026-12-16 22:04 CET (Europe/Berlin) (Run #49904566514, Laufzeit 20m 59s)
- 2026-12-17 00:18 CET (Europe/Berlin) (Run #49930165579, Laufzeit 51s)
- 2026-12-17 00:56 CET (Europe/Berlin) (Run #49936406175, Laufzeit 40s)
- 2026-12-17 03:03 CET (Europe/Berlin) (Run #49956039352, Laufzeit 3m 27s)
- 2026-12-17 03:56 CET (Europe/Berlin) (Run #49963447426, Laufzeit 10s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-17 00:56 CET (Europe/Berlin) - cancelled - Run #49936406175 (40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
