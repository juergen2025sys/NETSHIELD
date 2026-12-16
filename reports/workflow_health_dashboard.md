# Workflow Health Dashboard

**Stand:** 2026-12-16 09:29 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 11
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 58
- **Skip-Runs:** 85
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 10
- **Groesste Lucke:** 2026-12-12 01:55 CET (Europe/Berlin) -> 2026-12-12 07:18 CET (Europe/Berlin) (323 min = 5h 23min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 249
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 115

Letzte Watchdog-Eingriffe:
- 2026-12-16 02:02 CET (Europe/Berlin) (Run #49689073068, Laufzeit 9s)
- 2026-12-16 03:29 CET (Europe/Berlin) (Run #49701912820, Laufzeit 10s)
- 2026-12-16 04:59 CET (Europe/Berlin) (Run #49714571103, Laufzeit 22m 31s)
- 2026-12-16 07:01 CET (Europe/Berlin) (Run #49731242234, Laufzeit 10s)
- 2026-12-16 07:33 CET (Europe/Berlin) (Run #49735943270, Laufzeit 25m 30s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-09 17:19 CET (Europe/Berlin) - cancelled - Run #48347618806 (2m 40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
