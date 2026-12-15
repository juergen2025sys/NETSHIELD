# Workflow Health Dashboard

**Stand:** 2026-12-15 14:52 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 8 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 10
- **Lucken (>210min zwischen echten Runs):** 2
  - 2026-12-14 16:56 CET (Europe/Berlin) -> 2026-12-14 20:48 CET (Europe/Berlin) (232 min)
  - 2026-12-14 23:08 CET (Europe/Berlin) -> 2026-12-15 02:59 CET (Europe/Berlin) (231 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 56
- **Skip-Runs:** 85
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 12
- **Groesste Lucke:** 2026-12-09 07:18 CET (Europe/Berlin) -> 2026-12-09 13:00 CET (Europe/Berlin) (341 min = 5h 41min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 244
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 111

Letzte Watchdog-Eingriffe:
- 2026-12-15 05:14 CET (Europe/Berlin) (Run #49461443084, Laufzeit 9s)
- 2026-12-15 06:31 CET (Europe/Berlin) (Run #49471707265, Laufzeit 11s)
- 2026-12-15 08:57 CET (Europe/Berlin) (Run #49492660184, Laufzeit 28m 11s)
- 2026-12-15 11:45 CET (Europe/Berlin) (Run #49521857853, Laufzeit 1m 36s)
- 2026-12-15 14:03 CET (Europe/Berlin) (Run #49546494834, Laufzeit 2m 37s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-09 17:19 CET (Europe/Berlin) - cancelled - Run #48347618806 (2m 40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
