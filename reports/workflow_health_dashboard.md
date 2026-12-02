# Workflow Health Dashboard

**Stand:** 2026-12-02 03:05 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 5 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 1
- **Lucken (>210min zwischen echten Runs):** 2
  - 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min)
  - 2026-12-01 17:11 CET (Europe/Berlin) -> 2026-12-01 22:27 CET (Europe/Berlin) (316 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 63
- **Skip-Runs:** 27
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 9
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 220
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 44

Letzte Watchdog-Eingriffe:
- 2026-11-30 19:30 CET (Europe/Berlin) (Run #46485069567, Laufzeit 21m 32s)
- 2026-11-30 20:39 CET (Europe/Berlin) (Run #46497704454, Laufzeit 20m 36s)
- 2026-12-01 03:52 CET (Europe/Berlin) (Run #46564402623, Laufzeit 17m 55s)
- 2026-12-01 13:05 CET (Europe/Berlin) (Run #46642688115, Laufzeit 25m 21s)
- 2026-12-01 22:27 CET (Europe/Berlin) (Run #46749087260, Laufzeit 17m 50s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-11-25 16:58 CET (Europe/Berlin) - failure - Run #45650104889 (18m 18s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
