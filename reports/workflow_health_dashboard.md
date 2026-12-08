# Workflow Health Dashboard

**Stand:** 2026-12-08 02:51 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 6 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 11
- **Lucken (>210min zwischen echten Runs):** 2
  - 2026-12-07 04:57 CET (Europe/Berlin) -> 2026-12-07 09:51 CET (Europe/Berlin) (294 min)
  - 2026-12-07 16:52 CET (Europe/Berlin) -> 2026-12-07 20:53 CET (Europe/Berlin) (241 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 54
- **Skip-Runs:** 76
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 12
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 225
- **Watchdog-Fehler:** 1
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 90

Letzte Watchdog-Eingriffe:
- 2026-12-07 18:11 CET (Europe/Berlin) (Run #47875794760, Laufzeit 16s)
- 2026-12-07 20:53 CET (Europe/Berlin) (Run #47904843234, Laufzeit 17m 8s)
- 2026-12-07 21:12 CET (Europe/Berlin) (Run #47908736559, Laufzeit 13s)
- 2026-12-08 00:09 CET (Europe/Berlin) (Run #47941511262, Laufzeit 18m 53s)
- 2026-12-08 00:11 CET (Europe/Berlin) (Run #47941949944, Laufzeit 10s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
