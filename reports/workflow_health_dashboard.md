# Workflow Health Dashboard

**Stand:** 2026-12-26 22:42 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 8 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 22
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-26 02:24 CET (Europe/Berlin) -> 2026-12-26 06:46 CET (Europe/Berlin) (261 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 69
- **Skip-Runs:** 118
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-24 02:10 CET (Europe/Berlin) -> 2026-12-24 07:00 CET (Europe/Berlin) (290 min = 4h 50min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 453
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 121

Letzte Watchdog-Eingriffe:
- 2026-12-26 17:01 CET (Europe/Berlin) (Run #51972126022, Laufzeit 14s)
- 2026-12-26 19:02 CET (Europe/Berlin) (Run #51986739459, Laufzeit 12s)
- 2026-12-26 19:57 CET (Europe/Berlin) (Run #51993378574, Laufzeit 22s)
- 2026-12-26 20:52 CET (Europe/Berlin) (Run #52000027971, Laufzeit 14s)
- 2026-12-26 21:41 CET (Europe/Berlin) (Run #52005805059, Laufzeit 23m 34s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
