# Workflow Health Dashboard

**Stand:** 2026-12-24 14:42 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 15
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-24 02:10 CET (Europe/Berlin) -> 2026-12-24 07:00 CET (Europe/Berlin) (290 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 71
- **Skip-Runs:** 123
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-24 02:10 CET (Europe/Berlin) -> 2026-12-24 07:00 CET (Europe/Berlin) (290 min = 4h 50min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 478
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 123

Letzte Watchdog-Eingriffe:
- 2026-12-24 07:00 CET (Europe/Berlin) (Run #51522561752, Laufzeit 27m 30s)
- 2026-12-24 09:03 CET (Europe/Berlin) (Run #51541646522, Laufzeit 3m 5s)
- 2026-12-24 09:59 CET (Europe/Berlin) (Run #51550757989, Laufzeit 22m 39s)
- 2026-12-24 12:02 CET (Europe/Berlin) (Run #51571255994, Laufzeit 14s)
- 2026-12-24 12:53 CET (Europe/Berlin) (Run #51579507402, Laufzeit 22m 52s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
