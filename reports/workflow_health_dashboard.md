# Workflow Health Dashboard

**Stand:** 2026-12-25 14:34 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 16
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-25 02:39 CET (Europe/Berlin) -> 2026-12-25 06:51 CET (Europe/Berlin) (252 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 73
- **Skip-Runs:** 118
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-24 02:10 CET (Europe/Berlin) -> 2026-12-24 07:00 CET (Europe/Berlin) (290 min = 4h 50min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 465
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 122

Letzte Watchdog-Eingriffe:
- 2026-12-25 09:16 CET (Europe/Berlin) (Run #51753777791, Laufzeit 57s)
- 2026-12-25 09:51 CET (Europe/Berlin) (Run #51758285560, Laufzeit 24m 34s)
- 2026-12-25 10:08 CET (Europe/Berlin) (Run #51760446654, Laufzeit 14s)
- 2026-12-25 12:13 CET (Europe/Berlin) (Run #51776023260, Laufzeit 13s)
- 2026-12-25 13:53 CET (Europe/Berlin) (Run #51788090430, Laufzeit 3m 1s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
