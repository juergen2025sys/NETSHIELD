# Workflow Health Dashboard

**Stand:** 2026-12-05 21:20 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 17
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-05 05:09 CET (Europe/Berlin) -> 2026-12-05 08:59 CET (Europe/Berlin) (230 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 59
- **Skip-Runs:** 49
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 12
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 208
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 68

Letzte Watchdog-Eingriffe:
- 2026-12-05 14:44 CET (Europe/Berlin) (Run #47526618171, Laufzeit 9s)
- 2026-12-05 16:43 CET (Europe/Berlin) (Run #47537818998, Laufzeit 16m 55s)
- 2026-12-05 17:10 CET (Europe/Berlin) (Run #47540394050, Laufzeit 12s)
- 2026-12-05 18:04 CET (Europe/Berlin) (Run #47545676252, Laufzeit 9s)
- 2026-12-05 19:37 CET (Europe/Berlin) (Run #47554826782, Laufzeit 8s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
