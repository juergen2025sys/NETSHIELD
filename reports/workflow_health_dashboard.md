# Workflow Health Dashboard

**Stand:** 2026-12-25 06:48 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 14
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 72
- **Skip-Runs:** 119
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 5
- **Groesste Lucke:** 2026-12-24 02:10 CET (Europe/Berlin) -> 2026-12-24 07:00 CET (Europe/Berlin) (290 min = 4h 50min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 469
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 121

Letzte Watchdog-Eingriffe:
- 2026-12-24 22:30 CET (Europe/Berlin) (Run #51670395432, Laufzeit 25m 1s)
- 2026-12-25 00:01 CET (Europe/Berlin) (Run #51682762148, Laufzeit 16s)
- 2026-12-25 00:57 CET (Europe/Berlin) (Run #51690078455, Laufzeit 39s)
- 2026-12-25 02:44 CET (Europe/Berlin) (Run #51703990540, Laufzeit 26s)
- 2026-12-25 04:00 CET (Europe/Berlin) (Run #51713528531, Laufzeit 59s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
