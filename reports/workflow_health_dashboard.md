# Workflow Health Dashboard

**Stand:** 2027-01-01 07:39 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 11 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 14
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 72
- **Skip-Runs:** 120
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 3
- **Groesste Lucke:** 2026-12-30 02:22 CET (Europe/Berlin) -> 2026-12-30 06:58 CET (Europe/Berlin) (276 min = 4h 36min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 432
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 129

Letzte Watchdog-Eingriffe:
- 2026-12-31 21:55 CET (Europe/Berlin) (Run #53036951306, Laufzeit 15s)
- 2026-12-31 23:00 CET (Europe/Berlin) (Run #53045055285, Laufzeit 13s)
- 2027-01-01 00:33 CET (Europe/Berlin) (Run #53056068255, Laufzeit 1m 12s)
- 2027-01-01 04:04 CET (Europe/Berlin) (Run #53079729365, Laufzeit 26m 26s)
- 2027-01-01 04:30 CET (Europe/Berlin) (Run #53082550788, Laufzeit 33m 15s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
