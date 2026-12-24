# Workflow Health Dashboard

**Stand:** 2026-12-24 06:55 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 8 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 16
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 71
- **Skip-Runs:** 126
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 5
- **Groesste Lucke:** 2026-12-18 01:08 CET (Europe/Berlin) -> 2026-12-18 05:30 CET (Europe/Berlin) (262 min = 4h 22min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 480
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 126

Letzte Watchdog-Eingriffe:
- 2026-12-23 22:15 CET (Europe/Berlin) (Run #51439905320, Laufzeit 2m 2s)
- 2026-12-23 23:54 CET (Europe/Berlin) (Run #51457931462, Laufzeit 18m 24s)
- 2026-12-24 01:28 CET (Europe/Berlin) (Run #51473217029, Laufzeit 14s)
- 2026-12-24 01:44 CET (Europe/Berlin) (Run #51475817999, Laufzeit 25m 41s)
- 2026-12-24 03:14 CET (Europe/Berlin) (Run #51489547224, Laufzeit 12s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
