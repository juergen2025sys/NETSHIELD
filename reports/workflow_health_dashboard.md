# Workflow Health Dashboard

**Stand:** 2027-01-02 06:56 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 16
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 71
- **Skip-Runs:** 119
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 2
- **Groesste Lucke:** 2026-12-30 02:22 CET (Europe/Berlin) -> 2026-12-30 06:58 CET (Europe/Berlin) (276 min = 4h 36min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 428
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 127

Letzte Watchdog-Eingriffe:
- 2027-01-01 23:45 CET (Europe/Berlin) (Run #53211463921, Laufzeit 24m 27s)
- 2027-01-02 00:45 CET (Europe/Berlin) (Run #53218257976, Laufzeit 12s)
- 2027-01-02 01:41 CET (Europe/Berlin) (Run #53224493683, Laufzeit 20m 17s)
- 2027-01-02 02:17 CET (Europe/Berlin) (Run #53228360564, Laufzeit 33s)
- 2027-01-02 03:57 CET (Europe/Berlin) (Run #53238893435, Laufzeit 11s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
