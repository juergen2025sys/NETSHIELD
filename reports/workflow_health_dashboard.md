# Workflow Health Dashboard

**Stand:** 2026-12-03 07:59 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 7 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 1
- **Lucken (>210min zwischen echten Runs):** 2
  - 2026-12-02 16:19 CET (Europe/Berlin) -> 2026-12-02 20:55 CET (Europe/Berlin) (276 min)
  - 2026-12-02 23:16 CET (Europe/Berlin) -> 2026-12-03 03:49 CET (Europe/Berlin) (273 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 61
- **Skip-Runs:** 22
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 11
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 201
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 40

Letzte Watchdog-Eingriffe:
- 2026-12-02 09:21 CET (Europe/Berlin) (Run #46840535423, Laufzeit 15m 5s)
- 2026-12-02 12:13 CET (Europe/Berlin) (Run #46869032793, Laufzeit 21m 55s)
- 2026-12-02 20:55 CET (Europe/Berlin) (Run #46957549128, Laufzeit 16m 45s)
- 2026-12-02 22:58 CET (Europe/Berlin) (Run #46980139347, Laufzeit 17m 55s)
- 2026-12-03 05:28 CET (Europe/Berlin) (Run #47035519068, Laufzeit 19m 42s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
