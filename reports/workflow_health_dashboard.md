# Workflow Health Dashboard

**Stand:** 2026-12-13 22:21 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 10
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-12 23:38 CET (Europe/Berlin) -> 2026-12-13 03:20 CET (Europe/Berlin) (222 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 53
- **Skip-Runs:** 88
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 13
- **Groesste Lucke:** 2026-12-09 07:18 CET (Europe/Berlin) -> 2026-12-09 13:00 CET (Europe/Berlin) (341 min = 5h 41min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 244
- **Watchdog-Fehler:** 1
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 108

Letzte Watchdog-Eingriffe:
- 2026-12-13 16:13 CET (Europe/Berlin) (Run #49126292822, Laufzeit 52s)
- 2026-12-13 17:00 CET (Europe/Berlin) (Run #49131287868, Laufzeit 18m 34s)
- 2026-12-13 17:05 CET (Europe/Berlin) (Run #49131749394, Laufzeit 10s)
- 2026-12-13 19:15 CET (Europe/Berlin) (Run #49145644208, Laufzeit 33s)
- 2026-12-13 19:30 CET (Europe/Berlin) (Run #49147201337, Laufzeit 20m 24s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-09 17:19 CET (Europe/Berlin) - cancelled - Run #48347618806 (2m 40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
