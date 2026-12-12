# Workflow Health Dashboard

**Stand:** 2026-12-12 10:26 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 7 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 18
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-12 01:55 CET (Europe/Berlin) -> 2026-12-12 07:18 CET (Europe/Berlin) (323 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 55
- **Skip-Runs:** 105
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 11
- **Groesste Lucke:** 2026-12-09 07:18 CET (Europe/Berlin) -> 2026-12-09 13:00 CET (Europe/Berlin) (341 min = 5h 41min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 275
- **Watchdog-Fehler:** 1
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 120

Letzte Watchdog-Eingriffe:
- 2026-12-12 01:30 CET (Europe/Berlin) (Run #48906234529, Laufzeit 25m 14s)
- 2026-12-12 02:06 CET (Europe/Berlin) (Run #48910602677, Laufzeit 11s)
- 2026-12-12 07:05 CET (Europe/Berlin) (Run #48939683397, Laufzeit 8s)
- 2026-12-12 07:18 CET (Europe/Berlin) (Run #48940843588, Laufzeit 17m 45s)
- 2026-12-12 09:38 CET (Europe/Berlin) (Run #48953298643, Laufzeit 8s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-09 17:19 CET (Europe/Berlin) - cancelled - Run #48347618806 (2m 40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
