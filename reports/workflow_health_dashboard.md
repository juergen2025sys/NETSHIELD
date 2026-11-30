# Workflow Health Dashboard

**Stand:** 2026-11-30 08:59 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 4
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 65
- **Skip-Runs:** 34
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-11-26 04:41 CET (Europe/Berlin) -> 2026-11-26 09:49 CET (Europe/Berlin) (307 min = 5h 7min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 242
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 48

Letzte Watchdog-Eingriffe:
- 2026-11-29 17:16 CET (Europe/Berlin) (Run #46283042476, Laufzeit 17m 31s)
- 2026-11-29 19:59 CET (Europe/Berlin) (Run #46298304988, Laufzeit 18m 12s)
- 2026-11-29 20:48 CET (Europe/Berlin) (Run #46302940428, Laufzeit 21m 34s)
- 2026-11-29 21:37 CET (Europe/Berlin) (Run #46307531365, Laufzeit 23m 11s)
- 2026-11-29 22:55 CET (Europe/Berlin) (Run #46314845643, Laufzeit 15m 44s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-11-25 16:58 CET (Europe/Berlin) - failure - Run #45650104889 (18m 18s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
