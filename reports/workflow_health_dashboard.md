# Workflow Health Dashboard

**Stand:** 2026-11-29 08:11 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 11 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 3
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 64
- **Skip-Runs:** 36
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 7
- **Groesste Lucke:** 2026-11-26 04:41 CET (Europe/Berlin) -> 2026-11-26 09:49 CET (Europe/Berlin) (307 min = 5h 7min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 260
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 48

Letzte Watchdog-Eingriffe:
- 2026-11-28 10:34 CET (Europe/Berlin) (Run #46131120718, Laufzeit 17m 32s)
- 2026-11-28 19:33 CET (Europe/Berlin) (Run #46176525836, Laufzeit 21m 45s)
- 2026-11-28 22:54 CET (Europe/Berlin) (Run #46193972316, Laufzeit 20m 26s)
- 2026-11-29 01:34 CET (Europe/Berlin) (Run #46207050279, Laufzeit 18m 28s)
- 2026-11-29 06:48 CET (Europe/Berlin) (Run #46230718939, Laufzeit 15m 3s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-11-25 16:58 CET (Europe/Berlin) - failure - Run #45650104889 (18m 18s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
