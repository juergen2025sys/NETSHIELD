# Workflow Health Dashboard

**Stand:** 2026-12-01 02:50 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 2
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-11-30 04:16 CET (Europe/Berlin) -> 2026-11-30 08:55 CET (Europe/Berlin) (279 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 67
- **Skip-Runs:** 34
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 7
- **Groesste Lucke:** 2026-11-26 04:41 CET (Europe/Berlin) -> 2026-11-26 09:49 CET (Europe/Berlin) (307 min = 5h 7min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 234
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 49

Letzte Watchdog-Eingriffe:
- 2026-11-30 14:25 CET (Europe/Berlin) (Run #46428211834, Laufzeit 15m 40s)
- 2026-11-30 16:35 CET (Europe/Berlin) (Run #46452082981, Laufzeit 18m 54s)
- 2026-11-30 18:10 CET (Europe/Berlin) (Run #46470321635, Laufzeit 25m 16s)
- 2026-11-30 19:30 CET (Europe/Berlin) (Run #46485069567, Laufzeit 21m 32s)
- 2026-11-30 20:39 CET (Europe/Berlin) (Run #46497704454, Laufzeit 20m 36s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-11-25 16:58 CET (Europe/Berlin) - failure - Run #45650104889 (18m 18s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
