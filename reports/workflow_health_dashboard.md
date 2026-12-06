# Workflow Health Dashboard

**Stand:** 2026-12-06 21:22 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 23
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 58
- **Skip-Runs:** 66
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 12
- **Groesste Lucke:** 2026-12-01 07:19 CET (Europe/Berlin) -> 2026-12-01 13:05 CET (Europe/Berlin) (346 min = 5h 46min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 221
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 83

Letzte Watchdog-Eingriffe:
- 2026-12-06 16:39 CET (Europe/Berlin) (Run #47668238280, Laufzeit 10s)
- 2026-12-06 17:20 CET (Europe/Berlin) (Run #47672389427, Laufzeit 15m 7s)
- 2026-12-06 19:06 CET (Europe/Berlin) (Run #47683184358, Laufzeit 8s)
- 2026-12-06 19:27 CET (Europe/Berlin) (Run #47685347060, Laufzeit 14m 43s)
- 2026-12-06 21:13 CET (Europe/Berlin) (Run #47696230245, Laufzeit 11s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
