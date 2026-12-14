# Workflow Health Dashboard

**Stand:** 2026-12-14 14:54 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 10
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 55
- **Skip-Runs:** 87
- **Fehlgeschlagene Runs:** 1
- **Lucken >210min:** 12
- **Groesste Lucke:** 2026-12-09 07:18 CET (Europe/Berlin) -> 2026-12-09 13:00 CET (Europe/Berlin) (341 min = 5h 41min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 246
- **Watchdog-Fehler:** 1
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 111

Letzte Watchdog-Eingriffe:
- 2026-12-14 07:06 CET (Europe/Berlin) (Run #49224489375, Laufzeit 53s)
- 2026-12-14 07:34 CET (Europe/Berlin) (Run #49228121841, Laufzeit 21m 22s)
- 2026-12-14 07:56 CET (Europe/Berlin) (Run #49231017008, Laufzeit 27m 38s)
- 2026-12-14 07:59 CET (Europe/Berlin) (Run #49231480991, Laufzeit 2m 15s)
- 2026-12-14 11:13 CET (Europe/Berlin) (Run #49262632791, Laufzeit 25m 36s)

## Fehlgeschlagene Combined-Runs (7d)

- 2026-12-09 17:19 CET (Europe/Berlin) - cancelled - Run #48347618806 (2m 40s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
