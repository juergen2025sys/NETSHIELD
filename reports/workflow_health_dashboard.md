# Workflow Health Dashboard

**Stand:** 2026-12-26 13:51 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 10 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 18
- **Lucken (>210min zwischen echten Runs):** 1
  - 2026-12-26 02:24 CET (Europe/Berlin) -> 2026-12-26 06:46 CET (Europe/Berlin) (261 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 69
- **Skip-Runs:** 119
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 6
- **Groesste Lucke:** 2026-12-24 02:10 CET (Europe/Berlin) -> 2026-12-24 07:00 CET (Europe/Berlin) (290 min = 4h 50min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 456
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 120

Letzte Watchdog-Eingriffe:
- 2026-12-26 07:02 CET (Europe/Berlin) (Run #51906587730, Laufzeit 13s)
- 2026-12-26 09:40 CET (Europe/Berlin) (Run #51923176126, Laufzeit 21m 40s)
- 2026-12-26 09:58 CET (Europe/Berlin) (Run #51925001601, Laufzeit 15s)
- 2026-12-26 11:43 CET (Europe/Berlin) (Run #51936351619, Laufzeit 13s)
- 2026-12-26 11:47 CET (Europe/Berlin) (Run #51936774349, Laufzeit 23m 33s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
