# Workflow Health Dashboard

**Stand:** 2027-01-01 20:44 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 11 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 13
- **Lucken (>210min zwischen echten Runs):** 0

## Letzte 7 Tage

- **Echte Combined-Runs:** 71
- **Skip-Runs:** 122
- **Fehlgeschlagene Runs:** 0
- **Lucken >210min:** 3
- **Groesste Lucke:** 2026-12-30 02:22 CET (Europe/Berlin) -> 2026-12-30 06:58 CET (Europe/Berlin) (276 min = 4h 36min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 429
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 130

Letzte Watchdog-Eingriffe:
- 2027-01-01 12:42 CET (Europe/Berlin) (Run #53133555569, Laufzeit 32s)
- 2027-01-01 14:03 CET (Europe/Berlin) (Run #53142359584, Laufzeit 26m 14s)
- 2027-01-01 14:30 CET (Europe/Berlin) (Run #53145299026, Laufzeit 25m 6s)
- 2027-01-01 16:20 CET (Europe/Berlin) (Run #53157895256, Laufzeit 2m 37s)
- 2027-01-01 17:48 CET (Europe/Berlin) (Run #53168454490, Laufzeit 35m 56s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
