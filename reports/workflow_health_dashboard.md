# Workflow Health Dashboard

**Stand:** 2027-01-02 14:30 CET (Europe/Berlin)
**Betrachtungszeitraum:** 7 Tage

Generiert von `.github/workflows/workflow_health_dashboard.yml` alle 6h.
Klassifizierung: Echter Run = Laufzeit > 60s, Skip-Run = kurzer Idempotenz-Guard-Skip.

## Letzte 24h

- **Echte Combined-Runs:** 9 / 8 erwartet
- **Skip-Runs (Idempotenz-Guard):** 13
- **Lucken (>210min zwischen echten Runs):** 1
  - 2027-01-02 02:02 CET (Europe/Berlin) -> 2027-01-02 06:58 CET (Europe/Berlin) (296 min)

## Letzte 7 Tage

- **Echte Combined-Runs:** 71
- **Skip-Runs:** 116
- **Fehlgeschlagene Runs:** 2
- **Lucken >210min:** 3
- **Groesste Lucke:** 2027-01-02 02:02 CET (Europe/Berlin) -> 2027-01-02 06:58 CET (Europe/Berlin) (296 min = 4h 56min)

## Watchdog (letzte 7 Tage)

- **Watchdog-Laeufe insgesamt:** 426
- **Watchdog-Fehler:** 0
- **Combined-Runs via workflow_dispatch (Watchdog-Eingriff):** 126

Letzte Watchdog-Eingriffe:
- 2027-01-02 06:58 CET (Europe/Berlin) (Run #53257178871, Laufzeit 24m 3s)
- 2027-01-02 07:29 CET (Europe/Berlin) (Run #53260330768, Laufzeit 29s)
- 2027-01-02 09:11 CET (Europe/Berlin) (Run #53270509104, Laufzeit 11s)
- 2027-01-02 09:35 CET (Europe/Berlin) (Run #53272994491, Laufzeit 1m 33s)
- 2027-01-02 12:03 CET (Europe/Berlin) (Run #53288303670, Laufzeit 27m 55s)

## Fehlgeschlagene Combined-Runs (7d)

- 2027-01-02 06:51 CET (Europe/Berlin) - cancelled - Run #53256537152 (5m 53s)
- 2027-01-02 06:57 CET (Europe/Berlin) - cancelled - Run #53257081308 (1m 15s)

---

**Hinweise zur Interpretation:**

- Echte Runs/24h sollte 8 sein (1 pro 3h-Fenster). Weniger = GitHub-Scheduler hat Slots geschluckt ODER Runs fehlgeschlagen.
- Skip-Runs sind normal und gewollt (Idempotenz-Guard verhindert Doppellaeufe). Hohe Zahl OK solange echte Runs auch laufen.
- Lucken > 210min zeigen Zeitraeume ohne Daten-Update. Bei haeufigen Lucken: Watchdog-Frequenz pruefen oder externer Trigger einrichten.
- Watchdog-Eingriffe (Combined via workflow_dispatch) sind ein Indikator dass das Sicherheitsnetz greift. Zu viele Eingriffe = primaerer Schedule unzuverlaessig.
