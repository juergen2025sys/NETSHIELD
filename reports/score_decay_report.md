# Score Decay Monitor – Report
**Aktualisiert:** 2026-12-13 23:40 CET (Europe/Berlin)

---
## Übersicht

| Kategorie | IPs | Bedeutung |
|---|---|---|
| ✅ Kürzlich aktiv (≤7 Tage) | **427603** | Frische Bedrohungen |
| 🟡 Veraltend – Warnung | **541296** | 30-44 Tage ohne Aktivität, Score≥25 |
| 🔴 Veraltend – Kritisch | **5575861** | 45+ Tage ohne Aktivität, Score≥40 |
| 💀 Zombie | **814468** | Score≥65, 30+ Tage inaktiv |
| ⏳ Läuft bald ab (150+ Tage) | **709638** | combined entfernt bei 180 Tagen |

---
## ℹ️ Hinweis
Score-Berechnung harmonisiert mit `calculate_confidence` (0-100-Skala).
IPs werden **nicht** durch diesen Workflow gelöscht.
Das Entfernen aus combined + seen_db erfolgt ausschließlich durch
`update_combined_blacklist` nach **180 Tagen** ohne Feed-Bestätigung.

---
*Generiert: 2026-12-13 23:40 CET (Europe/Berlin) | DB: 11228357 IPs*