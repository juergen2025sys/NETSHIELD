# NETSHIELD – Stale-Feed-Report
**Aktualisiert:** 2027-01-02 08:24 CET (Europe/Berlin)
**Schwelle:** IP-Menge ≥ 14 Tage unveraendert

Erkennt Feeds, die zwar antworten und IPs liefern, deren Inhalt sich aber lange nicht mehr aendert. Solche Feeds bestehen den Status-/has_ips-Check, halten ihre IPs aber kuenstlich auf voller Aktualitaet und entgehen so dem Score-Decay → Risiko veralteter Dauer-Blocks. Flag ist **advisory**, kein Auto-Remove.

## ⚠️ 6 moeglicherweise eingefrorene(r) Feed(s)

| Feed | Tage unveraendert | Seit | IPs (Sample) | Typ | URL |
|---|---|---|---|---|---|
| `hezhidong_scanguard` | 31 | 2026-12-01 17:53 CET (Europe/Berlin) | ~323 | normal | https://raw.githubusercontent.com/hezhidong/scanguard/HEAD/blocklist.iptables |
| `kotivahdit_blocklist` | 27 | 2026-12-05 09:39 CET (Europe/Berlin) | ~12899 | normal | https://raw.githubusercontent.com/kotivahdit/blocklist/HEAD/ipv4-all-7d.csv |
| `toxyl_ossh_swarm_wordlists` | 24 | 2026-12-08 12:31 CET (Europe/Berlin) | ~30614 | normal | https://raw.githubusercontent.com/toxyl/ossh-swarm-wordlists/HEAD/hosts-3m.txt |
| `nawabs11_terrarium` | 19 | 2026-12-13 15:00 CET (Europe/Berlin) | ~22814 | normal | https://raw.githubusercontent.com/nawabs11/terrarium/HEAD/top-attackers.txt |
| `nawabs11_terrarium_ssh_bruteforce` | 19 | 2026-12-13 15:00 CET (Europe/Berlin) | ~9918 | normal | https://raw.githubusercontent.com/nawabs11/terrarium/HEAD/ssh-bruteforce.txt |
| `fontaine_cloud` | 14 | 2026-12-19 06:52 CET (Europe/Berlin) | ~8800 | normal | https://raw.githubusercontent.com/Fontaine-Cloud/threat-intel/main/blocklist.txt |

Hinweis: Kleine kuratierte Listen aendern sich legitim selten – ein Flag hier ist nicht automatisch ein Defekt. Bei DataPlane-Feeds (taegliches Honeypot-Signal) ist ein eingefrorener Stand dagegen ein echtes Alarmsignal. Der Fingerprint basiert auf dem 2-MB-Sample (wie sample_ips); bei sehr grossen Feeds ist er eine Praefix-Heuristik.

*Generiert: 2027-01-02 08:24 CET (Europe/Berlin)*