#!/usr/bin/env python3
"""Zeichnet das Uebersichtsbild der Startseite aus den Zahlen, die schon in der README stehen.
Aufruf: python3 scripts/readme_bild.py [README.md] [.github/assets/overview.svg]
Fehlt eine Zahl, bleibt das alte Bild unveraendert."""
import os, re, sys
from html import escape

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netshield_common import write_text_atomic

FARBEN = {"rot": "#be123c", "orange": "#c2410c", "gelb": "#a16207", "grau": "#475569"}


def lies(text):
    block = re.search(r"<!-- STATS_TABLE_START -->(.*?)<!-- STATS_TABLE_END -->", text, re.S)
    zahlen = re.findall(r"<h3>([\d,]+)</h3>", block[1]) if block else []
    zeit = re.search(r"<td>(\d{4})-(\d\d)-(\d\d) (\d\d:\d\d) \w+", text)

    def zeile(datei):
        m = re.search(r"^\|[^|\n]*\]\(" + re.escape(datei) + r"\)[^|\n]*\|[^|\n]*\|\s*\*\*([\d,]+)\*\*", text, re.M)
        return m[1] if m else None

    w = {"quellen": zahlen[0] if len(zahlen) == 4 else None, "aktiv": zeile("active_blacklist_ipv4.txt"), "c40": zeile("blacklist_confidence40_ipv4_part1.txt"),
         "watch": zeile("watchlist_confidence25to39_ipv4.txt"), "alle": zeile("combined_threat_blacklist_ipv4_part1.txt"), "cve": zeile("cve_exploit_ips.txt"), "honey": zeile("honeypot_ips.txt")}
    w = {k: v.replace(",", ".") if v else None for k, v in w.items()}
    w["zeit"] = "%s.%s.%s, %s Uhr" % (zeit[3], zeit[2], zeit[1], zeit[4]) if zeit else None
    return w


def bild(w):
    t = lambda x, y, s, g=22, f="#0f172a", fett=400, a="start", mono=False: '<text x="%s" y="%s" font-size="%s" fill="%s" font-weight="%s" text-anchor="%s"%s>%s</text>' % (x, y, g, f, fett, a, ' font-family="Consolas,Menlo,monospace"' if mono else "", escape(s))
    o = ['<svg viewBox="0 0 1280 860" xmlns="http://www.w3.org/2000/svg" role="img" font-family="\'Segoe UI\',Helvetica,Arial,sans-serif" aria-label="%s">' % escape("NETSHIELD: %s Quellen, %s aktive Bedrohungen, letztes Update %s" % (w["quellen"], w["aktiv"], w["zeit"]))]
    o.append('''<defs>
<linearGradient id="akzent" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#2dd4bf"/><stop offset="1" stop-color="#4ade80"/></linearGradient>
<linearGradient id="worm" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#86efac"/><stop offset=".55" stop-color="#22c55e"/><stop offset="1" stop-color="#15803d"/></linearGradient>
<radialGradient id="schein" cx=".12" cy="0" r=".75"><stop offset="0" stop-color="#99f6e4" stop-opacity=".6"/><stop offset="1" stop-color="#f8fafc" stop-opacity="0"/></radialGradient>
<clipPath id="rahmen"><rect width="1280" height="860" rx="22"/></clipPath></defs>
<g clip-path="url(#rahmen)"><rect width="1280" height="860" fill="#f8fafc"/><rect width="1280" height="860" fill="url(#schein)"/><rect width="1280" height="6" fill="url(#akzent)"/>
<g transform="translate(60 52) scale(1.18)"><polygon points="52,0 0,30 0,90 52,120 104,90 104,30" fill="#ecfdf5" stroke="#0d9488" stroke-width="2.5" stroke-linejoin="round"/><path d="M52 30 L76 41 L76 66 Q76 90 52 101 Q28 90 28 66 L28 41 Z" fill="#ffffff" stroke="#16a34a" stroke-width="2.5" stroke-linejoin="round"/><path d="M40 64 L49 75 L66 50" fill="none" stroke="#16a34a" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></g>''')
    o.append(t(216, 132, "NETSHIELD", 82, "#0f172a", 800)); o.append(t(220, 178, "Sperrlisten gegen Angreifer, gesammelt, bewertet, aufgeräumt", 27, "#0f766e"))
    glieder = [(956, 176, 7), (982, 183, 9), (1008, 188, 10), (1034, 187, 11), (1060, 182, 12), (1086, 175, 13), (1112, 168, 13.5), (1138, 164, 14), (1162, 165, 15)]
    o.append('<g transform="translate(22 -48)"><g stroke="#14532d" stroke-width="1.5">' + "".join('<circle cx="%s" cy="%s" r="%s" fill="url(#worm)"/>' % g for g in glieder) + '''</g><g stroke="#22c55e" stroke-width="2" fill="#86efac"><line x1="1184" y1="154" x2="1179" y2="144"/><line x1="1194" y1="153" x2="1200" y2="143"/><circle cx="1179" cy="144" r="2.6" stroke="none"/><circle cx="1200" cy="143" r="2.6" stroke="none"/></g><circle cx="1188" cy="170" r="17" fill="url(#worm)" stroke="#14532d" stroke-width="1.5"/><circle cx="1190" cy="164" r="4" fill="#fff"/><circle cx="1199" cy="168" r="4" fill="#fff"/><circle cx="1191.5" cy="164" r="1.8" fill="#0a0f1a"/><circle cx="1200.5" cy="168" r="1.8" fill="#0a0f1a"/><path d="M1191 179 Q1197 183 1202 178" fill="none" stroke="#14532d" stroke-width="1.6" stroke-linecap="round"/></g>''')
    for i, (zahl, was) in enumerate(((w["quellen"], "Quellen"), (w["aktiv"], "aktive Bedrohungen"), (w["honey"], "aus Honeypots"), (w["cve"], "Exploit- und C2-Server"))):
        x = 60 + i * 295; o.append('<rect x="%d" y="236" width="275" height="138" rx="16" fill="#ffffff" stroke="#cbd5e1"/>' % x); o.append(t(x + 24, 304, zahl, 46, "#0f172a", 700)); o.append(t(x + 24, 346, was, 23, "#475569"))
    o.append(t(60, 434, "Jede Adresse bekommt 0 bis 100 Punkte", 29, "#0f172a", 700)); o.append(t(1220, 434, "Je mehr Punkte, desto sicherer ist sie bösartig", 22, "#475569", a="end"))
    for i, (f, punkte, name, zahl, wofuer) in enumerate((("rot", "ab 65", "active_blacklist", w["aktiv"], "direkt sperren"), ("orange", "ab 40", "confidence40", w["c40"], "strengere Regeln"), ("gelb", "25 bis 39", "watchlist", w["watch"], "nur beobachten"), ("grau", "alle", "combined", w["alle"], "Auswertung"))):
        y = 460 + i * 76; m = y + 41; o.append('<rect x="60" y="%d" width="1160" height="64" rx="14" fill="#ffffff" stroke="#cbd5e1"/><rect x="60" y="%d" width="8" height="40" rx="4" fill="%s"/>' % (y, y + 12, FARBEN[f]))
        o += [t(92, m, punkte, 25, FARBEN[f], 700), t(268, m, name, 25, "#0f172a", 400, mono=True), t(820, m, zahl, 27, "#0f172a", 700, "end"), t(880, m, wofuer, 24, "#475569")]
    o.append('<circle cx="70" cy="806" r="7" fill="#16a34a"/>'); o.append(t(90, 814, "Letztes Update: " + w["zeit"], 24, "#0f172a", 600)); o.append(t(1220, 814, "8× täglich neu · 180 Tage Gedächtnis · 250+ Länder", 22, "#475569", a="end"))
    return "\n".join(o) + '\n<rect x="1" y="1" width="1278" height="858" rx="21" fill="none" stroke="#cbd5e1" stroke-width="2"/></g></svg>\n'


def main():
    quelle, ziel = (sys.argv[1:] + ["README.md", ".github/assets/overview.svg"][len(sys.argv) - 1:])[:2]
    with open(quelle, encoding="utf-8") as f: text = f.read()
    w = lies(text); fehlt = [k for k, v in w.items() if not v]
    if fehlt: print("WARNUNG: Zahlen fehlen, Bild bleibt wie es ist:", ", ".join(fehlt)); return 0
    neu = bild(w); os.makedirs(os.path.dirname(ziel) or ".", exist_ok=True)
    if os.path.exists(ziel):
        with open(ziel, encoding="utf-8") as f: alt = f.read()
        if alt == neu: print("Bild unveraendert"); return 0
    write_text_atomic(ziel, neu); print("Bild erneuert:", w["zeit"]); return 0


if __name__ == "__main__": sys.exit(main())