#!/usr/bin/env python3
"""Honigtopf 2 - Angreifer-IPs aus Community-Honigtopf-Meldungen (Meldungen).

NEU 2026-12-05 (Nutzerwunsch). Die Meldungen werden NICHT ueber Abos geholt
(das lieferte frueher zu wenig IPs), sondern ueber die Such-API nach
Angreifer-Begriffen. Neue Einreicher kommen dadurch automatisch dazu.

Ablauf je Lauf:
  1. Fuer jeden Suchbegriff die zuletzt geaenderten Meldungen holen (sort=-modified),
     nur die seit dem letzten Lauf geaenderten.
  2. Davon die IPv4-Eintraege: aktiv, nicht als Fehlalarm markiert und
     hoechstens MAX_AGE_DAYS alt (Feld "created") - oder bei Live-Feeds bis
     LIVE_MAX_AGE_DAYS, solange "expiration" noch in der Zukunft liegt.
  3. Weissliste, FP-Set und Plausibilitaet pruefen.
  4. Sammelspeicher honigtopf2/honigtopf2_state.tsv (eine Zeile je IP, damit
     Git nur Aenderungen speichert); IPs ohne Meldung seit KEEP_DAYS fliegen raus.
  5. honigtopf2/honigtopf2_ips.txt und honigtopf2/honigtopf2_report.md schreiben.
Alle Dateien von Honigtopf 2 liegen im Ordner honigtopf2/ (Nutzerwunsch).

NEU 2026-12-05 abends (Nutzerwunsch "mehr Infos, was beim Lauf los ist"):
  - Livestand im Log: Fortschritt, Tempo, Restzeit-Schaetzung, langsame
    Meldungen sofort melden (> SLOW_SECONDS).
  - Lauf-Protokoll: honigtopf2/honigtopf2_meldungen.tsv (jede Meldung des
    letzten Laufs mit Dauer, Seiten, Wiederholungen, Ergebnis) und
    honigtopf2/honigtopf2_lauf.jsonl (eine JSON-Zeile je Lauf, letzte 60).
  - Experten nach dem Mixture-of-Experts-Prinzip: Ein Router bewertet die
    Signale des Laufs und aktiviert nur die Experten, die etwas zu sagen
    haben (Tempo, Verbindung, Qualitaet, Neuheit, Alter, Menge). Jeder
    Experte gibt ein Urteil (ok / Hinweis / Problem) mit Begruendung.
  - Kurzbericht mit Ampel auf der Lauf-Seite (GitHub Step Summary).
Die Experten aendern NICHTS an der IP-Liste - sie liefern nur Diagnose.

NEU 2026-12-06 (Nutzerwunsch "alle drei"):
  - Grosse Meldungen (> MAX_EINTRAG_PAGES Seiten) werden ab der NEUESTEN
    Seite gelesen und enden, sobald eine Seite aelter als das Live-Fenster
    ist. Vorher fehlten z. B. bei der groessten Meldung die Seiten 41-98 (neueste).
  - 9 neue Suchbegriffe (rdp, exploit, scanning ...).
  - Meldungen ohne IPv4 auf erster und letzter Seite (reine Domain-/URL-
    Listen) werden nach 2 Seiten verworfen.
  - Leere Einzel-Angriffs-Meldungen ("... Intrusion from <IP>", "...
    session from <IP>"): Angreifer-IP wird aus dem Titel uebernommen.

Lesetest 05.12.2026 (7 Tage, 8 Begriffe): 50.417 IPs, 0 x HTTP 429,
91,9 % schon durch die Firewall gesperrt, 4.060 neu, 3 Weisslisten-Treffer.
"""
import codecs
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "scripts")
from netshield_common import (  # noqa: E402
    load_whitelist, load_fp_set, is_in_fp_set, is_whitelisted,
    is_valid_public_ipv4, sort_ips, safe_urlopen, write_text_atomic,
)

# Zugangsdaten der Quelle stehen NICHT im Code, sondern im GitHub-Secret
# HONIGTOPF2_ZUGANG (4 Zeilen: Basis-Adresse, Header-Name, Such-Pfad,
# Listen-Pfad mit {id}). GitHub schwaerzt jede Zeile in den Logs (***).
ZUGANG = {}


def load_zugang():
    lines = [l.strip() for l in os.environ.get("HONIGTOPF2_ZUGANG", "").splitlines() if l.strip()]
    if len(lines) < 4 or not lines[0].startswith("https://") or "{id}" not in lines[3]:
        raise SystemExit("::error ::GitHub-Secret HONIGTOPF2_ZUGANG fehlt oder ist unvollstaendig")
    ZUGANG.update({"basis": lines[0].rstrip("/"), "header": lines[1],
                   "suche": lines[2], "liste": lines[3]})


OUT_FILE = "honigtopf2/honigtopf2_ips.txt"
STATE_FILE = "honigtopf2/honigtopf2_state.tsv"
REPORT_FILE = "honigtopf2/honigtopf2_report.md"
MELD_FILE = "honigtopf2/honigtopf2_meldungen.tsv"
NEU_FILE = "honigtopf2/honigtopf2_neu.txt"
LAUF_FILE = "honigtopf2/honigtopf2_lauf.jsonl"

SEARCH_TERMS = [
    "honeypot", "cowrie", "t-pot", "dionaea", "ssh brute force", "brute force",
    "telnet", "scanner", "mass scan", "attacker ips", "botnet", "c2", "mirai",
    "redis honeypot", "web honeypot",
    # NEU 06.12.2026 (Nutzerwunsch "alle drei", Test 24 h): neue Einreicher
    # mit echten Angriffs-Meldungen - rdp (RDP-Sensor, ~100 Meldungen/Tag,
    # je eine Angreifer-IP), exploit/scanning (Honeynet-Mitschnitte),
    # dazu kleinere Begriffe. "attack" bewusst NICHT (bringt Scraper-
    # Meldungen von Web-Shops), "bruteforce"/"blocklist" brachten nichts Neues.
    "rdp", "smb", "exploit", "scanning", "malicious ip", "abuse", "ip list",
    "iot", "sensor",
    # NEU 06.12.2026 (Vollabgleich 9 h: Suche fand 99,9 % der IPs, es fehlten
    # nur Fail2Ban-Sperrlisten und der Honigtopf "propolis", je 1 IP/Meldung)
    "fail2ban", "propolis",
]
MELD_PER_PAGE = 50
MAX_PAGES_PER_TERM = 3          # max. 150 Meldungen je Begriff
MAX_EINTRAG_PAGES = 100         # 100 x 1000 Eintraege je Meldung (06.12.: 40 -> 100,
                                # die groesste Meldung braucht ~80 Seiten fuer 30 Tage)
GROSS_AB_SEITEN = 10            # ab hier: neueste Seite zuerst, Stopp bei zu alten Seiten
MAX_AGE_DAYS = 7                # Eintrag hoechstens 7 Tage alt ...
LIVE_MAX_AGE_DAYS = 30          # ... oder bis 30 Tage, wenn noch nicht abgelaufen
KEEP_DAYS = 7                   # so lange bleibt eine IP nach der letzten Meldung
FIRST_RUN_DAYS = 7              # Rueckblick ohne Sammelspeicher
OVERLAP_HOURS = 2               # Ueberlappung zum letzten Lauf (Index-Verzug)
TIME_BUDGET = 20 * 60           # Sekunden; Rest im naechsten Lauf
PARALLEL = 4                    # Meldungen gleichzeitig holen (05.12.: 949 Meldungen
                                # im Erstlauf, einzeln > 20 min)
MIN_ENTRIES = 500               # Leerungsschutz
SLOW_SECONDS = 60               # Meldung langsamer -> sofort im Log melden
# FIX 09.12.2026 (Nutzerwunsch "honigtopf2 muss gefixt werden"): Eine Meldung
# mit 1.269 Seiten (~23 s je Seite) las in JEDEM Lauf ~47 Seiten, bis das
# Zeitbudget leer war. Sie galt dann als unfertig, der Startpunkt rueckte nie
# vor -> seit 09.12. frueh nur noch 64 von bis zu 485 Meldungen, 0 neue IPs.
# Jetzt: hoechstens MELDUNG_MAX_SEK je Meldung. Gelesen wird ab der neuesten
# Seite, die neuesten Eintraege sind also drin; die Meldung zaehlt als
# erledigt (gekappt), und der Lauf macht mit den naechsten weiter.
MELDUNG_MAX_SEK = 60          # 09.12.2026 Nutzerwunsch: 1 min statt 4 min
LAUF_KEEP = 60                  # so viele Laeufe bleiben im Lauf-Protokoll

# Einreicher mit Alt-Sammlungen oder doppelten Daten. Neue Einreicher sind
# automatisch erlaubt; hier nur eintragen, wenn einer Muell liefert.
# 06.12.2026 (Nutzerwunsch "wer der Uploader ist, will ich nicht"): Namen
# stehen nur noch als SHA-256-Kurzwert (erste 16 Zeichen, Name klein) im Code.
#   514f6bf4cb6c15ae - Alt-Sammlung seit 2018 (Upload-Datum statt Angriffsdatum)
#   7572c9b7039cea72 - ist schon eigene Combined-Quelle;
#                      sonst wuerde sich die Liste ueber Honigtopf 2 selbst bestaetigen.
BLOCKED_AUTHORS = {"514f6bf4cb6c15ae", "7572c9b7039cea72"}


def _name_hash(name):
    return hashlib.sha256(str(name or "").strip().lower().encode("utf-8")).hexdigest()[:16]


# In ALLEN geschriebenen Dateien und Logs stehen statt Einreicher-Namen und
# Meldungs-IDs nur Kuerzel (E-xxxxxx / M-xxxxxx). Sie sind mit dem geheimen
# Schluessel gesalzen (HMAC) -> stabil von Lauf zu Lauf, aber ohne Schluessel
# nicht auf den Namen zurueckzurechnen. Titel werden nicht mehr gespeichert.
_SALZ = b""


def kuerzel(wert, praefix="E"):
    w = str(wert or "").strip()
    if not w:
        return ""
    if re.fullmatch(praefix + r"-[0-9a-f]{6}", w):
        return w
    return f"{praefix}-" + hmac.new(_SALZ, w.lower().encode("utf-8"), hashlib.sha256).hexdigest()[:6]

STAT = Counter()
T0 = time.time()
_LOCK = threading.Lock()
_TL = threading.local()          # Wiederholungen/Fehler der laufenden Meldung
EVENTS = []                      # besondere Ereignisse (HTTP-Fehler, Abbrueche)
REC_STORE = {}                   # Meldungs-ID -> Datensatz (Dauer, Seiten, Fehler)
AKTIV = {}                       # was gerade laeuft (fuer den Herzschlag)
PHASE = {"name": "Start", "gesamt": 0, "fertig": 0}
HERZ_SEKUNDEN = 15               # Livestand-Takt (Nutzerwunsch: "viel mehr Live-Log")


class Herzschlag(threading.Thread):
    """Schreibt alle HERZ_SEKUNDEN eine Statuszeile ins Log: Phase,
    Fortschritt, Budget, Anfragen/Fehler und JEDE gerade laufende Abfrage mit
    Seite und Dauer - damit man auch bei einer 5-Minuten-Meldung sieht, dass
    (und woran) gearbeitet wird."""

    def __init__(self):
        super().__init__(daemon=True)
        self._halt = threading.Event()

    def run(self):
        while not self._halt.wait(HERZ_SEKUNDEN):
            jetzt = time.time()
            with _LOCK:
                laeuft = sorted(AKTIV.values(), key=lambda a: a["t0"])
                fehler = STAT["http_429"] + STAT["timeout"] + STAT["netz"] + \
                    sum(v for k, v in STAT.items() if k.startswith("http_5"))
                zeile = (f"  ♥ {fmt_s(jetzt - T0)} | {PHASE['name']}"
                         + (f" {PHASE['fertig']}/{PHASE['gesamt']}" if PHASE["gesamt"] else "")
                         + f" | Budget {fmt_s(max(0, TIME_BUDGET - (jetzt - T0)))}"
                         + f" | Anfragen {STAT['anfragen']}, Wdh {STAT['wiederholungen']}, Fehler {fehler}")
            print(zeile, flush=True)
            for a in laeuft:
                d = jetzt - a["t0"]
                print(f"      ↳ {a['text'] or 'startet'} – seit {fmt_s(d)}"
                      + ("  ⚠ haengt?" if d >= 2 * SLOW_SECONDS else ""), flush=True)

    def stop(self):
        self._halt.set()

# Quellname nie in Dateien/Logs schreiben (Nutzerwunsch: Tarnung). Die
# Suchwoerter stehen absichtlich nur verschluesselt (ROT13) im Code.
_TARN_RE = re.compile(r"(?i)\b(" + codecs.decode(
    r"bgk|nyvra\f*inhyg|yriryoyhr|bcra\f*guerng\f*rkpunatr", "rot13") + r")\b")


def tarn(text):
    return _TARN_RE.sub("Q", str(text or "")).replace("\t", " ").replace("\n", " ")[:90]


try:
    from zoneinfo import ZoneInfo
    _DE = ZoneInfo("Europe/Berlin")
except Exception:  # noqa: BLE001 - ohne Zeitzonen-Daten: feste MEZ
    _DE = timezone(timedelta(hours=1), "MEZ")


def de_zeit(dt=None):
    """Deutsche Zeit fuer Anzeigen (Nutzerwunsch 05.12.2026): z. B.
    "05.12.2026 18:08 Uhr (MEZ)" - Sommerzeit automatisch MESZ. Intern
    (Startpunkt im Speicher) bleibt alles UTC."""
    d = (dt or datetime.now(timezone.utc)).astimezone(_DE)
    zone = "MESZ" if d.dst() and d.dst().total_seconds() else "MEZ"
    return f"{d:%d.%m.%Y %H:%M} Uhr ({zone})"


def _kopf_name(name):
    """Einreicher-Name fuer Kommentarzeilen: getarnt und ohne Ziffer-Punkt-
    Folgen (z. B. "user1.2.3"), die ein IP-Parser missverstehen koennte."""
    return re.sub(r"\d+(\.\d+)+", "#", tarn(name)).replace(",", " ")[:30] or "?"


def over_budget():
    return time.time() - T0 > TIME_BUDGET


def _event(kind, detail):
    with _LOCK:
        STAT[f"ev_{kind}"] += 1
        if len(EVENTS) < 200:
            EVENTS.append({"t": round(time.time() - T0), "art": kind, "info": detail})


def api_get(path, key):
    url = ZUGANG["basis"] + path
    headers = {ZUGANG["header"]: key, "User-Agent": "NETSHIELD-Honigtopf2/1.0",
               "Accept": "application/json"}
    rec = getattr(_TL, "rec", None)
    for attempt in range(3):
        with _LOCK:
            STAT["anfragen"] += 1
        if rec is not None:
            rec["anfragen"] += 1
        try:
            with safe_urlopen(url, headers=headers, timeout=60) as r:
                return json.loads(r.read().decode("utf-8", errors="ignore"))
        except urllib.error.HTTPError as e:
            with _LOCK:
                STAT[f"http_{e.code}"] += 1
            if rec is not None:
                rec["fehler"].append(f"HTTP{e.code}")
            if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                with _LOCK:
                    STAT["wiederholungen"] += 1
                if rec is not None:
                    rec["wdh"] += 1
                _event(f"http_{e.code}", f"Versuch {attempt + 1}, warte {10 * (attempt + 1)}s")
                time.sleep(10 * (attempt + 1))
                continue
            print(f"  HTTP {e.code}")
            _event(f"http_{e.code}", "aufgegeben")
            if e.code in (401, 403):
                raise SystemExit("::error ::Honigtopf-2-Schluessel ungueltig (HTTP %d)" % e.code)
            return None
        except Exception as ex:  # Netzwerkfehler / Zeitueberschreitung
            name = type(ex).__name__
            kind = "timeout" if ("timeout" in name.lower() or "timed out" in str(ex).lower()) else "netz"
            with _LOCK:
                STAT["netzfehler"] += 1
                STAT[kind] += 1
            if rec is not None:
                rec["fehler"].append(kind)
            if attempt < 2:
                with _LOCK:
                    STAT["wiederholungen"] += 1
                if rec is not None:
                    rec["wdh"] += 1
                _event(kind, f"{name}, Versuch {attempt + 1}")
                time.sleep(5)
                continue
            print(f"  Netzwerkfehler: {name}")
            _event(kind, f"{name}, aufgegeben")
            return None
    return None


def parse_dt(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s)[:19]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


_ALT = datetime(1970, 1, 1, tzinfo=timezone.utc)

# Angreifer-IP im Titel leerer Einzel-Angriffs-Meldungen (06.12.2026)
_TITEL_IP_RE = re.compile(r"(?i)\b(?:intrusion|session)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})\b")


def _hat_ipv4(res):
    return any(i.get("type") == "IPv4" for i in res or [])


def _neueste(res):
    """Juengstes created-Datum einer Ergebnis-Seite (None, wenn keins)."""
    daten = [d for d in (parse_dt(i.get("created")) for i in res or []) if d]
    return max(daten) if daten else None


def load_state():
    last, ips = None, {}
    if not os.path.exists(STATE_FILE):
        return last, ips
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#last_run\t"):
                    last = parse_dt(line.split("\t", 1)[1])
                    continue
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) >= 2:
                    # alte Speicher enthielten Klarnamen -> beim Laden ins Kuerzel
                    ips[parts[0]] = {"seen": parts[1], "von": kuerzel(parts[2]) if len(parts) > 2 else ""}
    except Exception as ex:
        print(f"WARN: Sammelspeicher unlesbar ({ex}) - starte neu")
        return None, {}
    return last, ips


def save_state(last_run, ips):
    lines = [f"#last_run\t{last_run.strftime('%Y-%m-%dT%H:%M:%S')}",
             "#ip\tzuletzt_gemeldet\teinreicher"]
    for ip in sort_ips(list(ips)):
        v = ips[ip]
        lines.append(f"{ip}\t{v.get('seen', '')}\t{v.get('von', '')}")
    write_text_atomic(STATE_FILE, "\n".join(lines) + "\n")


def load_lauf_log():
    try:
        with open(LAUF_FILE, encoding="utf-8") as f:
            eintraege = [json.loads(l) for l in f if l.strip().startswith("{")]
        # 06.12.2026: Laeufe von vor der Kuerzel-Umstellung enthielten
        # Einreicher-Klarnamen (langsamste Meldungen, Experten-Befunde) ->
        # diese Felder fallen weg, die Zahlen bleiben.
        for e in eintraege:
            if not e.get("anon"):
                e.pop("langsam", None)
                e.pop("experten", None)
                e["anon"] = 1
        return eintraege
    except Exception:
        return []


def fmt_s(sec):
    sec = int(sec)
    return f"{sec // 60}m{sec % 60:02d}s" if sec >= 60 else f"{sec}s"


# ════════════════════════════════════════════════════════════════════════
# EXPERTEN (Mixture-of-Experts-Prinzip)
# Ein Router berechnet aus den Signalen des Laufs fuer jeden Experten eine
# Relevanz (0..1). Nur Experten ueber ROUTER_SCHWELLE werden aktiviert -
# wie bei MoE-Modellen, wo nur die passenden Experten rechnen. Jeder
# Experte liefert (Stufe, Befunde): 0 = ok, 1 = Hinweis, 2 = Problem.
# ════════════════════════════════════════════════════════════════════════
ROUTER_SCHWELLE = 0.25
STUFE = {0: "✅ ok", 1: "⚠ Hinweis", 2: "❌ Problem"}


def experte_tempo(L):
    b = []
    stufe = 0
    rest = TIME_BUDGET - L["laufzeit"]
    if L["budget_erreicht"]:
        stufe = 2 if not L["vorgerueckt"] else 1
        b.append(f"Zeitbudget ({fmt_s(TIME_BUDGET)}) erreicht, {L['erledigt']}/{L['meldungen']} "
                 f"Meldungen geschafft" + (" – Startpunkt rueckt vor, naechster Lauf macht weiter"
                                          if L["vorgerueckt"] else " – Startpunkt NICHT vorgerueckt!"))
    elif L["laufzeit"] > 0.75 * TIME_BUDGET:
        stufe = 1
        b.append(f"Laufzeit {fmt_s(L['laufzeit'])} = {L['laufzeit'] / TIME_BUDGET:.0%} des Budgets "
                 f"(nur {fmt_s(rest)} Reserve)")
    slow = [m for m in L["meld"] if m["sek"] >= SLOW_SECONDS]
    if slow:
        stufe = max(stufe, 1)
        anteil = sum(m["sek"] for m in slow) / max(1, sum(m["sek"] for m in L["meld"]))
        top = sorted(slow, key=lambda m: -m["sek"])[:3]
        b.append(f"{len(slow)} langsame Meldungen (>= {SLOW_SECONDS}s) = {anteil:.0%} der Abrufzeit; "
                 "langsamste: " + ", ".join(f"{m['von']} {fmt_s(m['sek'])}/{m['seiten']} S." for m in top))
    # 06.12.2026: Grosse Meldungen werden ab der neuesten Seite gelesen.
    # Abgeschnitten ist nur noch, was am Seitenlimit stoppte, BEVOR das
    # Live-Fenster vollstaendig gelesen war.
    voll = [m for m in L["meld"] if m.get("abgeschnitten")]
    if voll:
        stufe = max(stufe, 1)
        b.append(f"{len(voll)} Meldungen am Seitenlimit ({MAX_EINTRAG_PAGES} x 1000) – abgeschnitten: "
                 + ", ".join(sorted({m['von'] for m in voll})[:5]))
    gek = [m for m in L["meld"] if m.get("gekappt")]
    if gek:
        stufe = max(stufe, 1)
        b.append(f"{len(gek)} Meldungen nach {fmt_s(MELDUNG_MAX_SEK)} gekappt (nur neueste Seiten): "
                 + ", ".join(f"{m['von']} {m['seiten']} S." for m in gek[:5]))
    if not b:
        b.append(f"Laufzeit {fmt_s(L['laufzeit'])}, {L['meldungen']} Meldungen, "
                 f"Schnitt {L['sek_pro_meldung']:.1f}s je Meldung")
    return stufe, b


def experte_verbindung(L):
    s = L["stat"]
    b = []
    stufe = 0
    if s.get("http_429", 0):
        stufe = max(stufe, 1 if s["http_429"] < 10 else 2)
        b.append(f"{s['http_429']} x HTTP 429 (Quelle bremst) – PARALLEL ({PARALLEL}) ggf. senken")
    fuenf = sum(v for k, v in s.items() if k.startswith("http_5"))
    if fuenf:
        stufe = max(stufe, 1)
        b.append(f"{fuenf} x Serverfehler (5xx)")
    if s.get("timeout", 0):
        stufe = max(stufe, 1 if s["timeout"] < 10 else 2)
        b.append(f"{s['timeout']} x Zeitueberschreitung (60 s je Anfrage)")
    if s.get("netz", 0):
        stufe = max(stufe, 1)
        b.append(f"{s['netz']} x Netzwerkfehler")
    leer = [m for m in L["meld"] if m["fehler"] and m["eintraege"] == 0]
    if leer:
        stufe = max(stufe, 2 if len(leer) > 5 else 1)
        b.append(f"{len(leer)} Meldungen wegen Fehlern ganz ohne Eintraege")
    if not b:
        b.append(f"{s.get('anfragen', 0)} Anfragen, keine Fehler")
    return stufe, b


def experte_qualitaet(L):
    b = []
    stufe = 0
    for a, d in sorted(L["autor_abl"].items(), key=lambda x: -sum(x[1].values())):
        ges = sum(d.values()) + L["autor_ok"].get(a, 0)
        if ges < 200:
            continue
        wl = d.get("Weissliste", 0) + d.get("FP-Set", 0) + d.get("als Fehlalarm markiert", 0)
        if wl / ges >= 0.02:
            stufe = max(stufe, 1)
            b.append(f"Einreicher {a}: {wl} von {ges} Eintraegen Weissliste/FP/Fehlalarm "
                     f"({wl / ges:.1%}) – ggf. in BLOCKED_AUTHORS")
        pv = d.get("keine oeffentliche IPv4", 0)
        if pv / ges >= 0.10:
            stufe = max(stufe, 1)
            b.append(f"Einreicher {a}: {pv / ges:.0%} private/ungueltige IPs – unsauberer Feed")
    if not b:
        b.append("keine auffaelligen Einreicher (Weissliste/FP/ungueltige IPs unauffaellig)")
    return stufe, b[:6]


def experte_neuheit(L):
    b = []
    stufe = 0
    neu = sorted(L["neue_einreicher"])
    if neu:
        b.append(f"{len(neu)} neue Einreicher: " + ", ".join(neu[:8]) + (" …" if len(neu) > 8 else ""))
    weg = sorted(L["weg_einreicher"])
    if weg:
        stufe = max(stufe, 1 if len(weg) < 5 else 2)
        b.append(f"{len(weg)} Einreicher haben keine IPs mehr in der Liste: " + ", ".join(weg[:8]))
    if L["gemeldet"] and L["neu"] / L["gemeldet"] < 0.01 and L["vorlauf"]:
        b.append(f"nur {L['neu']} neue IPs von {L['gemeldet']} gemeldeten (< 1 %)")
    if not b:
        b.append("Einreicher unveraendert")
    return stufe, b


def experte_alter(L):
    b = []
    stufe = 0
    for a, d in L["autor_abl"].items():
        alt = d.get("zu alt", 0)
        ges = alt + L["autor_ok"].get(a, 0)
        if ges >= 500 and alt / ges >= 0.9:
            stufe = max(stufe, 1)
            b.append(f"Einreicher {a}: {alt / ges:.0%} der Eintraege aelter als {MAX_AGE_DAYS} Tage "
                     f"(liefert fast nur Altdaten)")
    if not b:
        b.append(f"Anteil zu alter Eintraege gesamt: {L['zu_alt_anteil']:.0%}")
    return stufe, b[:6]


def experte_menge(L):
    b = []
    stufe = 0
    v = L["vorlauf"]
    if L["liste"] < MIN_ENTRIES:
        stufe = 2
        b.append(f"Liste nur {L['liste']} IPs (< {MIN_ENTRIES}) – Leerungsschutz aktiv")
    if v and v.get("liste"):
        d = (L["liste"] - v["liste"]) / v["liste"]
        if d <= -0.30:
            stufe = max(stufe, 2 if d <= -0.5 else 1)
            b.append(f"Liste schrumpft {d:.0%} ({v['liste']} -> {L['liste']})")
        elif d >= 0.5:
            stufe = max(stufe, 1)
            b.append(f"Liste waechst {d:+.0%} ({v['liste']} -> {L['liste']}) – neue Grossquelle?")
    if L["meldungen"] == 0 and v:
        stufe = max(stufe, 1)
        b.append("keine geaenderten Meldungen gefunden – Suche pruefen")
    if not b:
        b.append(f"Liste {L['liste']} IPs" + (f" (vorher {v['liste']})" if v and v.get("liste") else ""))
    return stufe, b


EXPERTEN = {
    "Tempo": experte_tempo,
    "Verbindung": experte_verbindung,
    "Qualitaet": experte_qualitaet,
    "Neuheit": experte_neuheit,
    "Alter": experte_alter,
    "Menge": experte_menge,
}


def router(L):
    """Relevanz je Experte aus den Lauf-Signalen (0..1) + Begruendung."""
    s = L["stat"]
    fehler = s.get("http_429", 0) + s.get("timeout", 0) + s.get("netz", 0) + \
        sum(v for k, v in s.items() if k.startswith("http_5"))
    slow = sum(1 for m in L["meld"] if m["sek"] >= SLOW_SECONDS)
    abl = sum(sum(d.values()) for d in L["autor_abl"].values()) or 1
    wl = sum(d.get("Weissliste", 0) + d.get("FP-Set", 0) + d.get("als Fehlalarm markiert", 0)
             for d in L["autor_abl"].values())
    v = L["vorlauf"]
    delta = abs(L["liste"] - v["liste"]) / v["liste"] if v and v.get("liste") else 0.0
    scores = {
        "Tempo": (min(1.0, L["laufzeit"] / TIME_BUDGET + 0.15 * slow + (1 if L["budget_erreicht"] else 0)),
                  f"Laufzeit {L['laufzeit'] / TIME_BUDGET:.0%} Budget, {slow} langsam"),
        "Verbindung": (min(1.0, 0.1 + 0.2 * fehler), f"{fehler} Fehler/Wiederholungen"),
        "Qualitaet": (min(1.0, wl / abl * 20 + 0.1), f"Weissliste/FP {wl}"),
        "Neuheit": (min(1.0, 0.15 * (len(L["neue_einreicher"]) + len(L["weg_einreicher"]))),
                    f"{len(L['neue_einreicher'])} neu, {len(L['weg_einreicher'])} weg"),
        "Alter": (min(1.0, L["zu_alt_anteil"]), f"{L['zu_alt_anteil']:.0%} zu alt"),
        "Menge": (min(1.0, 0.2 + delta * 2 + (1 if L["liste"] < MIN_ENTRIES else 0)),
                  f"Aenderung {delta:.0%}"),
    }
    return scores


def run_experten(L):
    scores = router(L)
    ergebnisse = []
    for name, (score, warum) in sorted(scores.items(), key=lambda x: -x[1][0]):
        aktiv = score >= ROUTER_SCHWELLE
        if aktiv:
            try:
                stufe, befunde = EXPERTEN[name](L)
            except Exception as ex:  # ein kaputter Experte darf den Lauf nie stoppen
                stufe, befunde = 1, [f"Experte fehlerhaft: {type(ex).__name__}: {ex}"]
        else:
            stufe, befunde = 0, []
        ergebnisse.append({"experte": name, "score": round(score, 2), "aktiv": aktiv,
                           "router": warum, "stufe": stufe, "befunde": befunde})
    gesamt = max([e["stufe"] for e in ergebnisse] + [0])
    return gesamt, ergebnisse


def main():
    key = os.environ.get("HONIGTOPF2_API_KEY", "").strip()
    if not key:
        raise SystemExit("::error ::GitHub-Secret HONIGTOPF2_API_KEY fehlt")
    load_zugang()
    global _SALZ
    # 06.12.2026 CodeQL-Fix (#77 "weak hashing on sensitive data"): Der
    # Schluessel wird per PBKDF2 statt einfachem SHA-256 abgeleitet.
    _SALZ = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), b"honigtopf2-kuerzel", 200_000)

    load_whitelist()
    load_fp_set()
    now = datetime.now(timezone.utc)

    last, ips = load_state()
    n_vorher = len(ips)
    autoren_vorher = set(v.get("von", "") for v in ips.values())
    lauf_log = load_lauf_log()
    vorlauf = lauf_log[-1] if lauf_log else None
    since = (last - timedelta(hours=OVERLAP_HOURS)) if last else (now - timedelta(days=FIRST_RUN_DAYS))
    min_created = now - timedelta(days=MAX_AGE_DAYS)
    live_min = now - timedelta(days=LIVE_MAX_AGE_DAYS)
    print(f"Honigtopf 2: Meldungen geaendert seit {de_zeit(since)}, "
          f"Eintraege ab {min_created:%d.%m.%Y} (Live-Feeds ab {live_min:%d.%m.%Y})")
    if vorlauf:
        print(f"Vorlauf: {vorlauf.get('zeit', '?')} | Liste {vorlauf.get('liste', '?')} IPs | "
              f"{vorlauf.get('meldungen', '?')} Meldungen | {vorlauf.get('laufzeit', '?')}s | "
              f"Urteil {vorlauf.get('urteil', '?')}")

    herz = Herzschlag()
    herz.start()

    # 1) Meldungen ueber die Suche finden - PARALLEL (05.12.: jede Suche
    # dauert ~12 s, 15 Begriffe nacheinander = 3 min). Ausgewertet wird
    # danach in fester Begriffs-Reihenfolge, damit das Ergebnis gleich bleibt.
    PHASE["name"] = "Suche"
    print(f"Suche: {len(SEARCH_TERMS)} Begriffe, {PARALLEL} gleichzeitig …", flush=True)

    def such_begriff(term):
        t_term = time.time()
        with _LOCK:
            AKTIV[f"suche:{term}"] = {"text": f"Suche \"{term}\"", "t0": t_term}
        treffer = []
        try:
            for page in range(1, MAX_PAGES_PER_TERM + 1):
                if over_budget():
                    break
                q = urllib.parse.quote(term)
                data = api_get(f"{ZUGANG['suche']}?q={q}&sort=-modified&limit={MELD_PER_PAGE}&page={page}", key)
                res = (data or {}).get("results") or []
                older = False
                for p in res:
                    mod = parse_dt(p.get("modified"))
                    if not mod or mod < since:
                        older = True
                        continue
                    treffer.append((p, mod))
                if older or len(res) < MELD_PER_PAGE or not (data or {}).get("next"):
                    break
        finally:
            with _LOCK:
                AKTIV.pop(f"suche:{term}", None)
        sek = time.time() - t_term
        print(f"  ✓ Suche {term:<16} {len(treffer):>4} geaendert, {sek:5.1f}s", flush=True)
        return term, treffer, sek

    meldungen = {}
    such_stat = []
    with ThreadPoolExecutor(max_workers=PARALLEL) as ex:
        such_ergebnis = list(ex.map(such_begriff, SEARCH_TERMS))
    for term, treffer_liste, sek in such_ergebnis:
        treffer = neu_term = 0
        for p, mod in treffer_liste:
            author = (p.get("author_name") or "").strip()
            if _name_hash(author) in BLOCKED_AUTHORS:
                STAT["meldung_gesperrt"] += 1
                continue
            treffer += 1
            if p["id"] not in meldungen:
                neu_term += 1
            # Einreicher ab hier NUR als Kuerzel (nie im Klartext in Dateien/Logs)
            meldungen.setdefault(p["id"], {"author": kuerzel(author), "name": p.get("name", ""),
                                           "mod": mod, "begriff": term})
        such_stat.append({"begriff": term, "treffer": treffer, "neu": neu_term, "sek": round(sek, 1)})
    print("::group::Suche je Begriff (Zusammenfassung)")
    for s_ in such_stat:
        print(f"  {s_['begriff']:<16} {s_['treffer']:>4} Treffer, {s_['neu']:>4} neu, {s_['sek']:5.1f}s")
    print("::endgroup::")
    t_suche = time.time() - T0
    print(f"Honigtopf 2: {len(meldungen)} geaenderte Meldungen gefunden "
          f"({STAT['meldung_gesperrt']} von gesperrten Einreichern uebersprungen) in {fmt_s(t_suche)}")

    # 2) Eintraege der Meldungen
    per_author = Counter()
    neu_heute = 0
    abgelehnt = Counter()
    autor_abl = {}
    autor_ok = Counter()
    seen_today = set()
    meld_rec = {}
    neu_set = set()               # IPs, die vor diesem Lauf nicht in der Liste waren
    neu_autor = Counter()

    def fetch_meldung(pid):
        meta = meldungen[pid]
        rec = {"id": pid, "mk": kuerzel(pid, "M"), "von": meta["author"], "begriff": meta["begriff"],
               "seiten": 0, "eintraege": 0, "ipv4": 0, "ok": 0, "sek": 0.0,
               "anfragen": 0, "wdh": 0, "fehler": [], "fertig": True}
        _TL.rec = rec
        t = time.time()
        out = []
        akt = {"text": "", "t0": t}
        with _LOCK:
            AKTIV[pid] = akt
        def hole(page, seiten_gesamt=None):
            akt["text"] = (f"{rec['von']} Seite {page}"
                           + (f"/{seiten_gesamt}" if seiten_gesamt else "")
                           + f", {len(out):,} Eintraege")
            data = api_get(ZUGANG["liste"].replace("{id}", pid) + f"?limit=1000&page={page}", key)
            rec["seiten"] += 1
            return data, (data or {}).get("results") or []

        try:
            data, res = hole(1)
            if isinstance((data or {}).get("count"), int):
                rec["gesamt"] = data["count"]
            seiten_gesamt = -(-rec["gesamt"] // 1000) if rec.get("gesamt") else None
            weiter = bool((data or {}).get("next")) and bool(res)
            seite_letzte = None

            # NEU 06.12.2026 (Nutzerwunsch "alle drei", Punkt 3): Meldungen,
            # die nur Domains/URLs enthalten (z. B. Phishing-Listen), kosteten
            # bis zu 24 Seiten fuer 0 IPv4. Seite 1 ohne IPv4 -> auch die
            # letzte Seite ansehen (Mischmeldungen); ist dort auch keine,
            # wird die Meldung nach diesen 2 Seiten verworfen.
            if weiter and not _hat_ipv4(res) and seiten_gesamt and seiten_gesamt > 1:
                _d2, res_letzte = hole(seiten_gesamt, seiten_gesamt)
                if not _hat_ipv4(res_letzte):
                    rec["ohne_ip"] = True
                    with _LOCK:
                        STAT["meldung_ohne_ip"] += 1
                    weiter = False
                else:
                    seite_letzte = res_letzte

            if not weiter:
                out.extend(res)
            elif seiten_gesamt and seiten_gesamt > GROSS_AB_SEITEN:
                # NEU 06.12.2026 (Punkt 1): Grosse Meldungen (z. B. eine
                # Honigtopf-Monatsmeldung: 97.922 Eintraege, aelteste zuerst) wurden
                # nur bis Seite 40 gelesen - die NEUESTEN Eintraege fehlten.
                # Jetzt: erkennen, an welchem Ende die neuen Eintraege liegen
                # (Datum Seite 1 vs. letzte Seite), von dort lesen und
                # aufhoeren, sobald eine ganze Seite aelter ist als das
                # Live-Fenster (LIVE_MAX_AGE_DAYS) - aeltere zaehlen eh nicht.
                if seite_letzte is None:
                    _d2, seite_letzte = hole(seiten_gesamt, seiten_gesamt)
                rueckwaerts = (_neueste(seite_letzte) or _ALT) >= (_neueste(res) or _ALT)
                rec["richtung"] = "rueckwaerts" if rueckwaerts else "vorwaerts"
                if rueckwaerts:
                    start, folge, rest_res = seite_letzte, range(seiten_gesamt - 1, 1, -1), res
                else:
                    start, folge, rest_res = res, range(2, seiten_gesamt), seite_letzte
                out.extend(start)
                fertig_gelesen = (_neueste(start) or _ALT) < live_min
                for page in folge:
                    if fertig_gelesen:
                        break
                    if over_budget():
                        rec["fertig"] = False
                        break
                    if rec["seiten"] >= MAX_EINTRAG_PAGES:
                        rec["abgeschnitten"] = True
                        break
                    if time.time() - t > MELDUNG_MAX_SEK:
                        rec["gekappt"] = True
                        break
                    _d, r_ = hole(page, seiten_gesamt)
                    if not r_:
                        break
                    out.extend(r_)
                    if (_neueste(r_) or _ALT) < live_min:
                        fertig_gelesen = True
                else:
                    # Alle Zwischenseiten gelesen -> das andere Ende gehoert dazu
                    if not fertig_gelesen:
                        out.extend(rest_res)
            else:
                # Normale Meldung (<= MAX_EINTRAG_PAGES Seiten): wie bisher
                # vorwaerts komplett lesen.
                out.extend(res)
                page = 1
                while weiter:
                    page += 1
                    if over_budget():
                        rec["fertig"] = False
                        break
                    if page > MAX_EINTRAG_PAGES:
                        rec["abgeschnitten"] = True
                        break
                    if time.time() - t > MELDUNG_MAX_SEK:
                        rec["gekappt"] = True
                        break
                    if seite_letzte is not None and page == seiten_gesamt:
                        out.extend(seite_letzte)
                        break
                    _d, r_ = hole(page, seiten_gesamt)
                    out.extend(r_)
                    weiter = bool((_d or {}).get("next")) and bool(r_)
            # NEU 06.12.2026 (Nutzerwunsch "einbauen"): Manche Sensoren
            # melden je Angriff eine eigene Meldung OHNE Eintraege - die
            # Angreifer-IP steht nur im Titel ("RDP Intrusion from 1.2.3.4
            # ...", "Honeynet capture: ... session from 1.2.3.4"). Nur dieses feste Muster wird uebernommen; Datum =
            # Aenderungszeit der Meldung. Weissliste/FP/Plausibilitaet
            # pruefen danach wie bei jedem anderen Eintrag.
            if not out and rec["fertig"]:
                _m = _TITEL_IP_RE.search(meta["name"] or "")
                if _m:
                    out.append({"type": "IPv4", "indicator": _m.group(1), "is_active": 1,
                                "created": meta["mod"].strftime("%Y-%m-%dT%H:%M:%S")})
                    rec["titel_ip"] = True
                    with _LOCK:
                        STAT["titel_ip"] += 1
        finally:
            _TL.rec = None
            rec["sek"] = round(time.time() - t, 1)
            rec["eintraege"] = len(out)
            with _LOCK:
                REC_STORE[pid] = rec
                AKTIV.pop(pid, None)
                PHASE["fertig"] += 1
                nr = PHASE["fertig"]
        langsam = rec["sek"] >= SLOW_SECONDS
        print(f"  {'⏳' if langsam else '✓'} {nr}/{len(meldungen)} {rec['von']} {rec['mk']} [{rec['begriff']}] "
              f"{rec['seiten']} S., {rec['eintraege']:,} Eintraege, "
              f"{fmt_s(rec['sek']) if rec['sek'] >= 1 else str(rec['sek']) + 's'}"
              + (" – LANGSAM" if langsam else "")
              + (" – nur Domains/URLs, verworfen" if rec.get("ohne_ip") else "")
              + (" – IP aus Titel" if rec.get("titel_ip") else "")
              + (f" – gross ({rec.get('gesamt', 0):,}), {rec['richtung']} ab neuester Seite"
                 if rec.get("richtung") else "")
              + (" – ABGESCHNITTEN (Seitenlimit)" if rec.get("abgeschnitten") else "")
              + (f" – GEKAPPT nach {fmt_s(MELDUNG_MAX_SEK)} (neueste Seiten gelesen, zaehlt als erledigt)"
                 if rec.get("gekappt") else "")
              + (f", {rec['wdh']} Wdh" if rec["wdh"] else "")
              + ("" if rec["fertig"] else " – ABGEBROCHEN (Budget)"), flush=True)
        return pid, out, rec["fertig"]

    # Aelteste zuerst, in Paketen zu je PARALLEL*4 Meldungen. Reicht das
    # Zeitbudget nicht, rueckt der Startpunkt bis zur letzten KOMPLETT
    # erledigten Meldung vor - der naechste Lauf macht dort weiter, statt
    # immer wieder dieselben Meldungen zu holen.
    order = sorted(meldungen, key=lambda _p: meldungen[_p]["mod"])
    done_until = None
    erledigt = 0
    chunk = PARALLEL * 4
    t_abruf = time.time()
    PHASE.update({"name": "Abruf", "gesamt": len(order), "fertig": 0})
    print(f"Abruf: {len(order)} Meldungen, aelteste zuerst, {PARALLEL} gleichzeitig "
          f"(Herzschlag alle {HERZ_SEKUNDEN}s zeigt, was gerade laeuft)", flush=True)
    for i in range(0, len(order), chunk):
        if over_budget():
            STAT["budget_erreicht"] += 1
            break
        part = order[i:i + chunk]
        with ThreadPoolExecutor(max_workers=PARALLEL) as ex:
            results = list(ex.map(fetch_meldung, part))
        if not all(_ok for _pid, _res, _ok in results):
            STAT["budget_erreicht"] += 1
            # nur die vollstaendig geholten Meldungen am Paketanfang zaehlen
            for _pid, _res, _ok in results:
                if not _ok:
                    break
                done_until = meldungen[_pid]["mod"]
        else:
            done_until = meldungen[part[-1]]["mod"]
        for pid, res, _ok in results:
            meta = meldungen[pid]
            a = meta["author"]
            for ind in res:
                if ind.get("type") != "IPv4":
                    continue
                ip = str(ind.get("indicator", "")).strip()
                grund = None
                created = parse_dt(ind.get("created"))
                expires = parse_dt(ind.get("expiration"))
                seen_dt = None
                if not created:
                    grund = "ohne Datum"
                elif created >= min_created:
                    seen_dt = created
                elif created >= live_min and expires and expires >= now:
                    # Live-Feeds legen eine IP einmal an und
                    # halten sie ueber das Ablaufdatum aktiv, solange sie
                    # angreift -> zaehlt als heute gesehen.
                    seen_dt = now
                else:
                    grund = "zu alt"
                if grund is None:
                    if not ind.get("is_active", 1):
                        grund = "inaktiv"
                    elif (ind.get("false_positive") or {}).get("assessment"):
                        grund = "als Fehlalarm markiert"
                    elif not is_valid_public_ipv4(ip):
                        grund = "keine oeffentliche IPv4"
                    elif is_whitelisted(ip):
                        grund = "Weissliste"
                    elif is_in_fp_set(ip):
                        grund = "FP-Set"
                if grund:
                    abgelehnt[grund] += 1
                    autor_abl.setdefault(a, Counter())[grund] += 1
                    continue
                autor_ok[a] += 1
                if ip not in ips:
                    neu_heute += 1
                    neu_set.add(ip)
                    neu_autor[a] += 1
                day = seen_dt.strftime("%Y-%m-%d")
                old = ips.get(ip, {}).get("seen", "")
                ips[ip] = {"seen": max(day, old), "von": a}
                if ip not in seen_today:
                    seen_today.add(ip)
                    per_author[a] += 1
            meld_rec[pid] = sum(1 for ind in res if ind.get("type") == "IPv4")
        erledigt = min(i + chunk, len(order))
        # Livestand: Fortschritt, Tempo, Restzeit-Schaetzung
        dauer = time.time() - t_abruf
        tempo = erledigt / dauer if dauer > 0 else 0
        rest = (len(order) - erledigt) / tempo if tempo > 0 else 0
        budget_rest = TIME_BUDGET - (time.time() - T0)
        warn = "  ⚠ reicht nicht ins Budget" if rest > budget_rest and erledigt < len(order) else ""
        print(f"  {erledigt}/{len(order)} Meldungen ({erledigt / max(1, len(order)):.0%}), "
              f"{len(seen_today)} IPs, {fmt_s(time.time() - T0)} | "
              f"{tempo * 60:.0f} Meld./min, Rest ~{fmt_s(rest)}, Budget {fmt_s(max(0, budget_rest))}"
              f" | Anfragen {STAT['anfragen']}, Wdh {STAT['wiederholungen']}{warn}", flush=True)
        if STAT["budget_erreicht"]:
            break

    herz.stop()
    PHASE["name"] = "Auswertung"

    # 3) Alte IPs entfernen
    cut = (now - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    before = len(ips)
    ips = {ip: v for ip, v in ips.items() if v.get("seen", "") >= cut}
    expired = before - len(ips)
    final = sort_ips(list(ips))
    laufzeit = time.time() - T0

    print(f"Honigtopf 2: {len(seen_today)} IPs gemeldet, {neu_heute} neu, {expired} abgelaufen, "
          f"Liste {len(final)} IPs | Anfragen {STAT['anfragen']}, "
          f"429: {STAT['http_429']}, Laufzeit {laufzeit:.0f}s")
    for k, v in abgelehnt.most_common():
        print(f"  aussortiert ({k}): {v}")

    schutz = False
    if len(final) < MIN_ENTRIES:
        if os.path.exists(OUT_FILE):
            print(f"::warning ::Nur {len(final)} IPs (< {MIN_ENTRIES}) - alte Liste bleibt unveraendert")
            schutz = True
        else:
            print(f"::warning ::Nur {len(final)} IPs - erste Liste wird trotzdem geschrieben")

    stamp = de_zeit()          # Zeitpunkt des Schreibens, deutsche Zeit
    vorgerueckt = False
    if not schutz:
        # FIX MEHR-INFO-IM-KOPF (05.12.2026, Nutzerwunsch): Der Kopf zeigt,
        # was dieser Lauf gebracht hat. Zahlen bewusst OHNE Tausenderpunkt
        # und Einreicher-Namen ohne Ziffer-Punkt-Folgen, damit kein Parser
        # (Combined, Firewall-URL-Tabelle) eine Kommentarzeile als IP liest.
        neu_final = sort_ips([ip for ip in neu_set if ip in ips])
        diff = len(final) - n_vorher
        neu_top = ", ".join(f"{_kopf_name(a)} {n}" for a, n in neu_autor.most_common(8)) or "keine"
        budget_txt = (f"Zeitbudget erreicht ({len(order) - erledigt} Meldungen im naechsten Lauf)"
                      if STAT["budget_erreicht"] else "alle Meldungen erledigt")
        kopf = [
            "# NETSHIELD - Honigtopf 2",
            f"# Stand: {stamp} | {len(final)} IPs | Meldungen der letzten {KEEP_DAYS} Tage",
            f"# Dieser Lauf: {len(meldungen)} geaenderte Meldungen | {len(seen_today)} IPs gemeldet | "
            f"{len(neu_final)} NEU | {expired} abgelaufen",
            f"# Liste: vorher {n_vorher} -> jetzt {len(final)} ({diff:+d})",
            f"# Neue IPs nach Einreicher: {neu_top}",
            f"# Neue IPs einzeln: honigtopf2/honigtopf2_neu.txt | Verlauf: honigtopf2/honigtopf2_report.md",
            f"# Laufzeit {fmt_s(laufzeit)} | {budget_txt} | Anfragen {STAT['anfragen']}, "
            f"HTTP-429 {STAT['http_429']}",
            "# Community-Honigtopf-/Scanner-/Brute-Force-/C2-Meldungen, Weissliste + FP-Set gefiltert",
            "",
        ]
        write_text_atomic(OUT_FILE, "\n".join(kopf + final) + "\n")
        write_text_atomic(NEU_FILE, "\n".join([
            "# NETSHIELD - Honigtopf 2 - NEUE IPs dieses Laufs",
            f"# Stand: {stamp} | {len(neu_final)} neue IPs (vorher nicht in der Liste)",
            f"# nach Einreicher: {neu_top}",
            "# Nur zur Info - die vollstaendige Liste ist honigtopf2/honigtopf2_ips.txt",
            "",
            *neu_final,
        ]) + "\n")

        # Zeitbudget erreicht -> Startpunkt nur bis zur letzten komplett
        # erledigten Meldung vorruecken; der naechste Lauf holt den Rest.
        if STAT["budget_erreicht"]:
            next_from = max(since, done_until) if done_until else since
            vorgerueckt = next_from > since
            print(f"::warning ::Zeitbudget erreicht - weiter ab {de_zeit(next_from)} im naechsten Lauf")
        else:
            next_from = now
            vorgerueckt = True
        save_state(next_from, ips)

    # ── Lauf-Daten fuer Protokoll und Experten ────────────────────────────
    meld_list = list(REC_STORE.values())     # je Meldung ein Datensatz (aus fetch_meldung)
    for m in meld_list:
        m["ipv4"] = meld_rec.get(m["id"], 0)
    autoren_nachher = set(v.get("von", "") for v in ips.values())
    zu_alt = abgelehnt.get("zu alt", 0)
    alle_ipv4 = zu_alt + sum(autor_ok.values()) + sum(v for k, v in abgelehnt.items() if k != "zu alt")
    L = {
        "laufzeit": round(laufzeit), "budget_erreicht": bool(STAT["budget_erreicht"]),
        "vorgerueckt": vorgerueckt, "erledigt": erledigt, "meldungen": len(meldungen),
        "sek_pro_meldung": (sum(m["sek"] for m in meld_list) / len(meld_list)) if meld_list else 0.0,
        "meld": meld_list, "stat": dict(STAT), "autor_abl": autor_abl, "autor_ok": autor_ok,
        "neue_einreicher": (autoren_nachher - autoren_vorher) if autoren_vorher else set(),
        "weg_einreicher": (autoren_vorher - autoren_nachher) - {""},
        "gemeldet": len(seen_today), "neu": neu_heute, "liste": len(final) if not schutz else
        (vorlauf or {}).get("liste", len(final)),
        "zu_alt_anteil": zu_alt / alle_ipv4 if alle_ipv4 else 0.0,
        "vorlauf": vorlauf,
    }
    gesamt, experten = run_experten(L)
    urteil = STUFE[gesamt]

    print("::group::Experten (Router + Urteile)")
    for e in experten:
        if not e["aktiv"]:
            print(f"  ○ {e['experte']:<10} Relevanz {e['score']:.2f} – nicht aktiviert ({e['router']})")
            continue
        print(f"  ● {e['experte']:<10} Relevanz {e['score']:.2f} -> {STUFE[e['stufe']]}")
        for bf in e["befunde"]:
            print(f"      - {bf}")
    print("::endgroup::")
    print(f"Honigtopf 2 Gesamturteil: {urteil}")
    if gesamt == 2:
        print("::warning ::Honigtopf 2: Experten melden ein Problem - siehe Bericht/Step Summary")

    # ── Dateien: Meldungs-Protokoll, Lauf-Log, Bericht, Step Summary ─────
    # 06.12.2026: ohne Titel und ohne echte Meldungs-ID (verrieten den Einreicher)
    kopf = "meldung\teinreicher\tbegriff\tseiten\teintraege\tipv4\tsek\tanfragen\twdh\tfehler\tfertig\ttitel_ip"
    zeilen = [kopf] + [
        f"{m['mk']}\t{m['von']}\t{m['begriff']}\t{m['seiten']}\t{m['eintraege']}\t{m['ipv4']}\t"
        f"{m['sek']}\t{m['anfragen']}\t{m['wdh']}\t{','.join(m['fehler'])}\t{int(m['fertig'])}\t"
        f"{int(bool(m.get('titel_ip')))}"
        for m in sorted(meld_list, key=lambda m: -m["sek"])]
    write_text_atomic(MELD_FILE, "\n".join(zeilen) + "\n")

    eintrag = {
        "zeit": stamp, "urteil": urteil, "laufzeit": round(laufzeit), "suche_s": round(t_suche),
        "meldungen": len(meldungen), "erledigt": erledigt, "liste": L["liste"],
        "gemeldet": len(seen_today), "neu": neu_heute, "abgelaufen": expired,
        "anfragen": STAT["anfragen"], "wdh": STAT["wiederholungen"], "http_429": STAT["http_429"],
        "timeout": STAT["timeout"], "netz": STAT["netz"], "budget": bool(STAT["budget_erreicht"]),
        "langsam": [{"von": m["von"], "sek": m["sek"], "seiten": m["seiten"]}
                    for m in sorted(meld_list, key=lambda m: -m["sek"])[:5]],
        "aussortiert": dict(abgelehnt), "suche": such_stat,
        "experten": [{k: e[k] for k in ("experte", "score", "aktiv", "stufe", "befunde")} for e in experten],
        "ereignisse": EVENTS[:30], "anon": 1,
    }
    lauf_log.append(eintrag)
    write_text_atomic(LAUF_FILE, "\n".join(json.dumps(x, ensure_ascii=False) for x in lauf_log[-LAUF_KEEP:]) + "\n")

    total_by_author = Counter(v.get("von", "") for v in ips.values())
    lines = [
        "# Honigtopf 2 - Bericht", "",
        f"Stand: {stamp} | Gesamturteil: **{urteil}**", "",
        "| Wert | Anzahl |", "|---|---:|",
        f"| IPs in der Liste ({KEEP_DAYS} Tage) | {L['liste']} |",
        f"| in diesem Lauf gemeldet | {len(seen_today)} |",
        f"| davon neu | {neu_heute} |",
        f"| abgelaufen | {expired} |",
        f"| geaenderte Meldungen (erledigt) | {len(meldungen)} ({erledigt}) |",
        f"| API-Anfragen / Wiederholungen / HTTP 429 | {STAT['anfragen']} / {STAT['wiederholungen']} / {STAT['http_429']} |",
        f"| Laufzeit (davon Suche) | {fmt_s(laufzeit)} ({fmt_s(t_suche)}) |",
        "", "## Experten", "",
        "| Experte | Relevanz | aktiv | Urteil | Befunde |", "|---|---:|:---:|---|---|",
    ]
    for e in experten:
        lines.append(f"| {e['experte']} | {e['score']:.2f} | {'●' if e['aktiv'] else '○'} | "
                     f"{STUFE[e['stufe']] if e['aktiv'] else '–'} | "
                     f"{'<br>'.join(e['befunde']) if e['befunde'] else e['router']} |")
    lines += ["", "## Langsamste Meldungen", "", "| Einreicher | Seiten | Eintraege | Dauer | Wdh |",
              "|---|---:|---:|---:|---:|"]
    for m in sorted(meld_list, key=lambda m: -m["sek"])[:10]:
        lines.append(f"| {m['von']} | {m['seiten']} | {m['eintraege']} | {fmt_s(m['sek'])} | {m['wdh']} |")
    lines += ["", "## Einreicher", "",
              "| Einreicher | IPs in der Liste | in diesem Lauf |", "|---|---:|---:|"]
    for a, n in total_by_author.most_common(30):
        lines.append(f"| {a} | {n} | {per_author.get(a, 0)} |")
    if abgelehnt:
        lines += ["", "## Aussortiert", "", "| Grund | Anzahl |", "|---|---:|"]
        lines += [f"| {k} | {v} |" for k, v in abgelehnt.most_common()]
    lines += ["", "## Suche je Begriff", "", "| Begriff | Treffer | neu | Dauer |", "|---|---:|---:|---:|"]
    lines += [f"| {s['begriff']} | {s['treffer']} | {s['neu']} | {s['sek']}s |" for s in such_stat]
    write_text_atomic(REPORT_FILE, "\n".join(lines) + "\n")

    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    if summ:
        kurz = [f"## Honigtopf 2 – {urteil}", "",
                f"**{L['liste']:,} IPs** in der Liste · {len(seen_today):,} gemeldet · {neu_heute:,} neu · "
                f"{expired:,} abgelaufen · {len(meldungen)} Meldungen ({erledigt} erledigt) · "
                f"Laufzeit {fmt_s(laufzeit)}", "",
                "| Experte | Urteil | Befund |", "|---|---|---|"]
        for e in experten:
            if e["aktiv"]:
                kurz.append(f"| {e['experte']} | {STUFE[e['stufe']]} | {'<br>'.join(e['befunde'][:3])} |")
        kurz += ["", "Langsamste Meldungen: " + (", ".join(
            f"{m['von']} {fmt_s(m['sek'])}" for m in sorted(meld_list, key=lambda m: -m['sek'])[:5]) or "–")]
        try:
            with open(summ, "a", encoding="utf-8") as f:
                f.write("\n".join(kurz) + "\n")
        except OSError as _err:
            # Kurzbericht ist nur Komfort - der Lauf darf daran nie scheitern
            print(f"Hinweis: Step Summary nicht schreibbar ({_err})")


def _lauf_fehler(ex):
    """Absturz: wenigstens einen Protokolleintrag schreiben."""
    try:
        log = load_lauf_log()
        log.append({"zeit": de_zeit(),
                    "urteil": STUFE[2], "absturz": f"{type(ex).__name__}: {ex}",
                    "laufzeit": round(time.time() - T0), "anfragen": STAT["anfragen"],
                    "trace": traceback.format_exc()[-1500:], "ereignisse": EVENTS[:30]})
        write_text_atomic(LAUF_FILE, "\n".join(json.dumps(x, ensure_ascii=False) for x in log[-LAUF_KEEP:]) + "\n")
    except Exception as _err:  # noqa: BLE001 - Absturzprotokoll darf den echten Fehler nie verdecken
        print(f"Hinweis: Absturzprotokoll nicht schreibbar ({type(_err).__name__}: {_err})")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as _ex:
        _lauf_fehler(_ex)
        raise
