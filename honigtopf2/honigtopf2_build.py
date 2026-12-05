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

Lesetest 05.12.2026 (7 Tage, 8 Begriffe): 50.417 IPs, 0 x HTTP 429,
91,9 % schon durch die Firewall gesperrt, 4.060 neu, 3 Weisslisten-Treffer.
"""
import json
import os
import sys
import time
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

SEARCH_TERMS = [
    "honeypot", "cowrie", "t-pot", "dionaea", "ssh brute force", "brute force",
    "telnet", "scanner", "mass scan", "attacker ips", "botnet", "c2", "mirai",
    "redis honeypot", "web honeypot",
]
MELD_PER_PAGE = 50
MAX_PAGES_PER_TERM = 3          # max. 150 Meldungen je Begriff
MAX_EINTRAG_PAGES = 40        # 40 x 1000 Eintraege je Meldung
MAX_AGE_DAYS = 7                # Eintrag hoechstens 7 Tage alt ...
LIVE_MAX_AGE_DAYS = 30          # ... oder bis 30 Tage, wenn noch nicht abgelaufen
KEEP_DAYS = 7                   # so lange bleibt eine IP nach der letzten Meldung
FIRST_RUN_DAYS = 7              # Rueckblick ohne Sammelspeicher
OVERLAP_HOURS = 2               # Ueberlappung zum letzten Lauf (Index-Verzug)
TIME_BUDGET = 20 * 60           # Sekunden; Rest im naechsten Lauf
PARALLEL = 4                    # Meldungen gleichzeitig holen (05.12.: 949 Meldungen
                                # im Erstlauf, einzeln > 20 min)
MIN_ENTRIES = 500               # Leerungsschutz

# Einreicher mit Alt-Sammlungen oder doppelten Daten. Neue Einreicher sind
# automatisch erlaubt; hier nur eintragen, wenn einer Muell liefert.
#   david3     - Alt-Sammlung seit 2018
#   kotivahdit - ist schon eigene Combined-Quelle (kotivahdit_blocklist);
#                sonst wuerde sich die Liste ueber Honigtopf 2 selbst bestaetigen.
BLOCKED_AUTHORS = {"david3", "kotivahdit"}

STAT = Counter()
T0 = time.time()


def over_budget():
    return time.time() - T0 > TIME_BUDGET


def api_get(path, key):
    url = ZUGANG["basis"] + path
    headers = {ZUGANG["header"]: key, "User-Agent": "NETSHIELD-Honigtopf2/1.0",
               "Accept": "application/json"}
    for attempt in range(3):
        STAT["anfragen"] += 1
        try:
            with safe_urlopen(url, headers=headers, timeout=60) as r:
                return json.loads(r.read().decode("utf-8", errors="ignore"))
        except urllib.error.HTTPError as e:
            STAT[f"http_{e.code}"] += 1
            if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(10 * (attempt + 1))
                continue
            print(f"  HTTP {e.code}")
            if e.code in (401, 403):
                raise SystemExit("::error ::Honigtopf-2-Schluessel ungueltig (HTTP %d)" % e.code)
            return None
        except Exception as ex:  # Netzwerkfehler
            STAT["netzfehler"] += 1
            if attempt < 2:
                time.sleep(5)
                continue
            print(f"  Netzwerkfehler: {type(ex).__name__}")
            return None
    return None


def parse_dt(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s)[:19]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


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
                    ips[parts[0]] = {"seen": parts[1], "von": parts[2] if len(parts) > 2 else ""}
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


def main():
    key = os.environ.get("HONIGTOPF2_API_KEY", "").strip()
    if not key:
        raise SystemExit("::error ::GitHub-Secret HONIGTOPF2_API_KEY fehlt")
    load_zugang()

    load_whitelist()
    load_fp_set()
    now = datetime.now(timezone.utc)

    last, ips = load_state()
    since = (last - timedelta(hours=OVERLAP_HOURS)) if last else (now - timedelta(days=FIRST_RUN_DAYS))
    min_created = now - timedelta(days=MAX_AGE_DAYS)
    live_min = now - timedelta(days=LIVE_MAX_AGE_DAYS)
    print(f"Honigtopf 2: Meldungen geaendert seit {since:%Y-%m-%d %H:%M} UTC, "
          f"Eintraege ab {min_created:%Y-%m-%d} (Live-Feeds ab {live_min:%Y-%m-%d})")

    # 1) Meldungen ueber die Suche finden
    meldungen = {}
    for term in SEARCH_TERMS:
        if over_budget():
            break
        for page in range(1, MAX_PAGES_PER_TERM + 1):
            q = urllib.parse.quote(term)
            data = api_get(f"{ZUGANG['suche']}?q={q}&sort=-modified&limit={MELD_PER_PAGE}&page={page}", key)
            res = (data or {}).get("results") or []
            older = False
            for p in res:
                mod = parse_dt(p.get("modified"))
                if not mod or mod < since:
                    older = True
                    continue
                author = (p.get("author_name") or "").strip()
                if author.lower() in BLOCKED_AUTHORS:
                    STAT["meldung_gesperrt"] += 1
                    continue
                meldungen.setdefault(p["id"], {"author": author, "name": p.get("name", ""),
                                               "mod": mod})
            if older or len(res) < MELD_PER_PAGE or not (data or {}).get("next"):
                break
    print(f"Honigtopf 2: {len(meldungen)} geaenderte Meldungen gefunden "
          f"({STAT['meldung_gesperrt']} von gesperrten Einreichern uebersprungen)")

    # 2) Eintraege der Meldungen
    per_author = Counter()
    neu_heute = 0
    abgelehnt = Counter()
    seen_today = set()

    def fetch_meldung(pid):
        out = []
        for page in range(1, MAX_EINTRAG_PAGES + 1):
            if over_budget():
                return pid, out, False
            data = api_get(ZUGANG["liste"].replace("{id}", pid) + f"?limit=1000&page={page}", key)
            res = (data or {}).get("results") or []
            out.extend(res)
            if not (data or {}).get("next") or not res:
                break
        return pid, out, True

    # Aelteste zuerst, in Paketen zu je PARALLEL*4 Meldungen. Reicht das
    # Zeitbudget nicht, rueckt der Startpunkt bis zur letzten KOMPLETT
    # erledigten Meldung vor - der naechste Lauf macht dort weiter, statt
    # immer wieder dieselben Meldungen zu holen.
    order = sorted(meldungen, key=lambda _p: meldungen[_p]["mod"])
    done_until = None
    chunk = PARALLEL * 4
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
            for ind in res:
                if ind.get("type") != "IPv4":
                    continue
                ip = str(ind.get("indicator", "")).strip()
                created = parse_dt(ind.get("created"))
                expires = parse_dt(ind.get("expiration"))
                if not created:
                    abgelehnt["ohne Datum"] += 1
                    continue
                if created >= min_created:
                    seen_dt = created
                elif created >= live_min and expires and expires >= now:
                    # Live-Feeds (z. B. HoneyAI) legen eine IP einmal an und
                    # halten sie ueber das Ablaufdatum aktiv, solange sie
                    # angreift -> zaehlt als heute gesehen.
                    seen_dt = now
                else:
                    abgelehnt["zu alt"] += 1
                    continue
                if not ind.get("is_active", 1):
                    abgelehnt["inaktiv"] += 1
                    continue
                if (ind.get("false_positive") or {}).get("assessment"):
                    abgelehnt["als Fehlalarm markiert"] += 1
                    continue
                if not is_valid_public_ipv4(ip):
                    abgelehnt["keine oeffentliche IPv4"] += 1
                    continue
                if is_whitelisted(ip):
                    abgelehnt["Weissliste"] += 1
                    continue
                if is_in_fp_set(ip):
                    abgelehnt["FP-Set"] += 1
                    continue
                if ip not in ips:
                    neu_heute += 1
                day = seen_dt.strftime("%Y-%m-%d")
                old = ips.get(ip, {}).get("seen", "")
                ips[ip] = {"seen": max(day, old), "von": meta["author"]}
                if ip not in seen_today:
                    seen_today.add(ip)
                    per_author[meta["author"]] += 1
        print(f"  {min(i + chunk, len(order))}/{len(order)} Meldungen, "
              f"{len(seen_today)} IPs, {time.time() - T0:.0f}s", flush=True)
        if STAT["budget_erreicht"]:
            break

    # 3) Alte IPs entfernen
    cut = (now - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    before = len(ips)
    ips = {ip: v for ip, v in ips.items() if v.get("seen", "") >= cut}
    expired = before - len(ips)
    final = sort_ips(list(ips))

    print(f"Honigtopf 2: {len(seen_today)} IPs gemeldet, {neu_heute} neu, {expired} abgelaufen, "
          f"Liste {len(final)} IPs | Anfragen {STAT['anfragen']}, "
          f"429: {STAT['http_429']}, Laufzeit {time.time() - T0:.0f}s")
    for k, v in abgelehnt.most_common():
        print(f"  aussortiert ({k}): {v}")

    if len(final) < MIN_ENTRIES:
        if os.path.exists(OUT_FILE):
            print(f"::warning ::Nur {len(final)} IPs (< {MIN_ENTRIES}) - alte Liste bleibt unveraendert")
            return
        print(f"::warning ::Nur {len(final)} IPs - erste Liste wird trotzdem geschrieben")

    stamp = now.strftime("%Y-%m-%d %H:%M UTC")
    write_text_atomic(OUT_FILE, "\n".join([
        "# NETSHIELD - Honigtopf 2",
        f"# Stand: {stamp} | {len(final)} IPs | Meldungen der letzten {KEEP_DAYS} Tage",
        "# Community-Honigtopf-/Scanner-/Brute-Force-/C2-Meldungen, Weissliste + FP-Set gefiltert",
        "",
        *final,
    ]) + "\n")

    # Zeitbudget erreicht -> Startpunkt nur bis zur letzten komplett
    # erledigten Meldung vorruecken; der naechste Lauf holt den Rest.
    if STAT["budget_erreicht"]:
        next_from = max(since, done_until) if done_until else since
        print(f"::warning ::Zeitbudget erreicht - weiter ab {next_from:%Y-%m-%d %H:%M} UTC im naechsten Lauf")
    else:
        next_from = now
    save_state(next_from, ips)

    total_by_author = Counter(v.get("von", "") for v in ips.values())
    lines = [
        "# Honigtopf 2 - Bericht", "",
        f"Stand: {stamp}", "",
        "| Wert | Anzahl |", "|---|---:|",
        f"| IPs in der Liste ({KEEP_DAYS} Tage) | {len(final)} |",
        f"| in diesem Lauf gemeldet | {len(seen_today)} |",
        f"| davon neu | {neu_heute} |",
        f"| abgelaufen | {expired} |",
        f"| geaenderte Meldungen | {len(meldungen)} |",
        f"| API-Anfragen / HTTP 429 | {STAT['anfragen']} / {STAT['http_429']} |",
        "", "## Einreicher", "",
        "| Einreicher | IPs in der Liste | in diesem Lauf |", "|---|---:|---:|",
    ]
    for a, n in total_by_author.most_common(30):
        lines.append(f"| {a} | {n} | {per_author.get(a, 0)} |")
    if abgelehnt:
        lines += ["", "## Aussortiert", "", "| Grund | Anzahl |", "|---|---:|"]
        lines += [f"| {k} | {v} |" for k, v in abgelehnt.most_common()]
    write_text_atomic(REPORT_FILE, "\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
