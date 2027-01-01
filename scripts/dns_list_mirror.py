#!/usr/bin/env python3
"""
NETSHIELD DNS-Listen-Spiegel
============================
Erzeugt Domain-Listen fuer die OPNsense-Unbound-DNSBL unter dns/, fuer
Quellen, die OPNsense nicht direkt laden kann:

  - dns/antimalware_domains.txt
        DandelionSprout Anti-Malware List. Die Original-URL enthaelt "%20";
        OPNsense liest die Listen-URLs mit ConfigParser ein, an dem "%"
        stuerzt der komplette Blocklisten-Aufbau ohne Log-Eintrag ab
        (verifiziert 2026-10-24: seit 09:00 kein einziger DNSBL-Lauf mehr,
        bis die URL entfernt wurde). Der Spiegel liefert dieselbe Liste
        unter einer URL ohne Sonderzeichen.

  - dns/stamparm_malicious_domains.txt
        Alle DNS-Domains aus den aktuellen stamparm/trails/malicious/*.txt.
        Keine IPs, CIDRs, URLs, Ports, Regex oder Fingerprints.
  - dns/stamparm_c2_ips.txt   (2026-11-23)
        C2-IPv4 aus stamparm/trails malware/ + malicious/ ("1.2.3.4" und
        "1.2.3.4:port"), ohne sinkhole_*.txt und ohne nicht-oeffentliche
        Adressen. Fuer den Firewall-Sammelalias Gratis_Blocklisten.

  - dns/threatfox_domains.txt
        ThreatFox-IOCs vom Typ "domain" aus taeglichem authentifiziertem
        full.csv.zip-Export und zweistuendlicher Recent-API (gleicher Endpoint und Secret wie
        honeypot_monitor.yml). Die oeffentlichen ThreatFox-Hostfiles/
        -Exporte liefern seit 2026 nur noch HTTP 410.
        Bewusst NUR ioc_type=domain, keine Hosts aus ioc_type=url: deren
        Hosts sind oft geteilte Plattformen (github.com, Discord-CDN,
        Google Drive ...), die man per DNS nicht sperren darf.

Format: eine Domain pro Zeile, ohne Wildcard. OPNsense sperrt diese
Eintraege exakt (keine Subdomains), was das Fehlalarm-Risiko klein haelt.

Leerungsschutz: Liefert eine Quelle weniger als MIN_ENTRIES, bleibt die
bestehende Datei unveraendert (kein Ueberschreiben mit Muell/Leer).

Ausfuehren:
    python3 -u scripts/dns_list_mirror.py
"""
from __future__ import annotations

import csv
import io
import http.client
import json
import ipaddress
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netshield_common import fetch_url, safe_urlopen, write_text_atomic  # noqa: E402
def threatfox_keys(environ=None):
    """Read all numbered API keys (THREATFOX_AUTH_KEY, _2, _3 ...) from the environment.

    Die Workflows reichen die Schluessel einzeln als Umgebungsvariablen weiter
    (kein toJSON(secrets) mehr - CodeQL "Excessive Secrets Exposure").
    THREATFOX_SECRETS_JSON wird nur noch aus Kompatibilitaetsgruenden gelesen.
    """
    env = os.environ if environ is None else environ
    pattern = re.compile(r"THREATFOX_AUTH_KEY(?:_([0-9]+))?\Z")
    candidates = {}
    raw = env.get("THREATFOX_SECRETS_JSON", "")
    if raw:
        try:
            values = json.loads(raw)
        except (ValueError, TypeError):
            raise ValueError("THREATFOX_SECRETS_JSON ist kein gueltiges JSON") from None
        if not isinstance(values, dict):
            raise ValueError("THREATFOX_SECRETS_JSON muss ein JSON-Objekt sein")
        candidates.update(values)
    candidates.update({k: v for k, v in env.items() if pattern.fullmatch(k)})
    numbered = []
    for name, value in candidates.items():
        match = pattern.fullmatch(name)
        if match and isinstance(value, str) and value.strip():
            numbered.append((int(match.group(1)) if match.group(1) else 1, name, value.strip()))
    numbered.sort(key=lambda item: (item[0], item[1]))
    return list(dict.fromkeys(value for _, _, value in numbered))


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(REPO_ROOT, "dns")

USER_AGENT = "NETSHIELD-DNS-Mirror/1.0"

DANDELION_URL = ("https://raw.githubusercontent.com/DandelionSprout/adfilt/master/"
                 "Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt")

# Untere Normalwerte (Stand 2026-10-24): DandelionSprout ~11k Eintraege.
# ThreatFox-Domains schwanken staerker, 500 faengt nur echte Leer-/Muell-
# Antworten ab.
MIN_ENTRIES = {
    "antimalware": 1000,
    "threatfox": 500,
    "threatfox_ips": 200,
    "stamparm": 100,
    "stamparm_ips": 1000,
    "et_open": 500,
    "fritzbox": 1000,
}

# ThreatFox: nur IOCs ab dieser Confidence (0-100) uebernehmen.
THREATFOX_MIN_CONFIDENCE = 50
THREATFOX_READ_LIMIT = 150 * 1024 * 1024  # wie honeypot_monitor.yml
# 2026-11-15 (Nutzerentscheidung): ThreatFox-Export hoechstens alle 2 Stunden
# laden. Grund: Bei stuendlichem Cron plus Combined- und Report-Trigger waren
# alle Schluessel im Rate-Limit (HTTP 429). Gemessen wird am Zeitstempel
# "last_fetch" in dns/.threatfox_state.json, der bei JEDEM erfolgreichen Abruf
# geschrieben wird (die Listen selbst werden nur bei Inhaltsaenderung neu
# geschrieben).
THREATFOX_MIN_AGE_HOURS = 1.75   # 1 h 45 min: Laeufe kurz vor 2 h (z. B. 1 h 58 min) sollen trotzdem laden
# 2026-11-23: Die drei Zeitstempel stehen in EINER versteckten Datei
# dns/.threatfox_state.json statt in drei einzelnen .txt-Dateien.
THREATFOX_STATE_FILE = ".threatfox_state.json"
THREATFOX_STAMP_FILE = "last_fetch"
THREATFOX_FULL_STAMP_FILE = "last_full_fetch"
THREATFOX_FULL_ATTEMPT_FILE = "last_full_attempt"
# Alte Einzeldateien: werden beim ersten Lauf uebernommen und danach geloescht.
THREATFOX_LEGACY_STAMP_FILES = {
    THREATFOX_STAMP_FILE: "threatfox_last_fetch.txt",
    THREATFOX_FULL_STAMP_FILE: "threatfox_last_full_fetch.txt",
    THREATFOX_FULL_ATTEMPT_FILE: "threatfox_last_full_attempt.txt",
}

DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)

# Hosts-Datei-Ziele, die vor dem eigentlichen Domainnamen stehen.
HOSTS_SINK_TOKENS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0", "255.255.255.255"}

# Grosse Plattformen, deren Hauptdomain nie gesperrt werden darf. Weil
# OPNsense die Eintraege exakt (ohne Subdomains) sperrt, reicht es, genau
# diese Namen und ihre www-Variante herauszufiltern. Angreifer-Subdomains
# wie "evil.blogspot.com" bleiben bewusst sperrbar.
PROTECTED_DOMAINS = frozenset({
    "google.com", "googleapis.com", "gstatic.com", "youtube.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "live.com",
    "office.com", "office365.com", "outlook.com", "azure.com",
    "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
    "cloudflare.com", "github.com", "githubusercontent.com",
    "mozilla.org", "firefox.com", "spotify.com", "discord.com",
    "discordapp.com", "steampowered.com", "steamcommunity.com",
    "facebook.com", "instagram.com", "whatsapp.com", "opnsense.org",
    "quad9.net", "dropbox.com", "drive.google.com", "docs.google.com",
})

LOCAL_NAMES = {"localhost", "localhost.localdomain", "local", "broadcasthost"}


def normalize_domain(token: str) -> str | None:
    """Bringt einen Listeneintrag auf eine reine, kleingeschriebene Domain.

    Liefert None fuer IPs, lokale Namen und alles, was keine gueltige
    Domain ist.
    """
    if not token:
        return None
    value = token.strip().strip('"').lower()
    # Adblock-/Wildcard-Schreibweisen ("||foo.com^", "*.foo.com") tolerieren
    if value.startswith("||"):
        value = value[2:]
    value = value.split("^", 1)[0]
    if value.startswith("*."):
        value = value[2:]
    value = value.rstrip(".")
    if not value or value in LOCAL_NAMES or len(value) > 253:
        return None
    try:
        ipaddress.ip_address(value)
        return None
    except ValueError:
        # Keine IP-Adresse - weiter mit der Domain-Pruefung
        pass
    if not DOMAIN_RE.match(value):
        return None
    return value


def is_protected(domain: str) -> bool:
    return domain in PROTECTED_DOMAINS or (
        domain.startswith("www.") and domain[4:] in PROTECTED_DOMAINS)


def parse_hosts_text(text: str) -> set[str]:
    """Liest Hosts-Dateien und reine Domainlisten (eine Domain pro Zeile)."""
    domains: set[str] = set()
    for raw in text.splitlines():
        line = raw.lstrip("﻿").split("#", 1)[0].strip()
        if not line or line.startswith("!"):
            continue
        tokens = [t for t in line.split() if t not in HOSTS_SINK_TOKENS]
        # Hosts-Zeilen koennen mehrere Namen je IP enthalten
        for token in tokens:
            domain = normalize_domain(token)
            if domain and not is_protected(domain):
                domains.add(domain)
    return domains


def parse_threatfox_csv(text: str, min_confidence: int = THREATFOX_MIN_CONFIDENCE) -> set[str]:
    """Extrahiert ioc_type=domain aus dem ThreatFox-CSV-Export.

    Header-basiertes Spalten-Mapping wie in honeypot_monitor.yml, weil
    sich das Schema zwischen Exportarten unterscheiden kann.
    """
    lines = text.splitlines()
    col_index: dict[str, int] = {}
    for line in lines:
        stripped = line.lstrip("#").strip()
        if stripped.startswith('"first_seen_utc"'):
            header = next(csv.reader([stripped], skipinitialspace=True))
            col_index = {name.strip(): i for i, name in enumerate(header)}
            break
    if "ioc_value" not in col_index or "ioc_type" not in col_index:
        raise ValueError("ThreatFox-CSV: Spalten ioc_value/ioc_type nicht gefunden")

    idx_value = col_index["ioc_value"]
    idx_type = col_index["ioc_type"]
    idx_conf = col_index.get("confidence_level")
    needed = max(i for i in (idx_value, idx_type, idx_conf) if i is not None)

    domains: set[str] = set()
    data_lines = [ln for ln in lines if ln.startswith('"')]
    for row in csv.reader(data_lines, skipinitialspace=True):
        if len(row) <= needed:
            continue
        if row[idx_type].strip() != "domain":
            continue
        if idx_conf is not None:
            try:
                if int(row[idx_conf].strip()) < min_confidence:
                    continue
            except ValueError:
                # Leere oder nicht numerische Confidence: IOC trotzdem uebernehmen
                pass
        domain = normalize_domain(row[idx_value])
        if domain and not is_protected(domain):
            domains.add(domain)
    return domains


def parse_threatfox_ips(text: str, min_confidence: int = THREATFOX_MIN_CONFIDENCE) -> set[str]:
    """Extrahiert die IPv4-Adressen aus ThreatFox-IOCs vom Typ ip:port (C2-Server).

    Wird nicht fuer DNS benutzt, sondern von scripts/asn_drop_build.py, um
    Netzbetreiber mit auffaellig vielen C2-Servern zu finden (2026-11-15).
    ThreatFox-Daten stehen unter CC0.
    """
    lines = text.splitlines()
    col_index: dict[str, int] = {}
    for line in lines:
        stripped = line.lstrip("#").strip()
        if stripped.startswith('"first_seen_utc"'):
            header = next(csv.reader([stripped], skipinitialspace=True))
            col_index = {name.strip(): i for i, name in enumerate(header)}
            break
    if "ioc_value" not in col_index or "ioc_type" not in col_index:
        raise ValueError("ThreatFox-CSV: Spalten ioc_value/ioc_type nicht gefunden")
    idx_value, idx_type = col_index["ioc_value"], col_index["ioc_type"]
    idx_conf = col_index.get("confidence_level")
    needed = max(i for i in (idx_value, idx_type, idx_conf) if i is not None)
    ips: set[str] = set()
    for row in csv.reader([ln for ln in lines if ln.startswith('"')], skipinitialspace=True):
        if len(row) <= needed or row[idx_type].strip() != "ip:port":
            continue
        if idx_conf is not None:
            try:
                if int(row[idx_conf].strip()) < min_confidence:
                    continue
            except ValueError:
                # Leere oder nicht numerische Confidence: IOC trotzdem uebernehmen
                pass
        value = row[idx_value].strip().strip('"').rsplit(":", 1)[0]
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            continue
        if addr.version == 4 and addr.is_global:
            ips.add(str(addr))
    return ips


def key_label(key: str) -> str:
    """Log only the environment variable name, never the secret value."""
    for number in range(1, 31):
        name = "THREATFOX_AUTH_KEY" + (f"_{number}" if number > 1 else "")
        if os.environ.get(name, "").strip() == key:
            return f"Key {number} ({name})"
    return "Key unbekannt (aus kompatibler JSON-Konfiguration)"


class KeyQuotaExhausted(Exception):
    """Server explicitly reports that this key's download quota is exhausted."""


def quota_exhausted(error: urllib.error.HTTPError) -> bool:
    """Only switch keys for an explicit quota message, not generic HTTP 429."""
    if error.code != 429:
        return False
    try:
        message = error.read(8192).decode("utf-8", errors="replace").lower()
    except (OSError, ValueError):
        return False
    return any(phrase in message for phrase in (
        "daily download volume", "download quota exceeded",
        "download limit reached", "download quota reached",
        "daily download limit", "quota exhausted",
    ))


def fetch_threatfox_csv(keys: list[str], retries: int = 3, timeout: int = 60) -> str | None:
    """Laedt full.csv.zip mit Key-Failover und liefert den CSV-Text.

    Binaerer Download ueber safe_urlopen, weil fetch_url() immer als Text
    dekodiert und das ZIP damit korrumpieren wuerde.
    """
    for key_idx, key in enumerate(keys, start=1):
        label = key_label(key)
        url = f"https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"
        for attempt in range(1, retries + 1):
            print(f"  Full-ZIP: Anfrage mit {label}, Versuch {attempt}/{retries}")
            try:
                with safe_urlopen(url, headers={"User-Agent": USER_AGENT}, timeout=timeout) as resp:
                    print(f"  Full-ZIP: {label}, HTTP {resp.status}, Content-Length={resp.headers.get('Content-Length', 'unbekannt')}")
                    data = resp.read(THREATFOX_READ_LIMIT + 1)
                print(f"  Full-ZIP: {label}, {len(data)} Bytes empfangen")
                if len(data) > THREATFOX_READ_LIMIT:
                    print(f"  FEHLER threatfox: Antwort > {THREATFOX_READ_LIMIT} bytes")
                    return None
                archive = zipfile.ZipFile(io.BytesIO(data))
                csv_names = [n for n in archive.namelist() if n.lower().endswith(".csv")]
                if not csv_names:
                    print(f"  FEHLER threatfox: keine .csv im ZIP ({archive.namelist()})")
                    return None
                with archive.open(csv_names[0]) as handle:
                    csv_content = handle.read().decode("utf-8", errors="ignore")
                    print(f"  Full-ZIP: {label}, ZIP erfolgreich geprueft")
                    return csv_content
            except urllib.error.HTTPError as err:
                if err.code in (401, 403):
                    print(f"::warning ::Full-ZIP: {label}, HTTP {err.code} - kein Key-Wechsel")
                    return None
                if err.code == 429:
                    if quota_exhausted(err):
                        print(f"  Full-ZIP: {label}, Downloadkontingent nachweislich verbraucht - naechster Key")
                        break
                    print(f"::warning ::Full-ZIP: {label}, HTTP 429 ohne eindeutigen Key-Quota-Nachweis - STOP")
                    return None
                print(f"  HTTP {err.code} threatfox (Key #{key_idx}, Versuch {attempt}/{retries})")
            except zipfile.BadZipFile:
                print(f"  FEHLER threatfox: kein gueltiges ZIP (Key #{key_idx}) - Key pruefen")
                return None
            except Exception as err:  # Netzwerkfehler, Timeouts
                print(f"  FEHLER threatfox (Key #{key_idx}, Versuch {attempt}/{retries}): {type(err).__name__}")
            if attempt < retries:
                time.sleep(2 ** attempt)
        else:
            # Non-quota failure: do not consume the next key.
            return None
    return None


def write_domain_list(name: str, filename: str, title: str, source: str,
                      domains: set[str], now_str: str, refresh_timestamp: bool = False) -> bool:
    """Schreibt die Liste atomar - oder behaelt die alte bei zu wenig Eintraegen."""
    path = os.path.join(OUT_DIR, filename)
    minimum = MIN_ENTRIES[name]
    if len(domains) < minimum:
        print(f"::warning ::{filename}: nur {len(domains)} Domains (< {minimum}) - "
              f"bestehende Datei bleibt unveraendert")
        return False
    # Nur schreiben, wenn sich der Inhalt geaendert hat. Sonst wuerde allein
    # die "Aktualisiert"-Zeile bei jedem (stuendlichen) Lauf einen Commit
    # erzeugen und die Git-Historie unnoetig aufblaehen.
    if os.path.exists(path):
        with open(path, encoding="utf-8") as handle:
            existing = {ln.strip() for ln in handle if ln.strip() and not ln.startswith("#")}
        added = len(domains - existing)
        removed = len(existing - domains)
        print(f"  {filename}: Vergleich zur bisherigen Liste: +{added} neu, -{removed} entfernt")
        if existing == domains and not refresh_timestamp:
            print(f"  {filename}: unveraendert ({len(domains)} Domains) - kein Schreiben")
            return True
    os.makedirs(OUT_DIR, exist_ok=True)
    header = [
        f"# Title: {title}",
        f"# Quelle: {source}",
        f"# Aktualisiert: {now_str}",
        f"# Eintraege: {len(domains)}",
        "# Erzeugt von NETSHIELD (scripts/dns_list_mirror.py) fuer OPNsense Unbound DNSBL",
        "",
    ]
    write_text_atomic(path, "\n".join(header + sorted(domains)) + "\n")
    print(f"  {filename}: {len(domains)} Domains geschrieben (Abrufzeit, nicht Quell-Datenstand)")
    return True



def load_threatfox_state() -> dict[str, str]:
    """Liest dns/.threatfox_state.json. Fehlende Werte kommen (einmalig) aus
    den alten Einzeldateien threatfox_last_*.txt, damit die 2-Stunden-Bremse
    und die Tagesgrenze der Full-ZIP beim Umstieg nicht verloren gehen."""
    state: dict[str, str] = {}
    try:
        with open(os.path.join(OUT_DIR, THREATFOX_STATE_FILE), encoding="utf-8") as handle:
            loaded = json.load(handle)
        if isinstance(loaded, dict):
            state = {str(k): str(v) for k, v in loaded.items()}
    except (OSError, ValueError):
        # Datei fehlt (erster Lauf) oder ist kaputt: mit leerem Zustand
        # weitermachen, die alten Einzeldateien werden unten gelesen.
        state = {}
    for key, legacy in THREATFOX_LEGACY_STAMP_FILES.items():
        if key in state:
            continue
        try:
            with open(os.path.join(OUT_DIR, legacy), encoding="utf-8") as handle:
                value = handle.read().strip()
            if value:
                state[key] = value
        except OSError:
            # Alte Einzeldatei gibt es nicht (mehr) - nichts zu uebernehmen.
            continue
    return state


def stamp_time(key: str) -> datetime | None:
    try:
        value = datetime.fromisoformat(load_threatfox_state()[key])
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    except (KeyError, ValueError):
        return None


def save_stamp(key: str, now: datetime) -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    state = load_threatfox_state()
    state[key] = now.isoformat(timespec="seconds")
    write_text_atomic(os.path.join(OUT_DIR, THREATFOX_STATE_FILE),
                      json.dumps(state, indent=2, sort_keys=True) + "\n")
    # Alte Einzeldateien entfernen; ihre Werte stehen jetzt in der JSON-Datei.
    # "git add dns/" im Workflow nimmt die Loeschung mit in den Commit.
    for legacy in THREATFOX_LEGACY_STAMP_FILES.values():
        try:
            os.remove(os.path.join(OUT_DIR, legacy))
        except FileNotFoundError:
            # Schon geloescht (normaler Fall nach dem ersten Umstieg).
            continue
        except OSError as error:
            print(f"::warning ::{legacy} konnte nicht geloescht werden: {error}")


def threatfox_last_fetch_age(now: datetime) -> float | None:
    stamp = stamp_time(THREATFOX_STAMP_FILE)
    return (now - stamp).total_seconds() / 3600 if stamp else None


def read_existing(filename: str) -> set[str] | None:
    path = os.path.join(OUT_DIR, filename)
    try:
        with open(path, encoding="utf-8") as handle:
            return {line.strip() for line in handle if line.strip() and not line.startswith("#")}
    except OSError:
        return None


def fetch_threatfox_recent(key: str, timeout: int = 60) -> tuple[set[str], set[str]] | None:
    """Official ThreatFox get_iocs API, 1 day by first_seen; never replace full baseline."""
    request = urllib.request.Request(
        "https://threatfox-api.abuse.ch/api/v1/",
        data=json.dumps({"query": "get_iocs", "days": 1}).encode("utf-8"),
        headers={"Auth-Key": key, "Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )
    # Kleinere Antwort (1 Tag statt 2) und stueckweises Lesen zur Diagnose.
    # Abgebrochene JSON-Antworten werden NIE als gueltige Daten behandelt.
    raw = None
    max_bytes = 20 * 1024 * 1024
    for attempt in range(1, 4):
        received = 0
        chunks = []
        print(f"  Recent: Anfrage mit {key_label(key)}, Versuch {attempt}/3 (1 Tag)")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                print(f"  Recent: {key_label(key)}, HTTP {response.status}, "
                      f"Content-Length={response.headers.get('Content-Length', 'unbekannt')}, "
                      f"Transfer-Encoding={response.headers.get('Transfer-Encoding', 'unbekannt')}")
                while True:
                    block = response.read(64 * 1024)
                    if not block:
                        break
                    received += len(block)
                    if received > max_bytes:
                        raise ValueError(f"Recent-Antwort groesser als {max_bytes} Bytes")
                    chunks.append(block)
            raw = b"".join(chunks)
            print(f"  Recent: {key_label(key)}, {received} Bytes vollstaendig empfangen")
            break
        except urllib.error.HTTPError as err:
            if quota_exhausted(err):
                print(f"::warning ::ThreatFox Recent {key_label(key)}: Key-Kontingent verbraucht")
                raise KeyQuotaExhausted from None
            print(f"::warning ::ThreatFox Recent {key_label(key)} HTTP {err.code} - kein Key-Wechsel")
            return None
        except (http.client.IncompleteRead, http.client.RemoteDisconnected,
                ConnectionResetError, TimeoutError, urllib.error.URLError,
                OSError, ValueError) as err:
            partial = len(getattr(err, "partial", b""))
            print(f"::warning ::ThreatFox Recent {key_label(key)} Transfer unterbrochen "
                  f"({type(err).__name__}, {received + partial} Bytes empfangen, "
                  f"Versuch {attempt}/3)")
            if attempt == 3:
                return None
            time.sleep(min(2 ** attempt, 8))
    try:
        if raw is None or len(raw) > 20 * 1024 * 1024:
            raise ValueError("Recent-Antwort fehlt oder ist zu gross")
        payload = json.loads(raw)
        if payload.get("query_status") not in ("ok", "no_result"):
            raise ValueError(f"Recent-API: {payload.get('query_status')}")
        rows = payload.get("data") or []
        if not isinstance(rows, list):
            raise ValueError("Recent-API: data ist keine Liste")
        domains, ips = set(), set()
        for row in rows:
            if not isinstance(row, dict):
                continue
            try:
                if int(row.get("confidence_level") or 0) < THREATFOX_MIN_CONFIDENCE:
                    continue
            except (ValueError, TypeError):
                continue
            value = str(row.get("ioc") or "").strip()
            if row.get("ioc_type") == "domain":
                domain = normalize_domain(value)
                if domain and not is_protected(domain):
                    domains.add(domain)
            elif row.get("ioc_type") == "ip:port":
                try:
                    addr = ipaddress.ip_address(value.rsplit(":", 1)[0])
                    if addr.version == 4 and addr.is_global:
                        ips.add(str(addr))
                except ValueError:
                    continue
        return domains, ips
    except urllib.error.HTTPError as err:
        print(f"::warning ::ThreatFox Recent {key_label(key)} HTTP {err.code} - bestehende Listen bleiben erhalten")
    except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError, http.client.HTTPException) as err:
        print(f"::warning ::ThreatFox Recent {key_label(key)} fehlgeschlagen: {type(err).__name__}")
    return None


def update_threatfox(keys: list[str], now: datetime, now_str: str) -> bool:
    if not keys:
        print("::warning ::Keine THREATFOX_AUTH_KEY-Variable gesetzt")
        return False
    print(f"  Erkannte ThreatFox-Keys: {len(keys)} -> " + ", ".join(key_label(key) for key in keys))
    domain_file, ip_file = "threatfox_domains.txt", "threatfox_c2_ips.txt"
    titles = (
        f"ThreatFox Domain-IOCs (Confidence >= {THREATFOX_MIN_CONFIDENCE})",
        f"ThreatFox C2-IPs (Confidence >= {THREATFOX_MIN_CONFIDENCE}) - ASN-Auswertung",
    )
    source = "https://threatfox.abuse.ch (Full-Export + Recent-API)"
    last_full = stamp_time(THREATFOX_FULL_STAMP_FILE)
    last_attempt = stamp_time(THREATFOX_FULL_ATTEMPT_FILE)
    # At most one large full-export attempt per UTC calendar day, even after 429.
    # On a new deployment, existing files remain intact if the full export fails.
    full_due = (last_full is None or last_full.date() < now.date()) and (last_attempt is None or last_attempt.date() < now.date())
    if full_due:
        save_stamp(THREATFOX_FULL_ATTEMPT_FILE, now)
        # One key per day, avoiding 30 downloads against a shared export quota.
        print("  taeglicher Full-Export: Key 1 zuerst; Key-Wechsel nur bei bestaetigtem Kontingentlimit")
        csv_text = fetch_threatfox_csv(keys, retries=1)
        if csv_text is not None:
            try:
                domains = parse_threatfox_csv(csv_text)
                ips = parse_threatfox_ips(csv_text)
            except ValueError as err:
                print(f"::warning ::Full-Export ungueltig: {err}")
            else:
                good_domains = write_domain_list("threatfox", domain_file, titles[0], source, domains, now_str)
                good_ips = write_domain_list("threatfox_ips", ip_file, titles[1], source, ips, now_str)
                if good_domains and good_ips:
                    save_stamp(THREATFOX_FULL_STAMP_FILE, now)
                    save_stamp(THREATFOX_STAMP_FILE, now)
                    print("  Full-Export erfolgreich, veraltete IOCs bereinigt")
                    return True
        print("::warning ::Full-Export fehlgeschlagen; keine Loeschung, Recent-Fallback wird versucht")
    age = threatfox_last_fetch_age(now)
    if age is not None and 0 <= age < THREATFOX_MIN_AGE_HOURS:
        print(f"  letzter erfolgreicher Abruf vor {age:.2f} h - kein weiterer Abruf")
        return True
    existing_domains = read_existing(domain_file)
    existing_ips = read_existing(ip_file)
    if existing_domains is None or existing_ips is None:
        print("::warning ::Recent-API kann ohne beide bestehenden Basislisten keinen Full-Export ersetzen")
        return False
    # Feste Reihenfolge, keine Rotation: erst Key 1, danach Key 2 usw.
    recent = None
    for recent_key in keys:
        print(f"  Recent-API: pruefe {key_label(recent_key)}")
        try:
            recent = fetch_threatfox_recent(recent_key)
        except KeyQuotaExhausted:
            print(f"  Recent-API: {key_label(recent_key)} erschoepft - naechster Key")
            continue
        if recent is not None:
            print(f"  Recent-API: erfolgreich mit {key_label(recent_key)}")
        else:
            print(f"::warning ::Recent-API: {key_label(recent_key)} fehlgeschlagen - kein Key-Wechsel")
        break
    if recent is None:
        return False
    domains, ips = recent
    good_domains = write_domain_list("threatfox", domain_file, titles[0], source, existing_domains | domains, now_str)
    good_ips = write_domain_list("threatfox_ips", ip_file, titles[1], source, existing_ips | ips, now_str)
    if good_domains and good_ips:
        save_stamp(THREATFOX_STAMP_FILE, now)
        print(f"  Recent erfolgreich: +{len(domains - existing_domains)} Domains, +{len(ips - existing_ips)} C2-IPs")
        return True
    return False


STAMPARM_ARCHIVE_URL = "https://codeload.github.com/stamparm/trails/zip/refs/heads/main"
STAMPARM_MAX_ARCHIVE_BYTES = 150 * 1024 * 1024


def parse_stamparm_indicator(raw: str) -> str | None:
    """Nur eigenstaendige DNS-Namen, keine URLs, IPs, Pfade oder Fingerprints."""
    value = raw.split("#", 1)[0].strip()
    if not value or any(c.isspace() for c in value):
        return None
    # Keine Hosts aus URLs ableiten: geteilte Hosting-Plattformen schuetzen.
    if any(c in value for c in ("/", ":", "[", "]", "*", "?", "@")):
        return None
    domain = normalize_domain(value)
    return domain if domain and not is_protected(domain) else None


# Nie sperren: oeffentliche DNS-Resolver (u. a. Quad9) und Cloudflare-Anycast.
# Gemeinsam genutzte Adressen - eine Sperre traefe Tausende harmlose Dienste.
STAMPARM_IP_PROTECTED_NETS = tuple(ipaddress.ip_network(net) for net in (
    "1.0.0.0/24", "1.1.1.0/24", "8.8.8.0/24", "8.8.4.0/24", "9.9.9.0/24",
    "149.112.112.0/24", "208.67.222.0/24", "208.67.220.0/24", "94.140.14.0/24",
    "94.140.15.0/24", "185.228.168.0/24", "76.76.2.0/24", "76.76.10.0/24",
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
))


def parse_stamparm_ip(raw: str) -> str | None:
    """2026-11-23: C2-IPv4 aus malware/ und malicious/ ("1.2.3.4" oder
    "1.2.3.4:8080"). Keine URLs, Netze, IPv6 oder nicht-oeffentlichen Adressen."""
    value = raw.split("#", 1)[0].strip()
    if not value or any(c.isspace() for c in value) or "/" in value:
        return None
    if value.count(":") == 1:
        value, port = value.split(":", 1)
        if not port.isdigit():
            return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.version != 4 or not address.is_global:
        return None
    if any(address in net for net in STAMPARM_IP_PROTECTED_NETS):
        return None
    return str(address)


def stamparm_ip_file_allowed(name: str) -> bool:
    """Nur malware/ und malicious/. Sinkholes (Microsoft, CERTs, Shadowserver ...)
    sind Server der Verteidiger, nicht der Angreifer - nie sperren."""
    base = name.rsplit("/", 1)[-1]
    return not base.startswith("sinkhole_")


def update_stamparm(now_str: str) -> tuple[bool, bool]:
    """Jeden Lauf das aktuelle stamparm/trails-Archiv einlesen:
    Domains aus malicious/, C2-IPv4 aus malware/ + malicious/ (ohne Sinkholes)."""
    print("Stamparm Trails: aktuelles GitHub-Archiv abrufen ...")
    request = urllib.request.Request(STAMPARM_ARCHIVE_URL, headers={
        "User-Agent": USER_AGENT, "Accept": "application/zip", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            chunks = []
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > STAMPARM_MAX_ARCHIVE_BYTES:
                    raise ValueError("GitHub-Archiv groesser als 150 MiB")
                chunks.append(chunk)
        domains = set()
        ips = set()
        files = 0
        ip_files = 0
        with zipfile.ZipFile(io.BytesIO(b"".join(chunks))) as archive:
            entries = []
            for item in archive.infolist():
                rel = item.filename.split("/", 1)[-1]
                if item.is_dir() or not rel.endswith(".txt"):
                    continue
                if rel.startswith("malicious/") or rel.startswith("malware/"):
                    entries.append((rel, item))
            if not any(rel.startswith("malicious/") for rel, _ in entries):
                raise ValueError("Keine malicious/*.txt-Dateien im GitHub-Archiv")
            for rel, item in entries:
                if item.file_size > 20 * 1024 * 1024:
                    raise ValueError(f"Einzeldatei zu gross: {item.filename}")
                with archive.open(item) as handle:
                    content = handle.read().decode("utf-8-sig", errors="replace")
                take_domains = rel.startswith("malicious/")
                take_ips = stamparm_ip_file_allowed(rel)
                files += take_domains
                ip_files += take_ips
                for line in content.splitlines():
                    if take_domains:
                        domain = parse_stamparm_indicator(line)
                        if domain:
                            domains.add(domain)
                            continue
                    if take_ips:
                        ip = parse_stamparm_ip(line)
                        if ip:
                            ips.add(ip)
        print(f"  Stamparm: {files} malicious-Dateien, {len(domains)} eindeutige DNS-Domains")
        print(f"  Stamparm: {ip_files} malware/malicious-Dateien (ohne Sinkholes), {len(ips)} eindeutige C2-IPv4")
        domains_ok = False
        if not files or len(domains) < MIN_ENTRIES["stamparm"]:
            print("::warning ::Stamparm-Domains unvollstaendig/leer; bisherige Liste bleibt erhalten")
        else:
            domains_ok = write_domain_list(
                "stamparm", "stamparm_malicious_domains.txt",
                "Stamparm Maltrail Trails - malicious (DNS-only)",
                "https://github.com/stamparm/trails/tree/main/malicious",
                domains, now_str)
        # write_domain_list prueft MIN_ENTRIES selbst und behaelt sonst die alte Datei.
        ips_ok = write_domain_list(
            "stamparm_ips", "stamparm_c2_ips.txt",
            "Stamparm Maltrail Trails - C2-IPv4 aus malware/ + malicious/ (ohne Sinkholes)",
            "https://github.com/stamparm/trails",
            ips, now_str)
        return domains_ok, ips_ok
    except (OSError, urllib.error.URLError, zipfile.BadZipFile, ValueError) as error:
        print(f"::warning ::Stamparm-Abruf fehlgeschlagen ({type(error).__name__}: {error}); bisherige Listen bleiben")
        return False, False


# 2026-11-24: Domains aus den ET-Open-Suricata-Regeln (Proofpoint Emerging Threats).
# Nur Regeln der Kategorien unten, die per dns.query eine konkrete Domain
# pruefen (endswith/dotprefix/bsize = ganzer Name, kein Teilstring).
ET_OPEN_URL = "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz"
ET_OPEN_MAX_BYTES = 60 * 1024 * 1024
ET_OPEN_CATEGORIES = ("MALWARE", "PHISHING", "MOBILE_MALWARE", "EXPLOIT_KIT",
                      "CURRENT_EVENTS", "TROJAN", "ATTACK_RESPONSE")
ET_MSG_RE = re.compile(r'msg:"ET (' + "|".join(ET_OPEN_CATEGORIES) + r')\b')
ET_CONTENT_RE = re.compile(r'content:"([^"]+)"')
# Geteilte Plattformen: nur die Hauptdomain nie sperren, Subdomains schon.
ET_SHARED_APEX = frozenset({
    "workers.dev", "pages.dev", "duckdns.org", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "github.io", "githubusercontent.com", "azurewebsites.net",
    "blogspot.com", "firebaseapp.com", "web.app", "herokuapp.com", "vercel.app",
    "netlify.app", "glitch.me", "repl.co", "000webhostapp.com", "r2.dev",
    "dynv6.net", "ddns.net", "no-ip.com", "hopto.org", "serveo.net", "loca.lt",
})


def parse_et_open_domains(archive_bytes: bytes) -> set[str]:
    domains: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile() or not member.name.endswith(".rules"):
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            for line in handle.read().decode("utf-8", errors="replace").splitlines():
                if line.lstrip().startswith("#") or "dns.query" not in line:
                    continue
                if not ET_MSG_RE.search(line):
                    continue
                part = line.split("dns.query", 1)[1]
                match = ET_CONTENT_RE.search(part)
                if not match:
                    continue
                # Nur vollstaendige Namen: Ende der Domain muss festgelegt sein.
                # FIX 2026-12-07: ET schreibt heute meist "bsize:N; content:..."
                # (bsize VOR content). Das wurde uebersehen, ueber 5.000 Domains
                # fehlten. bsize davor gilt nur, wenn N genau der Laenge des
                # Inhalts entspricht (= ganzer Name, kein Teilstring).
                raw = re.sub(r"\|[0-9a-fA-F ]+\|", ".", match.group(1))
                options = part[match.end():match.end() + 120]
                bsize_before = re.search(r"bsize:\s*(\d+)\s*;", part[:match.start()])
                if not (any(opt in options for opt in ("endswith", "bsize:", "isdataat:!1"))
                        or (bsize_before and int(bsize_before.group(1)) == len(raw))):
                    continue
                value = raw.strip(".").lower()
                domain = normalize_domain(value)
                if not domain or is_protected(domain) or domain in ET_SHARED_APEX:
                    continue
                domains.add(domain)
    return domains


def update_et_open(now_str: str) -> bool:
    print("ET Open (Emerging Threats) - Domains aus DNS-Regeln ...")
    request = urllib.request.Request(ET_OPEN_URL, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            data = response.read(ET_OPEN_MAX_BYTES + 1)
        if len(data) > ET_OPEN_MAX_BYTES:
            raise ValueError("ET-Open-Archiv groesser als 60 MiB")
        domains = parse_et_open_domains(data)
    except (OSError, urllib.error.URLError, tarfile.TarError, ValueError) as error:
        print(f"::warning ::ET-Open-Abruf fehlgeschlagen ({type(error).__name__}: {error}); bisherige Liste bleibt")
        return False
    print(f"  ET Open: {len(domains)} Domains aus MALWARE/PHISHING/... DNS-Regeln")
    return write_domain_list(
        "et_open", "et_open_domains.txt",
        "Emerging Threats Open - Domains aus DNS-Regeln (MALWARE, PHISHING, MOBILE_MALWARE, EXPLOIT_KIT, CURRENT_EVENTS)",
        ET_OPEN_URL, domains, now_str)


def update_fritzbox(now_str: str) -> bool:
    """Eine Datei fuer die FRITZ!Box (nur 2 Filterlisten moeglich):
    ThreatFox-Domains + ET-Open-Domains zusammen, aus den aktuellen Dateien."""
    threatfox = read_existing("threatfox_domains.txt") or set()
    et_open = read_existing("et_open_domains.txt") or set()
    combined = threatfox | et_open
    print(f"FRITZ!Box-Liste: ThreatFox {len(threatfox)} + ET Open {len(et_open)} = {len(combined)} Domains")
    if not threatfox or not et_open:
        print("::warning ::FRITZ!Box-Liste: eine Quelle fehlt - bisherige Datei bleibt")
        return False
    return write_domain_list(
        "fritzbox", "fritzbox_domains.txt",
        "NETSHIELD FRITZ!Box-Filterliste: ThreatFox + Emerging Threats Open",
        "dns/threatfox_domains.txt + dns/et_open_domains.txt", combined, now_str)


def main() -> int:
    now = datetime.now(timezone.utc)
    now_str = now.astimezone(ZoneInfo("Europe/Berlin")).strftime("%Y-%m-%d %H:%M %Z")
    results: dict[str, bool] = {}

    print("DandelionSprout Anti-Malware List ...")
    text = fetch_url(DANDELION_URL, timeout=60, retries=3, user_agent=USER_AGENT)
    if text is None:
        print("::warning ::DandelionSprout nicht erreichbar - bestehende Datei bleibt")
        results["antimalware"] = False
    else:
        results["antimalware"] = write_domain_list(
            "antimalware", "antimalware_domains.txt",
            "DandelionSprout Anti-Malware List (Spiegel ohne %20 in der URL)",
            DANDELION_URL, parse_hosts_text(text), now_str)

    results["stamparm"], results["stamparm_ips"] = update_stamparm(now_str)

    print("ThreatFox Domain-IOCs und C2-IPs ...")
    results["threatfox"] = update_threatfox(threatfox_keys(), now, now_str)

    results["et_open"] = update_et_open(now_str)
    results["fritzbox"] = update_fritzbox(now_str)

    ok = [name for name, done in results.items() if done]
    print(f"\nFERTIG: {len(ok)}/{len(results)} Listen aktualisiert ({', '.join(ok) or '-'})")
    # Nur scheitern, wenn GAR NICHTS aktualisiert werden konnte
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
