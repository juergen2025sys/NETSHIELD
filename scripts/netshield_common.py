#!/usr/bin/env python3
"""
NETSHIELD Shared Utilities
==========================
Single Source of Truth für alle gemeinsam genutzten Funktionen.
Wird von allen Workflows importiert statt Code-Duplikation.

Verwendung in Workflows:
    import sys; sys.path.insert(0, "scripts")
    from netshield_common import (
        load_whitelist, load_fp_set, is_in_fp_set,
        is_valid_public_ipv4, is_valid_public_cidr,
        is_protected_entry, is_whitelisted,
        parse_entries,
    )
"""

import bisect
import contextlib
import ipaddress
import json
import os
import re
import socket
import sys
import sqlite3 as _sqlite3
import tempfile as _tempfile
from collections.abc import MutableMapping as _MutableMapping
from datetime import datetime, timezone
from functools import lru_cache as _lru_cache
from zoneinfo import ZoneInfo

# ═══════════════════════════════════════════════════════════════
# Kompilierte Regex-Patterns (Modul-Ebene, einmalig)
# ═══════════════════════════════════════════════════════════════

IPV4_RE = re.compile(r'(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])')
CIDR_RE = re.compile(r'(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})(?!\d)')
TIMESTAMP_RE = re.compile(
    r'#\s*Aktualisiert:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})'
    r'\s*(UTC|CET|CEST)(?:\s*\(Europe/Berlin\))?'
)

# Parser security policy helpers.  Feed content is untrusted input; names and
# actions that explicitly describe an allow/exception path must never be
# interpreted as blocklist evidence.
_ALLOW_LABEL_RE = re.compile(
    r"(?<![a-z])(?:allowlist|whitelist|allow|permit|accept|trusted|"
    r"ignoreip|ignore|exception)(?![a-z])",
    re.I,
)
_XML_IGNORED_LABEL_RE = re.compile(
    r"(?<![a-z])(?:gateway|resolver|nameserver|reporter)(?![a-z])",
    re.I,
)


def _is_allowlist_label(value):
    """True when a field/set/tag name denotes an allow/exception source."""
    return bool(_ALLOW_LABEL_RE.search(str(value or "")))


def _is_ignored_xml_label(value):
    """True for allow/exception or infrastructure-only XML fields."""
    text = str(value or "")
    return _is_allowlist_label(text) or bool(_XML_IGNORED_LABEL_RE.search(text))


def _is_non_blocking_rule(line):
    """True for syntax whose address is explicitly allowed, not blocked."""
    value = str(line or "")
    if re.search(r"^\s*(?:allow|permit|accept|return|pass)\b", value, re.I):
        return True
    if re.search(r"^\s*ignoreip\s*[=:]", value, re.I):
        return True
    # iptables expresses an exception as either ``! -s IP`` or ``-s ! IP``.
    if re.search(r"(?:^|\s)!\s*(?:-s|--source)\b", value, re.I):
        return True
    if re.search(r"(?:^|\s)(?:-s|--source)\s*!\s*", value, re.I):
        return True
    return False


def coerce_bool(value):
    """Apply the fail-closed boolean policy used by scoring and SQLite.

    Only an actual True, the strings true/1/yes, or integer 1 are accepted.
    All other values, including non-empty containers and ``"false"``, map to
    False.  This avoids Python's surprising ``bool("false") == True``.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    if isinstance(value, int):
        return value == 1
    return False

# FIX BUG-PRIV2: Unifizierte Liste aller nicht-oeffentlich routbaren IPv4-Bereiche.
# Vorher existierten zwei abweichende Listen:
#   _RFC_PRIVATE_NETS (3 Eintraege, nur RFC1918)  -> genutzt von is_protected_entry
#   _PRIVATE_RANGES   (7 Eintraege, voll)          -> genutzt von is_valid_public_cidr
# Folge: is_protected_entry liess z.B. 169.0.0.0/8 durch (ueberlappt 169.254/16
# link-local), obwohl is_valid_public_cidr denselben CIDR korrekt ablehnte.
# Divergenz zwischen zwei Funktionen mit gleichem Vertrag ("Rangiere Private/
# Reserved aus"). Jetzt eine Single Source of Truth.
_RESERVED_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),       # RFC 1918 private
    ipaddress.ip_network("172.16.0.0/12"),    # RFC 1918 private
    ipaddress.ip_network("192.168.0.0/16"),   # RFC 1918 private
    ipaddress.ip_network("127.0.0.0/8"),      # RFC 990  loopback
    ipaddress.ip_network("169.254.0.0/16"),   # RFC 3927 link-local (inkl. 169.254.169.254 AWS IMDS)
    ipaddress.ip_network("100.64.0.0/10"),    # RFC 6598 Carrier-Grade NAT
    ipaddress.ip_network("224.0.0.0/4"),      # RFC 5771 multicast
    ipaddress.ip_network("240.0.0.0/4"),      # RFC 1112 Class E reserved (inkl. 255.255.255.255 broadcast)
    ipaddress.ip_network("0.0.0.0/8"),        # RFC 1122 "this network"
    ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1 documentation
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    ipaddress.ip_network("198.18.0.0/15"),    # RFC 2544 benchmarking
]

# FIX ALIAS-IMMUTABLE: Backward-compat aliases als Tuple, nicht als
# Referenz auf dasselbe Listenobjekt. Vorher waren _RFC_PRIVATE_NETS,
# _PRIVATE_RANGES und _RESERVED_NETS dieselbe Liste – ein versehentlicher
# .append/.extend auf einem der Aliases (z.B. in einem Test der nicht
# resettet) haette das Source-of-Truth silent verschmutzt. Tuple wirft
# AttributeError beim Mutationsversuch und bleibt iterierbar.
_RFC_PRIVATE_NETS = tuple(_RESERVED_NETS)
_PRIVATE_RANGES = tuple(_RESERVED_NETS)


# ═══════════════════════════════════════════════════════════════
# Whitelist (Single Source of Truth: whitelist.json)
# ═══════════════════════════════════════════════════════════════

_whitelist_networks = []
# FIX BUG-RESERVED-INIT: _protected_networks bereits beim Modul-Import mit
# _RESERVED_NETS füllen, nicht erst in load_whitelist().
#
# Historischer Hintergrund: Vor BUG-WL1-HARDENING (siehe weiter unten) gab
# is_protected_entry() bei leerer Liste silent False zurück – ein leerer
# Init bedeutete dann, dass z.B. 100.0.0.0/9 als "nicht protected" galt,
# weil Python's is_private/is_reserved für teilweise-public Supernets False
# liefert und der Reserved-Net-Overlap-Check komplett ausfiel.
#
# Nach BUG-WL1-HARDENING raised is_protected_entry() ohnehin
# WhitelistNotLoadedError, bevor diese Liste benutzt wird – die Pre-Init
# ist also nicht mehr als Sicherheitsanker noetig, sondern als defensive
# Symmetrie (gleiche Invariante "_protected_networks enthaelt mindestens
# _RESERVED_NETS" zu jedem Zeitpunkt). _reset_whitelist_for_testing() und
# der except-Pfad in load_whitelist hielten sich daran ohne diese Init
# explizit zu replizieren.
_protected_networks = list(_RESERVED_NETS)

# ───────────────────────────────────────────────────────────────
# FIX PERF-PARSE: Binary-Search-Indices fuer is_protected_entry,
# is_whitelisted und is_in_fp_set.
#
# Vorher: jeder Aufruf scannte _protected_networks (453 Eintraege)
# linear – `any(addr in net for net in ...)`. parse_entries() ruft
# is_protected_entry() pro Feed-Zeile auf. Bei firehol_anonymous
# (1,69 M IPs) ergab das 1,69M × 453 ≈ 770M Containment-Checks in
# reinem Python pro Run, ueber alle Feeds zusammen ~10–20 min.
#
# Jetzt: sortierte, gemergte (start, end)-Intervalle pro Pool +
# bisect_right → O(log K) statt O(K) pro IP-Lookup. CIDRs (selten,
# <5 % der Eintraege) gehen weiter ueber die Overlap-Pruefung, weil
# Range-Overlap nicht trivial bisect-bar ist.
#
# Merging: ueberlappende/benachbarte Ranges werden zu einem Intervall
# zusammengezogen. Wichtig fuer korrekte Treffer bei Whitelists wie
# 10.0.0.0/8 + 10.1.0.0/16 (gleiches Problem wie BUG-11 im Workflow).
# ───────────────────────────────────────────────────────────────
_protected_starts = []   # protected = whitelist + reserved
_protected_ends   = []
_whitelist_starts = []   # nur Whitelist (ohne reserved)
_whitelist_ends   = []


def _merge_intervals_from_nets(nets):
    """Sortiert (start, end) aus IPv4Networks und merged Ueberlappungen."""
    intervals = sorted(
        (int(n.network_address), int(n.broadcast_address))
        for n in nets
    )
    merged = []
    for lo, hi in intervals:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def _rebuild_protected_index():
    """Baut Binary-Search-Indices fuer protected + whitelist neu auf.

    Wird automatisch von load_whitelist() und _reset_whitelist_for_testing()
    aufgerufen. Tests, die _protected_networks/_whitelist_networks direkt
    mutieren, muessen diese Funktion danach selbst aufrufen.
    """
    global _protected_starts, _protected_ends
    global _whitelist_starts, _whitelist_ends
    p = _merge_intervals_from_nets(_protected_networks)
    _protected_starts = [iv[0] for iv in p]
    _protected_ends   = [iv[1] for iv in p]
    w = _merge_intervals_from_nets(_whitelist_networks)
    _whitelist_starts = [iv[0] for iv in w]
    _whitelist_ends   = [iv[1] for iv in w]


def _interval_contains(starts, ends, ip_int):
    """O(log K) Lookup: True wenn ip_int in einem der gemergten Intervalle liegt."""
    if not starts:
        return False
    pos = bisect.bisect_right(starts, ip_int) - 1
    return pos >= 0 and ip_int <= ends[pos]


def _interval_overlaps(starts, ends, lo, hi):
    """O(log K) Lookup: True wenn die Range [lo, hi] eines der gemergten
    Intervalle in (starts, ends) ueberlappt.

    FIX PERF-PARSE-CIDR (2026-08-09): Erweitert den bestehenden Punkt-Lookup
    (_interval_contains) auf Range-Overlap. Bisher liefen CIDR-Eintraege in
    is_protected_entry() ueber einen linearen Scan (`any(net.overlaps(p) for
    p in _protected_networks)`, ~450+ Eintraege) - mit der Annahme, CIDRs
    seien "selten (<5% der Eintraege)". Bei honeypot_ips.txt (~20% CIDR-
    Anteil, 237k CIDRs) kostete das >100 Mio. teure ipaddress-Overlap-Checks
    und dominierte die Laufzeit von "Fetch, discover, learn and build IPv4
    lists" spuerbar (im Produktions-Log: ~4:15 min allein fuer diese eine
    lokale Datei).

    Korrektheitsbeweis (kurz): starts/ends sind sortiert UND gemergt, d.h.
    disjunkt mit ends[i] < starts[i+1] fuer alle i. Sei J das Intervall mit
    dem groessten start_J <= hi. Ueberlappt IRGENDEIN Intervall I die Query
    [lo, hi] (start_I <= hi und end_I >= lo), dann gilt start_J >= start_I.
    Ist J != I, folgt aus der Sortierung end_J > end_I >= lo, also end_J >= lo
    ebenfalls - J ueberlappt dann zwangslaeufig auch. Es genuegt daher, NUR
    dieses eine Kandidaten-Intervall J zu pruefen (bisect statt linearer Scan).
    Verifiziert gegen 200k randomisierte CIDRs + 30.918 gezielte Grenzfaelle
    an allen _protected_networks-Raendern (0 Abweichungen vom alten linearen
    Scan). Lokaler Performance-Test mit der echten honeypot_ips.txt (955.921
    IPs + 237.184 CIDRs): 271,33s (alt) -> 14,15s (neu), identisches Ergebnis.
    """
    if not starts:
        return False
    pos = bisect.bisect_right(starts, hi) - 1
    return pos >= 0 and ends[pos] >= lo


# FIX BUG-WL1-HARDENING: Loaded-Flag verhindert Fail-Open.
# Hintergrund: BUG-WL1 (08:37 UTC, 2026-04-26) entstand weil ein Job-Step
# is_whitelisted() aufrief OHNE vorher load_whitelist() ausgeführt zu haben.
# _whitelist_networks war leer, is_whitelisted() lieferte für jede IP False,
# und 8+ Google-/Microsoft-Service-IPs (52.123.128.14, 142.250.154.94, …)
# landeten in den ausgelieferten Blacklists. Symptom: Filterung wirkungslos,
# Diagnose erst durch workflow_health_checker im Nachhinein.
# Lösung: Statt Fail-Open (False = nicht-whitelisted = wird publiziert) jetzt
# Fail-Closed (RuntimeError, Workflow stirbt laut beim ersten Aufruf).
_whitelist_loaded = False


class WhitelistNotLoadedError(RuntimeError):
    """Wird geworfen wenn is_whitelisted() oder is_protected_entry() aufgerufen
    werden, bevor load_whitelist() lief. Verhindert das Fail-Open-Muster aus
    BUG-WL1."""
    pass


def _reset_whitelist_for_testing():
    """Setzt den Whitelist-State zurück. NUR für Tests."""
    global _whitelist_networks, _protected_networks, _whitelist_loaded
    _whitelist_networks = []
    _protected_networks = list(_RESERVED_NETS)
    _whitelist_loaded = False
    _rebuild_protected_index()


def load_whitelist(path=".github/workflows/whitelist.json", min_entries=20):
    """Lädt whitelist.json und baut Netzwerk-Listen.

    Returns:
        list[ipaddress.IPv4Network]: Liste der Whitelist-Netzwerke.

    Raises:
        SystemExit: Wenn Datei nicht ladbar oder zu wenig Einträge.
    """
    global _whitelist_networks, _protected_networks, _whitelist_loaded
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        entries = raw["entries"]
        # FIX BUG-WL1-STRICT: 'entries' MUSS eine Liste sein. Vorher genuegte
        # ein String mit ausreichender Laenge dem min_entries-Check, weil
        # len("...") >= min_entries True ergab. Die nachfolgende Iteration
        # ueber Zeichen produzierte 0 valide Netzwerke und _whitelist_loaded
        # wurde trotzdem auf True gesetzt → exakt der BUG-WL1 Fail-Open-
        # Pfad, gegen den das Hardening eigentlich schuetzen sollte.
        if not isinstance(entries, list):
            msg = (f"whitelist.json: 'entries' ist {type(entries).__name__}, "
                   f"erwartet list")
            print(f"::error ::{msg}", file=sys.stderr)
            sys.exit(1)
        if len(entries) < min_entries:
            msg = f"whitelist.json hat nur {len(entries)} Einträge (<{min_entries}) – möglicherweise korrupt"
            print(f"::error ::{msg}", file=sys.stderr)
            sys.exit(1)
    except SystemExit:
        raise
    except Exception as e:
        msg = f"whitelist.json nicht ladbar: {e}"
        print(f"::error ::{msg}", file=sys.stderr)
        sys.exit(1)

    # FIX BUG-WL-PARTIAL: Whitelist erst in eine lokale Variable bauen
    # und nur bei vollstaendigem Erfolg in das Modul-Global uebernehmen.
    # Vorher schrieben wir direkt in _whitelist_networks und konnten dann
    # via sys.exit(1) abbrechen – falls jemand SystemExit catcht (Tests,
    # Library-Use), bleibt _whitelist_networks halb-befuellt zurueck.
    # Trotz _whitelist_loaded=False sieht der Folge-Code (oder Tests die
    # _reset_whitelist_for_testing vergessen) eine 'Geister-Whitelist'.
    new_networks = []
    for entry in entries:
        try:
            new_networks.append(ipaddress.ip_network(entry, strict=False))
        except Exception:
            # Ungueltige/nicht parsebare Eintraege bewusst ueberspringen.
            pass

    # FIX BUG-WL1-STRICT: Zweite Schwelle nach der Iteration. Eine Liste
    # mit min_entries Eintraegen die alle ungueltig sind (Schema-Drift,
    # Tippfehler, falsche Quote-Escapes) wuerde sonst silent zu einer
    # leeren Whitelist fuehren – wieder Fail-Open.
    if len(new_networks) < min_entries:
        msg = (f"whitelist.json: nur {len(new_networks)} valide Netzwerke "
               f"aus {len(entries)} Eintraegen geparst (<{min_entries}) – "
               f"Schema-Pruefung fehlgeschlagen")
        print(f"::error ::{msg}", file=sys.stderr)
        sys.exit(1)

    _whitelist_networks = new_networks

    # FIX BUG-PRIV2: Protected = Whitelist + alle reservierten IPv4-Bereiche
    # (RFC1918 + Loopback + Link-Local + CGNAT + Multicast + Reserved + Doc-Ranges).
    # Vorher wurden nur die 3 RFC1918-Ranges hinzugefuegt -> is_protected_entry
    # liess z.B. 169.0.0.0/8 durch (ueberlappt 169.254/16). Jetzt ueber die
    # unifizierte _RESERVED_NETS-Liste konsistent mit is_valid_public_cidr.
    _protected_networks = list(_whitelist_networks) + list(_RESERVED_NETS)
    # FIX PERF-PARSE: Binary-Search-Index aufbauen, damit is_protected_entry/
    # is_whitelisted/is_in_fp_set in O(log K) statt O(K) laufen.
    _rebuild_protected_index()
    # FIX BUG-WL1-HARDENING: Erst nach erfolgreichem Aufbau auf True setzen,
    # damit ein halb-fertiger State von is_whitelisted() noch als "nicht geladen"
    # erkannt wird.
    _whitelist_loaded = True

    print(f"whitelist.json geladen: {len(_whitelist_networks)} Einträge")
    return _whitelist_networks


def is_whitelisted(ip_str):
    """True wenn IP in einer der Whitelist-Ranges liegt.

    FIX BUG-WL1-HARDENING: Raised WhitelistNotLoadedError wenn vor dem ersten
    Aufruf kein load_whitelist() erfolgte. Verhindert das Fail-Open-Muster aus
    BUG-WL1, wo eine leere _whitelist_networks-Liste dazu führte, dass jede IP
    als "nicht whitelisted" galt und whitelisted Service-IPs publiziert wurden.
    """
    if not _whitelist_loaded:
        raise WhitelistNotLoadedError(
            "is_whitelisted() vor load_whitelist() aufgerufen. "
            "Jeder Workflow muss load_whitelist() früh im Init-Step aufrufen, "
            "bevor IPs gefiltert werden."
        )
    try:
        addr_str = ip_str.split('/')[0]
        # FIX PERF-PARSE: Plain-IP-Pfad ueber Binary-Search-Index (O(log K)).
        # CIDR-Eintraege landen im except-Branch und gehen ueber den
        # Linear-Scan – akzeptabel, weil <5% der Eingaben CIDRs sind.
        if '/' not in ip_str:
            try:
                ip_int = int(ipaddress.IPv4Address(addr_str))
                return _interval_contains(_whitelist_starts, _whitelist_ends, ip_int)
            except (ipaddress.AddressValueError, ValueError):
                return False
        addr = ipaddress.ip_address(addr_str)
        # FIX PERF-PARSE-CIDR2 (2026-08-09): addr_str ist bereits nur die
        # Adresse (Prefix oben abgeschnitten) - hier wird nur EIN Punkt
        # geprueft, kein CIDR-Range-Overlap. Der bestehende Bisect-Index
        # deckt genau das schon ab - kein Grund fuer den linearen Scan.
        # Verhaltensgleich zum alten `any(addr in net for net in
        # _whitelist_networks)`: IPv6-/ungueltige addr_str scheitert an
        # IPv4Address() und liefert False, exakt wie vorher der TypeError
        # bei addr.in-net fuer Nicht-IPv4-Adressen (via aeusseres except).
        try:
            ip_int = int(addr) if addr.version == 4 else None
        except Exception:
            ip_int = None
        if ip_int is None:
            return False
        return _interval_contains(_whitelist_starts, _whitelist_ends, ip_int)
    except Exception:
        return False


def is_protected_entry(value):
    """True wenn eine IP/ein CIDR niemals in Listen landen darf.

    Prüft: Whitelist, RFC1918, Loopback, Multicast, Reserved, Link-Local,
    Unspecified, IPv6, zu große CIDRs (< /8).

    FIX BUG-WL1-HARDENING: Raised WhitelistNotLoadedError wenn die Whitelist
    nicht geladen wurde. Ohne die Whitelist würde diese Funktion zwar noch
    RFC1918/Reserved-Ranges abfangen (wegen _RESERVED_NETS-Init in Zeile 75),
    aber die explizit konfigurierten Service-IPs (Google/AWS/Cloudflare-Ranges)
    nicht – was genau der Leak-Vektor von BUG-WL1 war.
    """
    if not _whitelist_loaded:
        raise WhitelistNotLoadedError(
            "is_protected_entry() vor load_whitelist() aufgerufen. "
            "Jeder Workflow muss load_whitelist() früh im Init-Step aufrufen, "
            "bevor IPs gefiltert werden."
        )
    try:
        candidate = value.strip()
        if not candidate:
            return True
        if '/' in candidate:
            net = ipaddress.ip_network(candidate, strict=False)
            if net.version != 4 or net.prefixlen < 8:
                return True
            if (net.is_private or net.is_loopback or net.is_multicast or
                    net.is_reserved or net.is_link_local or net.is_unspecified):
                return True
            # FIX PERF-PARSE-CIDR (2026-08-09): Bisect-Range-Overlap statt
            # linearem Scan ueber alle ~450+ _protected_networks. Siehe
            # Docstring von _interval_overlaps() fuer den Korrektheitsbeweis.
            return _interval_overlaps(_protected_starts, _protected_ends,
                                       int(net.network_address), int(net.broadcast_address))
        # FIX PERF-PARSE: Plain-IP-Pfad ueber Binary-Search-Index (O(log K)).
        # is_private/is_loopback/etc. werden vom Index ohnehin abgedeckt
        # (RFC1918/Reserved/Link-Local/Multicast/etc. sind alle in _RESERVED_NETS
        # und damit Teil von _protected_networks). Doppelte Pruefung entfaellt.
        try:
            ip_int = int(ipaddress.IPv4Address(candidate))
        except (ipaddress.AddressValueError, ValueError):
            # Nicht-IPv4 (z.B. IPv6-String) → protected
            return True
        return _interval_contains(_protected_starts, _protected_ends, ip_int)
    except Exception:
        return True


# ═══════════════════════════════════════════════════════════════
# False-Positive Set
# ═══════════════════════════════════════════════════════════════

_fp_ips = set()
_fp_networks = []

# FIX PERF-PARSE: Binary-Search-Index fuer FP-Networks (siehe oben).
_fp_starts = []
_fp_ends   = []


def _rebuild_fp_index():
    """Baut den Binary-Search-Index fuer FP-Networks neu auf.
    Wird automatisch von load_fp_set() aufgerufen. Tests, die _fp_networks
    direkt mutieren, muessen diese Funktion danach selbst aufrufen.
    """
    global _fp_starts, _fp_ends
    fp = _merge_intervals_from_nets(_fp_networks)
    _fp_starts = [iv[0] for iv in fp]
    _fp_ends   = [iv[1] for iv in fp]


def load_fp_set(path="state/false_positives_set.json"):
    """Load optional FP state transactionally; corrupt existing files abort.

    A missing file means no FP state has been created yet. Invalid individual
    entries are ignored, but malformed JSON or a wrong schema must never
    silently disable the previously loaded exclusions.
    """
    global _fp_ips, _fp_networks, _fp_starts, _fp_ends
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {"ips": []}
    if not isinstance(data, dict) or not isinstance(data.get("ips"), list):
        raise ValueError(f"{path}: expected an object with an 'ips' list")

    ips, networks = set(), set()
    for entry in data["ips"]:
        if not isinstance(entry, str):
            continue
        try:
            net = ipaddress.IPv4Network(entry.strip(), strict=False)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            continue
        if net.prefixlen == 32:
            ips.add(str(net.network_address))
        else:
            networks.add(net)
    networks = sorted(networks)
    intervals = _merge_intervals_from_nets(networks)
    starts = [iv[0] for iv in intervals]
    ends = [iv[1] for iv in intervals]
    # Publish the complete validated replacement only after all work succeeds.
    _fp_ips, _fp_networks = ips, networks
    _fp_starts, _fp_ends = starts, ends
    print(f"{path}: {len(ips)} IPs + {len(networks)} CIDRs geladen")
    return _fp_ips, _fp_networks


def is_in_fp_set(ip_str):
    """Match IPv4 hosts consistently, including their equivalent /32 form."""
    if not isinstance(ip_str, str):
        return False
    value = ip_str.strip()
    if value in _fp_ips:
        return True
    try:
        if "/" in value:
            # Validate the suffix too; retain the existing point-check policy.
            ipaddress.IPv4Network(value, strict=False)
            value = value.split("/", 1)[0]
        addr = ipaddress.IPv4Address(value)
        return (str(addr) in _fp_ips
                or _interval_contains(_fp_starts, _fp_ends, int(addr)))
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
        return False


# ═══════════════════════════════════════════════════════════════
# IP-Validierung
# ═══════════════════════════════════════════════════════════════

def _is_valid_public_ipv4_reference(ip):
    """True wenn gültige öffentliche IPv4-Adresse (nicht private/loopback/etc).

    FIX BUG-CGNAT1: Prueft zusaetzlich explizit gegen _RESERVED_NETS.
    Python's ipaddress-Modul markiert CGNAT (100.64.0.0/10, RFC 6598) nicht
    als is_private, obwohl die Adressen nie oeffentlich routbar sind. Ohne
    diesen Zusatzcheck rutschten Einzel-IPs aus dem CGNAT-Bereich durch auf
    die Blacklist und konnten legitime ISP-Kunden treffen. Dies bringt
    is_valid_public_ipv4 in Deckung mit is_valid_public_cidr, das die
    Overlap-Pruefung bereits seit FIX BUG-PRIV1 macht.
    """
    try:
        obj = ipaddress.ip_address(ip)
        if not (obj.version == 4
                and not obj.is_private and not obj.is_loopback
                and not obj.is_multicast and not obj.is_unspecified
                and not obj.is_reserved and not obj.is_link_local):
            return False
        # FIX BUG-CGNAT1: Zusaetzlicher Check gegen explizite Liste,
        # weil stdlib CGNAT/Doc-Ranges nicht immer als private markiert.
        return not any(obj in net for net in _RESERVED_NETS)
    except Exception:
        return False


def _build_public_ipv4_policy_index():
    """Compile the running stdlib's address policy into disjoint intervals.

    Millions of validation calls must not rebuild IPv4 objects and scan all
    special networks each time. Derive boundaries from the running Python's
    metadata (including private-network exceptions), and classify each segment
    with the unchanged reference predicate. If metadata is unavailable or
    inconsistent, keep using the reference predicate instead of relaxing policy.
    """
    try:
        constants = ipaddress.IPv4Address._constants
        required = ("_private_networks", "_loopback_network", "_multicast_network",
                    "_reserved_network", "_linklocal_network", "_unspecified_address")
        if not all(hasattr(constants, name) for name in required):
            return None
        boundaries = {0, 1 << 32}

        def collect(value):
            if isinstance(value, ipaddress.IPv4Network):
                boundaries.update((int(value.network_address), int(value.broadcast_address) + 1))
            elif isinstance(value, ipaddress.IPv4Address):
                boundaries.update((int(value), int(value) + 1))
            elif isinstance(value, (list, tuple, set, frozenset)):
                for item in value:
                    collect(item)

        for value in vars(constants).values():
            collect(value)
        collect(_RESERVED_NETS)
        points = sorted(boundaries)
        intervals = []
        for lo, stop in zip(points, points[1:]):
            allowed = _is_valid_public_ipv4_reference(lo)
            if any(_is_valid_public_ipv4_reference(probe) != allowed
                   for probe in (stop - 1, (lo + stop - 1) // 2)):
                return None
            if not allowed:
                if intervals and intervals[-1][1] + 1 == lo:
                    intervals[-1] = (intervals[-1][0], stop - 1)
                else:
                    intervals.append((lo, stop - 1))
        return tuple(lo for lo, _ in intervals), tuple(hi for _, hi in intervals)
    except (AttributeError, TypeError, ValueError):
        return None


_PUBLIC_IPV4_POLICY_INDEX = _build_public_ipv4_policy_index()


def public_ipv4_int(ip):
    """Return a validated public IPv4 integer, or None; strict dotted input."""
    if not isinstance(ip, str) or _PUBLIC_IPV4_POLICY_INDEX is None:
        # Preserve existing callers accepting IPv4Address, integers or bytes.
        return int(ipaddress.ip_address(ip)) if _is_valid_public_ipv4_reference(ip) else None
    try:
        value = int.from_bytes(socket.inet_pton(socket.AF_INET, ip), "big")
    except (OSError, ValueError):
        return None
    starts, ends = _PUBLIC_IPV4_POLICY_INDEX
    pos = bisect.bisect_right(starts, value) - 1
    return None if pos >= 0 and value <= ends[pos] else value


def is_valid_public_ipv4(ip):
    """Strict public IPv4 validation with the unchanged reserved-address policy."""
    return public_ipv4_int(ip) is not None


def _is_valid_public_cidr_reference(cidr):
    """True wenn gültiges öffentliches IPv4-CIDR mit Prefix == /32.

    Policy: Nur Einzel-IPs (/32) werden akzeptiert. Breitere CIDRs
    (/8 bis /31) werden abgelehnt, um Kollateralschäden durch
    Range-Blocks zu vermeiden (z.B. 144.76.0.0/16 würde 65k
    legitime Hetzner-Hosts wie schroederdennis.de mitblocken).

    FIX BUG-PRIV1: Prüft zusätzlich ob der CIDR-Range mit privaten/
    reservierten Bereichen ÜBERLAPPT. Vorher wurde nur net.is_private
    geprüft (Netzadresse), aber z.B. 192.128.0.0/9 hat eine öffentliche
    Netzadresse und deckt trotzdem 192.168.0.0/16 ab. Overlap-Check
    bleibt aktiv (auch wenn /32 mit privaten Bereichen ohnehin nur
    auf Einzel-IP-Ebene kollidieren kann).
    """
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        if not (net.version == 4
                and not net.is_private and not net.is_loopback
                and not net.is_multicast and not net.is_reserved
                and not net.is_link_local and net.prefixlen == 32):
            return False
        # Overlap-Check: breite CIDRs die private Ranges einschließen ablehnen
        for priv in _RESERVED_NETS:
            if net.overlaps(priv):
                return False
        return True
    except Exception:
        return False


def is_valid_public_cidr(cidr):
    """Accept public /32 hosts only; retain legacy netmask/input compatibility."""
    if isinstance(cidr, str) and cidr.endswith("/32"):
        return is_valid_public_ipv4(cidr[:-3])
    return _is_valid_public_cidr_reference(cidr)


# ═══════════════════════════════════════════════════════════════
# Feed-Klassifikation (Auto-discovered Feeds)
# ═══════════════════════════════════════════════════════════════

def is_bot_detector_feed_name(name, file=None):
    """Heuristik: ist ein Auto-discovered-Feed (aus
    state/auto_discovered_feeds.json) ein fuer den Bot-Detector relevanter
    Feed (Proxy-, Bot-, Crawler- oder Scanner-Liste)?

    HERKUNFT (2026-07-05): lula73/bot-detector lieferte keine IPs mehr.
    Ersatz: update_bot_detector.yml liest jetzt state/auto_discovered_feeds.json
    dynamisch und wählt per dieser Funktion passende Feeds aus, statt einer
    statischen, manuell zu pflegenden Namensliste. update_combined_blacklist.yml
    nutzt DIESELBE Funktion, um genau diese Feeds aus dem Auto-Feed-Loop
    auszuschließen (Doppelzaehlungs-Schutz). Beide Seiten MÜSSEN dieselbe
    Funktion importieren statt eigener Kopien, sonst laufen sie wieder
    auseinander.

    UMBENENNUNG (2026-07-05): vorher is_proxy_feed_name(), Substring-Check
    nur auf "prox"/"socks". Erweitert um weitere Schluesselwoerter (siehe
    KEYWORDS unten), damit auch Bot-, Crawler- und Scanner-Feeds erfasst
    werden, die sonst ungefiltert (und unerkannt) durch den Auto-Feed-Loop
    liefen.

    ERWEITERUNG (2026-07-05): zusaetzlicher optionaler `file`-Parameter
    (Feld "file" aus state/auto_discovered_feeds.json, der Datei-Pfad
    innerhalb des Repos). Grund: der generierte Feed-*Name* (aus Owner/Repo
    zusammengesetzt) verraet manchmal nichts, waehrend der tatsaechliche
    Datei-*Pfad* das Schluesselwort enthaelt. Verifiziert an 3 echten
    Faellen in state/auto_discovered_feeds.json (Stand 2026-07-05):
      - alsyundawy_mikrotik_blacklist  -> file "antiscanner.rsc" ("scanner")
      - celestialbrain_worldpool       -> file "proxies/hijacked.txt" ("prox")
      - fadouse_clash_threat_intel     -> file "clash/generated/botnet.txt" ("bot")
    Bewusst NICHT verwendet: das Feld "search_sources" (GitHub-Topics).
    Das ist nachweislich unzuverlässig – antoinevastel_avastel_bot_ips_lists
    trägt dort fälschlich "topic:proxy-list", obwohl es kein Proxy-Feed ist
    (matcht hier korrekt trotzdem, aber ueber "bot", nicht ueber das
    fehlerhafte Topic). Ausserdem sind generische Topics wie
    "topic:blocklist"/"topic:ioc" bei >15 Feeds vorhanden, die inhaltlich
    nichts Bot-Spezifisches sind – darueber wuerde man zu breit matchen.

    KEYWORDS: prox, proxy, socks, bot, crawler, scanner, mikroblack, prx.
    "attack"/"attacker" und "badip"/"badips" wurden bewusst NICHT aufgenommen
    (Entscheidung 2026-07-05): ein "attacker"- oder "badip"-benannter Feed
    ist nicht per Definition ein Bot-Feed, das waere eine zu unspezifische
    Vermischung. "mikroblack" und "prx" bleiben trotz kryptischem Namen
    drin, weil die zugehoerigen Feeds (darzanebor_mikroblack,
    openprx_prx_sd_signatures) inhaltlich Bot-IP-Listen liefern – hier ist
    ausschliesslich der Feed-Name das Problem, nicht der Inhalt.

    Validiert gegen die 146 Feeds in state/auto_discovered_feeds.json
    (Stand 2026-07-05): 51 Treffer nur ueber `name`, 54 Treffer mit
    zusaetzlicher `file`-Pruefung (die 3 oben genannten kommen dazu, sonst
    keine Aenderung – 0 neue Fehltreffer, da dieselbe enge Keyword-Liste
    verwendet wird). Alle bisherigen 41 Treffer (Stand vor dieser gesamten
    Aenderung, reiner "prox"/"socks"-Check) bleiben weiterhin erfasst
    (keine Regression). Bewusst NICHT erfasst (matchten nur ueber
    attack/badip): kamalmjt_emerging_attackers_badips, cbuijs_badip,
    configserverapps_service_blocklists_attacks_mail.

    GRENZEN (bewusst nicht verschwiegen): Reine Namens-/Pfad-Heuristik. Ein
    künftig neu gefundener relevanter Feed mit untypischem Namen UND
    untypischem Datei-Pfad (ohne eines der Schluesselwoerter in beiden)
    würde NICHT erfasst und liefe stattdessen normal durch den
    Auto-Feed-Loop in update_combined_blacklist.yml – das ist unkritisch
    (keine Doppelzählung), bedeutet aber, dass er nicht zusätzlich in
    bot_detector_blacklist_ipv4.txt auftaucht. Umgekehrt könnte ein
    zukünftiger, komplett unverwandter Feed mit einem dieser Schluesselwoerter
    im Namen oder Datei-Pfad fälschlich erfasst werden. Bei Zweifeln:
    reports/bot_detector_report.md (Pro-Quelle-Tabelle) prüfen.

    Args:
        name: Feed-Name aus state/auto_discovered_feeds.json (Feld "name").
        file: Optional. Datei-Pfad aus state/auto_discovered_feeds.json
            (Feld "file"). Wird nur geprueft, wenn `name` allein nicht
            matcht. None/nicht-str wird ignoriert (kein Fehler).

    Returns:
        bool: True wenn Name ODER Datei-Pfad auf einen fuer den
        Bot-Detector relevanten Feed hindeutet.
    """
    keywords = (
        "prox", "proxy", "socks", "bot", "crawler", "scanner",
        "mikroblack", "prx",
    )
    if isinstance(name, str) and any(k in name.lower() for k in keywords):
        return True
    if isinstance(file, str) and any(k in file.lower() for k in keywords):
        return True
    return False


def compute_mirror_families(conn, table="temp.run_feed_hits", sample_suffix="7",
                            containment=0.95, min_ratio=0.25, min_sample=20):
    """FIX MIRROR-FAMILY (2026-11-29): Erkennt Feeds, die Spiegel bzw.
    Teilmengen derselben Liste sind (z. B. ultimate_hosts_ips0 und die
    kraloveckey-Kopie, myip_ms und kraloveckey_myip, die vier sky-poppy-
    Dateien). Solche Feeds duerfen sich in der Aufnahme-Warteliste nicht
    gegenseitig "kreuzbestaetigen".

    Verfahren (speichersparend, ohne komplette IP-Mengen im RAM):
      - Stichprobe: nur Einzel-IPs, deren Text auf ``sample_suffix`` endet
        (~10 %), direkt aus der SQLite-Tagesmatrix (ip, feed).
      - Fuer jedes Feed-Paar mit Groessenverhaeltnis >= ``min_ratio`` wird
        gezaehlt, wie viele Stichproben-IPs beide enthalten.
      - Liegen >= ``containment`` der Stichprobe des kleineren Feeds auch im
        groesseren (und hat der kleinere >= ``min_sample`` Stichproben-IPs),
        gelten beide als EINE Familie. Familien werden transitiv vereinigt.

    Rueckgabe: (family_map, groups)
      family_map: {feed_name: familien_name} nur fuer Feeds in Familien mit
                  2+ Mitgliedern (Familienname = alphabetisch erster Feed).
      groups:     Liste sortierter Mitgliederlisten (fuer den Report).
    """
    from collections import Counter
    from itertools import groupby

    sizes = dict(conn.execute(f"SELECT feed, COUNT(*) FROM {table} GROUP BY feed").fetchall())
    s_size = Counter()
    pairs = Counter()
    cur = conn.execute(
        f"SELECT ip, feed FROM {table} WHERE ip LIKE ? ORDER BY ip, feed",
        (f"%{sample_suffix}",))
    for _ip, grp in groupby(cur, key=lambda r: r[0]):
        if "/" in _ip:
            continue
        fs = sorted({r[1] for r in grp})
        for f in fs:
            s_size[f] += 1
        n = len(fs)
        for i in range(n):
            a = fs[i]
            sa = sizes.get(a, 0)
            for j in range(i + 1, n):
                b = fs[j]
                sb = sizes.get(b, 0)
                if not sa or not sb or min(sa, sb) / max(sa, sb) < min_ratio:
                    continue
                pairs[(a, b)] += 1

    parent = {}

    def _find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    # FIX MIRROR-FAMILY-ENG (29.11.2026 abends): Teilmengen nur noch beim
    # selben Anbieter (gleiches erstes Namens-Token) zusammenlegen. Sonst
    # wurden unabhaengige Quellen (blocklist.de, AbuseIPDB ...) ueber eine
    # gemeinsame Sammelliste transitiv zu EINER Familie (36 Feeds).
    # Fremde Feeds zaehlen nur als Kopie, wenn sie fast gleich gross sind.
    def _owner(name):
        tok = name.split("_", 1)[0].lower()
        return tok if len(tok) >= 3 else name

    for (a, b), shared in pairs.items():
        small = min(s_size[a], s_size[b])
        sa, sb = sizes.get(a, 0), sizes.get(b, 0)
        copy_like = min(sa, sb) / max(sa, sb) >= 0.8
        if not copy_like and _owner(a) != _owner(b):
            continue
        if small >= min_sample and shared / small >= containment:
            ra, rb = _find(a), _find(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)

    members = {}
    for f in list(parent):
        members.setdefault(_find(f), []).append(f)
    groups = sorted(sorted(m) for m in members.values() if len(m) >= 2)
    family_map = {f: g[0] for g in groups for f in g}
    return family_map, groups


def count_feed_families(feeds, family_map):
    """Anzahl unabhaengiger Quellen: Spiegel-Feeds zaehlen als eine."""
    if not family_map:
        return len(feeds)
    return len({family_map.get(f, f) for f in feeds})


# ═══════════════════════════════════════════════════════════════
# Feed-Parsing (Universal-Parser)
# ═══════════════════════════════════════════════════════════════

def parse_entries(text, use_protected_check=False):
    """Universeller Parser: plain IPv4, CIDR, ip:port, ipset, FortiGate,
    Spamhaus DROP, URLhaus, CSV erste Spalte. Privates/Loopback gefiltert.

    Hat zwei distinkte Modi - die Wahl ist sicherheitsrelevant:

    - ``use_protected_check=False`` (Default, "Validierungs-Modus"):
      Filtert nur technisch nicht-oeffentliche IPs (RFC1918, Loopback,
      Reserved, Multicast, Class E, Link-Local, CGNAT, Doc-Ranges).
      Whitelist-IPs (z.B. 8.8.8.8, 1.1.1.1) kommen DURCH. Geeignet zum
      Validieren ob ein String eine "echte" IPv4 ist, oder fuer Tests
      ohne geladene Whitelist. Braucht KEIN load_whitelist() vorher.

    - ``use_protected_check=True`` ("Pipeline-Modus"):
      Filtert zusaetzlich Whitelist-IPs heraus (via is_protected_entry).
      DAS ist der Modus den Workflows fuer Blacklist-Generierung
      verwenden muessen. Verlangt vorher load_whitelist(); sonst
      WhitelistNotLoadedError.

    Wenn der Output dieser Funktion in eine produzierte Blacklist fliesst,
    MUSS use_protected_check=True gesetzt sein. Siehe BUG-WL1/WL3/WL7
    (historische False-Negative-Faelle wo Whitelist-IPs in Outputs landeten).
    Convenience-Wrapper: ``parse_entries_for_blacklist()``.

    Args:
        text: Rohtext des Feeds.
        use_protected_check: Pipeline-Modus aktivieren (siehe oben).

    Returns:
        set[str]: Gefiltertes Set von IPs und CIDRs.
    """
    ip_check = (lambda ip: is_valid_public_ipv4(ip) and not is_protected_entry(ip)) if use_protected_check else is_valid_public_ipv4
    cidr_check = (lambda c: is_valid_public_cidr(c) and not is_protected_entry(c)) if use_protected_check else is_valid_public_cidr

    # Defensiv: Wenn ein Feed None zurückliefert (fetch_url-Timeout,
    # Corrupt-Download, leerer JSON-Wert), soll der Parser nicht crashen.
    # Auch Bytes werden toleriert, falls ein Upstream-Fetch nicht dekodiert.
    if text is None:
        return set()
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8", errors="replace")
        except Exception:
            return set()
    if not isinstance(text, str):
        return set()

    entries = set()
    for raw_line in text.splitlines():
        # Zeilen mit Null-Bytes (Binärmüll, Dateikorruption) komplett
        # verwerfen statt Null-Bytes zu strippen und die IP dann doch zu
        # akzeptieren. Legitime IP-Feeds enthalten keine Null-Bytes.
        if "\x00" in raw_line:
            continue
        line = raw_line.strip()
        if not line or line.startswith('#') or line.startswith(';') or line.startswith('//'):
            continue
        if _is_non_blocking_rule(line):
            continue

        # FIX BUG-IPSET-EAGER: Vorher gab es hier Format-spezifische
        # Fast-Pfade fuer FortiGate ("set subnet 1.2.3.4 ...") und ipset
        # ("add setname 1.2.3.4"), jeweils mit `continue` am Ende. Beide
        # waren gefaehrlich:
        #
        #   1) ipset: die Regex `add\s+\S+\s+(\S+)` matcht JEDE Zeile mit
        #      "add " am Anfang – auch Fliesstext wie
        #      "add notes here 1.2.3.4 important". val wurde dann "here",
        #      ip_check schlug fehl, und das `continue` schluckte die
        #      echte IP "1.2.3.4". Datenverlust.
        #   2) FortiGate: strenger (verlangt IP direkt nach "set subnet"),
        #      aber bei Zeilen mit zweiter IP nach Whitespace
        #      ("set subnet 1.2.3.4 8.8.8.8 dst-addr") wurde 8.8.8.8 ebenso
        #      verworfen – Pfad-Inkonsistenz mit dem dokumentierten
        #      "Fallback ist Superset"-Vertrag aus FIX BUG-MULTI-ENTRY.
        #      (Hinweis: IPs nach '#' werden weiter abgeschnitten, weil '#'
        #      als Spamhaus-DROP-Inline-Kommentar gilt – siehe Zeile unten.)
        #
        # Loesung: Format-spezifische Pfade entfernt. Der untere Fallback
        # findet alle IPs/CIDRs in der Zeile per IPV4_RE/CIDR_RE.finditer
        # und ist robust gegen alle hier relevanten Formate:
        #   - "set subnet 1.2.3.4 ..."     → IPV4_RE matcht 1.2.3.4
        #   - "add setname 1.2.3.4"        → IPV4_RE matcht 1.2.3.4
        #   - "add setname 1.2.3.0/24"     → CIDR_RE matcht, IP wird per
        #                                    cidr_spans nicht doppelt erfasst
        #   - "1.2.3.4:8080"               → IPV4_RE matcht 1.2.3.4
        #
        # Zu beachten: bei einer ipset-Zeile mit privatem CIDR
        # ("add setname 10.0.0.0/8") wird der CIDR korrekt verworfen
        # (cidr_check=False), und der Fallback tut nichts mehr – exakt
        # gleiches Verhalten wie vorher.

        # Inline-Kommentar abschneiden (Spamhaus DROP: "1.2.3.0/24 ; SBLxxx")
        line = re.split(r'\s*[;#]', line)[0].strip()
        if not line:
            continue

        # CSV: nur erste Spalte... siehe Kommentar unten zur Cidr-Span-Strategie.
        # FIX BUG-MULTI-ENTRY: Vorher gab es drei Fast-Path-Bloecke
        # (CIDR-am-Anfang / ip:port / Plain-IP-am-Anfang) die jeweils
        # 'continue' am Ende hatten. Eine Zeile wie "5.5.5.0/24 6.6.6.6"
        # matchte CIDR_RE.match(first_col), legte den CIDR ab und sprang
        # aus der Zeile. Die "6.6.6.6" ging silent verloren. Genauso bei
        # "10.20.30.0/24 5.5.5.5" (privat-CIDR + oeffentliche IP - die IP
        # verschwand komplett).
        #
        # Heute betrifft das keinen der konsumierten Feeds (alle haben
        # genau 1 Eintrag/Zeile), aber auto_feed_discovery.yml nimmt
        # automatisch neue Feeds auf - dort waere der Bug ein latenter
        # Datenleck-Vektor.
        #
        # Fix: Die drei Fast-Pfade entfernt. Der Fallback unten ist ein
        # Superset:
        #   - findet alle IPs/CIDRs in der Zeile (Multi-Entry)
        #   - hat per cidr_spans Schutz gegen Phantom-IPs aus CIDR-
        #     Netzadressen (kein "5.5.5.0" extra zur "5.5.5.0/24")
        #   - IPV4_RE hat den Versions-String-Schutz ((?![\d.]))
        #     bereits eingebaut, sodass "1.2.3.4.5" nicht als
        #     "1.2.3.4" durchgeht
        #   - ip:port wird durch IPV4_RE korrekt geparst (matcht IP vor ':')
        #
        # Verhaltensaenderung: Bei einer CSV-Zeile mit IPs in mehreren
        # Spalten (z.B. "1.2.3.4,US,reported_by:5.6.7.8") wird jetzt
        # auch die zweite IP erfasst, statt sie per first_col-Cut zu
        # verwerfen. In den 30+ derzeit konsumierten Feeds ist dieser
        # Fall null Mal vorhanden (verifiziert ueber 986k Zeilen).

        # Inline-Kommentar wurde oben bereits per re.split([;#]) abgetrennt,
        # damit z.B. Spamhaus-DROP "1.2.3.0/24 ; SBL12345" sauber laeuft.

        # Fallback: alle IPs/CIDRs in der Zeile.
        # FIX BUG-PARSE-DUAL: CIDR-Spans merken, damit IPV4_RE die Netzadresse
        # einer CIDR (z.B. 5.5.5.0 in 5.5.5.0/24) NICHT zusaetzlich als
        # Single-IP einfuegt. Vorher (vor dem Fix): Eine Zeile wie
        # '{"net":"5.5.5.0/24"}' erzeugte BEIDE Eintraege - die CIDR und ihre
        # Netzadresse als IP. Symptom: redundante Phantom-IPs in den
        # Output-Listen, je nach Feed-Format (URLhaus / JSON / Fliesstext).
        cidr_spans = []
        for cm in CIDR_RE.finditer(line):
            cidr_str = cm.group(1)
            # Span IMMER merken (auch fuer ungueltige CIDRs), damit eine
            # private/reservierte CIDR nicht als Phantom-IP durchrutscht.
            cidr_spans.append((cm.start(), cm.end()))
            if cidr_check(cidr_str):
                entries.add(str(ipaddress.ip_network(cidr_str, strict=False)))
        # Both regex iterators are ordered.  Advance one span pointer instead
        # of scanning every CIDR span for every IPv4 match (F2: quadratic
        # behaviour on a single large fragment).
        _span_idx = 0
        for m in IPV4_RE.finditer(line):
            while (_span_idx < len(cidr_spans)
                   and cidr_spans[_span_idx][1] <= m.start()):
                _span_idx += 1
            # IP within a CIDR span: skip the network address duplicate.
            if (_span_idx < len(cidr_spans)
                    and cidr_spans[_span_idx][0] <= m.start() < cidr_spans[_span_idx][1]):
                continue
            # FIX BUG-IPV6-MAPPED: '::ffff:1.2.3.4' und Verwandte (IPv4-mapped
            # IPv6) duerfen die '1.2.3.4' nicht als Phantom-Eintrag durchlassen.
            # Der Lookbehind '(?<![\d.])' der IPV4_RE laesst ':' als Trenner
            # gelten – und matcht damit den IPv4-Suffix einer IPv6-Adresse.
            # Heuristik: wenn das whitespace-getrennte Token der Match-
            # Position '::' enthaelt oder >=2 Doppelpunkte hat, ist es ein
            # IPv6-Token und der IPv4-Suffix wird verworfen. Plain "host:1.2.3.4"
            # (1 Doppelpunkt) bleibt unbeeintraechtigt.
            if _is_in_ipv6_token(line, m.start(), m.end()):
                continue
            ip = m.group(1)
            if ip_check(ip):
                entries.add(ip)

    return entries


def _is_in_ipv6_token(line, start, end):
    """True wenn die Position [start:end] in einem whitespace-Token liegt,
    das wie eine IPv6-Adresse aussieht (enthaelt '::' oder >=2 ':').

    Token-Boundary ist Whitespace; wir scannen rueckwaerts/vorwaerts vom
    Match. CSV-Komma und Klammern werden als Token-Begrenzer behandelt,
    damit `2001:db8::1,1.2.3.4` zwei Tokens ergibt.
    """
    # Token-Boundary: Whitespace + Standard-Trennzeichen die in Feeds
    # vorkommen (Komma in CSV, Klammern in JSON-aehnlichen Strings).
    boundaries = " \t\n\r,()[]{}\"'"
    t_start = start
    while t_start > 0 and line[t_start - 1] not in boundaries:
        t_start -= 1
    t_end = end
    while t_end < len(line) and line[t_end] not in boundaries:
        t_end += 1
    token = line[t_start:t_end]
    return "::" in token or token.count(":") >= 2



def _parse_scored_threat_csv(text, source_hint, ip_check):
    """FFraud-style score CSV: same policy in discovery, refresh and Combined.

    Other providers' scores have different meanings and are not inferred.
    None means this is a different format; a recognized bad schema fails closed.
    """
    import csv
    import io
    from urllib.parse import urlsplit
    lines = (line for line in io.StringIO(text.lstrip("\ufeff"))
             if line.strip() and not line.lstrip().startswith(("#", ";", "//")))
    rows = csv.DictReader(lines)
    fields = rows.fieldnames or []
    fields = [field.strip().lower() for field in fields]
    rows.fieldnames = fields
    try:
        hint_path = urlsplit(str(source_hint)).path.lower()
    except ValueError:
        hint_path = ""
    expected = "ffraud-com/ip-fraud-database/" in hint_path and hint_path.endswith("confirmed-abusive.csv")
    if "ffraud_score" not in fields and not expected:
        return None
    required = {"ip", "ffraud_score", "confirmations", "category"}
    if not required.issubset(fields):
        return set()  # Schema drift: never fall through to unrestricted IP extraction.
    allowed = {"c2", "malware", "botnet", "brute_force", "web_attack", "phishing"}
    result = set()
    for row in rows:
        try:
            score = int(row.get("ffraud_score") or "")
            confirmations = int(row.get("confirmations") or "")
        except (ValueError, TypeError):
            continue
        if not (90 <= score <= 100 and confirmations >= 2
                and (row.get("category") or "").strip().lower() in allowed):
            continue
        value = (row.get("ip") or "").strip()
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
            continue
        if is_valid_public_ipv4(value) and ip_check(value):
            result.add(value)
    return result


# DShield (SANS ISC) daily_sources: Mindestzahl verschiedener Sensoren
# (Spalte "targets"), die eine Quell-IP an einem Tag gemeldet haben. SANS
# kennzeichnet die Rohdatei ausdruecklich als ungefiltert ("THIS IS NOT A
# BLOCKLIST"); erst ab 10 Sensoren gilt eine IP als breit scannender
# Angreifer statt Einzel-/Fehlmeldung (Nutzerentscheidung 27.11.2026).
DSHIELD_DAILY_MIN_TARGETS = 10


def _parse_dshield_daily_sources(text, source_hint, ip_check):
    """DShield daily_sources (Tab-getrennt, IPs mit fuehrenden Nullen).

    Spalten: ip, targetport, protocol, reports, targets, firstseen, lastseen.
    Eine IP kann mehrfach (je Port) vorkommen; massgeblich ist der hoechste
    targets-Wert einer Zeile (konservativ, keine Summierung ueber Ports).
    None = anderes Format; erkanntes Format mit kaputtem Schema = leere Menge
    (fail-closed, kein Rueckfall auf ungefilterte IP-Extraktion).
    """
    from urllib.parse import urlsplit
    try:
        hint_path = urlsplit(str(source_hint)).path.lower()
    except ValueError:
        hint_path = ""
    head = text[:2048].lower()
    if not (hint_path.endswith("/feeds/daily_sources") or "# daily_sources" in head):
        return None
    best = {}
    data_rows = 0
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        data_rows += 1
        octets = parts[0].strip().split(".")
        if len(octets) != 4 or not all(o.isdigit() and len(o) <= 3 for o in octets):
            continue
        try:
            value = ".".join(str(int(o)) for o in octets)
            targets = int(parts[4].strip())
        except ValueError:
            continue
        if targets > best.get(value, -1):
            best[value] = targets
    if data_rows == 0:
        return set()
    result = set()
    for value, targets in best.items():
        if targets < DSHIELD_DAILY_MIN_TARGETS:
            continue
        if is_valid_public_ipv4(value) and ip_check(value):
            result.add(value)
    return result


# SANS ISC intelfeed (https://isc.sans.edu/api/intelfeed?json): JSON-Liste
# {"ip": ..., "description": ...}. Enthaelt auch HARMLOSE Kategorien
# (mastodon, openresolver, tldns = TLD-Nameserver, Forschungsscanner).
# Nur diese Kategorien werden uebernommen (Nutzerentscheidung 27.11.2026).
ISC_INTELFEED_CATEGORIES = frozenset({"webscanner"})
_ISC_INTELFEED_HOSTS = frozenset({"isc.sans.edu"})


def _parse_isc_intelfeed(text, source_hint, ip_check):
    """ISC intelfeed: nur Eintraege, deren description-Kategorien
    ausschliesslich in ISC_INTELFEED_CATEGORIES liegen.

    Gemischte Eintraege wie "webscanner,mastodon" werden verworfen, damit
    nie ein Dienst-/Infrastruktur-Host gesperrt wird. None = anderes Format;
    erkanntes Format mit unerwartetem Schema = leere Menge (fail-closed,
    kein Rueckfall auf den generischen JSON-Parser, der alle IPs nehmen wuerde).
    """
    import json as _json
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(str(source_hint))
        host = (parts.hostname or "").lower()
        hint_path = parts.path.lower()
    except ValueError:
        host, hint_path = "", ""
    # Exakter Host-Vergleich (CodeQL #73): endswith("isc.sans.edu") haette
    # auch fremde Hosts wie "evilisc.sans.edu" akzeptiert.
    if host not in _ISC_INTELFEED_HOSTS or hint_path.rstrip("/") != "/api/intelfeed":
        return None
    try:
        data = _json.loads(text)
    except ValueError:
        return set()
    if not isinstance(data, list):
        return set()
    result = set()
    for row in data:
        if not isinstance(row, dict):
            continue
        cats = {c.strip().lower() for c in str(row.get("description") or "").split(",") if c.strip()}
        if not cats or not cats.issubset(ISC_INTELFEED_CATEGORIES):
            continue
        value = str(row.get("ip") or "").strip()
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
            continue
        if is_valid_public_ipv4(value) and ip_check(value):
            result.add(value)
    return result


def parse_feed_entries(text, source_hint="", use_protected_check=False):
    """Formatbewusster Zentral-Parser fuer externe IP-/Firewall-Feeds.

    Diese Funktion ist die gemeinsame Parser-API fuer Auto-Discovery und
    Combined-Workflow. Dadurch wird ein Feed bei der Aufnahme und bei der
    spaeteren Verarbeitung mit exakt derselben Logik interpretiert.

    Unterstuetzte Textformate umfassen unter anderem TXT/LIST, CSV/TSV,
    JSON/JSONL, XML, YAML/TOML/INI sowie ipset, nftables, iptables,
    MikroTik RouterOS, Cisco ACL, FortiGate, pf, nginx/Apache,
    Snort/Suricata-Drop-Regeln und Clash/Surge-Listen. GZIP wird bereits
    von ``fetch_url()`` entpackt; Archive wie ZIP/7z werden hier bewusst
    nicht verarbeitet.

    Sicherheits-Policy von NETSHIELD:
      * Nur einzelne IPv4-Hosts werden zurueckgegeben.
      * ``/32`` wird in eine einzelne IP normalisiert.
      * Breitere CIDRs, Wildcard-Netze und IP-Ranges werden NICHT expandiert.
      * Allow-/Whitelist-Regeln (z.B. ``ignoreip``, ``allow``, ``permit``)
        werden nicht als Blocklist-Eintraege interpretiert.
      * Dateien werden nur als Text geparst und niemals ausgefuehrt.

    Args:
        text: Bereits heruntergeladener und ggf. entpackter Feed-Inhalt.
        source_hint: URL oder Dateipfad. Dient nur als Format-Hinweis.
        use_protected_check: Wie bei :func:`parse_entries`; im Pipeline-Modus
            werden zusaetzlich Whitelist-/Protected-Eintraege entfernt.

    Returns:
        set[str]: Validierte einzelne oeffentliche IPv4-Adressen.
    """
    ip_check = (lambda ip: is_valid_public_ipv4(ip) and not is_protected_entry(ip)) if use_protected_check else is_valid_public_ipv4

    if text is None:
        return set()
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8", errors="replace")
        except Exception:
            return set()
    if not isinstance(text, str) or not text.strip():
        return set()

    # Null-Bytes deuten auf Binärdaten/Korruption. Anders als parse_entries()
    # verwerfen wir hier den kompletten Inhalt, weil strukturierte Parser sonst
    # Fragmente einer Binärdatei als Text missverstehen koennten.
    if "\x00" in text:
        return set()

    stripped = text.strip()
    # Inspect the first data line only; do not parse huge JSON/plain feeds as CSV.
    import io as _scored_io
    _first = next((line for line in _scored_io.StringIO(stripped.lstrip("\ufeff"))
                   if line.strip() and not line.lstrip().startswith(("#", ";", "//"))), "")
    if "ffraud_score" in _first.lower() or "ffraud-com/ip-fraud-database/" in str(source_hint).lower():
        scored = _parse_scored_threat_csv(stripped, source_hint, ip_check)
        if scored is not None:
            return scored
    if "daily_sources" in stripped[:2048].lower() or "/feeds/daily_sources" in str(source_hint).lower():
        dshield = _parse_dshield_daily_sources(stripped, source_hint, ip_check)
        if dshield is not None:
            return dshield
    if "/api/intelfeed" in str(source_hint).lower():
        intel = _parse_isc_intelfeed(stripped, source_hint, ip_check)
        if intel is not None:
            return intel
    hint = str(source_hint or "").split("?", 1)[0].split("#", 1)[0].lower()
    if hint.endswith(".gz"):
        hint = hint[:-3]
    ext = os.path.splitext(hint)[1]

    # Schneller Pfad fuer die haeufigsten grossen Feeds: eine IP bzw. /32
    # pro Zeile. Dadurch muss der Combined-Workflow bei Multi-MB-Listen nicht
    # erst JSON/XML/CSV/Firewall-Erkennung ueber den gesamten Text ausfuehren.
    # Wichtig: Nicht parse_entries() auf den gesamten Text anwenden. Das wuerde
    # z.B. die IP in ``allow 1.2.3.4`` als Blockeintrag behandeln und die
    # Firewall-/Allowlist-Semantik umgehen (F1).
    import io as _io
    _plain_sample = []
    for _raw in _io.StringIO(stripped):
        _line = _raw.strip()
        if not _line or _line.startswith(("#", ";", "//")):
            continue
        _plain_sample.append(_line)
        if len(_plain_sample) >= 40:
            break
    if not _plain_sample:
        return set()
    _plain_token_re = re.compile(
        r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|:\d{1,5})?$"
    )
    _plain_hits = 0
    for _line in _plain_sample:
        _token = re.split(r"\s*[#;]", _line, maxsplit=1)[0].strip()
        if _token and len(_token.split()) == 1 and _plain_token_re.fullmatch(_token):
            _plain_hits += 1
    if _plain_hits / len(_plain_sample) >= 0.85:
        _plain_result = set()
        for _raw in stripped.splitlines():
            _line = _raw.strip()
            if (not _line or _line.startswith(("#", ";", "//"))
                    or _is_non_blocking_rule(_line)):
                continue
            _token = re.split(r"\s*[#;]", _line, maxsplit=1)[0].strip()
            if not _plain_token_re.fullmatch(_token):
                continue
            _candidate = _token
            if ":" in _candidate:
                _candidate = _candidate.rsplit(":", 1)[0]
            if "/" in _candidate:
                try:
                    _net = ipaddress.ip_network(_candidate, strict=False)
                except ValueError:
                    continue
                if _net.version != 4 or _net.prefixlen != 32:
                    continue
                _candidate = str(_net.network_address)
            # Do not catch this call: in protected mode a missing whitelist
            # must raise WhitelistNotLoadedError (fail-closed).
            if ip_check(_candidate):
                _plain_result.add(_candidate)
        return _plain_result

    data_lines = [
        line.strip() for line in stripped.splitlines()
        if line.strip() and not line.lstrip().startswith(("#", "//"))
    ]
    if not data_lines:
        return set()

    def _add_hosts(fragment, target):
        """Fuegt Host-IPs aus einem bereits als relevant erkannten Fragment ein.

        Im Unterschied zu parse_entries() wird ein Semikolon hier NICHT als
        Kommentartrenner behandelt. Das ist fuer kompakte nftables-Regeln wie
        ``type ipv4_addr; elements = { ... };`` erforderlich.
        """
        if fragment is None:
            return
        value = str(fragment).strip()
        if not value or "\x00" in value:
            return

        # Ranges niemals nur als Start-/End-IP missverstehen.
        if re.search(
            r'(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}\s*(?:-|\.\.)\s*'
            r'\d{1,3}(?:\.\d{1,3}){3}(?![\d.])',
            value,
        ):
            return

        cidr_spans = []
        for cm in CIDR_RE.finditer(value):
            cidr_spans.append((cm.start(), cm.end()))
            cidr = cm.group(1)
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except Exception:
                continue
            # NETSHIELD blockt absichtlich keine Netze; nur echte Hosts.
            if net.version == 4 and net.prefixlen == 32:
                ip = str(net.network_address)
                if ip_check(ip):
                    target.add(ip)

        _span_idx = 0
        for m in IPV4_RE.finditer(value):
            while (_span_idx < len(cidr_spans)
                   and cidr_spans[_span_idx][1] <= m.start()):
                _span_idx += 1
            if (_span_idx < len(cidr_spans)
                    and cidr_spans[_span_idx][0] <= m.start() < cidr_spans[_span_idx][1]):
                continue
            if _is_in_ipv6_token(value, m.start(), m.end()):
                continue
            ip = m.group(1)
            if ip_check(ip):
                target.add(ip)

    def _hosts_from_fragments(fragments):
        result = set()
        for fragment in fragments:
            _add_hosts(fragment, result)
        return result

    def _json_values(obj, depth=0):
        if depth > 20:
            return []
        if isinstance(obj, str):
            return [obj]
        if isinstance(obj, (int, float)) and not isinstance(obj, bool):
            return [str(obj)]
        if isinstance(obj, (list, tuple)):
            out = []
            for item in obj:
                out.extend(_json_values(item, depth + 1))
            return out
        if isinstance(obj, dict):
            out = []
            for key, value in obj.items():
                key_lc = str(key).lower()
                # Eindeutige Allow-/Infrastruktur-Metadaten nicht aufnehmen.
                if any(bad in key_lc for bad in (
                    "whitelist", "allowlist", "trusted", "ignore",
                    "allow", "permit", "accept", "resolver", "gateway",
                    "nameserver", "reporter",
                )):
                    continue
                out.extend(_json_values(value, depth + 1))
            return out
        return []

    # 1) JSON / JSONL -------------------------------------------------------
    if stripped[:1] in ("{", "[") or ext in (".json", ".jsonl"):
        try:
            parsed = json.loads(stripped)
        except (json.JSONDecodeError, ValueError, TypeError):
            parsed = None
        except RecursionError:
            # FIX RECURSION-CRASH (2026-08-01): Beobachtet im Auto-Feed-
            # Discovery-Run vom 01.08. (#146) - eine einzelne, pathologisch
            # tief verschachtelte JSON-Datei aus einem Fremd-Repo hat
            # json.loads() selbst (nicht erst unseren eigenen _json_values-
            # Walker) ueber Pythons Rekursionslimit gebracht. Der Fehler
            # wurde vorher nicht abgefangen (nur JSONDecodeError/ValueError/
            # TypeError), riss den kompletten Eval-Worker-Thread und damit
            # das gesamte Script mit sich (Exit-Code 1, ##[error] nach
            # 19m33s - Laufzeitbudget war dabei kein Faktor).
            # Da hier grundsaetzlich ungepruefter Inhalt aus beliebigen
            # GitHub-Repos geparst wird (potenziell adversarial), darf ein
            # einzelner kaputter Kandidat nie den gesamten Lauf stoppen -
            # konsistent mit dem bereits vorhandenen "except Exception:
            # continue" im JSONL-Fallback direkt darunter.
            parsed = None
        if parsed is not None:
            return _hosts_from_fragments(_json_values(parsed))

        jsonl_values = []
        parsed_rows = 0
        for line in data_lines:
            if not line.startswith(("{", "[")):
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            jsonl_values.extend(_json_values(row))
            parsed_rows += 1
        if parsed_rows >= 2:
            return _hosts_from_fragments(jsonl_values)

    # 2) XML / HTML-aehnliche strukturierte Listen -------------------------
    # FIX CONTENT-SNIFF-XML: Frueher reichte EIN beliebiger String wie
    # ``<blank>`` irgendwo in einer mehrmegabytegrossen Logdatei, um den
    # gesamten Inhalt als XML zu klassifizieren. Bei Honeypot-Logs mit
    # Shell-Ausgaben fuehrte das zu einem fruehen Return mit nur wenigen IPs.
    #
    # Jetzt gilt XML nur dann als plausibel, wenn die Dateiendung .xml ist
    # ODER der Dateianfang tatsaechlich wie ein XML-Dokument/-Fragment
    # aussieht. Der Probe-Bereich ist absichtlich begrenzt; echte XML-Dateien
    # haben Deklaration/Root-Tag am Anfang, zufaellige ``<...>``-Tokens in
    # Logs dagegen typischerweise nicht.
    _xml_probe = stripped[:256 * 1024].lstrip("\ufeff \t\r\n")
    # ReDoS-Fix (CWE-1333 / py/redos): Der Kommentar-Lauf wird in eine ATOMARE
    # Gruppe (?>...) gekapselt. Grund: unter re.S matcht `.` auch `-`/`>`, sodass
    # das `.*?` eines Kommentars spaeter `-->`-Sequenzen mitfressen kann. Ein Lauf
    # aus `<!---->`-Tokens liesse sich dadurch exponentiell viele Male aufteilen;
    # scheitert am Ende der geforderte Root-Tag, arbeitet die Engine alle
    # Aufteilungen ab (katastrophales Backtracking, >5s ab ~180 Byte Angriffs-
    # input). Die atomare Gruppe verbietet das Re-Partitionieren bereits
    # gematchter Kommentare -> lineares Verhalten. Match-Semantik unveraendert.
    # Hinweis: (?>...) erfordert Python >= 3.11.
    _xml_root_re = re.compile(
        r"^(?:<\?xml[^>]*>\s*)?(?>(?:<!--.*?-->\s*)*)"
        r"<[A-Za-z_][A-Za-z0-9_.:-]*(?:\s[^<>]{0,4096})?>",
        re.S,
    )
    _xml_close_re = re.compile(r"</[A-Za-z_][A-Za-z0-9_.:-]*\s*>")
    _xml_plausible = (
        ext == ".xml"
        or (_xml_root_re.search(_xml_probe) is not None
            and _xml_close_re.search(_xml_probe) is not None)
    )

    if _xml_plausible:
        xml_fragments = []
        try:
            # FIX SEC-XML-BILLION-LAUGHS (2026-08-25, per Review gefunden):
            # xml.etree.ElementTree.fromstring() verarbeitet interne Entity-
            # Definitionen ohne Begrenzung - ein boesartiger/kompromittierter
            # Feed koennte mit einem winzigen "Billion Laughs"-Payload (ein
            # paar hundert Bytes, verschachtelte interne Entities) den
            # Speicher des Runners exponentiell aufblaehen (empirisch
            # getestet: 313 Bytes -> 3000 Zeichen bei nur 4 Ebenen: bei den
            # ueblichen ~9 Ebenen eines echten Angriffs reicht das bis in
            # den GB-Bereich). Da hier garantiert EXTERN abgerufene, nicht
            # vertrauenswuerdige Feed-Inhalte geparst werden (siehe Kommentar
            # unten zu pfSense/OPNsense-Fragmenten), zaehlt das als echtes
            # Denial-of-Service-Risiko gegen die eigene Pipeline - kein
            # Datenklau (klassisches XXE/externe Entities ist bei ElementTree
            # bereits von Haus aus nicht moeglich), aber ein Runner-Crash-
            # Risiko. Fix: defusedxml (speziell dafuer gebaut) bevorzugt
            # verwenden; falls das Paket in der jeweiligen Laufzeitumgebung
            # nicht installiert ist, KEIN unsicherer Fallback auf das
            # verwundbare xml.etree - stattdessen wird der Fragment-Extrakt
            # bewusst uebersprungen und faellt auf die ohnehin vorhandene
            # Regex-Fallback-Logik im except-Zweig unten zurueck (kein
            # kompletter Ausfall, nur diese eine Extraktionsmethode fehlt).
            try:
                import defusedxml.ElementTree as _ET
            except ImportError:
                raise RuntimeError(
                    "defusedxml nicht installiert - ueberspringe XML-"
                    "Elementbaum-Extraktion zugunsten der Regex-Fallback-"
                    "Logik unten, statt das verwundbare xml.etree.ElementTree "
                    "auf ungeprueften externen Feed-Daten zu verwenden"
                )
            root = _ET.fromstring(stripped)
            def _collect_xml(elem, blocked=False):
                # A blocked parent also blocks all descendants.  Checking only
                # the child tag allowed ``<allowlist><ip>...</ip></allowlist>``
                # to leak its IP into the blacklist (F1).
                tag = str(elem.tag).lower()
                blocked = blocked or _is_ignored_xml_label(tag)
                if blocked:
                    return
                if elem.text:
                    xml_fragments.append(elem.text)
                for attr_name, attr_value in elem.attrib.items():
                    if not _is_ignored_xml_label(attr_name):
                        xml_fragments.append(attr_value)
                for child in elem:
                    _collect_xml(child, blocked)

            _collect_xml(root)
        except Exception:
            # FIX BUG-XML-FALLBACK-FILTER (2026-08-25, von einem echten
            # Unit-Test in der CI gefangen: run_tests.yml hat KEIN pip
            # install defusedxml - anders als die beiden betroffenen
            # Workflows update_combined_blacklist.yml/auto_feed_discovery.yml,
            # wo ich es ergaenzt hatte. Faellt defusedxml als ImportError
            # aus, landet der Code IMMER in diesem except-Zweig - und der
            # alte Regex-Fallback kannte die Gateway/Resolver/Nameserver-
            # Ausschlussliste von oben gar nicht, sondern extrahierte JEDEN
            # Text zwischen "<" und ">" blind. Ergebnis im Test: der
            # <gateway>-Wert 23.129.64.6 wurde faelschlich mit aufgenommen.
            # Fix: Tag-Name UND Inhalt gemeinsam erfassen, dieselbe
            # Ausschlussliste wie oben anwenden - Verteidigung in der Tiefe,
            # damit dieser Fallback-Pfad auch OHNE defusedxml sicher bleibt
            # (zusaetzlich zur separaten Installation in run_tests.yml).
            # Safe token-walk fallback for environments without defusedxml.
            # Keep a blocked-ancestor stack so an allowed XML subtree cannot
            # be reinterpreted by a child ``ip`` tag.
            _xml_token_re = re.compile(
                r"<!--[\s\S]*?-->|<\?[^>]*>|<![^>]*>|"
                r"</?([A-Za-z_][A-Za-z0-9_.:-]*)([^<>]{0,256})>|([^<]+)",
                re.I,
            )
            _xml_blocked_stack = []
            for _xm in _xml_token_re.finditer(stripped):
                _whole = _xm.group(0)
                if _whole.startswith("<!--") or _whole.startswith("<?") or _whole.startswith("<!"):
                    continue
                _tag_name = _xm.group(1)
                if _tag_name is None:
                    if _xm.group(3) and not any(_xml_blocked_stack):
                        xml_fragments.append(_xm.group(3))
                    continue
                if _whole.startswith("</"):
                    if _xml_blocked_stack:
                        _xml_blocked_stack.pop()
                    continue
                _self_closing = _whole.rstrip().endswith("/>")
                _blocked = (any(_xml_blocked_stack)
                            or _is_ignored_xml_label(_tag_name))
                if not _blocked:
                    for _am in re.finditer(
                            r"([A-Za-z_][A-Za-z0-9_.:-]*)\s*=\s*[\"']([^\"']*)[\"']",
                            _xm.group(2) or ""):
                        if not _is_ignored_xml_label(_am.group(1)):
                            xml_fragments.append(_am.group(2))
                if not _self_closing:
                    _xml_blocked_stack.append(_blocked)
        xml_result = _hosts_from_fragments(xml_fragments)
        # Once content is plausibly XML, never fall through to the generic
        # regex parser.  Doing so would re-extract addresses from excluded
        # XML subtrees when the secure tree parser/fallback yields no hosts.
        return xml_result

    # 3) CSV / TSV / Semikolon / Pipe: nur die wahrscheinlichste IP-Spalte.
    # Dadurch gelangt z.B. eine reporter_ip-Spalte nicht automatisch mit in
    # die Blacklist, wenn die eigentliche IOC-Spalte separat vorhanden ist.
    first_line = data_lines[0]
    delimiter = None
    if "\t" in first_line:
        delimiter = "\t"
    elif first_line.count(",") >= 1:
        delimiter = ","
    elif first_line.count(";") >= 2 and "elements" not in stripped.lower():
        delimiter = ";"
    elif first_line.count("|") >= 2:
        delimiter = "|"

    _csv_looks_like_firewall = any(marker in stripped.lower() for marker in (
        "elements =", "ip saddr", "ip daddr", "iptables ",
        "/ip firewall address-list", "config firewall address",
        "table <",
    )) or re.search(
        r"^\s*(?:drop|reject|alert|pass)\s+(?:ip|tcp|udp|icmp)\s+",
        stripped, re.I | re.M,
    ) is not None
    if (delimiter is not None
            and ext not in (".nft", ".rules", ".iptables", ".pf", ".rsc")
            and not _csv_looks_like_firewall):
        try:
            import csv as _csv
            import io as _io
            rows = list(_csv.reader(_io.StringIO(stripped), delimiter=delimiter))
            if rows:
                header = [str(cell).strip().lower() for cell in rows[0]]
                column_sets = {}
                for row in rows:
                    for idx, cell in enumerate(row):
                        found = set()
                        _add_hosts(str(cell).strip().strip('"').strip("'"), found)
                        if found:
                            column_sets.setdefault(idx, set()).update(found)
                if column_sets:
                    def _column_score(idx):
                        key = header[idx] if idx < len(header) else ""
                        positive = any(word in key for word in (
                            "ioc", "indicator", "malicious", "bad", "block",
                            "deny", "threat", "attacker", "source", "src",
                            "ip", "address", "host",
                        ))
                        negative = any(word in key for word in (
                            "reporter", "resolver", "gateway", "nameserver",
                            "whitelist", "allowlist", "trusted", "ignore",
                        ))
                        return (1 if positive else 0, -1 if negative else 0,
                                len(column_sets[idx]), -idx)
                    _eligible = [
                        idx for idx in column_sets
                        if not any(word in (header[idx] if idx < len(header) else "")
                                   for word in (
                                       "reporter", "resolver", "gateway",
                                       "nameserver", "whitelist", "allowlist",
                                       "trusted", "ignore", "allow", "permit",
                                       "accept",
                                   ))
                    ]
                    if not _eligible:
                        return set()
                    best_idx = max(_eligible, key=_column_score)
                    return column_sets[best_idx]
        except Exception:
            # Spalten-Heuristik ist optional: schlaegt die Erkennung fehl,
            # still zum naechsten Format weiter (kein Parser-Abbruch).
            pass

    # 4) Firewall-/Router-Formate ------------------------------------------
    result = set()
    firewall_detected = False
    lower_text = stripped.lower()

    # Explizite Allowlist-Konfigurationen niemals als Blocklist behandeln.
    allowlist_detected = any(re.search(pattern, lower_text, flags=re.M) for pattern in (
        r"^\s*ignoreip\s*[=:]", r"^\s*allow(?:\s+from|\s*=|\s+)",
        r"^\s*permit\s+", r"^\s*(?:accept|return|pass)\b",
        r"^\s*whitelist\b", r"^\s*allowlist\b",
    )) or any(_is_non_blocking_rule(line) for line in data_lines)

    # nftables: kompakte und mehrzeilige Sets sowie Drop-/Reject-Regeln.
    nft_content = (
        "nftables" in lower_text
        or re.search(
            r"\b(?:set|map)\s+[\w.-]+\s*\{[^}]*\belements\s*=",
            lower_text, re.S,
        ) is not None
        or "ip saddr" in lower_text
        or "ip daddr" in lower_text
    )
    if ext == ".nft" or nft_content:
        _nft_set_seen = False
        for match in re.finditer(
                r"\b(?:set|map)\s+([A-Za-z0-9_.-]+)\s*\{(.*?)\}",
                stripped, re.I | re.S):
            _nft_set_seen = True
            _set_name, _set_body = match.group(1), match.group(2)
            if _is_allowlist_label(_set_name):
                continue
            _set_ref = re.escape(_set_name)
            if re.search(
                    rf"(?:\b(?:accept|return)\b[^;{{}}]*@{_set_ref}\b|"
                    rf"@{_set_ref}\b[^;{{}}]*(?:\b(?:accept|return)\b))",
                    lower_text,
                    re.I,
            ):
                continue
            _add_hosts(_set_body, result)
        if not _nft_set_seen:
            for match in re.finditer(r"\belements\s*=\s*\{(.*?)\}", stripped, re.I | re.S):
                _add_hosts(match.group(1), result)
        for line in data_lines:
            ll = line.lower()
            if ("ip saddr" in ll or "ip daddr" in ll) and any(
                action in ll for action in (" drop", " reject", " blackhole", " discard")
            ):
                for match in re.finditer(r"\bip\s+(?:saddr|daddr)\s+([^;]+)", line, re.I):
                    _add_hosts(match.group(1), result)
        if nft_content or result:
            firewall_detected = True

    # ipset restore: add <setname> <host-or-/32> [Optionen]
    ipset_content = any(
        re.match(r"^\s*(?:add|del)\s+\S+\s+", line, re.I)
        for line in data_lines[:50]
    )
    if ext == ".ipset" or ipset_content:
        for line in data_lines:
            match = re.match(r"^\s*add\s+\S+\s+([^\s#;]+)", line, re.I)
            if match:
                _set_name = line.split()[1] if len(line.split()) > 1 else ""
                if not _is_allowlist_label(_set_name):
                    _add_hosts(match.group(1), result)
        if ipset_content or result:
            firewall_detected = True

    # MikroTik RouterOS Address-Lists.
    mikrotik_content = "/ip firewall address-list" in lower_text
    if ext == ".rsc" or mikrotik_content:
        for line in data_lines:
            ll = line.lower()
            if "address-list" not in ll or " add " not in f" {ll} ":
                continue
            match = re.search(r"\baddress\s*=\s*([^\s;]+)", line, re.I)
            if match:
                _add_hosts(match.group(1), result)
        if mikrotik_content or result:
            firewall_detected = True

    # iptables: nur DROP/REJECT-Regeln. Quelle bevorzugen; Destination nur
    # fuer OUTPUT-Regeln ohne explizite Quelle (typische C2-Blockliste).
    iptables_content = "iptables " in lower_text or re.search(
        r"^\s*-a\s+\S+", lower_text, re.M
    ) is not None
    if ext == ".iptables" or iptables_content:
        for line in data_lines:
            ll = line.lower()
            if not re.search(r"(?:-j|--jump)\s+(?:drop|reject)\b", ll):
                continue
            if _is_non_blocking_rule(line):
                continue
            sources = re.findall(r"(?:^|\s)(?:-s|--source)\s+([^\s;]+)", line, re.I)
            for value in sources:
                _add_hosts(value, result)
            if not sources and ("-a output" in ll or "--append output" in ll):
                for value in re.findall(r"(?:^|\s)(?:-d|--destination)\s+([^\s;]+)", line, re.I):
                    _add_hosts(value, result)
        if iptables_content or result:
            firewall_detected = True

    # Cisco ACL: nur explizite host-Eintraege. Wildcard-Netze werden nicht
    # auf eine scheinbare Einzel-IP reduziert.
    cisco_content = re.search(
        r"^\s*(?:access-list\s+\S+\s+)?(?:deny|permit)\s+(?:ip|tcp|udp|icmp)\b",
        lower_text, re.M,
    ) is not None
    if ext == ".acl" or cisco_content:
        for line in data_lines:
            ll = line.lower()
            if "deny" not in ll:
                continue
            for host in re.findall(r"\bhost\s+(\d{1,3}(?:\.\d{1,3}){3})\b", line, re.I):
                _add_hosts(host, result)
        if cisco_content or result:
            firewall_detected = True

    # FortiGate Address-Objekte: nur echte Hostmasken /32.
    fortigate_detected = "config firewall address" in lower_text or re.search(
        r"^\s*set\s+subnet\s+\d{1,3}(?:\.\d{1,3}){3}\s+\d{1,3}(?:\.\d{1,3}){3}",
        lower_text, re.M,
    ) is not None
    if fortigate_detected:
        for line in data_lines:
            match = re.match(
                r"^\s*set\s+subnet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+"
                r"(\d{1,3}(?:\.\d{1,3}){3})\b",
                line,
                re.I,
            )
            if match and match.group(2) == "255.255.255.255":
                _add_hosts(match.group(1), result)
        firewall_detected = True

    # pf / OpenBSD: table-Inhalte und block-from-Regeln.
    pf_content = (
        re.search(r"\btable\s+<[^>]+>\s*\{", lower_text) is not None
        or re.search(r"^\s*block\b", lower_text, re.M) is not None
    )
    if ext == ".pf" or pf_content:
        for match in re.finditer(r"\btable\s+<[^>]+>\s*\{(.*?)\}", stripped, re.I | re.S):
            _add_hosts(match.group(1), result)
        for line in data_lines:
            if re.match(r"^\s*block\b", line, re.I):
                match = re.search(r"\bfrom\s+([^\s,;]+)", line, re.I)
                if match:
                    _add_hosts(match.group(1), result)
        if pf_content or result:
            firewall_detected = True

    # nginx / Apache: ausschliesslich deny-Regeln, niemals allow.
    web_acl_detected = re.search(r"^\s*(?:deny\s+|deny\s+from\s+)", lower_text, re.M) is not None
    if web_acl_detected:
        firewall_detected = True
        for line in data_lines:
            match = re.match(r"^\s*deny(?:\s+from)?\s+([^\s;]+)", line, re.I)
            if match:
                _add_hosts(match.group(1), result)

    # Snort/Suricata: nur Drop-/Reject-Regeln; aus dem Regel-Header wird die
    # Quellseite vor dem Pfeil ausgewertet. alert/pass-Regeln werden ignoriert.
    ids_content = re.search(
        r"^\s*(?:alert|drop|reject|pass)\s+(?:ip|tcp|udp|icmp)\s+",
        lower_text, re.M,
    ) is not None
    if ext in (".rules", ".rule") or ids_content:
        for line in data_lines:
            if not re.match(r"^\s*(?:drop|reject)\s+", line, re.I):
                continue
            header = line.split("(", 1)[0]
            source_side = header.split("->", 1)[0]
            # action + protocol entfernen; verbleibend: source + source-port
            source_side = re.sub(r"^\s*(?:drop|reject)\s+\S+\s+", "", source_side, flags=re.I)
            _add_hosts(source_side, result)
        if ids_content or result:
            firewall_detected = True

    # Null-Routes / Blackhole-Routen.
    route_detected = any(word in lower_text for word in (" null0", " blackhole", " discard"))
    if route_detected:
        firewall_detected = True
        for line in data_lines:
            ll = line.lower()
            if any(word in ll for word in ("null0", "blackhole", "discard")):
                _add_hosts(line, result)

    # Clash / Surge / Quantumult: nur IP und IP-CIDR /32.
    clash_lines = [
        line for line in data_lines
        if line.upper().startswith(("IP,", "IP-CIDR,"))
    ]
    if clash_lines:
        firewall_detected = True
        for line in clash_lines:
            parts = line.split(",")
            if len(parts) >= 2:
                _add_hosts(parts[1].strip(), result)

    if firewall_detected:
        # Bei eindeutigem Firewall-Format bewusst kein generischer Fallback:
        # sonst wuerde z.B. die Netzadresse aus Cisco-Wildcard- oder
        # FortiGate-/24-Regeln als einzelne Host-IP aufgenommen.
        if allowlist_detected and not result:
            return set()
        return result

    if allowlist_detected:
        return set()

    # 5) YAML / TOML / INI / generische Key-Value-Listen -------------------
    kv_fragments = []
    kv_seen = False

    def _kv_key_state(key):
        """'bad' = Allow-/Infrastruktur-Schluessel, 'good' = Sperr-Schluessel."""
        key = key.lower()
        if any(bad in key for bad in (
            "whitelist", "allowlist", "trusted", "ignore", "gateway",
            "resolver", "nameserver", "reporter",
        )):
            return "bad"
        if any(good in key for good in (
            "ip", "address", "host", "ioc", "indicator", "block", "deny",
            "threat", "malicious", "bad", "attacker", "source", "src",
            "target", "destination", "dst", "element", "member",
        )):
            return "good"
        return ""

    for line in data_lines:
        match = re.match(r"^\s*[\-]?\s*([A-Za-z0-9_.-]{1,80})\s*[:=]\s*(.+)$", line)
        if not match:
            continue
        kv_seen = True
        if _kv_key_state(match.group(1)) == "good":
            kv_fragments.append(match.group(2))

    # YAML-Blocklisten (2026-11-26): Eintraege als "- 1.2.3.4" unter einem
    # Schluessel ohne Wert, z.B. GCP Cloud Armor "srcIpRanges:". data_lines
    # ist bereits gestrippt, deshalb hier die Originalzeilen mit Einrueckung.
    # Massgeblich ist der zuletzt geoeffnete leere Schluessel; Listen unter
    # Allow-/Trusted-Schluesseln werden nie uebernommen. Listen ohne
    # Eltern-Schluessel (Top-Level) zaehlen als Sperrliste.
    # Ausserhalb von .yaml/.yml zaehlen nur Listen unter einem Sperr-
    # Schluessel, damit Markdown-Aufzaehlungen weiter den bewaehrten
    # Plain-Text-Fallback nutzen.
    _yaml_top_state = "good" if ext in (".yaml", ".yml") else ""
    _yaml_key_stack = []  # [(einrueckung, zustand)]
    _yaml_structure_seen = False
    for raw in stripped.splitlines():
        if not raw.strip() or raw.lstrip().startswith(("#", "//")):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        body = raw.strip()
        item = re.match(r"^-\s+(.+)$", body)
        if item and not re.match(r"^[A-Za-z0-9_.-]{1,80}\s*:(?:\s|$)", item.group(1)):
            while _yaml_key_stack and _yaml_key_stack[-1][0] > indent:
                _yaml_key_stack.pop()
            state = _yaml_key_stack[-1][1] if _yaml_key_stack else _yaml_top_state
            if state == "good":
                kv_seen = True
                kv_fragments.append(item.group(1).split(" #", 1)[0])
            continue
        if item:
            body = item.group(1)
            indent += 2
        key_only = re.match(r"^([A-Za-z0-9_.-]{1,80})\s*:\s*(?:#.*)?$", body)
        while _yaml_key_stack and _yaml_key_stack[-1][0] >= indent:
            _yaml_key_stack.pop()
        if key_only:
            # Ein Allow-/Trusted-Vorfahre gilt fuer alle Unterlisten.
            if any(s == "bad" for _i, s in _yaml_key_stack):
                state = "bad"
            else:
                state = _kv_key_state(key_only.group(1))
            _yaml_key_stack.append((indent, state))
            _yaml_structure_seen = True
    # Eine .yaml/.yml mit Schluessel-Struktur nie an den Plain-Text-Fallback
    # geben: der wuerde auch IPs unter trusted:/allow-Schluesseln lesen.
    if _yaml_structure_seen and ext in (".yaml", ".yml"):
        kv_seen = True
    if kv_seen:
        kv_result = _hosts_from_fragments(kv_fragments)
        if kv_result or ext in (".yaml", ".yml", ".toml", ".ini"):
            return kv_result

    # 6) Plain-Text / Markdown / sonstige Listen ---------------------------
    # Der bewaehrte Universal-Parser bleibt der letzte Fallback. /32 wird
    # normalisiert, breitere CIDRs sind dort bereits durch die NETSHIELD-
    # Policy abgelehnt.
    # IP-Ranges vor dem Fallback entfernen, damit nicht nur Start und Ende
    # faelschlich als zwei einzelne Hosts in die Liste gelangen.
    # Nur innerhalb einer Zeile ([ \t]* statt \s*): sonst galten
    # "1.2.3.4\n- 5.6.7.8" (Markdown-/YAML-Aufzaehlung) als Range und
    # beide IPs fielen weg (2026-11-26).
    fallback_text = re.sub(
        r'(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}[ \t]*(?:-|\.\.)[ \t]*'
        r'\d{1,3}(?:\.\d{1,3}){3}(?![\d.])',
        ' ',
        stripped,
    )
    parsed = parse_entries(fallback_text, use_protected_check=use_protected_check)
    result = set()
    for entry in parsed:
        if "/" not in entry:
            result.add(entry)
        elif entry.endswith("/32"):
            result.add(entry[:-3])
    return result

def parse_entries_for_blacklist(text):
    """Pipeline-Modus-Wrapper um parse_entries(use_protected_check=True).

    Diese Funktion ist die EMPFOHLENE API fuer alle Workflows die einen
    Feed-Inhalt in eine produzierte Blacklist umsetzen wollen. Sie macht
    den Whitelist-Filter explizit (kein vergessener default-Argument-Bug
    der Form BUG-WL1/WL3/WL7) und verlangt implizit, dass load_whitelist()
    vorher gelaufen ist (sonst WhitelistNotLoadedError - Fail-Closed).

    Args:
        text: Rohtext des Feeds.

    Returns:
        set[str]: Gefiltertes Set von IPs und CIDRs - ohne Whitelist,
        ohne RFC1918/Reserved/Loopback, bereit zum Schreiben in eine
        Blacklist-Datei.
    """
    return parse_entries(text, use_protected_check=True)


# ═══════════════════════════════════════════════════════════════
# Scoring-Modell
# ═══════════════════════════════════════════════════════════════

def calculate_confidence(is_hq=False, today_count=0, feed_count=0,
                         days_since_last=999, days_seen=1, days_known=0):
    """Berechnet den Confidence-Score (0-100) für eine IP.

    Dimensionen:
        [A] Quellen-Qualität (max 40)
        [B] Aktualität (max 30)
        [C] Persistenz (max 20)
        [D] Bekannt seit (max 10)

    Parameter-Defaults (FIX DOC-DEFAULTS):
        - days_seen=1 bedeutet "heute zum ersten Mal bestaetigt" → 2 Pkt
          Persistenz. NICHT null – der FIX BUG-5-Kommentar bezieht sich
          auf expliziten Aufruf mit days_seen=0 (noch nie bestaetigt).
        - days_since_last=999 → Bucket >30 Tage → 0 Pkt Aktualitaet.
        - today_count=0, feed_count=0 → 0 Pkt Quellen-Qualitaet (sofern
          is_hq=False).
        - days_known=0 → 0 Pkt Bekannt seit.
        → Minimaler Score bei komplettem Default-Aufruf: 2 (Persistenz
          fuer "aktuell gesehen"). Ruft niemand so auf.

    Returns:
        int: Score 0-100
    """
    # Typ-Koerzierung VOR dem Clamp: Wenn seen_db korrupt ist (None, "5",
    # float aus fremden Tools) muss der Score-Aufruf nicht crashen, sondern
    # einen definierten Default liefern. Ohne die Koerzierung würde
    # `max(0, None)` oder `today_count >= 5` mit String-Input einen
    # TypeError werfen und den gesamten Main-Loop killen.
    def _int_or(val, default):
        try:
            return int(val) if val is not None else default
        except (TypeError, ValueError, OverflowError):
            # OverflowError: int(float('inf')) – sollte nie in JSON-seen_db
            # vorkommen (JSON erlaubt kein Infinity), aber die Funktion ist
            # dokumentiert crash-sicher. Konsistent mit den anderen Except-Typen.
            return default

    today_count     = _int_or(today_count,     0)
    feed_count      = _int_or(feed_count,      0)
    days_since_last = _int_or(days_since_last, 999)
    days_seen       = _int_or(days_seen,       1)
    days_known      = _int_or(days_known,      0)
    # FIX BUG-HQ-BOOL: zentrale, fail-closed Koerzierung.  Dieselbe Policy
    # wird auch am SQLite-Schreib-/Lesepunkt verwendet, damit "false" nicht
    # vor dem Roundtrip zu True eskaliert.
    is_hq = coerce_bool(is_hq)

    # Counts (today_count, feed_count) sind monoton nicht-negativ,
    # negativ ist hier semantisch "nichts gesehen" → 0.
    today_count = max(0, today_count)
    feed_count  = max(0, feed_count)

    # FIX BUG-NEG-AGE: Aged-Werte NICHT via max(0, x) klemmen.
    # Vorheriger Kommentar wollte verhindern, dass korrupte seen_db-
    # Eintraege "versehentlich hohe Scores" erzeugen – aber genau das
    # passierte: max(0, -1) = 0, und days_since_last <= 1 vergibt volle
    # 30 Punkte fuer Aktualitaet. Eine IP mit kaputtem Datums-Diff
    # (Clock-Drift, Future-Timestamp, Schema-Drift in seen_db) sah
    # damit aus wie "heute frisch bestaetigt" ohne jeden Quellen-Bezug.
    # Korrekt: negativ ⇒ unbekannt, auf den jeweiligen "Score-0"-Bucket
    # mappen (days_since_last=999 → 0 Pkt, days_seen/days_known=0 → 0 Pkt).
    if days_since_last < 0:
        days_since_last = 999
    if days_seen < 0:
        days_seen = 0
    if days_known < 0:
        days_known = 0

    # [A] Quellen-Qualität
    if is_hq:
        score_a = 40
    elif today_count >= 5:
        score_a = 35
    elif today_count >= 3:
        score_a = 28
    elif today_count >= 2:
        score_a = 20
    elif feed_count >= 5:
        score_a = 15
    elif feed_count >= 3:
        score_a = 10
    elif feed_count >= 2:
        score_a = 5
    else:
        score_a = 0

    # [B] Aktualität
    if days_since_last <= 1:
        score_b = 30
    elif days_since_last <= 3:
        score_b = 25
    elif days_since_last <= 7:
        score_b = 20
    elif days_since_last <= 14:
        score_b = 12
    elif days_since_last <= 30:
        score_b = 6
    else:
        score_b = 0

    # [C] Persistenz
    if days_seen >= 14:
        score_c = 20
    elif days_seen >= 7:
        score_c = 15
    elif days_seen >= 3:
        score_c = 10
    elif days_seen >= 2:
        score_c = 6
    elif days_seen >= 1:
        score_c = 2
    else:
        # FIX BUG-5: days_seen=0 bedeutet "noch nie stark bestätigt"
        # (Watchlist-IPs ohne HQ). Vorher gab der else-Zweig +2 Punkte
        # für genau diesen Fall → systematische Score-Inflation für
        # jede Neu-IP. Korrekt: 0 Punkte Persistenz ohne Bestätigungstag.
        score_c = 0

    # [D] Bekannt seit
    if days_known >= 90:
        score_d = 10
    elif days_known >= 30:
        score_d = 6
    elif days_known >= 14:
        score_d = 3
    else:
        score_d = 0

    return min(score_a + score_b + score_c + score_d, 100)


# ═══════════════════════════════════════════════════════════════
# HTTP-Fetch mit Retry
# ═══════════════════════════════════════════════════════════════

def _is_safe_public_host(hostname):
    """Prueft Hostname auf oeffentliche IPs und gibt die aufgeloesten
    IPs zurueck (fuer IP-Pinning gegen DNS-Rebinding).

    Schützt fetch_url gegen SSRF: kein localhost, kein RFC1918,
    kein Link-Local (inkl. 169.254.169.254 Cloud-Metadata), kein Loopback,
    keine Carrier-Grade NAT (100.64.0.0/10), keine Multicast/Reserved.

    FIX IPV4-ONLY: NETSHIELD verwendet projektweit ausschliesslich IPv4
    (siehe _RESERVED_NETS, parse_entries, alle Validatoren). IPv6-Records
    eines Hosts werden uebersprungen, statt durchzulassen und spaeter in
    _pinned_getaddrinfo silent gefiltert zu werden – das fuehrte bei
    Hosts mit nur AAAA zu einer leeren getaddrinfo-Antwort und einem
    schwer diagnostizierbaren gaierror beim connect().

    Returns:
        list[str] | None: Liste der aufgeloesten oeffentlichen IPv4-IPs bei
        Erfolg. None wenn die Aufloesung fehlschlaegt, eine IPv4 unsicher
        ist oder gar keine IPv4 vorliegt.
    """
    import socket
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return None
    resolved = []
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return None
        # IPv6-Records ueberspringen, nicht ablehnen – ein Host darf
        # zusaetzlich AAAA haben, solange mindestens ein safe-public A da ist.
        if ip.version != 4:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            return None
        # Gürtel + Hosenträger: is_global excluded auch Carrier-Grade NAT
        # (100.64/10) und einige weitere Reserved-Ranges explizit.
        if not ip.is_global:
            return None
        resolved.append(addr)
    return resolved or None


# FIX DNS-REBIND: Kontext-lokaler Storage fuer gepinnte Hostnamen.
# getaddrinfo wird innerhalb von fetch_url so gepatcht, dass fuer den
# validierten Host ausschliesslich die bereits geprueften IPs genutzt
# werden. Ein Angreifer-DNS kann nicht zwischen _validate() und
# opener.open() auf 127.0.0.1 / 169.254.169.254 umschwenken.
#
# FIX DNS-PIN-THREADSAFE: _patched und _original_getaddrinfo sind module-
# global (vorher: threading.local). Der globale socket.getaddrinfo-Patch
# ist prozessweit, aber bei threading.local sah jeder Thread '_patched =
# False' und versuchte erneut zu patchen – wobei er den BEREITS gepatchten
# getaddrinfo als '_original' speicherte. Folge: bei einem nicht-gepinnten
# Host fiel _pinned_getaddrinfo zurueck auf '_original' = sich selbst →
# RecursionError. Jetzt einmal pro Prozess patchen, mit Lock geschuetzt.
# pin_map bleibt threading.local damit gleichzeitige fetch_url-Aufrufe
# aus verschiedenen Threads sich nicht die Pins gegenseitig ueberschreiben.
import threading as _threading
_pin_state = _threading.local()
_install_lock = _threading.Lock()
_original_getaddrinfo = None  # gesetzt beim ersten _install_dns_pin()
_patched = False


def _dns_pin_key(hostname):
    """Use one DNS identity for validation, transport lookup and cleanup.

    urllib lowercases parsed.hostname but can retain the original case in
    HTTPConnection.host. DNS names are case-insensitive; IDNA, ASCII bytes
    and an optional final root dot must also address the same pin.
    """
    if isinstance(hostname, bytes):
        hostname = hostname.decode("ascii")
    if not isinstance(hostname, str):
        return hostname
    return hostname.encode("idna").decode("ascii").lower().removesuffix(".")


def _install_dns_pin():
    """Aktiviert den getaddrinfo-Monkey-Patch (einmalig pro Prozess)."""
    import socket
    global _original_getaddrinfo, _patched
    # Double-checked locking: erster Check ohne Lock fuer den Hot-Path
    if _patched:
        return
    with _install_lock:
        if _patched:
            return
        _original_getaddrinfo = socket.getaddrinfo

        def _pinned_getaddrinfo(host, port, *args, **kwargs):
            pin_map = getattr(_pin_state, "pin_map", None)
            key = _dns_pin_key(host)
            if pin_map and key in pin_map:
                # Bekanntes Pin → nur validierte IPs zurueckgeben
                ips = pin_map[key]
                # Port-Normalisierung: getaddrinfo akzeptiert int, str, None
                try:
                    port_int = int(port) if port is not None else 0
                except (TypeError, ValueError):
                    port_int = 0
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port_int))
                    for ip in ips
                    if ":" not in ip  # nur IPv4 (IPs aus _is_safe_public_host)
                ]
            # Modul-globaler Original-Verweis – kein Self-Reference moeglich.
            return _original_getaddrinfo(host, port, *args, **kwargs)

        socket.getaddrinfo = _pinned_getaddrinfo
        _patched = True


def _pin_host(hostname, ips):
    """Setzt ein Hostname→IP-Mapping fuer die Dauer des Fetch und gibt
    den vorherigen Pin (oder ein Sentinel) zurueck, damit der Aufrufer
    ihn nach dem Fetch wiederherstellen kann.

    FIX BUG-PIN-RESTORE: Vorher loeschte _unpin_host das Mapping
    unconditionally. Bei einem (theoretisch moeglichen) Redirect auf
    denselben Hostname mit aenderndem Pin – oder bei nested fetch_url
    auf gleichem Host – fuehrte das dazu, dass der innere Cleanup den
    Pin des aeusseren Aufrufs entfernte. Der aeussere lief danach ohne
    DNS-Rebind-Schutz weiter. Save-and-restore beseitigt diese Klasse.

    Returns:
        Der zuvor gespeicherte Pin (Liste) oder das Sentinel _PIN_ABSENT,
        wenn vorher kein Mapping existierte.
    """
    _install_dns_pin()
    hostname = _dns_pin_key(hostname)
    if not hasattr(_pin_state, "pin_map"):
        _pin_state.pin_map = {}
    previous = _pin_state.pin_map.get(hostname, _PIN_ABSENT)
    _pin_state.pin_map[hostname] = ips
    return previous


def _restore_pin(hostname, previous):
    """Stellt den Pin-Zustand wieder her wie er VOR _pin_host(...) war.

    Wenn previous == _PIN_ABSENT war kein Mapping vorhanden → loeschen.
    Sonst → ueberschreiben.
    """
    hostname = _dns_pin_key(hostname)
    pin_map = getattr(_pin_state, "pin_map", None)
    if pin_map is None:
        return
    if previous is _PIN_ABSENT:
        pin_map.pop(hostname, None)
    else:
        pin_map[hostname] = previous


# Sentinel-Wert: unterscheidet "kein vorheriger Pin" von "vorheriger Pin
# war eine leere Liste". Eine leere Liste sollte nie auftreten, weil
# _is_safe_public_host bei 0 IPs None liefert – aber explizit ist sicherer.
_PIN_ABSENT = object()


# FIX BUG-UNPIN-DEAD: Funktion _unpin_host(hostname) entfernt. War
# Backward-Compat-Stub fuer die alte unconditional-delete API, aber
# - Funktion ist private (_-Prefix), kein externer API-Vertrag
# - 0 Aufrufer in Repo (Workflows, Tests, Scripts)
# - durch _restore_pin() vollstaendig ersetzt (save-and-restore Pattern,
#   siehe FIX BUG-PIN-RESTORE-Kommentar in _pin_host oben)
# Toter Code mit irrefuehrendem Backward-Compat-Argument geloescht.


def fetch_parallel_daemon_start(fetch_fn, items, max_workers):
    """Startet Hintergrund-Fetches SOFORT, OHNE auf sie zu warten - das ist
    die "Start"-Haelfte von fetch_parallel_daemon() (siehe dort fuer den
    Hintergrund zu den echten daemon=True-Threads statt ThreadPoolExecutor).

    FIX PERF-AUTO-OVERLAP (2026-08-02): Ermoeglicht es, den Netzwerk-Anteil
    eines Fetch-Batches (z.B. Auto-Discovered-Feeds in
    update_combined_blacklist.yml) mit anderen, unabhaengigen Phasen zu
    ueberlappen, statt sequentiell NACH ihnen zu warten. Vorher blockierte
    fetch_parallel_daemon() in einem einzigen Aufruf fuer bis zu
    overall_timeout Sekunden, komplett additiv zur Laufzeit aller anderen
    Phasen. Jetzt: fetch_parallel_daemon_start() ganz am Anfang aufrufen
    (Threads laufen im Hintergrund mit), andere Phasen normal ausfuehren,
    erst am Ende fetch_parallel_daemon_collect() mit der ORIGINAL-Deadline
    aufrufen - die bereits waehrend der anderen Phasen verstrichene Zeit
    wird automatisch von der Wartezeit abgezogen.

    FIX BOUNDED-POOL-2026-08-13: Vorher wurde fuer JEDES Item in items SOFORT
    ein echter OS-Thread erzeugt (max_workers begrenzte nur, wie viele davon
    GLEICHZEITIG per Semaphore arbeiten durften - alle anderen existierten
    trotzdem schon als blockierte Threads). Bei z.B. 120-180 Auto-Discovered-
    Feeds (typische Groessenordnung, siehe update_combined_blacklist.yml)
    bedeutete das 120-180 gleichzeitig existierende Threads statt der
    gewuenschten max_workers (typ. 20-40). Das kostet nicht nur unnoetig
    Speicher/Scheduling-Overhead, sondern wurde auch als moeglicher
    Mitverursacher einer seit mehreren Laeufen beobachteten 5-6min-
    Verzoegerung beim Skriptende von update_combined_blacklist.yml vermutet
    (mehr offene Threads/Sockets = potenziell laengeres OS-seitiges
    Aufraeumen beim Prozess-Exit). Jetzt: echter begrenzter Pool - es werden
    NIE mehr als max_workers Threads erzeugt, jeder Worker zieht sich seine
    Items nacheinander aus einer gemeinsamen Warteschlange. Ein Fehler in
    fetch_fn() fuer ein einzelnes Item beendet NICHT mehr den kompletten
    Worker-Thread (der wuerde sonst keine weiteren Items mehr abarbeiten) -
    das Item fehlt dann einfach im Ergebnis, exakt wie bei der alten
    Implementierung (dort crashte bei einem Fehler der jeweilige 1-Item-
    Thread und das Item fehlte ebenso im Ergebnis).

    Args:
        fetch_fn, items, max_workers: wie bei fetch_parallel_daemon().

    Returns:
        dict: Handle mit "queue", "total" und "start" (monotonic-Zeitstempel
        des Start-Aufrufs) - an fetch_parallel_daemon_collect() weiterreichen.
    """
    import threading
    import queue as _queue
    import time as _time

    work_q = _queue.Queue()
    for _item in items:
        work_q.put(_item)
    result_q = _queue.Queue()

    def _worker():
        while True:
            try:
                item = work_q.get_nowait()
            except _queue.Empty:
                return
            try:
                result_q.put(fetch_fn(item))
            except Exception:
                # Wie bei der alten Implementierung: ein fehlgeschlagenes
                # Item fehlt einfach im Ergebnis, statt den ganzen Prozess
                # zu stoeren. Anders als vorher stirbt dabei aber NICHT der
                # komplette Worker - er macht mit dem naechsten Item weiter,
                # sonst wuerden bei mehreren Fehlern nach und nach immer
                # weniger Worker uebrig bleiben und die Warteschlange am
                # Ende gar nicht mehr abgearbeitet.
                pass

    _actual_workers = min(max_workers, len(items)) if items else 0
    for _ in range(_actual_workers):
        threading.Thread(target=_worker, daemon=True).start()

    return {"queue": result_q, "total": len(items), "start": _time.monotonic()}


def fetch_parallel_daemon_collect(handle, overall_timeout, progress_callback=None):
    """Sammelt Ergebnisse eines mit fetch_parallel_daemon_start() gestarteten
    Batches ein - die "Collect"-Haelfte, siehe fetch_parallel_daemon_start().

    WICHTIG: overall_timeout gilt ab dem urspruenglichen Start-Zeitpunkt
    (handle["start"]), NICHT ab diesem Aufruf - die Zeit, die zwischen Start
    und Collect bereits durch andere, parallel gelaufene Phasen verstrichen
    ist, wird also korrekt von der verbleibenden Wartezeit abgezogen.

    FIX BUG-COLLECT-DRAIN (2026-08-02): Beobachtet in einem Lauf, in dem
    Phase 0-3 laenger als overall_timeout dauerten - die Deadline war beim
    Erreichen dieser Funktion bereits abgelaufen, und die urspruengliche
    Implementierung brach dann SOFORT ab, OHNE auch nur die Ergebnisse
    abzuholen, die laengst fertig in der Queue lagen (102 von 180
    Auto-Feeds wurden faelschlich als "abgebrochen" gemeldet, obwohl die
    meisten im Hintergrund laengst erfolgreich durchgelaufen waren). Fix:
    Zuerst wird die Queue nicht-blockierend LEERGERAEUMT (alles, was schon
    da ist, unabhaengig von der Deadline) - erst danach wird, falls noch
    Zeitbudget uebrig ist, blockierend auf weitere Ergebnisse gewartet.

    FIX LIVE-PROGRESS-2026-08-13: Vorher gab diese Funktion NICHTS aus,
    bis wirklich alle Ergebnisse da waren (oder die Deadline riss) - der
    Aufrufer (z.B. Phase 4 in update_combined_blacklist.yml) konnte daher
    erst NACH dem kompletten Warten (bis zu mehrere Minuten) ueberhaupt
    einen Fortschritt drucken. Im Live-Log sah das wie ein kompletter
    Stillstand aus, obwohl im Hintergrund laengst Feeds erfolgreich
    durchliefen. Optionaler progress_callback(result) wird jetzt bei JEDEM
    einzelnen eingesammelten Ergebnis aufgerufen - sowohl beim initialen
    nicht-blockierenden Drain als auch waehrend des blockierenden Wartens
    auf den Rest. Default None -> exakt das alte Verhalten, kein Bruch
    fuer bestehende Aufrufer (z.B. fetch_parallel_daemon() weiter unten,
    das diese Funktion intern nutzt und den Parameter nicht setzt).

    Args:
        handle: Rueckgabewert von fetch_parallel_daemon_start().
        overall_timeout: Gesamt-Deadline in Sekunden ab dem urspruenglichen
            Start-Aufruf.
        progress_callback: Optional. Callable(result), wird fuer jedes
            einzelne eingesammelte Ergebnis aufgerufen, sobald es verfuegbar
            ist (nicht erst am Ende). Muss selbst robust gegen Fehler sein -
            eine Exception im Callback wird HIER nicht abgefangen und wuerde
            den Collect-Vorgang abbrechen.

    Returns:
        list: siehe fetch_parallel_daemon().
    """
    import queue as _queue
    import time as _time

    result_q = handle["queue"]
    total = handle["total"]
    results = []

    # Erst alles bereits fertige, nicht-blockierend abholen - unabhaengig
    # davon, ob die Deadline schon verstrichen ist. Das ist der eigentliche
    # Bugfix: vorher ging genau das verloren, wenn andere Phasen laenger
    # als overall_timeout gebraucht hatten.
    while len(results) < total:
        try:
            _item = result_q.get_nowait()
        except _queue.Empty:
            break
        results.append(_item)
        if progress_callback is not None:
            progress_callback(_item)

    # Danach, falls noch Zeitbudget uebrig ist, blockierend auf den Rest
    # warten (identisches Verhalten wie vorher fuer den Normalfall, in dem
    # die anderen Phasen kuerzer als overall_timeout waren).
    deadline = handle["start"] + overall_timeout
    while len(results) < total:
        remaining = deadline - _time.monotonic()
        if remaining <= 0:
            break
        try:
            _item = result_q.get(timeout=remaining)
        except _queue.Empty:
            break
        results.append(_item)
        if progress_callback is not None:
            progress_callback(_item)
    return results


def fetch_parallel_daemon(fetch_fn, items, max_workers, overall_timeout):
    """Parallele Ausfuehrung mit echter Wall-Clock-Deadline, ohne dass
    haengende Downloads das Skriptende blockieren.

    FIX BUG-ATEXIT-JOIN: concurrent.futures.ThreadPoolExecutor registriert
    intern einen atexit-Hook (concurrent.futures.thread._python_exit), der
    beim Interpreter-Shutdown ALLE jemals erzeugten Worker-Threads joint –
    unabhaengig davon, ob shutdown(wait=False) aufgerufen oder ein Future
    per future.cancel() "abgebrochen" wurde. cancel() wirkt nur auf noch
    nicht gestartete Futures; ein bereits laufender Thread (z.B. mitten in
    einem blockierenden Netzwerk-Read) wird dadurch NICHT gestoppt und
    blockiert am Skriptende trotzdem den Prozessexit. Beobachtet im Log:
    Auto-Feeds meldeten "Timeout - abgebrochen", liefen aber 2-4,5 Min
    im Hintergrund weiter, bevor sie fertig wurden (siehe Kommentar bei
    fetch_auto). Diese Funktion verwendet echte daemon=True Threads statt
    ThreadPoolExecutor – Daemon-Threads werden von Python beim
    Interpreter-Exit NICHT gejoint, der Prozess kann sich sofort beenden,
    auch wenn einzelne Downloads im Hintergrund noch haengen. Nicht
    rechtzeitig fertige Items werden schlicht nicht in die Ergebnisliste
    aufgenommen (ihre Daten gehen fuer diesen Lauf verloren – das ist bei
    Best-Effort-Feeds wie Auto-Discovered-Feeds akzeptabel).

    FIX PERF-AUTO-OVERLAP (2026-08-02): Intern jetzt ein duenner Wrapper um
    fetch_parallel_daemon_start()+fetch_parallel_daemon_collect() (siehe
    dort). Bestehende Aufrufer (z.B. honeypot_monitor.yml) funktionieren
    unveraendert weiter - fuer neuen Code, der Fetch-Start und -Ende
    zeitlich trennen will, direkt die beiden Teilfunktionen nutzen.

    Args:
        fetch_fn: Callable(item) -> Ergebnis. Muss Fehler selbst abfangen
            (siehe fetch_auto/fetch_ips – dort wird bei Fehlern (name, set())
            zurueckgegeben statt eine Exception zu werfen).
        items: Liste von Eingabe-Items fuer fetch_fn.
        max_workers: Max. gleichzeitig laufende Threads (Semaphore-basiert).
        overall_timeout: Gesamt-Deadline in Sekunden ab Funktionsstart.

    Returns:
        list: Ergebnisse der Items, die innerhalb der Deadline fertig
        wurden (Reihenfolge = Fertigstellungsreihenfolge, nicht Input-
        Reihenfolge). Items, die die Deadline reissen, fehlen einfach.
    """
    _handle = fetch_parallel_daemon_start(fetch_fn, items, max_workers)
    return fetch_parallel_daemon_collect(_handle, overall_timeout)



# ───────────────────────────────────────────────────────────────
# SECURITY FIX 2026-08-31: Auth-/API-Header nicht ueber Origins leaken.
#
# urllib.request.HTTPRedirectHandler uebernimmt Request-Header bei Redirects.
# Das ist fuer harmlose Header okay, aber bei einem Redirect auf einen anderen
# Origin duerfen Authorization/API-Key/Cookie/Token-Header niemals mitwandern.
# Sonst koennte ein kompromittierter Feed/API-Endpunkt per 30x auf einen
# fremden Host umleiten und dort das Secret abgreifen.
# ───────────────────────────────────────────────────────────────
def _redirect_origin(url):
    """Normalisierte Origin (scheme, host, effektiver Port) fuer Redirect-Checks."""
    import urllib.parse
    p = urllib.parse.urlsplit(url)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    try:
        port = p.port
    except ValueError:
        port = None
    if port is None:
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 80
    return scheme, host, port


def _is_sensitive_redirect_header(name):
    """True fuer Header, die nie an einen fremden Redirect-Origin gehen duerfen."""
    n = str(name or "").strip().lower()
    if n in {
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookie2",
        "key",
        "api-key",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-secret-token",
        "private-token",
        "x-private-token",
        "x-gitlab-token",
        "x-github-token",
    }:
        return True
    return n.endswith(("-token", "-secret", "-key"))


def _strip_sensitive_headers_for_redirect(request, old_url, new_url):
    """Entfernt Secrets aus einem Redirect-Request bei Origin-Wechsel.

    Gleicher Origin (inkl. effektiv gleichem Default-Port) behaelt die Header,
    damit legitime Same-Origin-Redirects authentifizierter APIs funktionieren.
    Bei Host-, Port- oder Schemawechsel werden nur sensible Header entfernt;
    User-Agent/Accept usw. bleiben erhalten.
    """
    if _redirect_origin(old_url) == _redirect_origin(new_url):
        return request

    for attr in ("headers", "unredirected_hdrs"):
        mapping = getattr(request, attr, None)
        if not mapping:
            continue
        for header_name in list(mapping.keys()):
            if _is_sensitive_redirect_header(header_name):
                mapping.pop(header_name, None)
    return request


def fetch_url(url, timeout=30, retries=3, user_agent="NETSHIELD/3.0",
              read_limit=25 * 1024 * 1024, extra_headers=None,
              fail_on_truncation=True, warn_on_truncation=True,
              total_timeout=None):
    """Fetcht eine URL mit exponentiellem Backoff.

    Sicherheit:
        - Nur http/https als Schema (kein file://, ftp://, gopher://).
        - Host muss auf öffentliche IP auflösen (kein SSRF gegen
          localhost, RFC1918 oder Cloud-Metadata wie 169.254.169.254).
        - Gleicher Check wird bei Redirects erneut durchgeführt.

    Args:
        url: Ziel-URL.
        timeout: Timeout in Sekunden. WICHTIG: Das ist der Socket-Timeout
            fuer eine EINZELNE blockierende Operation (Connect oder ein
            einzelner recv()), NICHT fuer die Gesamtdauer von r.read().
            Ein Server, der Daten langsam-aber-stetig liefert (jeder
            einzelne Chunk kommt innerhalb von `timeout` Sekunden an),
            kann r.read() beliebig lange laufen lassen, ohne dass dieser
            Timeout je greift.
        retries: Max. Versuche.
        user_agent: User-Agent Header.
        read_limit: Max. Bytes zum Lesen.
        fail_on_truncation: Bei True (Standard) eine zu grosse normale
            HTTP-Antwort verwerfen statt als abgeschnittenen Teiltext
            zurueckzugeben. Nur bewusst begrenzte Stichproben duerfen diesen
            Schalter explizit auf False setzen.
        warn_on_truncation: Bei False die Warnung fuer eine bewusst begrenzte
            Stichprobe unterdruecken. Der Rueckgabewert bleibt auf read_limit
            Bytes begrenzt. Fuer Voll-Downloads sollte der Standard True bleiben.
        total_timeout: Optionale Gesamt-Deadline in Sekunden fuer den
            kompletten Lesevorgang (Connect + alle Chunks zusammen).
            FIX BUG-TRICKLE-TIMEOUT: `timeout` allein reicht bei langsam
            tropfenden Feeds nicht aus (siehe oben) – ein Auto-Discovered-
            Feed konnte dadurch trotz retries=1/timeout=15 mehrere Minuten
            im Hintergrund weiterlaufen (beobachtet: cbuijs_accomplist ~8
            Min. statt der erwarteten ~15s Fail-fast-Grenze), weil einzelne
            recv()-Calls immer knapp unter 15s blieben. Default None =
            kein Gesamt-Limit. Wenn gesetzt, gilt die Deadline ab Funktions-
            start und umfasst Connect, Body-Read und Backoff. WICHTIG fuer
            legitim grosse/
            langsame Feeds wie firehol_anonymous oder bitwire_ipblocklist,
            die im normalen Betrieb mehrere Minuten fuer den vollen Download
            brauchen und bei einem generischen Gesamt-Limit faelschlich
            abbrechen wuerden. Nur explizit setzen, wo Fail-fast wirklich
            gewuenscht ist (z.B. Auto-Discovered-Feeds).

    Returns:
        str | None: Response-Body oder None bei Fehler.
    """
    import time
    import queue as _queue
    import threading as _threading
    import urllib.request
    import urllib.error
    import urllib.parse

    if total_timeout is not None:
        try:
            total_timeout = float(total_timeout)
        except (TypeError, ValueError, OverflowError):
            return None
        if total_timeout <= 0:
            return None
    _deadline = (time.monotonic() + total_timeout
                 if total_timeout is not None else None)

    def _remaining():
        if _deadline is None:
            return None
        return _deadline - time.monotonic()

    def _read_with_deadline(response, amount):
        """Read at most ``amount`` bytes without letting a trickle hang us.

        ``HTTPResponse.read(amount)`` may contain many recv() calls.  Checking
        the clock only after it returns is therefore not a real overall
        timeout.  A daemon reader lets the caller enforce the wall-clock
        deadline even for a response that continuously sends tiny chunks.
        """
        if _deadline is None:
            return response.read(amount)
        result = _queue.Queue(maxsize=1)

        def _reader():
            try:
                result.put((True, response.read(amount)))
            except Exception as exc:
                result.put((False, exc))
            except (KeyboardInterrupt, SystemExit, GeneratorExit) as exc:
                # Forward process-control exceptions to the caller too;
                # never leave it waiting on an empty queue after thread exit.
                result.put((False, exc))

        worker = _threading.Thread(target=_reader, daemon=True)
        worker.start()
        remaining = _remaining()
        if remaining is None or remaining <= 0:
            remaining = 0
        worker.join(remaining)
        if worker.is_alive():
            raise TimeoutError(
                f"Gesamt-Timeout ({total_timeout}s) beim Lesen ueberschritten")
        ok, value = result.get_nowait()
        if ok:
            return value
        raise value

    def _retry_sleep(seconds):
        """Sleep for a retry delay without exceeding the global deadline."""
        remaining = _remaining()
        if remaining is None:
            time.sleep(seconds)
            return True
        if remaining <= 0:
            return False
        time.sleep(min(seconds, remaining))
        return _remaining() > 0

    # Liste von (hostname, previous_pin) Paaren fuer finally-Cleanup.
    # FIX BUG-PIN-RESTORE: vorher nur Hostnames; jetzt auch der zuvor
    # gespeicherte Pin, damit nested/redirect-same-host-Faelle den State
    # nicht durcheinanderbringen.
    pinned_hosts = []

    def _validate(u):
        """Validiert URL und pinnt den Host auf die geprueften IPs.

        FIX DNS-REBIND: Rueckgabewert sind die validierten IPs, die
        direkt ins _pin_state-Mapping eingetragen werden. Der naechste
        socket.getaddrinfo-Aufruf (durch urllib intern) bekommt dann
        ausschliesslich diese IPs zurueck – ein Angreifer-DNS kann
        nicht zwischen Check und Connect wechseln.
        """
        if _deadline is not None and _remaining() <= 0:
            return False
        parsed = urllib.parse.urlparse(u)
        if parsed.scheme not in ("http", "https"):
            print(f"  FEHLER Schema nicht erlaubt: {parsed.scheme}://")
            return False
        if not parsed.hostname:
            print(f"  FEHLER kein Hostname in URL: {u}")
            return False
        safe_ips = _is_safe_public_host(parsed.hostname)
        if not safe_ips:
            print(f"  FEHLER Host nicht öffentlich (SSRF-Schutz): {parsed.hostname}")
            return False
        # FIX DNS-REBIND: IPs pinnen, aber backward-kompatibel – wenn
        # _is_safe_public_host durch einen Test auf lambda h: True
        # gepatcht ist (legacy API), wird nicht gepinnt und der Fetch
        # laeuft ohne Rebind-Schutz weiter (Test-Kontext, kein Risiko).
        if isinstance(safe_ips, list):
            previous = _pin_host(parsed.hostname, safe_ips)
            pinned_hosts.append((parsed.hostname, previous))
        return True

    if not _validate(url):
        return None
    if _deadline is not None and _remaining() <= 0:
        return None

    class _SafeRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not _validate(newurl):
                raise urllib.error.URLError(
                    f"Redirect zu unsicherem Ziel blockiert: {newurl}")
            redirected = super().redirect_request(
                req, fp, code, msg, headers, newurl)
            if redirected is not None:
                _strip_sensitive_headers_for_redirect(
                    redirected, req.full_url, newurl)
            return redirected

    # HTTP-Statuscodes die als transient gelten und retried werden:
    # - 429: Rate-Limit, nach Backoff oft wieder OK
    # - 500-504: Server-Fehler, oft kurzfristig
    # - 404 NUR bei raw.githubusercontent.com: dokumentierter GitHub-Bug,
    #   siehe https://github.com/orgs/community/discussions/169205 –
    #   Files existieren, werden aber sporadisch mit 404 ausgeliefert.
    TRANSIENT_CODES = {429, 500, 502, 503, 504}
    _host_is_gh_raw = urllib.parse.urlparse(url).hostname == "raw.githubusercontent.com"

    try:
        for attempt in range(1, retries + 1):
            try:
                _req_headers = {"User-Agent": user_agent}
                # FEED-MOVE-RESOLVER: optionale Zusatz-Header (z.B.
                # Authorization fuer die GitHub-API). User-Agent bleibt
                # gesetzt, extra_headers koennen ihn bei Bedarf ueberschreiben.
                if extra_headers:
                    _req_headers.update(extra_headers)
                req = urllib.request.Request(url, headers=_req_headers)
                opener = urllib.request.build_opener(_SafeRedirect())
                _open_timeout = timeout
                if _deadline is not None:
                    _remaining_before_open = _remaining()
                    if _remaining_before_open <= 0:
                        raise TimeoutError(
                            f"Gesamt-Timeout ({total_timeout}s) vor Connect ueberschritten")
                    _open_timeout = min(timeout, _remaining_before_open)
                r = opener.open(req, timeout=_open_timeout)
                _timed_out_read = False
                try:
                    # FIX READ-LIMIT: +1 Byte mehr lesen um Truncation zu erkennen.
                    # Wenn genau read_limit+1 gelesen werden konnte, war die Antwort
                    # groesser als der Limit und wir haben stillschweigend getrimmt.
                    # Das wurde sonst nie sichtbar und Feeds konnten IPs verlieren.
                    #
                    # FIX BUG-TRICKLE-TIMEOUT: read() itself may perform
                    # indefinitely many individually timely recv() calls.
                    # The daemon reader makes total_timeout a real wall-clock
                    # deadline instead of a check that runs only after read()
                    # has already returned.
                    data = _read_with_deadline(r, read_limit + 1)
                    if len(data) > read_limit:
                        # Bei Voll-Downloads ist Truncation ein echter Fehler und
                        # bleibt sichtbar. Content-Sniff/Awesome-List laden dagegen
                        # absichtlich nur eine Stichprobe; dort waere die gleiche
                        # Warnung irrefuehrend und erzeugte bei jedem Lauf Log-Spam.
                        if warn_on_truncation:
                            print(f"  WARNUNG {url}: Response > {read_limit} bytes – "
                                  f"Limit erhoehen sonst gehen Daten verloren")
                        if fail_on_truncation:
                            print(f"  FEHLER {url}: unvollstaendige Antwort verworfen "
                                  f"(fail_on_truncation=True)")
                            return None
                        data = data[:read_limit]
                    # FIX GZIP: Transparent gepackte Feeds (.gz) dekomprimieren.
                    # Erkennung über Magic-Bytes (\x1f\x8b) – URL-unabhängig, greift
                    # auch wenn Server kein .gz-Suffix in der URL hat oder gzip per
                    # Content-Encoding ausliefert.
                    #
                    # FIX BUG-GZIP-BOMB: gzip.decompress(data) lud das KOMPLETTE
                    # expandierte Ergebnis in den Speicher, BEVOR der Limit-Check
                    # griff. 25 MB komprimiert koennen auf mehrere GB expandieren
                    # → OOM des Runners. Der alte Kommentar "zip-bomb-Schutz"
                    # stimmte nicht – der Schutz wirkte erst nach der Allokation.
                    # Jetzt: streaming via GzipFile mit harter read(read_limit + 1)
                    # Grenze. Wenn der Stream mehr liefern wuerde, wird er
                    # abgeschnitten und der Fetch failt fail-loud.
                    if data[:2] == b"\x1f\x8b":
                        import gzip as _gzip
                        import io as _io
                        try:
                            with _gzip.GzipFile(fileobj=_io.BytesIO(data)) as _gz:
                                # +1 Byte um Truncation zuverlaessig zu erkennen
                                decompressed = _gz.read(read_limit + 1)
                        except (OSError, EOFError, MemoryError) as _gz_err:
                            print(f"  FEHLER gzip-Dekomprimierung {url}: {_gz_err}")
                            return None
                        if len(decompressed) > read_limit:
                            # Streaming-Limit erreicht: behandle wie zip-bomb –
                            # KEINE getrimmte Auslieferung wie bei nicht-gzip
                            # Truncation, weil eine teilweise dekomprimierte
                            # Datei stark verzerrt sein kann (mitten im Eintrag
                            # abgeschnitten, oder kuenstlich aufgeblaeht durch
                            # einen boesartigen Stream). Lieber abbrechen.
                            print(f"  FEHLER {url}: gzip-Stream > {read_limit} "
                                  f"bytes nach Dekomprimierung – moegliche "
                                  f"zip-bomb, Fetch verworfen")
                            return None
                        data = decompressed
                    return data.decode("utf-8", errors="ignore")
                except TimeoutError:
                    _timed_out_read = True
                    # HTTPResponse.close() can wait for a concurrent read to
                    # release the socket.  Do not let cleanup defeat the
                    # caller's wall-clock deadline; the daemon reader and
                    # closer are bounded by process lifetime.
                    _threading.Thread(
                        target=r.close, name="netshield-fetch-close", daemon=True
                    ).start()
                    raise
                finally:
                    if not _timed_out_read:
                        try:
                            r.close()
                        except Exception as exc:
                            print(f"  WARNUNG Response-Cleanup: {type(exc).__name__}")
            except urllib.error.HTTPError as e:
                retryable = e.code in TRANSIENT_CODES or (e.code == 404 and _host_is_gh_raw)
                if retryable and attempt < retries:
                    print(f"  HTTP {e.code} {url} – Versuch {attempt}/{retries}, Retry...")
                    if not _retry_sleep(2 ** attempt):
                        print(f"  FEHLER {url}: Gesamt-Timeout ({total_timeout}s) vor Retry ueberschritten")
                        return None
                    continue
                print(f"  FEHLER HTTP {e.code} {url}")
                return None
            except TimeoutError as e:
                # A total deadline is terminal for this fetch. Retrying would
                # either exceed the caller's budget or create a false sense
                # that the deadline covers only one attempt.
                print(f"  FEHLER {url}: {e}")
                return None
            except urllib.error.URLError as e:
                # URLError kommt bei DNS-Fehlern, Connection-Refused, Timeouts
                # UND bei bewusst vom _SafeRedirect ausgelösten SSRF-Blocks.
                # SSRF-Blocks und URL-Schema-Fehler sind nicht transient – sofort
                # abbrechen statt 3× zu versuchen und dabei ~6s Backoff zu warten.
                msg = str(e.reason) if hasattr(e, "reason") else str(e)
                non_transient = (
                    "Redirect zu unsicherem Ziel blockiert" in msg
                    or "unknown url type" in msg.lower()
                )
                if non_transient or attempt >= retries or (
                        _deadline is not None and _remaining() <= 0):
                    print(f"  FEHLER {url}"
                          + (f" (nach {retries} Versuchen)" if attempt >= retries else "")
                          + f": {e}")
                    return None
                if not _retry_sleep(2 ** attempt):
                    print(f"  FEHLER {url}: Gesamt-Timeout ({total_timeout}s) vor Retry ueberschritten")
                    return None
            except Exception as e:
                if attempt < retries:
                    if not _retry_sleep(2 ** attempt):
                        print(f"  FEHLER {url}: Gesamt-Timeout ({total_timeout}s) vor Retry ueberschritten")
                        return None
                else:
                    print(f"  FEHLER {url} (nach {retries} Versuchen): {e}")
        return None
    finally:
        # FIX DNS-REBIND: Pin-Mapping wieder entfernen damit spaetere
        # Aufrufe mit anderen URLs nicht gestale IPs bekommen.
        # FIX BUG-PIN-RESTORE: Restore in umgekehrter Reihenfolge des Pinnens
        # (LIFO), damit verschachtelte Pins korrekt aufgeloest werden.
        for h, previous in reversed(pinned_hosts):
            _restore_pin(h, previous)


@contextlib.contextmanager
def safe_urlopen(url, headers=None, timeout=30):
    """SSRF-sicherer Drop-in-Ersatz fuer
    urllib.request.urlopen(urllib.request.Request(url, headers=...)).

    FIX AUTH-HEADER-SSRF (2026-08-19): Alle Workflow-Feeds mit Custom-
    Auth-Headern (SniffCat, HaaS, GitHub-API-Calls u.a. - 13 Stellen,
    siehe check_security_hygiene.py Workflow-Inline-Info-Liste) nutzten
    bisher rohes urllib.request.urlopen() OHNE jede SSRF-/DNS-Rebind-
    Pruefung. Grund laut den Kommentaren dort: "fetch_url() kann keine
    Custom-Header durchreichen" - das stimmt aber nicht (mehr): fetch_url()
    hat laengst einen extra_headers-Parameter, nur wurde das in den
    Workflow-Kommentaren nie nachgezogen.
    Fuer die einfachen Faelle (Response als Text, kein eigenes Retry-
    Verhalten noetig) ist fetch_url(url, extra_headers=...) die richtige
    Wahl. safe_urlopen() ist fuer die Faelle da, wo Aufrufer die rohe
    Response/HTTPError-Codes brauchen (z.B. SniffCat-Multi-Token-
    Failover: bei 401/403 naechsten Key probieren, bei 429/5xx den
    GLEICHEN Key retryen - das bildet fetch_url()s "bei jedem Fehler nur
    None" nicht ab).

    Fuehrt dieselbe Host-Validierung + DNS-Rebind-Pinning wie fetch_url()
    durch (siehe dortige Kommentare zu FIX DNS-REBIND fuer Details) -
    inklusive erneuter Validierung bei Redirects. Wirft urllib.error.URLError
    bei SSRF-Block (kein localhost/RFC1918/Link-Local/Cloud-Metadata) oder
    ungueltigem Schema, urllib.error.HTTPError bei HTTP-Fehlerstatus (wie
    normales urlopen) - Aufrufer koennen also ihre bestehende except-Logik
    unveraendert weiterverwenden.

    Usage:
        with safe_urlopen(url, headers=my_headers, timeout=30) as r:
            data = r.read()
    """
    import urllib.request
    import urllib.error
    import urllib.parse

    pinned_hosts = []

    def _validate(u):
        parsed = urllib.parse.urlparse(u)
        if parsed.scheme not in ("http", "https"):
            raise urllib.error.URLError(f"Schema nicht erlaubt: {parsed.scheme}://")
        if not parsed.hostname:
            raise urllib.error.URLError(f"kein Hostname in URL: {u}")
        safe_ips = _is_safe_public_host(parsed.hostname)
        if not safe_ips:
            raise urllib.error.URLError(
                f"Host nicht öffentlich (SSRF-Schutz): {parsed.hostname}")
        # Gleiche Backward-Compat-Ausnahme wie in fetch_url()._validate:
        # wenn _is_safe_public_host in Tests auf lambda h: True gepatcht
        # ist (legacy API), wird nicht gepinnt.
        if isinstance(safe_ips, list):
            previous = _pin_host(parsed.hostname, safe_ips)
            pinned_hosts.append((parsed.hostname, previous))

    class _SafeRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            _validate(newurl)
            redirected = super().redirect_request(
                req, fp, code, msg, hdrs, newurl)
            if redirected is not None:
                _strip_sensitive_headers_for_redirect(
                    redirected, req.full_url, newurl)
            return redirected

    try:
        _validate(url)
        req = urllib.request.Request(url, headers=dict(headers or {}))
        opener = urllib.request.build_opener(_SafeRedirect())
        with opener.open(req, timeout=timeout) as r:
            yield r
    finally:
        for h, previous in reversed(pinned_hosts):
            _restore_pin(h, previous)


# ═══════════════════════════════════════════════════════════════
# Feed-Move-Resolver (GitHub)
# ═══════════════════════════════════════════════════════════════

# Cache je Prozess-Run: (owner, repo, ref, basename) → neue raw-URL | None.
# Verhindert wiederholte Git-Tree-API-Abfragen, wenn mehrere Feeds aus
# demselben Repo im selben Run 404en. None wird ebenfalls gecacht
# ("nicht auffindbar"), damit nicht pro Feed erneut angefragt wird.
_GH_MOVE_CACHE = {}


def _parse_github_raw_url(url):
    """Zerlegt eine raw.githubusercontent.com-URL in ihre Bestandteile.

    Unterstuetzt beide Ref-Formen:
      .../{owner}/{repo}/{branch_or_sha}/{path...}
      .../{owner}/{repo}/refs/heads/{branch}/{path...}   (auch refs/tags)

    Returns:
        dict mit owner, repo, ref (Branch/SHA fuer die API), ref_prefix
        (Segmentliste zur URL-Rekonstruktion) und basename – oder None,
        wenn es keine parsebare GitHub-raw-URL ist.
    """
    import urllib.parse
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname != "raw.githubusercontent.com":
        return None
    segs = [s for s in parsed.path.split("/") if s]
    if len(segs) < 4:
        return None
    owner, repo = segs[0], segs[1]
    rest = segs[2:]
    if len(rest) >= 4 and rest[0] == "refs" and rest[1] in ("heads", "tags"):
        ref_prefix = rest[:3]
        ref = rest[2]
        file_segs = rest[3:]
    else:
        ref_prefix = rest[:1]
        ref = rest[0]
        file_segs = rest[1:]
    if not file_segs:
        return None
    return {
        "owner": owner,
        "repo": repo,
        "ref": ref,
        "ref_prefix": ref_prefix,
        "file_segs": file_segs,
        "file_path": "/".join(file_segs),
        "basename": file_segs[-1],
    }


def resolve_github_moved_url(url, token=None, timeout=20):
    """Lokalisiert eine in einen anderen Ordner verschobene GitHub-raw-Datei neu.

    Aufrufen NUR nachdem fetch_url(url) None zurueckgab. fetch_url liefert
    bei JEDEM Fehler None (404, Timeout, 429/5xx, SSRF-Block, gzip-Abbruch),
    nicht nur bei "Datei verschoben". Diese Funktion unterscheidet das selbst:

      1. 404-Gate: per Contents-API pruefen, ob die EXAKTE Originaldatei noch
         existiert. Existiert sie (= der fetch-Fehler war transient, kein
         Move) → None, KEIN teurer Tree-Walk. Nur bei echtem 404 weiter.
      2. Tree-Walk: Git-Tree-API laden, Kandidaten mit gleichem Basename
         sammeln und per Longest-Common-Suffix zum Originalpfad ranken.
         Eindeutiges Maximum → neue raw-URL. Sonst (0 Kandidaten oder
         Gleichstand an der Spitze) → None + Warnung (kein Raten: ein
         falscher Treffer koennte falsche IPs in die Blacklist ziehen).

    Sicherheit:
        - Nur fuer raw.githubusercontent.com (sonst None, kein API-Call).
        - Nutzt fetch_url (SSRF-/Redirect-/DNS-Rebind-Schutz) fuer API-Calls;
          token (falls vorhanden) als Authorization-Header (5000/h statt 60/h).
        - Ergebnis (auch None) wird pro Run gecacht.

    Returns:
        str (neue raw-URL) | None.
    """
    import json as _json
    import urllib.parse as _uparse

    info = _parse_github_raw_url(url)
    if info is None:
        return None

    cache_key = (info["owner"], info["repo"], info["ref"], info["file_path"])
    if cache_key in _GH_MOVE_CACHE:
        return _GH_MOVE_CACHE[cache_key]

    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    # ── 1. 404-Gate: existiert die exakte Originaldatei noch? ──────────
    # Contents-API auf genau diesen Pfad ist billig (nur Metadaten, kein
    # rekursiver Tree). 200 → Datei da, fetch-Fehler war transient → NICHT
    # relocaten. 404 → wirklich weg → Tree-Walk. Andere Codes (Rate-Limit
    # etc.): fetch_url gibt None → konservativ NICHT relocaten.
    contents_url = (f"https://api.github.com/repos/{info['owner']}/{info['repo']}"
                    f"/contents/{_uparse.quote(info['file_path'])}"
                    f"?ref={_uparse.quote(info['ref'])}")
    probe = fetch_url(contents_url, timeout=timeout, retries=1,
                      user_agent="NETSHIELD/3.0",
                      read_limit=2 * 1024 * 1024,
                      extra_headers=headers)
    if probe is not None:
        # Datei existiert weiterhin → der urspruengliche Fehler war
        # transient (Timeout/5xx/Rate-Limit). Kein Move → kein Relocate.
        print(f"  MOVE-RESOLVER: '{info['file_path']}' existiert noch "
              f"({info['owner']}/{info['repo']}) – transienter Fehler, "
              f"kein Relocate")
        _GH_MOVE_CACHE[cache_key] = None
        return None

    # ── 2. Tree-Walk: Datei am neuen Ort suchen ────────────────────────
    api_url = (f"https://api.github.com/repos/{info['owner']}/{info['repo']}"
               f"/git/trees/{_uparse.quote(info['ref'])}?recursive=1")
    raw = fetch_url(api_url, timeout=timeout, retries=2,
                    user_agent="NETSHIELD/3.0",
                    read_limit=20 * 1024 * 1024,
                    extra_headers=headers)
    if raw is None:
        print(f"  MOVE-RESOLVER: Tree-API nicht erreichbar fuer "
              f"{info['owner']}/{info['repo']}@{info['ref']}")
        _GH_MOVE_CACHE[cache_key] = None
        return None

    try:
        tree_data = _json.loads(raw)
    except (ValueError, TypeError) as e:
        print(f"  MOVE-RESOLVER: Tree-JSON nicht parsebar: {e}")
        _GH_MOVE_CACHE[cache_key] = None
        return None

    tree = tree_data.get("tree", [])
    target = info["basename"]
    orig_segs = info["file_segs"]

    def _suffix_score(cand_path):
        """Anzahl uebereinstimmender Pfad-Segmente von hinten (inkl. Basename)."""
        cand_segs = cand_path.split("/")
        score = 0
        for a, b in zip(reversed(orig_segs), reversed(cand_segs)):
            if a == b:
                score += 1
            else:
                break
        return score

    candidates = [
        node["path"] for node in tree
        if node.get("type") == "blob"
        and isinstance(node.get("path"), str)
        and node["path"].rsplit("/", 1)[-1] == target
    ]

    if not candidates:
        if tree_data.get("truncated"):
            print(f"  MOVE-RESOLVER: '{target}' nicht gefunden und Tree "
                  f"truncated ({info['owner']}/{info['repo']}) – evtl. unvollstaendig")
        else:
            print(f"  MOVE-RESOLVER: '{target}' im Repo "
                  f"{info['owner']}/{info['repo']} nicht mehr vorhanden")
        _GH_MOVE_CACHE[cache_key] = None
        return None

    # Longest-Common-Suffix-Ranking: der Kandidat, dessen Pfad dem
    # Original am aehnlichsten ist, gewinnt. Behebt das Basename-Duplikat-
    # Problem (z.B. Legacy Other/Scanners vs. Lists/Scanners): der Pfad mit
    # mehr uebereinstimmenden Trailing-Segmenten ist eindeutig der richtige.
    scored = [(_suffix_score(p), p) for p in candidates]
    top_score = max(s for s, _ in scored)
    top = sorted(p for s, p in scored if s == top_score)

    if len(top) > 1:
        print(f"  MOVE-RESOLVER: '{target}' mehrdeutig in "
              f"{info['owner']}/{info['repo']} – {len(top)} Pfade mit "
              f"gleichem Suffix-Score {top_score}: {', '.join(top[:5])} "
              f"– kein Auto-Match (FP-Schutz)")
        _GH_MOVE_CACHE[cache_key] = None
        return None

    new_path = top[0]
    new_url = (f"https://raw.githubusercontent.com/{info['owner']}/"
               f"{info['repo']}/" + "/".join(info["ref_prefix"]) +
               "/" + new_path)
    print(f"  MOVE-RESOLVER: '{info['file_path']}' verschoben → {new_path} "
          f"({info['owner']}/{info['repo']}, Suffix-Score {top_score})")
    _GH_MOVE_CACHE[cache_key] = new_url
    return new_url


# ═══════════════════════════════════════════════════════════════
# seen_db Hilfsfunktionen
# ═══════════════════════════════════════════════════════════════

def _fsync_dir(dir_path):
    """FIX DIR-FSYNC: os.replace ist auf POSIX erst durable, wenn das
    Parent-Directory gefsyncted wurde. Ohne das kann nach Power-Loss der
    Rename verloren gehen, selbst wenn os.replace bereits returnt hat.

    In GitHub-Actions-Runnern (VMs) ist das Risiko gering, aber wenn
    netshield_common als Library in anderen Umgebungen (Baremetal,
    Container mit tmpfs-overlay) genutzt wird, ist es notwendig.

    Auf Windows nicht unterstuetzt – os.open auf Directory schlaegt fehl.
    Failure beim fsync wird geloggt aber nicht propagiert: der eigentliche
    Write ist bereits erfolgreich und weitergeleitete Exceptions wuerden
    die Aufrufer in unklarem Zustand zuruecklassen.
    """
    try:
        dir_fd = os.open(dir_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return  # z.B. Windows, oder Directory existiert nicht
    try:
        os.fsync(dir_fd)
    except OSError:
        # dir-fsync ist best-effort (nicht auf allen FS/Plattformen
        # verfuegbar); Fehler hier bewusst ignorieren.
        pass
    finally:
        os.close(dir_fd)

def safe_get_date(data, key, default="2000-01-01"):
    """Sicheres Auslesen eines Datumsstrings aus einem dict.

    Behandelt None-Werte, fehlende Keys und ungültige Formate.

    Returns:
        str: Datumsstring im Format YYYY-MM-DD
    """
    val = data.get(key)
    if not val or not isinstance(val, str):
        return default
    # Validierung
    try:
        datetime.strptime(val, "%Y-%m-%d")
        return val
    except (ValueError, TypeError):
        return default


def parse_date(date_str, default_str="2000-01-01"):
    """Parst einen Datumsstring zu datetime (UTC).

    Returns:
        datetime: UTC-datetime
    """
    try:
        return datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return datetime.strptime(default_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)


def check_local_feed_age(filepath, max_age_hours=48):
    """Prüft das Alter einer lokalen Feed-Datei anhand des Aktualisiert-Headers.

    Returns:
        float | None: Alter in Stunden oder None wenn nicht bestimmbar.
    """
    if not os.path.exists(filepath):
        return None
    try:
        with open(filepath, encoding="utf-8", errors="ignore") as f:
            header = f.read(4096)
        m = TIMESTAMP_RE.search(header)
        if not m:
            return None
        zone = m.group(2)
        tz = timezone.utc if zone == "UTC" else ZoneInfo("Europe/Berlin")
        file_dt = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M").replace(tzinfo=tz).astimezone(timezone.utc)
        age_h = (datetime.now(timezone.utc) - file_dt).total_seconds() / 3600
        if age_h > max_age_hours:
            msg = (f"{filepath} ist {age_h:.0f}h alt "
                   f"(letztes Update: {m.group(1)} {zone})")
            print(f"::warning ::{msg}")
            print(f"WARNUNG: {msg}")
        return age_h
    except Exception:
        return None


def sort_ips(ip_list):
    """Sortiert IPs/CIDRs numerisch (1.2.3.4 vor 10.0.0.1).

    FIX SORT-FALLBACK: Bei einer einzelnen korrupten Entry fiel die
    gesamte Liste auf lexikalischen Sort zurueck (4.7 Mio IPs waeren
    dann "10.0.0.1" vor "2.3.4.5" → Firewall-Diffs werden riesig).
    Jetzt: korrupte Entries werden per-Element abgefangen und an's
    Ende sortiert, der Rest bleibt numerisch.

    Returns:
        list[str]: Sortierte Liste.
    """
    def _numeric_key(e):
        try:
            parts = tuple(int(x) for x in e.split('/')[0].split('.'))
            if len(parts) != 4 or any(p > 255 or p < 0 for p in parts):
                # Ungueltige Entry: sortiert nach hinten, lexikalisch untereinander
                return (1, (256, 256, 256, 256), e)
            return (0, parts, e)
        except (ValueError, AttributeError, TypeError):
            return (1, (256, 256, 256, 256), str(e))

    try:
        return sorted(ip_list, key=_numeric_key)
    except Exception:
        # Absoluter Fallback (sollte nie triggern da _numeric_key selbst safe ist)
        return sorted(ip_list, key=str)


def write_ip_list(filepath, ips, header_lines=None, presorted=False):
    """Schreibt eine sortierte IP-Liste mit Header – atomar.

    Schreibt erst in eine temporäre Datei im selben Verzeichnis und
    benennt sie dann per os.replace() um. Damit bleibt die Zieldatei
    bei Crash/Kill/OOM garantiert in einem konsistenten Zustand:
    entweder kompletter alter Inhalt oder kompletter neuer Inhalt,
    niemals eine halb geschriebene Datei.

    Wichtig: tempfile im selben Verzeichnis, weil os.replace über
    Filesystem-Grenzen hinweg nicht atomar ist.

    Args:
        filepath: Zieldatei.
        ips: Iterable von IPs/CIDRs.
        header_lines: Liste von Kommentarzeilen (ohne #-Prefix).
        presorted: Bei True wird sort_ips() NICHT nochmal aufgerufen.
            FIX BUG-DOUBLE-SORT: Ohne diesen Parameter hat write_ip_list()
            IMMER per sort_ips() neu sortiert – auch wenn der Aufrufer die
            Liste bereits per schnellerem Key (z.B. socket.inet_aton statt
            sort_ips()' langsamerem String-Split+int()-Key) vorsortiert
            hatte. Gemessen: bei combined_threat_blacklist_ipv4.txt (7,3M
            IPs) + 2 Parts + active_blacklist kostete dieser unnoetige
            Re-Sort zusammen ca. 95s pro Lauf, komplett verschwendet, weil
            das Ergebnis identisch zur bereits sortierten Eingabe war.
            presorted=True setzen NUR wenn die Liste garantiert schon
            numerisch sortiert ist (z.B. via _ip_sort_key) – bei
            unsortierter Eingabe mit presorted=True wird KEINE Sortierung
            mehr durchgefuehrt und die Ausgabedatei waere fehlerhaft
            sortiert. Default bleibt False (altes, sicheres Verhalten).

    Returns:
        list[str]: Die geschriebene, sortierte Liste.
    """
    import tempfile
    # FIX MEM-WRITE-IP-LIST 2026-09-01: Bei presorted=True und bereits
    # materialisierter Liste NICHT noch einmal Millionen String-Referenzen
    # kopieren. Combined uebergibt hier bis zu ~9,8 Mio. IPs.
    if presorted and isinstance(ips, list):
        sorted_list = ips
    else:
        sorted_list = list(ips) if presorted else sort_ips(ips)
    target_dir = os.path.dirname(os.path.abspath(filepath)) or "."
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(filepath)}.",
        suffix=".tmp",
        dir=target_dir,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if header_lines:
                for line in header_lines:
                    f.write(f"# {line}\n")
                f.write("\n")
            # FIX MEM-WRITE-IP-LIST: kein riesiger Gesamt-Join-String.
            _WRITE_CHUNK = 100_000
            if sorted_list:
                for _i in range(0, len(sorted_list), _WRITE_CHUNK):
                    _chunk = sorted_list[_i:_i + _WRITE_CHUNK]
                    f.write("\n".join(_chunk))
                    f.write("\n")
            else:
                # Byte-Kompatibilitaet zum alten "\n".join([]) + "\n".
                f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, filepath)
        _fsync_dir(target_dir)  # FIX DIR-FSYNC
    except Exception:
        # Bei Fehler das tempfile wieder entfernen statt Leichen zu lassen
        try:
            os.unlink(tmp_path)
        except OSError:
            # Best-effort-Cleanup: schlaegt das Entfernen des tempfiles
            # fehl, wird das bewusst ignoriert. Der Originalfehler wird
            # unten via raise weitergereicht.
            pass
        raise
    return sorted_list


class SqliteSeenDB(_MutableMapping):
    """SQLite-gestuetzter Drop-in-Ersatz fuer den seen_db-Dict in
    update_combined_blacklist.yml.

    FIX MEM-SQLITE-2026-08-16: Ausgeloest durch den bestaetigten Swap-Befund
    vom 15./16.08.2026 (bis zu 17,47 Mio. Page-Swaps in einem einzigen Lauf,
    siehe FIX DIAG-MEMORY-2026-08-15 und FIX MEM-RECLAIM-2026-08-15 in
    update_combined_blacklist.yml). Ursache: seen_db.json wird komplett in
    einen verschachtelten Python-Dict (Dict aus Dicts mit Listen) geladen -
    bei ~9,1 Mio. Eintraegen springt der RSS beim Laden sofort auf ~14,5 GB
    und bleibt fuer die GESAMTE restliche Laufzeit (Update-Loop, Cleanup-
    Pass, Sortieren, Schreiben) so hoch, weil Python jedes Dict/jede Liste/
    jeden String als eigenes Objekt mit erheblichem Overhead haelt.

    Diese Klasse ersetzt den Python-Dict durch die persistente
    seen_db.sqlite3-Arbeitsdatenbank. Seit der SQLite-native-Migration vom
    01.09.2026 wird genau diese Datei aus Actions Cache bzw. GitHub Release
    restauriert, waehrend des Combined-Laufs direkt veraendert und danach
    wieder validiert/gecacht/released. seen_db.json bleibt nur als
    Kompatibilitaets-Export fuer noch nicht migrierte Leser bestehen. SQLite
    verwaltet Speicher ueber den Datei-/Seiten-Cache des Betriebssystems,
    nicht ueber Millionen Python-Objekte.

    WICHTIG fuer Aufrufer (siehe Kommentare an den beiden betroffenen
    Stellen in update_combined_blacklist.yml): __getitem__/get() geben bei
    jedem Aufruf ein FRISCHES Dict zurueck, KEINE lebende Referenz auf
    gespeicherte Daten wie beim eingebauten dict. Wer ein per get()/[]
    geholtes Entry-Dict in-place mutiert (z.B. entry["last"] = ...), MUSS
    es anschliessend explizit zurueckschreiben (db[ip] = entry), sonst geht
    die Aenderung stillschweigend verloren. Alle rein lesenden Zugriffe
    (Scoring-Loop, Cleanup-Pass-Filter) sind davon nicht betroffen.

    Unterstuetzt dieselben Operationen wie der vorherige Plain-Dict:
    db[ip], db.get(ip), ip in db, db[ip] = {...}, db.pop(ip, None),
    len(db), list(db.keys()), db.items() - via MutableMapping-Mixin,
    das aus den fuenf hier implementierten Kernmethoden automatisch
    get/pop/keys/items/values/update/__contains__ ableitet.
    """

    _COLUMNS = ("ip", "first", "last", "hq", "feeds", "hq_feed_names",
                "hq_feeds", "today_count", "today_hq", "days_seen",
                "auto_today_count")

    def __init__(self, db_path):
        self._path = db_path
        self._decode_feed_list = json.loads
        self._encode_feed_list = json.dumps
        self._conn = _sqlite3.connect(db_path)
        try:
            self._init_schema()
        except Exception:
            # FIX SQLITE-INIT-LEAK 01.09.2026 (Review-Fund Wartbarkeit):
            # Scheitert CREATE TABLE / ALTER TABLE (z.B. weil die Datei zwar
            # oeffenbar, aber keine gueltige SQLite-Datenbank ist), blieb die
            # frisch geoeffnete Verbindung offen und der Dateideskriptor
            # haengen. Die Aufrufer fangen den Fehler ab und probieren einen
            # anderen Pfad - unter Umstaenden dieselbe Datei erneut.
            try:
                self._conn.close()
            except _sqlite3.Error:
                # Sekundaerfehler beim Close bewusst ignoriert: die
                # eigentliche Ursache (Schema-Init fehlgeschlagen) wird
                # unten per raise ohnehin weitergereicht; ein Fehler hier
                # soll den Aufrufer nicht zusaetzlich verwirren.
                pass
            raise

    def _init_schema(self):
        # PERSISTENZ-/RAM-HINWEIS 2026-09-01: Diese Datei ist seit der
        # SQLite-native-Migration KEINE Scratch-Datei mehr, sondern der
        # persistente Combined-State. journal_mode=MEMORY war im ersten
        # produktiven SQLite-native-Combined-Lauf der groesste verbliebene
        # RAM-Treiber: bei ~8,55 Mio. Updates stieg RSS waehrend EINER grossen
        # Transaktion von ~3,7 auf ~6,9 GB, weil der Rollback-Journal im RAM
        # lag. TRUNCATE legt den Journal auf DISK ab; Combined committet
        # zusaetzlich in Batches. synchronous=OFF bleibt fuer den ephemeren
        # Runner bewusst aktiv. Cache/Release werden weiterhin nur nach
        # erfolgreichem Workflow + quick_check/Plausibilitaetsguard publiziert.
        self._conn.execute("PRAGMA synchronous=OFF")
        self._conn.execute("PRAGMA journal_mode=TRUNCATE")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS seen_db ("
            "ip TEXT PRIMARY KEY, first TEXT, last TEXT, hq INTEGER, "
            "feeds TEXT, hq_feed_names TEXT, hq_feeds INTEGER, "
            "today_count INTEGER, today_hq INTEGER, days_seen INTEGER, "
            "auto_today_count INTEGER)"
        )
        # Schema-Migration fuer bereits vorhandene persistente Snapshots.
        # ALTER TABLE ist idempotent ueber PRAGMA table_info abgesichert.
        _cols = {r[1] for r in self._conn.execute("PRAGMA table_info(seen_db)")}
        if "auto_today_count" not in _cols:
            self._conn.execute(
                "ALTER TABLE seen_db ADD COLUMN auto_today_count INTEGER")
        self._conn.commit()

    def _row_to_dict(self, row, *, decode_feeds=None):
        # Nur der Export verwendet einen Cache unveraenderlicher, sortierter
        # Tupel. Normale DB-Leser bekommen weiterhin eigene mutable Listen.
        if decode_feeds is None:
            decode_feeds = self._decode_feed_list
        (_ip, first, last, hq, feeds, hq_feed_names, hq_feeds,
         today_count, today_hq, days_seen, auto_today_count) = row
        entry = {
            "first": first,
            "last": last,
            "hq": coerce_bool(hq),
            "feeds": decode_feeds(feeds) if feeds else [],
            "hq_feed_names": decode_feeds(hq_feed_names) if hq_feed_names else [],
            "hq_feeds": hq_feeds,
            "today_count": today_count,
            "today_hq": coerce_bool(today_hq),
            "days_seen": days_seen,
        }
        # FIX AUTO-COUNT-JSON-BLOAT 31.08.2026: auto_today_count ist ein
        # transienter Kanal von auto_feed_discovery zu update_combined_blacklist
        # und existiert nur bei den wenigen IPs, die AFD in seinem letzten Lauf
        # angefasst hat. Wuerde der Key IMMER gesetzt, stuende in
        # seen_db.json bei ~9,5 Mio. Eintraegen ein "auto_today_count":null -
        # rund 24 Byte pro Eintrag, also gut 200 MB Zuwachs, plus zusaetzliche
        # gzip-Backup-Parts und Cache-Transfer. Der Key wird deshalb nur
        # ausgegeben, wenn er tatsaechlich belegt ist. Damit bleibt
        # export_json_atomic() formatgleich zu dem, was write_json_atomic()
        # vor der SQLite-Migration geschrieben hat. Leseseitig macht das
        # keinen Unterschied: update_combined_blacklist greift ueber
        # entry.pop("auto_today_count", None) mit Default darauf zu.
        if auto_today_count is not None:
            entry["auto_today_count"] = auto_today_count
        return entry

    def _dict_to_row(self, ip, d):
        # FIX MEM-SQLITE-2026-08-16: .get() mit Defaults statt direktem
        # Zugriff - manche Alt-Eintraege (siehe Update-Loop-Except-Zweig
        # "Korrupter seen_db-Eintrag") koennen unvollstaendige Dicts sein.
        # Fail-open statt KeyError, analog zum bisherigen dict-Verhalten
        # (fehlende Keys wurden dort auch nur ueber .get() abgefragt).
        return (
            ip,
            d.get("first"),
            d.get("last"),
            1 if coerce_bool(d.get("hq")) else 0,
            self._encode_feed_list(d.get("feeds") or []),
            self._encode_feed_list(d.get("hq_feed_names") or []),
            d.get("hq_feeds", 0),
            d.get("today_count", 0),
            1 if coerce_bool(d.get("today_hq")) else 0,
            d.get("days_seen", 0),
            d.get("auto_today_count"),
        )

    # SQL-Text einmal aufbauen statt zweimal pro IP im Combined-Ingest.
    _SELECT_ONE = "SELECT " + ", ".join(_COLUMNS) + " FROM seen_db WHERE ip = ?"
    _UPSERT = (
        "INSERT INTO seen_db (" + ", ".join(_COLUMNS) + ") "
        "VALUES (" + ",".join("?" * len(_COLUMNS)) + ") "
        "ON CONFLICT(ip) DO UPDATE SET "
        "first=excluded.first, last=excluded.last, hq=excluded.hq, "
        "feeds=excluded.feeds, hq_feed_names=excluded.hq_feed_names, "
        "hq_feeds=excluded.hq_feeds, today_count=excluded.today_count, "
        "today_hq=excluded.today_hq, days_seen=excluded.days_seen, "
        "auto_today_count=excluded.auto_today_count"
    )

    def set_feed_cache_enabled(self, enabled):
        """Begrenzter JSON-Cache nur fuer den Combined-Ingest.

        Keine IPs/DB-Zeilen cachen: Jeder Lookup liest weiterhin SQLite.
        Listen bleiben eigene mutable Objekte; Reihenfolge und JSON-Bytes
        bleiben erhalten. Sonderformen nutzen den bisherigen JSON-Pfad.
        Ausschalten gibt beide Caches vor Cleanup/Export wieder frei.
        """
        self._decode_feed_list = json.loads
        self._encode_feed_list = json.dumps
        if not enabled:
            return

        uncached = object()

        @_lru_cache(maxsize=4096)
        def decode(raw):
            value = json.loads(raw)
            if (type(value) is list and len(value) <= 256
                    and all(type(item) is str for item in value)):
                return tuple(value)
            return uncached

        def decode_list(raw):
            if type(raw) is str and len(raw) <= 8192:
                value = decode(raw)
                if value is not uncached:
                    return list(value)
            return json.loads(raw)

        @_lru_cache(maxsize=4096)
        def encode(values):
            return json.dumps(values)

        def encode_list(values):
            if (type(values) is list and len(values) <= 256
                    and all(type(item) is str for item in values)
                    and sum(map(len, values)) <= 8192):
                return encode(tuple(values))
            return json.dumps(values)

        self._decode_feed_list = decode_list
        self._encode_feed_list = encode_list

    def __getitem__(self, ip):
        cur = self._conn.execute(self._SELECT_ONE, (ip,))
        row = cur.fetchone()
        if row is None:
            raise KeyError(ip)
        return self._row_to_dict(row)

    def __setitem__(self, ip, value):
        if not isinstance(value, dict):
            raise TypeError(f"SqliteSeenDB[{ip!r}] erwartet ein dict, bekam {type(value)}")
        row = self._dict_to_row(ip, value)
        self._conn.execute(self._UPSERT, row)

    def __delitem__(self, ip):
        cur = self._conn.execute("DELETE FROM seen_db WHERE ip = ?", (ip,))
        if cur.rowcount == 0:
            raise KeyError(ip)

    def __iter__(self):
        cur = self._conn.execute("SELECT ip FROM seen_db")
        for (ip,) in cur:
            yield ip

    def __len__(self):
        return self._conn.execute("SELECT COUNT(*) FROM seen_db").fetchone()[0]

    def __contains__(self, ip):
        cur = self._conn.execute("SELECT 1 FROM seen_db WHERE ip = ? LIMIT 1", (ip,))
        return cur.fetchone() is not None

    def iter_scoring_rows(self, batch_size=100_000):
        """FIX PERF-SCORING-SQL (2026-08-29): Gestreamter Scan mit exakt den
        Werten, die der Scoring-Loop braucht - und nur denen.

        Gleiche Ausgangslage wie beim Cleanup-Pass (siehe
        iter_ip_first_last): Der Scoring-Loop lief ueber items(), das pro
        Zeile ein volles Dict baut - inklusive zwei json.loads() fuer feeds
        und hq_feed_names. Gebraucht wird davon aber nur die ANZAHL der
        Feeds, und die kann SQLite mit json_array_length() selbst zaehlen,
        in C statt in Python. hq_feed_names wird ueberhaupt nicht gebraucht.

        json_valid()/json_type() als Guard: Ist feeds kein gueltiges
        JSON-Array, liefert die Query -1 statt einen Fehler zu werfen. Die
        aufrufende Seite behandelt -1 als korrupten Eintrag und ueberspringt
        ihn - bewusst NICHT als feed_count=0 durchrechnen, denn eine IP mit
        hq=1 und frischem "last" erreicht auch ohne Feeds Confidence 100 und
        landet damit in active_blacklist_ipv4.txt. Genau das ist beim Test
        aufgefallen. Vorher waere ein solcher Eintrag gar nicht so weit
        gekommen: json.loads() in _row_to_dict() haette INNERHALB des
        items()-Generators geworfen und den ganzen Scoring-Loop abgebrochen.
        Der Cleanup-Pass raeumt solche Eintraege ohnehin vorher aus - das
        hier ist die zweite Linie.

        Rueckgabe je Zeile: (ip, first, last, hq, feed_count, today_count,
        days_seen).
        """
        cur = self._conn.execute(
            "SELECT ip, first, last, hq, "
            "  CASE WHEN feeds IS NULL OR feeds = '' THEN 0 "
            "       WHEN json_valid(feeds) AND json_type(feeds) = 'array' "
            "       THEN json_array_length(feeds) "
            "       ELSE -1 END, "
            "  today_count, days_seen "
            "FROM seen_db"
        )
        while True:
            rows = cur.fetchmany(batch_size)
            if not rows:
                break
            for row in rows:
                yield row

    def iter_ip_first_last(self, batch_size=100_000):
        """FIX PERF-CLEANUP-SQL (2026-08-29): Gestreamter Scan ueber NUR die
        drei Spalten, die der Cleanup-Pass fuer CIDR-/Whitelist-/Protected-
        Pruefung und die Ablauf-Entscheidung braucht.

        Hintergrund: Der Cleanup-Pass lief bisher ueber items(), das pro Zeile
        ein vollstaendiges Dict baut - inklusive ZWEI json.loads()-Aufrufen
        (feeds + hq_feed_names). Bei ~9,5 Mio. Eintraegen ist das der
        dominierende Kostenfaktor, obwohl die allermeisten Zeilen nach den
        ersten drei String-Vergleichen wieder verworfen werden. Gemessen an
        einer 9,5-Mio.-Testdatenbank: 54,0s mit vollem Dict-Bau gegenueber
        19,8s mit diesem Scan.

        Bewusst KEIN list() und kein Dict-Bau - reine Tupel aus dem
        Cursor-Batch. Loeschungen waehrend der Iteration sind wie bei items()
        nicht erlaubt (bulk_delete() gehoert nach die Schleife).
        """
        cur = self._conn.execute("SELECT ip, first, last FROM seen_db")
        while True:
            rows = cur.fetchmany(batch_size)
            if not rows:
                break
            for row in rows:
                yield row

    def iter_ip_first_last_feedcount(self, batch_size=100_000):
        """FIX WATCHLIST-DAILY-CAP (2026-08-31, Nutzerwunsch "einmal
        taeglich max. 2000 IPs ueber die 30-Tage-Regel entfernen, aber die
        'wirklich Muell-IPs' zuerst"): wie iter_ip_first_last(), zusaetzlich
        feed_count und hq_feeds je IP - noetig, damit der Cleanup-Pass in
        update_combined_blacklist.yml unter mehreren Ablauf-Kandidaten am
        selben Tag die schwaechsten zuerst auswaehlen kann, ohne "feeds"
        oder "hq_feed_names" per json.loads() in Python zu parsen (gleicher
        Performance-Grund wie bei iter_scoring_rows()).

        feed_count: wie bei iter_scoring_rows() per json_array_length()
        berechnet, -1 bei kaputtem/fehlendem JSON-Array (konservativ als
        "viele Feeds" NICHT werten - siehe Aufrufstelle).
        hq_feeds: eigene Spalte, kein JSON-Parsing noetig.

        Rueckgabe je Zeile: (ip, first, last, feed_count, hq_feeds).
        """
        cur = self._conn.execute(
            "SELECT ip, first, last, "
            "  CASE WHEN feeds IS NULL OR feeds = '' THEN 0 "
            "       WHEN json_valid(feeds) AND json_type(feeds) = 'array' "
            "       THEN json_array_length(feeds) "
            "       ELSE -1 END, "
            "  hq_feeds "
            "FROM seen_db"
        )
        while True:
            rows = cur.fetchmany(batch_size)
            if not rows:
                break
            for row in rows:
                yield row

    def select_aufnahme_kandidaten(self, mirror_feeds=None):
        """FIX PERF-CLEANUP-SQL (2026-08-29): Liefert genau die Eintraege, die
        der Cleanup-Pass fuer den Aufnahme-Filter bzw. die Korrupt-Erkennung
        in Python weiterverarbeiten muss - also die, bei denen "feeds"
        tatsaechlich geparst werden muss.

        Die Bedingung ist die SQL-Entsprechung von:
            not isinstance(feeds, list)
            or not (len(feeds) >= 2 or hq or "auto_feed_discovery" in feeds)

        json_valid()/json_type() bilden den isinstance-Check ab: ein
        feeds-Wert, der kein JSON-Array ist (None, Zahl, Objekt, kaputter
        String), faellt hier heraus und wird von der aufrufenden Seite
        explizit nach hq behandelt: Nicht-HQ kann als korrupt verworfen
        werden, HQ wird konservativ behalten. Ohne diesen Guard wuerde
        json_array_length() bei kaputtem JSON einen Fehler werfen.

        Das LIKE '%auto_feed_discovery%' ist bewusst grob: Es darf hoechstens
        ZU VIELE Kandidaten liefern (ein Feed-Name, der die Zeichenkette als
        Teilstring enthaelt), niemals zu wenige. Die aufrufende Seite prueft
        anschliessend exakt mit "auto_feed_discovery" in feeds weiter, das
        Endergebnis ist also identisch zur bisherigen Python-Logik.

        Rueckgabe: Liste von (ip, feeds_json_string, hq).

        FIX HQ-ADMISSION-SQLITE 2026-09-01:
        hq wird absichtlich mitgeliefert. Die SQL-Vorauswahl benutzt hq zwar
        bereits, aber bei NULL/kaputtem feeds muss die Python-Nachpruefung
        dieselbe Bedingung noch einmal kennen. Sonst koennte eine hq=1-IP
        mit beschaedigter feeds-Spalte still als "zu wenig Feeds" verworfen
        werden.

        FIX HQ-NULL-PROPAGATION 01.09.2026 (Review-Fund NIEDRIG):
        COALESCE(hq, 0) statt nacktem hq. In SQLite ergibt
        NOT (0 OR NULL OR 0) den Wert NULL, nicht 1 - eine Zeile mit
        hq IS NULL und nur einem Feed fiel dadurch komplett aus der
        Kandidatenauswahl und umging den Aufnahmefilter still. Das war
        fail-open (Eintrag blieb erhalten, kein Datenverlust), aber
        semantisch inkonsistent zur Python-Referenzlogik, die None wie
        False behandelt. _dict_to_row() schreibt zwar immer 0/1; ein
        Fremdschreiber oder ein per Hand reparierter Snapshot kann NULL
        aber sehr wohl enthalten.

        FIX MIRROR-FAMILY (2026-11-29): Optional ``mirror_feeds`` (Feed-Namen,
        die laut compute_mirror_families() Spiegel eines anderen Feeds sind).
        Nicht-HQ-Eintraege, deren feeds einen dieser Namen enthalten, kommen
        zusaetzlich in die Auswahl - auch mit 2+ Feed-NAMEN, denn zwei
        Spiegel derselben Liste sind keine Kreuzbestaetigung. Die aufrufende
        Seite zaehlt dann Familien statt Namen. Ohne mirror_feeds bleibt die
        Auswahl exakt wie bisher.
        """
        sql = ("SELECT ip, feeds, hq FROM seen_db "
               "WHERE feeds IS NULL "
               "   OR NOT json_valid(feeds) "
               "   OR json_type(feeds) <> 'array' "
               "   OR NOT (json_array_length(feeds) >= 2 "
               "           OR COALESCE(hq, 0) "
               "           OR feeds LIKE '%auto_feed_discovery%')")
        params = []
        if mirror_feeds:
            names = sorted(set(mirror_feeds))
            ph = ",".join("?" * len(names))
            sql += ("   OR (NOT COALESCE(hq, 0) "
                    "       AND feeds NOT LIKE '%auto_feed_discovery%' "
                    "       AND EXISTS (SELECT 1 FROM json_each("
                    "           CASE WHEN json_valid(seen_db.feeds) "
                    "                 AND json_type(seen_db.feeds) = 'array' "
                    "                THEN seen_db.feeds ELSE '[]' END) "
                    f"           WHERE value IN ({ph})))")
            params = names
        return self._conn.execute(sql, params).fetchall()

    def items(self, batch_size=50_000):
        """FIX MEM-SQLITE-PERF-2026-08-16: Ueberschreibt das generische
        MutableMapping-Mixin-Verhalten. Der geerbte ItemsView.__iter__
        wuerde "for key in self: yield (key, self[key])" tun - das ist
        EINE SQL-Query pro Schluessel, bei ~9 Mio. Eintraegen also 9 Mio.
        Einzel-Roundtrips. Live gemessen im ersten SQLite-Lauf: Scoring-
        Loop (nutzt db.items()) brauchte dadurch 155,6s CPU statt vorher
        29,6s CPU mit Plain-Dict - der Swap-Vorteil dieses ganzen Umbaus
        waere so grossenteils durch neue Query-Overhead-Kosten wieder
        aufgefressen worden.
        Diese Methode macht stattdessen EINE gestreamte SELECT-Abfrage mit
        fetchmany()-Batches und yieldet (ip, dict)-Paare direkt daraus -
        weiterhin lazy/generatorbasiert (kein list(), keine Materialisierung
        aller 9 Mio. Eintraege gleichzeitig als Python-Dicts), aber ohne den
        Pro-Zeile-Query-Overhead. Sicher fuer Aufrufer, die waehrend der
        Iteration NICHT gleichzeitig in dieselbe db schreiben/loeschen
        (Scoring-Loop und Cleanup-Pass tun das nicht - Loeschungen dort
        sind ueber _to_drop/bulk_delete() bewusst auf NACH der Schleife
        verschoben, exakt aus diesem Grund).
        """
        cur = self._conn.execute(
            "SELECT " + ", ".join(self._COLUMNS) + " FROM seen_db")
        while True:
            rows = cur.fetchmany(batch_size)
            if not rows:
                return
            for row in rows:
                yield row[0], self._row_to_dict(row)

    def bulk_import(self, plain_dict, batch_size=100_000):
        """Einmaliger Massen-Import aus einem bestehenden Plain-Dict
        (z.B. frisch aus json.load()). Nutzt executemany statt einzelner
        __setitem__-Aufrufe - deutlich schneller fuer Millionen Zeilen.
        Committet in Batches, damit die Transaktion nicht unbegrenzt
        waechst (SQLite haelt uncommittete Aenderungen im journal_mode=
        MEMORY-Fall selbst im RAM - ohne Batching wuerde der Import den
        RAM-Vorteil dieser ganzen Klasse fuer sich selbst wieder auffressen).
        """
        _batch = []
        _n = 0
        for ip, entry in plain_dict.items():
            if not isinstance(entry, dict):
                continue
            _batch.append(self._dict_to_row(ip, entry))
            if len(_batch) >= batch_size:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO seen_db (" + ", ".join(self._COLUMNS) + ") "
                    "VALUES (" + ",".join("?" * len(self._COLUMNS)) + ")", _batch)
                self._conn.commit()
                _n += len(_batch)
                _batch = []
        if _batch:
            self._conn.executemany(
                "INSERT OR REPLACE INTO seen_db (" + ", ".join(self._COLUMNS) + ") "
                "VALUES (" + ",".join("?" * len(self._COLUMNS)) + ")", _batch)
            self._conn.commit()
            _n += len(_batch)
        return _n

    class _ByteLimitedReader:
        """FIX MEM-SQLITE-STREAM-2026-08-16: Zaehlt gelesene Bytes eines
        binaeren Datei-/Stream-Objekts mit und bricht mit ValueError ab,
        sobald ein Limit ueberschritten wird. Ersatz fuer die bisherige
        Zip-Bomben-Bremse (die bei komplettem Read in eine Variable pruefte
        "len(_raw) > LIMIT") - beim Streaming gibt es kein "_raw" mehr, das
        man nachtraeglich pruefen koennte, also wird waehrend des Lesens
        mitgezaehlt. Reicht für ijson, das nur .read(n) auf dem
        uebergebenen Objekt aufruft.
        """
        def __init__(self, fileobj, limit_bytes):
            self._f = fileobj
            self._limit = limit_bytes
            self._read = 0

        def read(self, n=-1):
            chunk = self._f.read(n)
            self._read += len(chunk)
            if self._read > self._limit:
                raise ValueError(
                    f"Stream > {self._limit / 1024 / 1024:.0f} MB "
                    f"(moegliche zip-Bombe), abgebrochen")
            return chunk

    def import_from_json_streaming(self, fileobj, size_limit_bytes=None, batch_size=50_000):
        """FIX MEM-SQLITE-STREAM-2026-08-16: Ausgeloest durch die Frage
        "was, wenn seen_db.json weiter waechst und irgendwann selbst der
        KURZE json.load()-Ladeschritt die 16-GB-Runner-Grenze sprengt?"
        (der bisherige "seen_db nach SQLite ueberfuehrt"-Schritt hatte
        einen Peak-RSS-Ausschlag von +14,5 GB, live gemessen am
        15./16.08.2026 - kurz, aber real, und waechst mit seen_db weiter).

        Liest fileobj (ein binaeres Datei-/Stream-Objekt, z.B. open(path,
        "rb") ODER ein bereits geoeffneter gzip.GzipFile-Stream) mit ijson
        inkrementell und schreibt die Eintraege in Batches direkt in diese
        SQLite-Instanz - OHNE jemals den kompletten Inhalt als Plain-Dict
        im Python-Speicher zu materialisieren. Getestet an 2 Mio. Eintraegen
        (391 MB JSON): RSS-Zuwachs +1 MB statt +1685 MB beim alten
        json.load()+bulk_import()-Weg, dabei sogar ~35% schneller (ein
        Durchlauf statt zwei - kein separater Parse-Schritt gefolgt von
        einem separaten Umwandlungs-Schritt mehr).

        ijson ist eine Drittanbieter-Bibliothek (nicht Python-Standard-
        bibliothek) - bewusst LOKAL importiert statt am Dateianfang, damit
        die anderen 5 Workflows (false_positive_checker, score_decay_monitor,
        update_confidence_blacklist, auto_feed_discovery,
        seen_db_expiry_forecast), die netshield_common.py ebenfalls
        importieren, aber diese Methode nie aufrufen, NICHT durch einen
        fehlenden ijson-Import brechen.

        size_limit_bytes: optionale Obergrenze fuer gelesene (bei gzip:
        DEKOMPRIMIERTE) Bytes - Streaming-Aequivalent zum bisherigen
        "_raw = f.read(LIMIT+1); if len(_raw) > LIMIT: raise"-Zip-Bomben-
        Schutz, siehe _ByteLimitedReader oben.

        Wirft dieselben Fehlertypen wie der bisherige Code bei Korruption
        (ijson.JSONError bei kaputtem JSON, ValueError bei Limit-
        Ueberschreitung) - die aufrufende Stelle faengt Exception bereits
        ab und faellt auf den bestehenden Backup-Restore-Pfad zurueck,
        das Verhalten bei Korruption bleibt also identisch zum
        json.load()-Weg.
        """
        import ijson as _ijson
        _reader = self._ByteLimitedReader(fileobj, size_limit_bytes) if size_limit_bytes else fileobj
        _n = 0
        _batch = []
        for ip, entry in _ijson.kvitems(_reader, ""):
            if not isinstance(entry, dict):
                continue
            _batch.append(self._dict_to_row(ip, entry))
            if len(_batch) >= batch_size:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO seen_db (" + ", ".join(self._COLUMNS) + ") "
                    "VALUES (" + ",".join("?" * len(self._COLUMNS)) + ")", _batch)
                self._conn.commit()
                _n += len(_batch)
                _batch = []
        if _batch:
            self._conn.executemany(
                "INSERT OR REPLACE INTO seen_db (" + ", ".join(self._COLUMNS) + ") "
                "VALUES (" + ",".join("?" * len(self._COLUMNS)) + ")", _batch)
            self._conn.commit()
            _n += len(_batch)
        return _n

    def bulk_delete(self, ips):
        """Massen-Loeschung (Cleanup-Pass sammelt zu loeschende IPs vorher
        in einer Liste - eine executemany-Transaktion statt Hunderttausende
        einzelner db.pop()-Aufrufe mit je eigenem SQL-Roundtrip)."""
        self._conn.executemany(
            "DELETE FROM seen_db WHERE ip = ?", ((ip,) for ip in ips))
        self.commit()

    def commit(self):
        self._conn.commit()

    def close(self):
        # FIX MEM-SQLITE-2026-08-16 / CodeQL py/empty-except (Alert #20):
        # Best-effort-Schliessen. Absichtlich stumm statt zu propagieren,
        # damit ein rein kosmetisches Close-Problem nicht den
        # DIAG-Block/Report-Schritt am Skriptende zum Scheitern bringt.
        #
        # KORREKTUR 01.09.2026 (Review-Fund Wartbarkeit): Der urspruengliche
        # Kommentar sprach hier noch von einer "Scratch-Datenbank", die
        # "ohnehin mit dem ephemeren Runner stirbt". Das gilt seit der
        # SQLite-native-Migration NICHT mehr - die Datei IST der persistente
        # Combined-State und wird nach dem Lauf gecacht und als Release-Asset
        # hochgeladen. Der Aufruf ist trotzdem unkritisch, aber aus einem
        # anderen Grund: alle Schreibvorgaenge sind zu diesem Zeitpunkt
        # bereits committet (Rest-Batch vor dem Cleanup, bulk_delete am Ende
        # des Cleanup-Passes), und die Publish-Steps validieren die Datei
        # anschliessend nochmals per PRAGMA quick_check.
        try:
            self._conn.close()
        except _sqlite3.Error:
            pass

    def export_json_atomic(self, filepath, batch_size=50_000):
        """Schreibt den kompletten Inhalt als JSON-Datei, byte-kompatibel
        zu dem, was write_json_atomic(filepath, plain_dict, separators=
        (",", ":")) vorher erzeugt haette - aber GESTREAMT direkt aus
        SQLite-Cursor-Batches, OHNE jemals den kompletten Inhalt als
        Plain-Dict im Python-Speicher zu materialisieren. Das ist der
        Punkt, an dem der eigentliche RAM-Vorteil dieser Klasse verpufft
        waere, wenn man stattdessen erst wieder alles einsammeln und dann
        json.dump() aufrufen wuerde. Atomizitaet identisch zu
        write_json_atomic (tmp-Datei im selben Verzeichnis + fsync +
        os.replace + _fsync_dir), damit ein Runner-Crash waehrend des
        Schreibens weiterhin nie eine halb geschriebene seen_db.json
        hinterlaesst.
        """
        # Viele IPs haben dieselben Feed-Kombinationen. Pro Export begrenzt
        # cachen: JSON-Parsing und Sortierung nur bei einem Cache-Miss.
        # Tupel verhindern, dass eine Zeile den Cache einer anderen mutiert.
        @_lru_cache(maxsize=4096)
        def _sorted_feeds(raw):
            return tuple(sorted(json.loads(raw)))

        target_dir = os.path.dirname(os.path.abspath(filepath)) or "."
        os.makedirs(target_dir, exist_ok=True)
        fd, tmp_path = _tempfile.mkstemp(
            prefix=f".{os.path.basename(filepath)}.", suffix=".tmp", dir=target_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("{")
                cur = self._conn.execute(
                    "SELECT " + ", ".join(self._COLUMNS) + " FROM seen_db")
                _first = True
                while True:
                    rows = cur.fetchmany(batch_size)
                    if not rows:
                        break
                    # Ein Encoder-Aufruf pro begrenztem Batch statt pro IP.
                    # Dict-Reihenfolge, Feldreihenfolge und JSON-Optionen bleiben
                    # identisch; der komplette Datenbestand bleibt auf Disk.
                    _entries = {}
                    for row in rows:
                        entry = self._row_to_dict(row, decode_feeds=_sorted_feeds)
                        # FIX MEM-SQLITE-2026-08-16: feeds/hq_feed_names hier
                        # sortieren statt in einem separaten vorgelagerten
                        # Full-DB-Sweep (wie es der Plain-Dict-Vorgaenger tat,
                        # siehe FIX PERF-LAZYSORT-Kommentare in
                        # update_combined_blacklist.yml). export_json_atomic
                        # liest ohnehin JEDE Zeile genau einmal - Sortieren
                        # hier kostet keinen zusaetzlichen DB-Zugriff, waehrend
                        # ein eigener Sweep bei SQLite-Backing einen teuren
                        # Get+Set-Roundtrip PRO IP bedeuten wuerde (bei ~9 Mio.
                        # heute beruehrten IPs spuerbar, siehe Kommentar an der
                        # entfernten Schleife im Workflow). Reine Kosmetik fuer
                        # Byte-Stabilitaet der Ausgabe - beeinflusst keine
                        # Scoring-/Cleanup-Logik, die liest feeds nur ueber
                        # len()/Set-Operationen, nie ordnungsabhaengig.
                        _entries[row[0]] = entry
                    if not _first:
                        f.write(",")
                    _first = False
                    f.write(json.dumps(_entries, separators=(",", ":"))[1:-1])
                    del _entries
                f.write("}")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, filepath)
            _fsync_dir(target_dir)
        except Exception:
            # FIX MEM-SQLITE-2026-08-16 / CodeQL py/empty-except (Alert #21):
            # Identisches Muster wie in write_json_atomic() weiter unten -
            # Best-effort-Cleanup: schlaegt das Entfernen des tempfiles
            # fehl, wird das bewusst ignoriert. Der Originalfehler wird
            # unten via raise weitergereicht, geht also nicht verloren.
            try:
                os.unlink(tmp_path)
            except OSError:
                # Best-effort-Cleanup: schlaegt das Entfernen des tempfiles
                # fehl, wird das bewusst ignoriert - der Originalfehler wird
                # oben per raise ohnehin weitergereicht.
                pass
            raise


def write_json_atomic(filepath, data, **dump_kwargs):
    """Schreibt JSON atomar: tmp-Datei + fsync + os.replace.

    Verhindert korrupte seen_db.json bei Runner-OOM/SIGKILL/Timeout.
    Ohne diesen Fix bleibt bei Crash eine halb geschriebene Datei zurück,
    die der naechste Run als korrupt erkennt und ignoriert → Leerungsschutz
    greift → kein Update.

    Args:
        filepath: Zieldatei.
        data: JSON-serialisierbares Objekt.
        **dump_kwargs: An json.dump weitergereicht (z.B. separators, indent).
    """
    import tempfile
    target_dir = os.path.dirname(os.path.abspath(filepath)) or "."
    # FIX SUBDIR-MKDIR: analog write_text_atomic – Unterordner-Ziele anlegen.
    os.makedirs(target_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(filepath)}.",
        suffix=".tmp",
        dir=target_dir,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, **dump_kwargs)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, filepath)
        _fsync_dir(target_dir)  # FIX DIR-FSYNC
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            # Best-effort-Cleanup: schlaegt das Entfernen des tempfiles
            # fehl, wird das bewusst ignoriert. Der Originalfehler wird
            # unten via raise weitergereicht.
            pass
        raise


def write_text_atomic(filepath, content):
    """Schreibt einen Text atomar (tempfile + fsync + os.replace).

    Fuer Faelle wo weder write_ip_list (erwartet Iterable von IPs + Header)
    noch write_json_atomic passt – z.B. Firewall-Blocklisten mit
    Meta-Kommentaren je Zeile, Reports usw.

    Args:
        filepath: Zieldatei.
        content: Kompletter Text-Inhalt als String.
    """
    import tempfile
    target_dir = os.path.dirname(os.path.abspath(filepath)) or "."
    # FIX SUBDIR-MKDIR: Zielverzeichnis bei Bedarf anlegen, damit Schreibziele
    # in Unterordnern (z.B. reports/, logs/, geo_enriched/) nicht an
    # mkstemp(dir=...) scheitern. Fuer target_dir="." ein No-op.
    os.makedirs(target_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(filepath)}.",
        suffix=".tmp",
        dir=target_dir,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, filepath)
        _fsync_dir(target_dir)  # FIX DIR-FSYNC
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            # Best-effort-Cleanup: schlaegt das Entfernen des tempfiles
            # fehl, wird das bewusst ignoriert. Der Originalfehler wird
            # unten via raise weitergereicht.
            pass
        raise

def concatenate_files_atomic(filepath, source_paths, chunk_size=1024 * 1024):
    """Fuegt vorhandene Dateien speicherschonend und atomar zusammen.

    Die Quelldateien werden in der angegebenen Reihenfolge blockweise in
    eine temporaere Datei im Zielverzeichnis kopiert. Erst nachdem alle
    Bytes geschrieben und per fsync() dauerhaft gesichert wurden, ersetzt
    os.replace() die Zieldatei atomar. Damit kann auch eine grosse Combined-
    Liste aus ihren kanonischen Parts rekonstruiert werden, ohne den gesamten
    Inhalt gleichzeitig in den Arbeitsspeicher zu laden.

    Die Funktion fuehrt eine bytegenaue Verkettung aus und fuegt selbst keine
    zusaetzlichen Zeilenumbrueche ein. Die Part-Dateien muessen daher – wie
    von write_ip_list() garantiert – mit einem Zeilenumbruch enden.

    Args:
        filepath: Zieldatei.
        source_paths: Iterable der Quelldateien in gewuenschter Reihenfolge.
        chunk_size: Groesse der Kopierbloecke in Bytes (Standard: 1 MiB).

    Returns:
        int: Anzahl der geschriebenen Bytes.
    """
    import tempfile

    if not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size muss eine positive Ganzzahl sein")

    sources = [os.fspath(path) for path in source_paths]
    if not sources:
        raise ValueError("source_paths darf nicht leer sein")

    target_path = os.fspath(filepath)
    target_abs = os.path.abspath(target_path)
    for source in sources:
        if os.path.abspath(source) == target_abs:
            raise ValueError("Zieldatei darf nicht zugleich Quelldatei sein")

    target_dir = os.path.dirname(target_abs) or "."
    os.makedirs(target_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(target_path)}.",
        suffix=".tmp",
        dir=target_dir,
    )

    bytes_written = 0
    try:
        with os.fdopen(fd, "wb") as out_file:
            for source in sources:
                with open(source, "rb") as in_file:
                    while True:
                        chunk = in_file.read(chunk_size)
                        if not chunk:
                            break
                        out_file.write(chunk)
                        bytes_written += len(chunk)
            out_file.flush()
            os.fsync(out_file.fileno())
        os.replace(tmp_path, target_path)
        _fsync_dir(target_dir)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            # Best-effort-Cleanup: schlaegt das Entfernen des tempfiles
            # fehl, wird das bewusst ignoriert. Der Originalfehler wird
            # unten via raise weitergereicht.
            pass
        raise

    return bytes_written

# ═══════════════════════════════════════════════════════════════
# Auto-Discovered Feeds: Schema- und URL-Validierung
# ═══════════════════════════════════════════════════════════════

def validate_auto_feeds(auto_data):
    """Filtert auto_discovered_feeds.json-Eintraege auf safe Schema + URL.

    Hintergrund (FIX BUG-AUTOFEEDS-VALIDATE): Vorher las
    update_combined_blacklist die Datei direkt mit
    ``auto_data.get("feeds", [])`` ohne Schema-/URL-Pruefung. Risiko:
    Ein Angreifer mit Repo-Schreibrechten konnte malicious URLs in
    den Feed-Loop einschmuggeln, ohne den Code-Review-Pfad ueber
    SOURCES zu durchlaufen. fetch_url's SSRF-Schutz blockt zwar
    localhost/RFC1918, aber externe Angreifer-URLs mit boeswilligen
    IP-Listen waeren durch.

    Akzeptiert:
        - dict-Root mit "feeds"-Liste
        - pro Eintrag: dict mit string-keys "name" und "url"
        - URL muss http:// oder https:// sein

    Args:
        auto_data: Geparstes JSON aus auto_discovered_feeds.json.

    Returns:
        tuple[list[dict], int]: (akzeptierte_feeds, anzahl_verworfen).
            Jeder akzeptierte Feed ist {"name":..., "url":..., "file":...}.
            "file" (Datei-Pfad im Repo, fuer is_bot_detector_feed_name()
            gedacht) wird durchgereicht wenn vorhanden und str, sonst "".
            Kein Sicherheitsmerkmal – nur Metadaten fuer die Namens-/Pfad-
            Heuristik, wird nirgends gefetcht oder ausgefuehrt.

    Raises:
        ValueError: Wenn Root nicht dict oder feeds nicht list ist
                    (= grundsaetzlich kaputtes Schema, kein partieller
                    Restore moeglich).
    """
    if not isinstance(auto_data, dict):
        raise ValueError(
            f"auto_discovered_feeds Root ist {type(auto_data).__name__}, "
            f"erwartet dict")
    raw_feeds = auto_data.get("feeds", [])
    if not isinstance(raw_feeds, list):
        raise ValueError(
            f"auto_discovered_feeds 'feeds' ist {type(raw_feeds).__name__}, "
            f"erwartet list")
    accepted = []
    rejected = 0
    for feed in raw_feeds:
        if not isinstance(feed, dict):
            rejected += 1
            continue
        name = feed.get("name")
        url = feed.get("url")
        if not isinstance(name, str) or not isinstance(url, str):
            rejected += 1
            continue
        if not (url.startswith("https://") or url.startswith("http://")):
            rejected += 1
            continue
        # FIX BUG-AUTOFEEDS-CTRL: Control-Zeichen in URLs explizit ablehnen.
        # \n, \r, \t und andere C0-Controls (ord < 0x20) sowie DEL (0x7F)
        # haben in einer http(s)-URL nichts verloren. urllib faengt das
        # heute mit "InvalidURL: nonnumeric port" ab, aber:
        #   - die Diagnose passiert erst beim Fetch (spaeter, schwerer zu
        #     finden), nicht beim Schema-Check
        #   - kommt mal ein anderer Fetcher (requests, httpx) zum Einsatz,
        #     der CRLF nicht out-of-the-box rejected, ist der Schutz weg
        # Explizit hier ablehnen = Defense-in-Depth konsistent zu den
        # anderen Schema-Checks oben.
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
            rejected += 1
            continue
        _file = feed.get("file")
        if not isinstance(_file, str):
            _file = ""
        accepted.append({"name": name, "url": url, "file": _file})
    return accepted, rejected
