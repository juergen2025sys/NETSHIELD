"""FIX MIRROR-FAMILY (2026-11-29): Spiegel derselben Liste duerfen sich in
der Aufnahme-Warteliste nicht gegenseitig bestaetigen."""
import json
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from netshield_common import compute_mirror_families, count_feed_families  # noqa: E402


def _matrix(feeds):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE hits (ip TEXT NOT NULL, feed TEXT NOT NULL, "
                 "is_hq INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (ip, feed)) WITHOUT ROWID")
    for name, ips in feeds.items():
        conn.executemany("INSERT OR IGNORE INTO hits(ip, feed) VALUES (?, ?)",
                         [(ip, name) for ip in ips])
    return conn


def _ips(start, count):
    out = []
    for i in range(start, start + count):
        out.append(f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}")
    return out


class MirrorFamilyTests(unittest.TestCase):
    def test_identische_kopie_wird_eine_familie(self):
        base = _ips(0, 5000)
        conn = _matrix({"original": base, "kopie": list(base), "fremd": _ips(100000, 5000)})
        fam, groups = compute_mirror_families(conn, table="hits")
        self.assertEqual(groups, [["kopie", "original"]])
        self.assertEqual(count_feed_families(["original", "kopie"], fam), 1)
        self.assertEqual(count_feed_families(["original", "fremd"], fam), 2)

    def test_teilmenge_mit_genug_groesse_zaehlt_mit(self):
        alle = _ips(0, 8000)
        conn = _matrix({"anb_all": alle, "anb_stale": alle[:5000], "anb_recent": alle[5000:]})
        fam, _ = compute_mirror_families(conn, table="hits")
        self.assertEqual(fam["anb_stale"], fam["anb_all"])
        self.assertEqual(fam["anb_recent"], fam["anb_all"])
        # recent und stale sind disjunkt, aber ueber "all" transitiv eine Quelle
        self.assertEqual(count_feed_families(["anb_recent", "anb_stale", "anb_all"], fam), 1)

    def test_fremde_teillisten_einer_sammelliste_bleiben_getrennt(self):
        sammel = _ips(0, 10000)
        conn = _matrix({"sammel_liste": sammel, "blocklist_de": sammel[:4000],
                        "abuseipdb_7d": sammel[4000:8000]})
        fam, groups = compute_mirror_families(conn, table="hits")
        self.assertEqual(groups, [])
        self.assertEqual(count_feed_families(["blocklist_de", "abuseipdb_7d", "sammel_liste"], fam), 3)

    def test_kleiner_feed_im_riesen_aggregator_bleibt_eigenstaendig(self):
        gross = _ips(0, 40000)
        conn = _matrix({"aggregator": gross, "klein": gross[:3000]})
        fam, groups = compute_mirror_families(conn, table="hits")
        self.assertEqual(groups, [])
        self.assertEqual(count_feed_families(["aggregator", "klein"], fam), 2)

    def test_teilweise_ueberlappung_ist_keine_familie(self):
        a = _ips(0, 6000)
        b = _ips(3000, 6000)  # 50 % gemeinsam
        conn = _matrix({"a": a, "b": b})
        _, groups = compute_mirror_families(conn, table="hits")
        self.assertEqual(groups, [])

    def test_ohne_familien_bleibt_alte_zaehlung(self):
        self.assertEqual(count_feed_families(["x", "y"], {}), 2)
        self.assertEqual(count_feed_families({"x": "2026-11-29", "y": "2026-11-28"}, {"x": "x", "y": "x"}), 1)


class SelectAufnahmeKandidatenMirrorTests(unittest.TestCase):
    def test_spiegel_ip_wird_wieder_geprueft(self):
        from netshield_common import SqliteSeenDB
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            db = SqliteSeenDB(os.path.join(td, "seen.sqlite3"))
            self.addCleanup(db.close)
            for ip, feeds, hq in (("10.0.0.1", ["original", "kopie"], 0),
                                  ("10.0.0.2", ["a", "b"], 0),
                                  ("10.0.0.3", ["original", "kopie"], 1)):
                db._conn.execute(
                    "INSERT INTO seen_db(ip,first,last,hq,feeds,hq_feed_names,hq_feeds,"
                    "today_count,today_hq,days_seen,auto_today_count) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (ip, "2026-11-29", "2026-11-29", hq, json.dumps(feeds), "[]",
                     hq, 2, hq, 1, None))
            db._conn.commit()
            ohne = [r[0] for r in db.select_aufnahme_kandidaten()]
            mit = [r[0] for r in db.select_aufnahme_kandidaten(mirror_feeds={"original", "kopie"})]
            self.assertEqual(ohne, [])
            self.assertEqual(mit, ["10.0.0.1"])
            feeds = json.loads(db.select_aufnahme_kandidaten(mirror_feeds={"kopie"})[0][1])
            self.assertEqual(sorted(feeds), ["kopie", "original"])


if __name__ == "__main__":
    unittest.main()
