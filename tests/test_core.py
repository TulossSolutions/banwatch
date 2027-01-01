import json
import sqlite3
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

from banwatch_core import config, daemon, database, utils
from banwatch_core.detector import DetectorEngine
from banwatch_core.firewall import Firewall


class FirewallCoreTests(unittest.TestCase):
    def test_nft_base_is_idempotent_when_rule_exists(self):
        fw = Firewall("nftables")
        match = {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                "right": "@banned",
            }
        }
        table_json = json.dumps(
            {
                "nftables": [
                    {"set": {"name": "banned", "elem": []}},
                    {"chain": {"name": "banwatch_input", "hook": "input"}},
                    {"rule": {"chain": "banwatch_input", "expr": [match, {"drop": None}]}},
                ]
            }
        )
        run_cmds = []

        def fake_run(args, quiet=False):
            run_cmds.append(args)
            return 0

        with patch.object(fw, "_run", side_effect=fake_run), patch(
            "banwatch_core.firewall.subprocess.run",
            return_value=Mock(returncode=0, stdout=table_json, stderr=""),
        ):
            fw._nft_base()

        add_rules = [c for c in run_cmds if c[:3] == ["nft", "add", "rule"]]
        self.assertEqual(add_rules, [])

    def test_nft_base_adds_rule_when_missing(self):
        fw = Firewall("nftables")
        run_cmds = []

        def fake_run(args, quiet=False):
            run_cmds.append(args)
            return 0

        with patch.object(fw, "_run", side_effect=fake_run), patch(
            "banwatch_core.firewall.subprocess.run",
            return_value=Mock(returncode=0, stdout=json.dumps({"nftables": []}), stderr=""),
        ):
            fw._nft_base()

        add_rules = [c for c in run_cmds if c[:3] == ["nft", "add", "rule"]]
        self.assertEqual(
            add_rules,
            [["nft", "add", "rule", "inet", "banwatch", "banwatch_input", "ip saddr @banned counter drop"]],
        )

    def test_nft_contains_uses_exact_ip_match(self):
        fw = Firewall("nftables")
        output = "table inet banwatch {\n\tset banned {\n\t\telements = { 1.2.3.40, 21.2.3.4 }\n\t}\n}\n"
        with patch(
            "banwatch_core.firewall.subprocess.run",
            return_value=Mock(returncode=0, stdout=output, stderr=""),
        ):
            self.assertFalse(fw._nft_contains("1.2.3.4"))
            self.assertTrue(fw._nft_contains("1.2.3.40"))
            self.assertTrue(fw._nft_contains("21.2.3.4"))


class DetectorCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for target, key, value in [
            (database, "DB_FILE", self.root / "banwatch.db"),
            (database, "ensure_dirs", lambda: None),
        ]:
            p = patch.object(target, key, value)
            p.start()
            self.addCleanup(p.stop)
        self.db = database.BanwatchDB()
        self.addCleanup(lambda: self.db.conn.close())

    def test_concurrent_track_attempt_blocks_only_once(self):
        cfg = config.validate_config(
            {"services": ["web"], "firewall": "iptables", "threshold": 1, "window": 300}
        )
        fw = Mock()

        def slow_block(ip):
            time.sleep(0.05)
            return True

        fw.block.side_effect = slow_block
        engine = DetectorEngine(cfg, self.db, fw)
        barrier = threading.Barrier(4)

        def worker():
            barrier.wait()
            engine._track_attempt("203.0.113.10", "web", "line", 3, "rule")

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        fw.block.assert_called_once_with("203.0.113.10")
        self.assertTrue(self.db.is_quarantined("203.0.113.10"))
        self.assertNotIn("203.0.113.10", engine.tracker)

    def test_tracker_prunes_stale_entries(self):
        cfg = config.validate_config(
            {"services": ["web"], "firewall": "iptables", "threshold": 5, "window": 60}
        )
        fw = Mock()
        fw.block.return_value = True
        engine = DetectorEngine(cfg, self.db, fw)
        now = time.time()
        engine.tracker["203.0.113.50"] = [(now - 120, 1)]
        engine.tracker["203.0.113.51"] = [(now - 10, 1)]
        engine._last_tracker_prune = now - 61
        engine._track_attempt("203.0.113.52", "web", "line", 1)
        self.assertNotIn("203.0.113.50", engine.tracker)
        self.assertIn("203.0.113.51", engine.tracker)
        self.assertIn("203.0.113.52", engine.tracker)

    def test_allow_known_bots_only_applies_to_web(self):
        cfg = config.validate_config(
            {
                "services": ["web", "ssh"],
                "firewall": "iptables",
                "threshold": 10,
                "allow_known_bots": True,
                "verify_bots_rdns": True,
            }
        )
        fw = Mock()
        engine = DetectorEngine(cfg, self.db, fw)
        web_line_ok = '93.184.216.1 - - [31/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 403 123 "-" "Googlebot/2.1"'
        web_line_spoof = '93.184.216.3 - - [31/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 403 123 "-" "Googlebot/2.1"'
        ssh_line = "Dec 31 12:00:00 host sshd[123]: Invalid user googlebot from 93.184.216.2 port 55555"

        def fake_rdns(ip, line, verify_rdns=True):
            return ip == "93.184.216.1"

        with patch("banwatch_core.detector.verify_known_bot", side_effect=fake_rdns):
            engine._analyze("web", web_line_ok)
            engine._analyze("web", web_line_spoof)
            engine._analyze("ssh", ssh_line)
        self.assertNotIn("93.184.216.1", engine.tracker)
        self.assertIn("93.184.216.3", engine.tracker)
        self.assertIn("93.184.216.2", engine.tracker)

    def test_expand_log_paths_and_scan_existing_use_globs(self):
        site_a = self.root / "a_access.log"
        site_b = self.root / "b_access.log"
        site_a.write_text('93.184.216.20 - - [31/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 10 "-" "curl"\n')
        site_b.write_text('93.184.216.21 - - [31/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 10 "-" "curl"\n')
        pattern = str(self.root / "*_access.log")
        self.assertEqual(config.expand_log_paths([pattern]), sorted([str(site_a), str(site_b)]))
        missing = str(self.root / "*_missing.log")
        self.assertEqual(config.expand_log_paths([missing]), [missing])

        cfg = config.validate_config(
            {
                "services": ["web"],
                "log_paths": {"web": [pattern]},
                "firewall": "iptables",
                "threshold": 3,
            }
        )
        fw = Mock()
        fw.block.return_value = True
        engine = DetectorEngine(cfg, self.db, fw)
        stats = engine.scan_existing()
        self.assertEqual(stats, {"lines": 2, "new_bans": 2})

    def test_web_rule_ignores_plain_404_but_matches_401_403_and_probes(self):
        cfg = config.validate_config(
            {"services": ["web"], "firewall": "iptables", "threshold": 10}
        )
        fw = Mock()
        engine = DetectorEngine(cfg, self.db, fw)
        engine._analyze("web", '93.184.216.30 - - [31/Dec/2026:12:00:00 +0000] "GET /favicon.ico HTTP/1.1" 404 123 "-" "Mozilla/5.0"')
        self.assertNotIn("93.184.216.30", engine.tracker)

        engine._analyze("web", '93.184.216.31 - - [31/Dec/2026:12:00:00 +0000] "GET /admin HTTP/1.1" 401 123 "-" "Mozilla/5.0"')
        engine._analyze("web", '93.184.216.32 - - [31/Dec/2026:12:00:00 +0000] "GET /secret HTTP/1.1" 403 123 "-" "Mozilla/5.0"')
        engine._analyze("web", '93.184.216.33 - - [31/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 123 "-" "Mozilla/5.0"')
        engine._analyze("web", '93.184.216.34 - - [31/Dec/2026:12:00:00 +0000] "GET /?q=union%20select%201 HTTP/1.1" 200 123 "-" "Mozilla/5.0"')
        for ip in ("93.184.216.31", "93.184.216.32", "93.184.216.33", "93.184.216.34"):
            self.assertIn(ip, engine.tracker)

    def test_high_severity_web_rule_not_shadowed_by_403_status_rule(self):
        cfg = config.validate_config(
            {"services": ["web"], "firewall": "iptables", "threshold": 3}
        )
        fw = Mock()
        fw.block.return_value = True
        engine = DetectorEngine(cfg, self.db, fw)
        engine._analyze("web", '93.184.216.40 - - [31/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 403 123 "-" "curl/8.0"')
        fw.block.assert_called_once_with("93.184.216.40")
        self.assertTrue(self.db.is_quarantined("93.184.216.40"))


class UtilsAndDaemonCoreTests(unittest.TestCase):
    def test_is_private_ip_includes_cgnat_tailscale(self):
        for ip in ("100.64.0.1", "100.127.255.254", "10.0.0.1", "127.0.0.1", "169.254.1.1"):
            self.assertTrue(utils.is_private_ip(ip), ip)
        self.assertFalse(utils.is_private_ip("93.184.216.34"))

    def test_acquire_lock_does_not_truncate_existing_pid_file(self):
        with tempfile.TemporaryDirectory() as folder:
            pid_path = Path(folder) / "banwatch.pid"
            pid_path.write_text("12345")
            with patch.object(daemon, "PID_FILE", pid_path), patch.object(daemon, "fcntl", None):
                fd = daemon._acquire_lock()
                self.assertIsNotNone(fd)
                fd.close()
            self.assertEqual(pid_path.read_text(), "12345")


class DatabaseCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for target, key, value in [
            (database, "DB_FILE", self.root / "banwatch.db"),
            (database, "ensure_dirs", lambda: None),
        ]:
            p = patch.object(target, key, value)
            p.start()
            self.addCleanup(p.stop)

    def test_banned_until_epoch_expiry_and_legacy_migration(self):
        db_path = self.root / "banwatch.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "CREATE TABLE bans (ip TEXT PRIMARY KEY, service TEXT, reason TEXT, first_seen TEXT, last_seen TEXT, attempts INTEGER, status TEXT, banned_until TEXT)"
        )
        conn.execute(
            "CREATE TABLE attacks (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, service TEXT, pattern TEXT, line TEXT, timestamp TEXT)"
        )
        past_iso = (datetime.now() - timedelta(hours=2)).isoformat()
        conn.execute(
            "INSERT INTO bans VALUES ('203.0.113.1','ssh','old',?,?,1,'quarantined',?)",
            (past_iso, past_iso, past_iso),
        )
        conn.commit()
        conn.close()

        db = database.BanwatchDB()
        self.addCleanup(lambda: db.conn.close())
        migrated = db.conn.execute("SELECT banned_until_at FROM bans WHERE ip='203.0.113.1'").fetchone()[0]
        self.assertIsNotNone(migrated)
        self.assertEqual(db.get_expired(), ["203.0.113.1"])

        db.quarantine("203.0.113.2", "web", "future", ban_duration=3600)
        self.assertEqual(db.get_expired(), ["203.0.113.1"])

    def test_prune_old_attacks_only_deletes_older_than_cutoff(self):
        db = database.BanwatchDB()
        self.addCleanup(lambda: db.conn.close())
        now = 1_700_000_000.0
        old_ts = now - 100 * 86400
        recent_ts = now - 10 * 86400
        db.conn.execute(
            "INSERT INTO attacks (ip, service, pattern, line, timestamp, occurred_at) VALUES (?,?,?,?,?,?)",
            ("203.0.113.1", "web", "p", "old", "2023-01-01T00:00:00", old_ts),
        )
        db.conn.execute(
            "INSERT INTO attacks (ip, service, pattern, line, timestamp, occurred_at) VALUES (?,?,?,?,?,?)",
            ("203.0.113.2", "web", "p", "recent", "2023-11-01T00:00:00", recent_ts),
        )
        db.conn.commit()

        self.assertEqual(db.prune_old_attacks(0, now=now), 0)
        self.assertEqual(db.prune_old_attacks(90, now=now), 1)
        remaining = [r[0] for r in db.conn.execute("SELECT ip FROM attacks").fetchall()]
        self.assertEqual(remaining, ["203.0.113.2"])


if __name__ == "__main__":
    unittest.main()
