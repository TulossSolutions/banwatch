import io
import json
import re
import signal
import socket
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from banwatch_core import cli, config, database, monitoring, report_delivery, signatures, utils
from banwatch_core.detector import DetectorEngine
from banwatch_core.firewall import Firewall


class BotRdnsTests(unittest.TestCase):
    def setUp(self):
        utils._BOT_RDNS_CACHE.clear()

    def test_verified_googlebot_passes_and_caches(self):
        line = '66.249.66.1 - - [01/Jan/2027:12:00:00 +0000] "GET / HTTP/1.1" 404 10 "-" "Googlebot/2.1"'
        with patch("banwatch_core.utils.socket.gethostbyaddr", return_value=("crawl-66-249-66-1.googlebot.com", [], ["66.249.66.1"])) as gethost, \
             patch("banwatch_core.utils.socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("66.249.66.1", 0))]) as getaddr:
            self.assertTrue(utils.verify_known_bot("66.249.66.1", line, verify_rdns=True))
            self.assertTrue(utils.verify_known_bot("66.249.66.1", line, verify_rdns=True))
            gethost.assert_called_once()
            getaddr.assert_called_once()

    def test_spoofed_googlebot_is_rejected(self):
        line = '203.0.113.55 - - [01/Jan/2027:12:00:00 +0000] "GET /.env HTTP/1.1" 403 10 "-" "Googlebot/2.1"'
        with patch("banwatch_core.utils.socket.gethostbyaddr", return_value=("evil.example.com", [], ["203.0.113.55"])):
            self.assertFalse(utils.verify_known_bot("203.0.113.55", line, verify_rdns=True))

    def test_spoofed_forward_mismatch_is_rejected(self):
        line = '203.0.113.56 - - [01/Jan/2027:12:00:00 +0000] "GET /.env HTTP/1.1" 403 10 "-" "Googlebot/2.1"'
        with patch("banwatch_core.utils.socket.gethostbyaddr", return_value=("fake.googlebot.com", [], ["203.0.113.56"])), \
             patch("banwatch_core.utils.socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("66.249.66.1", 0))]):
            self.assertFalse(utils.verify_known_bot("203.0.113.56", line, verify_rdns=True))

    def test_legacy_unverified_mode_allows_ua(self):
        line = '203.0.113.57 - - [01/Jan/2027:12:00:00 +0000] "GET /.env HTTP/1.1" 403 10 "-" "Googlebot/2.1"'
        self.assertTrue(utils.verify_known_bot("203.0.113.57", line, verify_rdns=False))


class IPv6Tests(unittest.TestCase):
    def test_validate_allowlist_and_private_ipv6(self):
        self.assertEqual(utils.validate_ip("2001:0db8::0001"), "2001:db8::1")
        self.assertTrue(utils.is_ipv6("2001:db8::1"))
        self.assertFalse(utils.is_ipv6("203.0.113.1"))
        self.assertTrue(utils.is_private_ip("::1"))
        self.assertTrue(utils.is_private_ip("fe80::1"))
        self.assertTrue(utils.is_private_ip("fc00::1"))
        self.assertFalse(utils.is_private_ip("2606:2800:220:1:248:1893:25c8:1946"))
        cfg = {"allowlist": utils.normalize_allowlist(["2001:db8::/32", "192.0.2.0/24"])}
        self.assertTrue(utils.is_allowed_ip("2001:db8::42", cfg))
        self.assertFalse(utils.is_allowed_ip("2606:2800:220:1:248:1893:25c8:1946", cfg))
        self.assertTrue(utils.is_allowed_ip("192.0.2.10", cfg))

    def test_signatures_match_ipv6_and_ignore_timestamps(self):
        ssh_re = re.compile(signatures.SERVICE_SIGNATURES["ssh"]["patterns"][0]["pattern"], re.IGNORECASE)
        for sample in ("2001:db8::dead:beef", "2001:db8::", "::1", "2606:2800:220:1:248:1893:25c8:1946"):
            m = ssh_re.search(f"Jan 01 12:00:00 host sshd[123]: Failed password for root from {sample} port 22 ssh2")
            self.assertIsNotNone(m, sample)
            self.assertEqual(m.group("ip"), sample)

        no_match = ssh_re.search("Jan 01 12:00:00 host sshd[123]: Failed password for root from 12:00:00 port 22 ssh2")
        self.assertIsNone(no_match)

        web_rule = signatures.SERVICE_SIGNATURES["web"]["patterns"][5]["pattern"]
        web_re = re.compile(web_rule, re.IGNORECASE)
        wm = web_re.search('2606:2800:220:1:248:1893:25c8:1946 - - [01/Jan/2027:12:00:00 +0000] "GET /.env HTTP/1.1" 404 12 "-" "curl"')
        self.assertIsNotNone(wm)
        self.assertEqual(wm.group("ip"), "2606:2800:220:1:248:1893:25c8:1946")

    def test_firewall_ip6tables_block_and_mixed_reconcile(self):
        fw = Firewall("iptables")
        with patch.object(fw, "_run", side_effect=[1, 0]) as run:
            self.assertTrue(fw.block("2001:db8::1"))
        self.assertEqual(run.call_args_list[0].args[0][0], "ip6tables")
        self.assertEqual(run.call_args_list[1].args[0], ["ip6tables", "-I", "INPUT", "1", "-s", "2001:db8::1", "-j", "DROP"])

        calls = []

        def fake_sub(args, **kwargs):
            calls.append(args)
            if args[0] == "iptables-save":
                return Mock(returncode=0, stdout="", stderr="")
            if args[0] == "ip6tables-save":
                return Mock(returncode=0, stdout="", stderr="")
            if args[0] in ("iptables-restore", "ip6tables-restore"):
                return Mock(returncode=0, stdout="", stderr="")
            return Mock(returncode=0, stdout="", stderr="")

        with patch("banwatch_core.firewall.subprocess.run", side_effect=fake_sub):
            res = fw.reconcile(["203.0.113.1", "2001:db8::1"])
        self.assertTrue(any(c[0] == "iptables-restore" for c in calls))
        self.assertTrue(any(c[0] == "ip6tables-restore" for c in calls))
        self.assertEqual(res["expected"], 2)


class DockerForwardFirewallTests(unittest.TestCase):
    def test_iptables_docker_user_block_and_unblock(self):
        fw = Firewall("iptables", block_forward=True)
        run_calls = []

        def fake_run(args, quiet=False):
            run_calls.append(args)
            if args[:3] == ["iptables", "-L", "DOCKER-USER"]:
                return 0
            if args[:2] == ["iptables", "-C"]:
                return 1
            return 0

        with patch.object(fw, "_run", side_effect=fake_run):
            self.assertTrue(fw.block("203.0.113.10"))

        self.assertIn(["iptables", "-I", "INPUT", "1", "-s", "203.0.113.10", "-j", "DROP"], run_calls)
        self.assertIn(["iptables", "-I", "DOCKER-USER", "1", "-s", "203.0.113.10", "-j", "DROP"], run_calls)

    def test_nftables_forward_chain_created(self):
        fw = Firewall("nftables", block_forward=True)
        run_calls = []

        def fake_run(args, quiet=False):
            run_calls.append(args)
            return 0

        with patch.object(fw, "_run", side_effect=fake_run), patch(
            "banwatch_core.firewall.subprocess.run",
            return_value=Mock(returncode=0, stdout=json.dumps({"nftables": []}), stderr=""),
        ):
            fw._nft_base(include_v6=False)

        self.assertTrue(any("banwatch_forward" in c and "forward" in " ".join(c) for c in run_calls))
        self.assertIn(
            ["nft", "add", "rule", "inet", "banwatch", "banwatch_forward", "ip saddr @banned counter drop"],
            run_calls,
        )


class CloudflareFirewallTests(unittest.TestCase):
    def setUp(self):
        self.cf = {"api_token": "tok", "zone_id": "zone123", "mode": "block"}
        self.fw = Firewall("cloudflare", cloudflare=self.cf)

    def test_block_duplicate_and_unblock(self):
        with patch.object(self.fw, "_cf_request", return_value={"success": True}) as req:
            self.assertTrue(self.fw.block("203.0.113.9"))
            self.assertEqual(req.call_args.args[0], "POST")
            self.assertEqual(req.call_args.args[2]["configuration"], {"target": "ip", "value": "203.0.113.9"})

        with patch.object(self.fw, "_cf_request", return_value={"success": False, "errors": [{"code": 10009, "message": "duplicate"}]}):
            self.assertTrue(self.fw.block("203.0.113.9"))

        def fake_unblock(method, url, payload=None):
            if method == "GET":
                return {"success": True, "result": [{"id": "rule1"}]}
            if method == "DELETE":
                return {"success": True}
            raise AssertionError(method)

        with patch.object(self.fw, "_cf_request", side_effect=fake_unblock) as req:
            self.assertTrue(self.fw.unblock("203.0.113.9"))
            self.assertTrue(req.call_args_list[1].args[1].endswith("/rule1"))

    def test_list_pagination_and_reconcile(self):
        def fake_req(method, url, payload=None):
            if method == "GET" and re.search(r"[?&]page=1(?:&|$)", url):
                return {
                    "success": True,
                    "result": [{"configuration": {"value": "203.0.113.1"}}],
                    "result_info": {"total_pages": 2},
                }
            if method == "GET" and re.search(r"[?&]page=2(?:&|$)", url):
                return {
                    "success": True,
                    "result": [{"configuration": {"value": "203.0.113.2"}}],
                    "result_info": {"total_pages": 2},
                }
            if method == "POST":
                return {"success": True}
            raise AssertionError(f"unexpected {method} {url}")

        with patch.object(self.fw, "_cf_request", side_effect=fake_req):
            listed = self.fw._listed_rule_ips()
        self.assertEqual(listed, {"203.0.113.1", "203.0.113.2"})

    def test_config_requires_cloudflare_block(self):
        with self.assertRaises(ValueError):
            config.validate_config({"firewall": "cloudflare"})
        validated = config.validate_config({"firewall": "cloudflare", "cloudflare": self.cf})
        self.assertEqual(validated["cloudflare"]["zone_id"], "zone123")


class DetectorAdvancedTests(unittest.TestCase):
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

    def test_service_overrides_threshold(self):
        cfg = config.validate_config(
            {
                "services": ["ssh", "web"],
                "firewall": "iptables",
                "threshold": 10,
                "service_overrides": {"ssh": {"threshold": 3}},
            }
        )
        fw = Mock(block=Mock(return_value=True))
        engine = DetectorEngine(cfg, self.db, fw)
        engine._analyze("ssh", "Jan 01 12:00:00 h sshd[1]: Failed password for root from 93.184.216.20 port 22")
        engine._analyze("web", '93.184.216.21 - - [01/Jan/2027:12:00:00 +0000] "GET /.env HTTP/1.1" 404 1 "-" "curl"')
        self.assertTrue(self.db.is_quarantined("93.184.216.20"))
        self.assertFalse(self.db.is_quarantined("93.184.216.21"))

    def test_realtime_ban_alert_and_cooldown(self):
        cfg = config.validate_config(
            {
                "services": ["ssh"],
                "firewall": "iptables",
                "notify_on_ban": True,
                "ban_alert_cooldown": 60,
                "webhooks": [{"type": "generic", "url": "https://example.com/hook"}],
            }
        )
        fw = Mock(block=Mock(return_value=True))
        engine = DetectorEngine(cfg, self.db, fw)
        sent = []
        done = threading.Event()

        def fake_alert(c, ip, service, reason, suppressed=0):
            sent.append((ip, service, suppressed))
            done.set()
            return True

        with patch("banwatch_core.detector.send_ban_alert", side_effect=fake_alert):
            engine._maybe_notify_ban("203.0.113.30", "ssh", "r1")
            engine._maybe_notify_ban("203.0.113.31", "ssh", "r2")
            self.assertTrue(done.wait(timeout=2))
            self.assertEqual(len(sent), 1)
            self.assertEqual(engine._suppressed_alerts, 1)
            engine._last_alert_at = time.time() - 120
            done.clear()
            engine._maybe_notify_ban("203.0.113.32", "ssh", "r3")
            self.assertTrue(done.wait(timeout=2))
            self.assertEqual(sent[1], ("203.0.113.32", "ssh", 1))

    def test_send_ban_alert_calls_webhooks(self):
        cfg = {"report_hostname": "srv1", "webhooks": [{"type": "slack", "url": "https://example.com"}]}
        with patch("banwatch_core.report_delivery.send_webhooks", return_value=True) as sw:
            self.assertTrue(report_delivery.send_ban_alert(cfg, "203.0.113.1", "ssh", "6 score", suppressed=2))
        text = sw.call_args.args[1]
        self.assertIn("srv1", text)
        self.assertIn("203.0.113.1", text)
        self.assertIn("+2 more during cooldown", text)

    def test_journald_passthrough_and_scan_existing(self):
        self.assertEqual(config.expand_log_paths(["journald:ssh.service"]), ["journald:ssh.service"])
        cfg = config.validate_config(
            {
                "services": ["ssh"],
                "log_paths": {"ssh": ["journald:ssh.service"]},
                "firewall": "iptables",
                "threshold": 3,
            }
        )
        fw = Mock(block=Mock(return_value=True))
        engine = DetectorEngine(cfg, self.db, fw)
        fake_proc = Mock()
        fake_proc.stdout = io.StringIO("Jan 01 12:00:00 h sshd[1]: Failed password for root from 93.184.216.40 port 22\n")
        fake_proc.wait.return_value = 0
        with patch("banwatch_core.detector.subprocess.Popen", return_value=fake_proc) as popen:
            stats = engine.scan_existing()
        popen.assert_called_once()
        self.assertEqual(stats, {"lines": 1, "new_bans": 1})

    def test_refresh_watchers_and_reload(self):
        log_a = self.root / "a_access.log"
        log_a.write_text("")
        pattern = str(self.root / "*_access.log")
        cfg = config.validate_config({"services": ["web"], "log_paths": {"web": [pattern]}, "firewall": "iptables"})
        engine = DetectorEngine(cfg, self.db, Mock())
        started = []
        done = threading.Event()

        def fake_tail(svc, path):
            started.append((svc, path))
            done.set()

        with patch.object(engine, "_tail", side_effect=fake_tail):
            engine.refresh_watchers()
            self.assertTrue(done.wait(timeout=2))
            self.assertEqual(started, [("web", str(log_a))])
            log_b = self.root / "b_access.log"
            log_b.write_text("")
            engine.tracker["93.184.216.99"] = [(time.time(), 1)]
            new_cfg = config.validate_config({"services": ["web"], "log_paths": {"web": [pattern]}, "firewall": "iptables", "threshold": 9})
            done.clear()
            engine.reload(new_cfg)
            self.assertTrue(done.wait(timeout=2))
            for t in engine.threads:
                t.join(timeout=2)
            self.assertEqual(started, [("web", str(log_a)), ("web", str(log_b))])
            self.assertIn("93.184.216.99", engine.tracker)
            self.assertEqual(engine.cfg["threshold"], 9)


class CliAndPrometheusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg_path = self.root / "config.json"
        self.pid_path = self.root / "banwatch.pid"
        for target, key, value in [
            (database, "DB_FILE", self.root / "banwatch.db"),
            (database, "ensure_dirs", lambda: None),
            (config, "CONFIG_FILE", self.cfg_path),
            (config, "ensure_dirs", lambda: None),
            (cli, "PID_FILE", self.pid_path),
        ]:
            p = patch.object(target, key, value)
            p.start()
            self.addCleanup(p.stop)
        config.save_config({"services": ["ssh"], "firewall": "iptables"})

    def test_cli_ban_status_json_and_allowlist_auto_release(self):
        fw = Mock(block=Mock(return_value=True), unblock=Mock(return_value=True))
        with patch.object(cli, "sudo_check"), patch.object(cli, "_make_firewall", return_value=fw):
            cli.cmd_ban("203.0.113.70", service="manual", duration=3600, reason="test")
            fw.block.assert_called_once_with("203.0.113.70")

            buf = io.StringIO()
            with redirect_stdout(buf):
                cli.cmd_status(active_only=True, show_all=True, as_json=True)
            data = json.loads(buf.getvalue())
            self.assertEqual(len(data["bans"]), 1)
            self.assertEqual(data["bans"][0]["ip"], "203.0.113.70")

            cli.cmd_allowlist("add", "203.0.113.64/26")
            fw.unblock.assert_called_once_with("203.0.113.70")
            db = database.BanwatchDB()
            self.addCleanup(lambda: db.conn.close())
            self.assertFalse(db.is_quarantined("203.0.113.70"))

    def test_cli_reload_sends_sighup(self):
        self.pid_path.write_text("4242")
        fake_sighup = getattr(signal, "SIGHUP", 1)
        with patch.object(cli, "sudo_check"), \
             patch.object(cli.signal, "SIGHUP", fake_sighup, create=True), \
             patch.object(cli.os, "kill") as kill:
            cli.cmd_reload()
            kill.assert_called_once_with(4242, fake_sighup)

    def test_prometheus_metrics_export(self):
        db = database.BanwatchDB()
        self.addCleanup(lambda: db.conn.close())
        db.quarantine("203.0.113.80", "ssh", "test", ban_duration=3600)
        detector = Mock(health_snapshot=Mock(return_value={"ssh:/var/log/auth.log": {"state": "reading", "errors": 2}}))
        out = self.root / "metrics" / "banwatch.prom"
        monitoring.write_prometheus_metrics(out, db, detector, {"services": ["ssh"]})
        content = out.read_text(encoding="utf-8")
        self.assertIn("banwatch_up 1", content)
        self.assertIn("banwatch_bans_active 1", content)
        self.assertIn('banwatch_bans_by_service{service="ssh",state="active"} 1', content)
        self.assertIn('banwatch_reader_healthy{service="ssh",path="/var/log/auth.log"} 1', content)
        self.assertIn('banwatch_reader_errors_total{service="ssh",path="/var/log/auth.log"} 2', content)


if __name__ == "__main__":
    unittest.main()
