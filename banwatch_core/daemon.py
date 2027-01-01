import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path

from .config import load_config
from .database import BanwatchDB
from .detector import DetectorEngine
from .firewall import Firewall
from .paths import PID_FILE, REPORT_DIR
from .reporter import Reporter
from .monitoring import write_health, write_prometheus_metrics
from .utils import sudo_check

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX dev environments
    fcntl = None


class Daemon:
    def __init__(self, cfg=None):
        self.cfg = cfg or load_config()
        self.db = BanwatchDB()
        self.fw = Firewall(
            self.cfg["firewall"],
            dry_run=self.cfg.get("dry_run", False),
            block_forward=self.cfg.get("block_forward", False),
            cloudflare=self.cfg.get("cloudflare"),
        )
        self.detector = DetectorEngine(self.cfg, self.db, self.fw)
        self.reporter = Reporter(self.db, self.cfg)
        self._shutdown = threading.Event()
        self._reload_requested = threading.Event()

    def handle_reload(self):
        """Reload config.json and rules.json without dropping in-memory state."""
        try:
            new_cfg = load_config()
        except Exception as exc:
            logging.error("Config reload failed; keeping active configuration: %s", exc)
            return False
        self.cfg = new_cfg
        self.fw = Firewall(
            self.cfg["firewall"],
            dry_run=self.cfg.get("dry_run", False),
            block_forward=self.cfg.get("block_forward", False),
            cloudflare=self.cfg.get("cloudflare"),
        )
        self.detector.fw = self.fw
        self.detector.reload(self.cfg)
        self.reporter = Reporter(self.db, self.cfg)
        logging.info("BanWatch configuration and rules reloaded.")
        return True

    def run(self):
        PID_FILE.write_text(str(os.getpid()))
        try:
            PID_FILE.chmod(0o644)
        except OSError:
            pass

        signal.signal(signal.SIGTERM, lambda signum, frame: self.shutdown())
        signal.signal(signal.SIGINT, lambda signum, frame: self.shutdown())
        if hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, lambda signum, frame: self._reload_requested.set())

        log_path = REPORT_DIR / "banwatch.log"
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
            handlers=[
                logging.FileHandler(log_path),
                logging.StreamHandler(sys.stdout),
            ],
        )

        logging.info("BanWatch daemon starting...")
        logging.info(f"   Services: {', '.join(self.cfg['services'])}")
        logging.info(f"   Firewall: {self.cfg['firewall']}")
        logging.info(f"   Threshold: {self.cfg['threshold']} score in {self.cfg['window']}s")
        if self.cfg.get("dry_run"):
            logging.warning("DRY RUN MODE: detections are logged but no firewall rules are applied")

        self._prepare_firewall()
        self.detector.start()

        self.db.next_report_due(self.reporter.scope, self.reporter.interval, time.time())
        try:
            pruned = self.db.prune_old_attacks(self.cfg.get("attack_retention_days", 90))
            if pruned:
                logging.info("Pruned %s old attack event(s)", pruned)
        except Exception:
            logging.exception("Could not prune old attack events")
        next_health_check = 0
        next_expiry_check = time.time() + 30
        next_prune_check = time.time() + 86400
        next_glob_refresh = time.time() + 300

        try:
            while not self._shutdown.is_set():
                time.sleep(1)
                if self._reload_requested.is_set():
                    self._reload_requested.clear()
                    self.handle_reload()
                if time.time() >= next_glob_refresh:
                    try:
                        self.detector.refresh_watchers()
                    except Exception:
                        logging.exception("Could not refresh log watchers")
                    next_glob_refresh = time.time() + 300
                if time.time() >= next_expiry_check:
                    self._expire_due_bans()
                    next_expiry_check = time.time() + 30
                if time.time() >= next_prune_check:
                    try:
                        pruned = self.db.prune_old_attacks(self.cfg.get("attack_retention_days", 90))
                        if pruned:
                            logging.info("Pruned %s old attack event(s)", pruned)
                    except Exception:
                        logging.exception("Could not prune old attack events")
                    next_prune_check = time.time() + 86400
                if time.time() >= next_health_check:
                    try:
                        write_health(self.detector)
                        prom_path = self.cfg.get("prometheus_metrics_path")
                        if prom_path:
                            write_prometheus_metrics(prom_path, self.db, self.detector, self.cfg)
                        self.reporter.run_scheduled()
                    except Exception:
                        logging.exception('Could not update report health or schedule')
                    next_health_check = time.time() + 30
        except KeyboardInterrupt:
            pass
        finally:
            self.detector.stop()
            if PID_FILE.exists():
                PID_FILE.unlink()
            logging.info("BanWatch daemon stopped.")

    def shutdown(self):
        self._shutdown.set()

    def _prepare_firewall(self):
        self._expire_due_bans()
        self._reconcile_firewall()

    def _reconcile_firewall(self):
        result = self.fw.reconcile(self.db.get_active_ips())
        if result['status'] == 'detection only':
            return
        if result['status'] == 'rules found':
            logging.info(
                'Firewall reconciliation complete: %s/%s active rules present (%s restored)',
                result['present'], result['expected'], result['restored'],
            )
        else:
            logging.error(
                'Firewall reconciliation incomplete: %s/%s active rules present (%s missing)',
                result['present'], result['expected'], result['missing'],
            )

    def _expire_due_bans(self):
        """Unblock quarantined IPs whose ban duration has elapsed (repeat offenders are re-banned with escalation)."""
        if self.cfg.get('dry_run') or self.cfg.get('firewall') == 'none':
            return
        for ip in self.db.get_expired():
            if self.fw.unblock(ip):
                self.db.mark_expired(ip)
                logging.info(f"Ban expired, unblocked {ip}")


def _acquire_lock():
    """Atomically claim the daemon via flock on the PID file without truncating it."""
    try:
        fd = os.fdopen(os.open(PID_FILE, os.O_CREAT | os.O_RDWR, 0o644), "r+")
    except OSError:
        print("Could not open PID file.")
        return None

    if fcntl is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fd.close()
            return None

    return fd


def start_daemon(dry_run: bool = False):
    sudo_check()
    cfg = load_config()
    if dry_run:
        cfg["dry_run"] = True
    if not cfg.get("services"):
        print("Not configured. Run: sudo banwatch setup")
        sys.exit(1)

    lock_fd = _acquire_lock()
    if lock_fd is None:
        msg = ""
        try:
            msg = f" (PID {PID_FILE.read_text().strip()})"
        except OSError:
            pass
        print(f"Already running{msg}")
        return

    pid = os.fork()
    if pid > 0:
        # ✅ NEW: Parent waits for grandchild to write a valid PID
        for _ in range(50):  # Wait up to 5 seconds
            time.sleep(0.1)
            if PID_FILE.exists():
                try:
                    child_pid = int(PID_FILE.read_text().strip())
                    os.kill(child_pid, 0)  # Verify process exists
                    print(f"BanWatch enabled (PID {child_pid})")
                    if lock_fd:
                        lock_fd.close()
                    sys.exit(0)
                except (ValueError, ProcessLookupError, PermissionError):
                    continue
        print("Error: BanWatch failed to start (PID not valid)")
        if lock_fd:
            lock_fd.close()
        sys.exit(1)

    os.setsid()
    os.umask(0o077)

    pid = os.fork()
    if pid > 0:
        sys.exit(0)

    sys.stdout.flush()
    sys.stderr.flush()
    with open("/dev/null", "r") as f:
        os.dup2(f.fileno(), sys.stdin.fileno())
    with open("/dev/null", "a+") as f:
        os.dup2(f.fileno(), sys.stdout.fileno())
        os.dup2(f.fileno(), sys.stderr.fileno())
    
    # ✅ PID written HERE (grandchild, after second fork)
    PID_FILE.write_text(str(os.getpid()))
    try:
        PID_FILE.chmod(0o644)
    except OSError:
        pass

    Daemon(cfg=cfg).run()


def stop_daemon():
    sudo_check()
    if not PID_FILE.exists():
        print("Not running.")
        return

    try:
        pid = int(PID_FILE.read_text().strip())
    except ValueError:
        PID_FILE.unlink()
        print("Invalid PID file removed.")
        return

    try:
        os.kill(pid, signal.SIGTERM)
        print("BanWatch disabled.")
    except ProcessLookupError:
        PID_FILE.unlink()
        print("Stale PID file removed.")
