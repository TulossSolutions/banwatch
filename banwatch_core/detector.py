import logging
import os
import re
import subprocess
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

from .config import expand_log_paths, service_setting
from .report_delivery import send_ban_alert
from .signatures import SEVERITY_WEIGHTS, get_service_signatures
from .utils import is_allowed_ip, is_private_ip, validate_ip, verify_known_bot


class DetectorEngine:
    """Watches log files and quarantines attackers using weighted rule scores."""

    def __init__(self, cfg: dict, db, fw):
        self.cfg = cfg
        self.db = db
        self.fw = fw
        self.tracker: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self._tracker_lock = threading.Lock()
        self._last_tracker_prune = time.time()
        self.patterns = self._compile_patterns()
        self.running = False
        self.threads: List[threading.Thread] = []
        self.new_bans = 0
        self.health_lock = threading.Lock()
        self.reader_health = {}
        self._watcher_lock = threading.Lock()
        self._watched_keys = set()
        self._journal_procs: List[subprocess.Popen] = []
        self._alert_lock = threading.Lock()
        self._last_alert_at = 0.0
        self._suppressed_alerts = 0

    def _compile_patterns(self) -> Dict[str, list]:
        compiled = {}
        sigs = get_service_signatures(self.cfg.get("rules_file"))
        for service in self.cfg["services"]:
            sig = sigs.get(service)
            if sig:
                compiled[service] = [
                    {
                        "re": re.compile(rule["pattern"], re.IGNORECASE),
                        "pattern": rule["pattern"],
                        "severity": rule["severity"],
                        "weight": SEVERITY_WEIGHTS.get(rule["severity"], 1),
                    }
                    for rule in sig["patterns"]
                ]
        return compiled

    def start(self):
        self.running = True
        self.refresh_watchers(warn_empty=True)

    def refresh_watchers(self, warn_empty: bool = False):
        """Discover and start watchers for any newly matching log paths or journald units."""
        for svc in self.cfg["services"]:
            paths = self.cfg["log_paths"].get(svc, [])
            watched = expand_log_paths(paths)
            if watched:
                for log_path in watched:
                    self._start_watcher(svc, log_path)
            elif warn_empty:
                logging.warning(f"No log file for {svc}, skipping file watcher")

    def _start_watcher(self, svc: str, log_path: str):
        key = f"{svc}:{log_path}"
        with self._watcher_lock:
            if key in self._watched_keys:
                return
            self._watched_keys.add(key)
        if log_path.startswith("journald:"):
            unit = log_path.split(":", 1)[1].strip()
            t = threading.Thread(target=self._tail_journald, args=(svc, log_path, unit), daemon=True)
        else:
            t = threading.Thread(target=self._tail, args=(svc, log_path), daemon=True)
        t.start()
        self.threads.append(t)
        logging.info(f"Watching {svc}: {log_path}")

    def reload(self, new_cfg: dict):
        """Apply updated config and recompiled rules without clearing in-memory score windows."""
        self.cfg = new_cfg
        self.patterns = self._compile_patterns()
        self.refresh_watchers()

    def stop(self):
        self.running = False
        with self._watcher_lock:
            procs = list(self._journal_procs)
            self._journal_procs.clear()
        for proc in procs:
            try:
                proc.terminate()
            except OSError:
                pass

    def health_snapshot(self):
        with self.health_lock:
            return {key: dict(value) for key, value in self.reader_health.items()}

    def _reader_state(self, service, path, state, read=False, error=False):
        with self.health_lock:
            row = self.reader_health.setdefault(service + ':' + path, {'last_read': 0, 'errors': 0})
            row['state'] = state
            if read:
                row['last_read'] = time.time()
            if error:
                row['errors'] += 1

    def _tail(self, service: str, path: str):
        f = None
        self._reader_state(service, path, 'starting')
        try:
            f = open(path, "r", errors="replace")
            f.seek(0, 2)
            inode = os.fstat(f.fileno()).st_ino
            self._reader_state(service, path, 'reading' if self.patterns.get(service) else 'no rules')
            while self.running:
                line = f.readline()
                if not line:
                    time.sleep(0.2)
                    try:
                        stat = os.stat(path)
                        if stat.st_ino != inode or stat.st_size < f.tell():
                            f.close()
                            f = open(path, "r", errors="replace")
                            inode = os.fstat(f.fileno()).st_ino
                        self._reader_state(service, path, 'reading' if self.patterns.get(service) else 'no rules')
                    except FileNotFoundError:
                        self._reader_state(service, path, 'missing')
                    continue
                self._reader_state(service, path, 'reading', read=True)
                try:
                    self._analyze(service, line)
                except Exception as e:
                    self._reader_state(service, path, 'error', error=True)
                    logging.error(f"Error analyzing {service} log line: {e}")
        except Exception as e:
            self._reader_state(service, path, 'error', error=True)
            logging.error(f"Error tailing {path}: {e}")
        finally:
            self._reader_state(service, path, 'stopped')
            if f:
                f.close()

    def _tail_journald(self, service: str, path: str, unit: str):
        proc = None
        self._reader_state(service, path, 'starting')
        try:
            cmd = ["journalctl", "-f", "-n", "0", "--no-pager", "-o", "short", "-u", unit]
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
            )
            with self._watcher_lock:
                self._journal_procs.append(proc)
            self._reader_state(service, path, 'reading' if self.patterns.get(service) else 'no rules')
            for line in proc.stdout:
                if not self.running:
                    break
                self._reader_state(service, path, 'reading', read=True)
                try:
                    self._analyze(service, line)
                except Exception as e:
                    self._reader_state(service, path, 'error', error=True)
                    logging.error(f"Error analyzing {service} journald line: {e}")
        except Exception as e:
            self._reader_state(service, path, 'error', error=True)
            logging.error(f"Error tailing {path}: {e}")
        finally:
            if proc is not None:
                with self._watcher_lock:
                    if proc in self._journal_procs:
                        self._journal_procs.remove(proc)
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3)
                except (OSError, subprocess.SubprocessError):
                    pass
            self._reader_state(service, path, 'stopped')

    def scan_existing(self) -> dict:
        """Read all configured log files from the start and analyze every line.

        Returns counts of lines read and newly quarantined IPs. Useful for
        catching attacks that happened before the daemon first started.
        """
        total_lines = 0
        self.new_bans = 0
        for svc in self.cfg["services"]:
            paths = expand_log_paths(self.cfg["log_paths"].get(svc, []))
            for log_path in paths:
                if not log_path:
                    continue
                if log_path.startswith("journald:"):
                    unit = log_path.split(":", 1)[1].strip()
                    proc = None
                    try:
                        proc = subprocess.Popen(
                            ["journalctl", "--no-pager", "-o", "short", "-u", unit],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            errors="replace",
                        )
                        for line in proc.stdout:
                            total_lines += 1
                            try:
                                self._analyze(svc, line)
                            except Exception as e:
                                logging.error(f"Error analyzing {svc} journald line: {e}")
                    except Exception as e:
                        logging.error(f"Error scanning {log_path}: {e}")
                    finally:
                        if proc is not None:
                            try:
                                proc.wait(timeout=10)
                            except (OSError, subprocess.SubprocessError):
                                proc.kill()
                    continue
                if not Path(log_path).exists():
                    continue
                try:
                    with open(log_path, "r", errors="replace") as f:
                        for line in f:
                            total_lines += 1
                            try:
                                self._analyze(svc, line)
                            except Exception as e:
                                logging.error(f"Error analyzing {svc} log line: {e}")
                except Exception as e:
                    logging.error(f"Error scanning {log_path}: {e}")
        return {"lines": total_lines, "new_bans": self.new_bans}

    def _analyze(self, service: str, line: str):
        rules = self.patterns.get(service)
        if not rules:
            return

        for rule in rules:
            m = rule["re"].search(line)
            if not m:
                continue
            try:
                ip = validate_ip(m.group("ip"))
            except (IndexError, ValueError):
                return

            if service == "web" and self.cfg.get("allow_known_bots") and verify_known_bot(
                ip, line, verify_rdns=self.cfg.get("verify_bots_rdns", True)
            ):
                return

            if is_allowed_ip(ip, self.cfg):
                logging.info(f"Skipping allowlisted IP: {ip}")
                return

            if not self.cfg.get("block_private") and is_private_ip(ip):
                logging.info(f"Skipping private IP: {ip}")
                return

            if self.db.is_quarantined(ip):
                return

            self.db.log_attack(ip, service, rule["pattern"], line)
            self._track_attempt(ip, service, line, rule["weight"], rule['pattern'])
            break

    def _maybe_notify_ban(self, ip: str, service: str, reason: str):
        if not self.cfg.get("notify_on_ban") or not self.cfg.get("webhooks"):
            return
        now = time.time()
        cooldown = int(self.cfg.get("ban_alert_cooldown", 60))
        with self._alert_lock:
            if cooldown > 0 and (now - self._last_alert_at) < cooldown:
                self._suppressed_alerts += 1
                return
            suppressed = self._suppressed_alerts
            self._suppressed_alerts = 0
            self._last_alert_at = now
        cfg_snapshot = dict(self.cfg)
        threading.Thread(
            target=send_ban_alert,
            args=(cfg_snapshot, ip, service, reason, suppressed),
            daemon=True,
        ).start()

    def _track_attempt(self, ip: str, service: str, line: str, weight: int, pattern: str = ''):
        now = time.time()
        window = service_setting(self.cfg, service, "window")
        threshold = service_setting(self.cfg, service, "threshold")
        ban_duration = service_setting(self.cfg, service, "ban_duration")
        ban_escalation = service_setting(self.cfg, service, "ban_escalation")
        prune_window = max(
            [self.cfg["window"], window]
            + [v["window"] for v in self.cfg.get("service_overrides", {}).values() if "window" in v]
        )

        notify_reason = None
        with self._tracker_lock:
            if now - self._last_tracker_prune >= max(prune_window, 60):
                cutoff = now - prune_window
                stale = [k for k, events in self.tracker.items() if not any(t > cutoff for t, _ in events)]
                for k in stale:
                    del self.tracker[k]
                self._last_tracker_prune = now

            self.tracker[ip] = [(t, w) for (t, w) in self.tracker[ip] if now - t < window]
            self.tracker[ip].append((now, weight))

            score = sum(w for _, w in self.tracker[ip])
            count = len(self.tracker[ip])
            logging.debug(f"{ip} score {score} ({count} events) on {service}")

            if score >= threshold:
                if self.cfg.get('dry_run') or self.cfg.get('firewall') == 'none':
                    logging.info('Detection only: threshold reached for %s on %s', ip, service)
                    return
                if self.db.is_quarantined(ip):
                    self.tracker.pop(ip, None)
                    return
                if not self.fw.block(ip):
                    logging.error('Block failed for %s; quarantine not recorded', ip)
                    return
                reason = f"{score} score ({count} events) on {service}" + (f"; rule: {pattern[:240]}" if pattern else '')
                is_new = self.db.quarantine(
                    ip,
                    service,
                    reason,
                    ban_duration=ban_duration,
                    ban_escalation=ban_escalation,
                )
                self.tracker.pop(ip, None)
                if is_new:
                    self.new_bans += 1
                notify_reason = reason
                logging.warning(f"QUARANTINED: {ip} ({service}) - score {score}/{threshold}")

        if notify_reason is not None:
            self._maybe_notify_ban(ip, service, notify_reason)
