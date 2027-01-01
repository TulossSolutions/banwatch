import json
import os
import time
from pathlib import Path

from .config import expand_log_paths
from .paths import HEALTH_FILE, PID_FILE


def write_health(detector):
    payload = {'pid': os.getpid(), 'checked_at': time.time(), 'readers': detector.health_snapshot()}
    temporary = HEALTH_FILE.with_suffix('.tmp')
    temporary.write_text(json.dumps(payload), encoding='utf-8')
    temporary.chmod(0o600)
    temporary.replace(HEALTH_FILE)


def read_health(cfg):
    try:
        health = json.loads(HEALTH_FILE.read_text(encoding='utf-8'))
        pid = int(PID_FILE.read_text().strip())
        age = time.time() - health['checked_at']
        if health['pid'] != pid or not 0 <= age <= 90:
            raise ValueError('Stale heartbeat')
        os.kill(pid, 0)
        readers = health['readers']
    except (OSError, ValueError, KeyError, TypeError):
        return {'verified': False, 'services': {}, 'monitored': 0}
    services = {}
    for service in cfg['services']:
        paths = expand_log_paths(cfg.get('log_paths', {}).get(service, []))
        states = [readers.get(service + ':' + p, {}) for p in paths]
        healthy = sum(s.get('state') == 'reading' for s in states)
        services[service] = {
            'healthy': healthy, 'total': len(paths),
            'last_read': max((s.get('last_read', 0) for s in states), default=0),
            'errors': sum(s.get('errors', 0) for s in states),
        }
    return {'verified': True, 'services': services,
            'monitored': sum(s['total'] > 0 and s['healthy'] == s['total'] for s in services.values())}


def _prom_escape(value: str) -> str:
    return str(value).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def write_prometheus_metrics(metrics_path, db, detector, cfg):
    """Write a Prometheus textfile collector file atomically."""
    target = Path(metrics_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    stats = db.get_stats()
    breakdown = db.get_service_breakdown()
    readers = detector.health_snapshot()

    lines = [
        '# HELP banwatch_up Whether the BanWatch daemon is running.',
        '# TYPE banwatch_up gauge',
        'banwatch_up 1',
        '# HELP banwatch_bans_total Total historical quarantine entries.',
        '# TYPE banwatch_bans_total gauge',
        f"banwatch_bans_total {stats['total_entries']}",
        '# HELP banwatch_bans_active Currently active quarantined IPs.',
        '# TYPE banwatch_bans_active gauge',
        f"banwatch_bans_active {stats['active_quarantined']}",
        '# HELP banwatch_attacks_24h Attack events recorded in the last 24 hours.',
        '# TYPE banwatch_attacks_24h gauge',
        f"banwatch_attacks_24h {stats['attacks_24h']}",
        '# HELP banwatch_bans_by_service Quarantine counts per service and state.',
        '# TYPE banwatch_bans_by_service gauge',
    ]
    for service, total, active in breakdown:
        svc = _prom_escape(service)
        lines.append(f'banwatch_bans_by_service{{service="{svc}",state="total"}} {total}')
        lines.append(f'banwatch_bans_by_service{{service="{svc}",state="active"}} {active}')

    lines.extend([
        '# HELP banwatch_reader_healthy Whether a configured log reader is in reading state (1/0).',
        '# TYPE banwatch_reader_healthy gauge',
        '# HELP banwatch_reader_errors_total Read/analysis errors since daemon start.',
        '# TYPE banwatch_reader_errors_total counter',
    ])
    for key in sorted(readers):
        service, path = key.split(':', 1)
        svc = _prom_escape(service)
        p = _prom_escape(path)
        healthy = 1 if readers[key].get('state') == 'reading' else 0
        errors = int(readers[key].get('errors', 0))
        lines.append(f'banwatch_reader_healthy{{service="{svc}",path="{p}"}} {healthy}')
        lines.append(f'banwatch_reader_errors_total{{service="{svc}",path="{p}"}} {errors}')

    temporary = target.with_suffix(target.suffix + '.tmp')
    temporary.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    try:
        temporary.chmod(0o644)
    except OSError:
        pass
    temporary.replace(target)
