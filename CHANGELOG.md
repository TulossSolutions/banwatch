# Changelog

All notable changes to BanWatch are documented in this file.

Versioning: `0.x.y` — **x** increments for new features or behavior changes, **y** for fixes and documentation. Until `1.0.0`, minor releases may still change configuration defaults.

## [0.8.0] - 2027-01-01

### Added
- Forward-confirmed reverse DNS verification for `allow_known_bots` (`verify_bots_rdns`, default `true`) with TTL cache to block spoofed bot user-agents
- IPv6 support across `validate_ip`, allowlists, private-IP checks, log signatures, `ip6tables`/`ip6tables-restore`, `ufw`, and `nftables` (`banned6` set)
- Docker / `FORWARD` chain support via `block_forward` (`DOCKER-USER` for `iptables`/`ip6tables`, `banwatch_forward` hook for `nftables`)
- `systemd-journald` log source via `journald:<unit>` entries in `log_paths`, with automatic SSH fallback in `banwatch setup`
- Real-time ban webhook alerts via `notify_on_ban` and `ban_alert_cooldown`
- Per-service `service_overrides` for `threshold`, `window`, `ban_duration`, and `ban_escalation`
- Operator CLI additions: `banwatch ban <IP>`, `banwatch reload` (`SIGHUP` hot-reload), `banwatch status --active --all --json`, and automatic unban when adding an active IP/CIDR via `banwatch allowlist add`
- Cloudflare Firewall Access Rules backend (`firewall: "cloudflare"`, stdlib-only)
- Dynamic glob discovery for newly added log files (every 300s) without restarting the daemon
- Prometheus textfile metrics export (`prometheus_metrics_path`)
- Debian package build script (`scripts/build_deb.sh`), GitHub Actions release workflow (`.github/workflows/release.yml`), and pinned version / SHA256 verification options in `install.sh` (`BANWATCH_VERSION`, `BANWATCH_SHA256`)

### Changed
- `SYSTEMD_UNIT` now includes `ExecReload=/bin/kill -HUP $MAINPID`

## [0.7.3] - 2026-12-31

### Fixed
- Rename the `nftables` chain from the reserved keyword `drop` to `banwatch_input` so `nft add chain` / `add rule` succeed on `nftables` 1.x
- Hook `banwatch_input` at `priority -10` so bans run before UFW's default `priority 0` filter hook
- Surface `nft` setup errors instead of suppressing them with `quiet=True`, only mark `_nft_base_ready` when setup succeeds, and repair incomplete existing tables during `reconcile(prepare=True)`

## [0.7.2] - 2026-12-31

### Fixed
- Insert firewall blocks at position 1 (`iptables -I INPUT 1`, `iptables-restore` `-I INPUT 1`, `ufw insert 1 deny`) instead of appending after `ACCEPT` rules
- Make `nftables` rule setup idempotent and use exact IP boundary matching in `_nft_contains()`
- Open `/var/run/banwatch.pid` without truncating in `_acquire_lock()` so a duplicate `banwatch enable` cannot wipe the live PID
- Treat CGNAT/Tailscale (`100.64.0.0/10`) as protected in `is_private_ip()`
- Serialize `DetectorEngine._track_attempt()` with a lock and evict stale tracker entries to prevent duplicate-ban races and unbounded memory growth
- Restrict `allow_known_bots` exemptions to `web` logs only
- Move the generic `(401|403)` rule to the end of `web` patterns so high/medium probe rules match first, and drop the catch-all `404`/`500` status match
- Add DST-safe `banned_until_at` epoch expiry with legacy backfill and `prune_old_attacks()` retention (`attack_retention_days`, default `90`)
- Expand glob log paths at startup and during health checks, add `/var/log/nginx/*access.log` and `*error.log` to `web` defaults, and remove `/var/log/syslog` from `ssh`, `ftp`, `mail`, and `vpn` defaults

### Changed
- Change default `ban_duration` to `86400` (24h) and default `email_from` to `BanWatch <banwatch@localhost>`
- Update `setup_wizard.py` to detect `nftables`, support multi-service selection, validate integer inputs, default `ban_duration` to `86400`, and remove the nonexistent port-based detection message
- Remove unused `report_snapshots` table creation, `get_latest_report_snapshot()`, `save_report_snapshot()`, `get_top_offenders()`, and `report_views.delta()`

### Added
- Unit test suite in `tests/test_core.py` covering `Firewall`, `DetectorEngine`, `utils`, `daemon._acquire_lock`, and `database` expiry/pruning

## [0.7.1] - 2026-10-24

### Fixed
- Reconcile active database quarantines with missing firewall rules when the daemon starts
- Process elapsed temporary quarantines before restoring active rules
- Restore missing iptables rules through a validated batch while preserving existing rules
- Reconcile only missing UFW and nftables rules; dry-run and detection-only modes remain read-only

### Unchanged
- Preserve quarantine records, existing firewall rules, detection, reports, exports and notification behavior

## [0.7.0] - 2026-09-24

### Changed
- Redesign the HTML and plain-text reports around a concise protection status, activity summary, service health and top activity
- Show only the three most active IP addresses and simplify report details for faster review
- Use a narrower, email-client-safe layout with inline base styles and mobile-only stylesheet rules

### Fixed
- Preserve raw ban reasons in webhook digests while keeping compact reasons in email reports
- Keep generated and comparison dates compact in both email parts

### Unchanged
- Preserve report collection, KPI baselines, JSON/CSV exports, notifications, scheduling, firewall checks and quarantine behavior

## [0.6.2] - 2026-08-31

### Fixed
- Shorten the email generation date and reporting periods, retaining explicit month/year and DST boundaries when needed
- Summarize generated ban reasons as score and event count in HTML and plain-text email; keep stored reasons, JSON/CSV exports and webhook digests unchanged
- Remove Security Intelligence, Security report, Quarantine status and Events in this period labels from the report

### Unchanged
- Preserve the desktop design, inline base styles, mobile rules, metrics, comparison references and scheduling
- No firewall, detection, database or configuration behavior changes

## [0.6.1] - 2026-08-31

### Fixed
- Restore the original desktop report design, KPI cards, historical service totals and quarantine bars, offender ranks and separate columns
- Keep base email styles inline; the stylesheet contains only mobile overrides
- Restore the original JSON export schema and unchanged CSV field values, retaining the added banned_until column
- Restore configured email/webhook notifications for JSON and CSV commands without advancing the last successful HTML-format KPI reference

### Documentation
- Clarify bare recipient email addresses, export notifications and the HTML-only comparison reference
- Document the retained firewall-first quarantine, repeat-ban, release and expiration behavior, including dry-run/none modes

### Unchanged
- Retain period-based metrics, live reader health, read-only firewall checks, multipart delivery and persistent scheduling from 0.6.0
- Keep the redundant containment banner and repeated ACTIVE row labels removed
- No new database migration, configuration changes or bulk firewall reconciliation

## [0.6.0] - 2026-08-31

### Added
- Period-based reports with hostname, timezone, equal-duration comparisons, ban lifecycle counts, reasons and expirations
- Read-only firewall rule checks and daemon heartbeat monitoring for configured log readers
- Multipart text/HTML email via sendmail, configurable email_from and report_hostname
- Persistent report scheduling with retries after 15 and 30 minutes, surviving daemon restarts
- Regression tests for reporting, SQLite migration, timezone boundaries, mail failures, monitoring and firewall transitions

### Changed
- Compact responsive email layout without the redundant Active threat containment banner or repeated ACTIVE labels
- Reporting split into data collection, rendering, delivery and monitoring modules
- Events and top IPs use the configured reporting period (24 hours, 7 days or 30 days)
- HTML/email KPI references advance only after successful primary delivery or local saving when no delivery is configured
- JSON/CSV exports no longer send notifications or change the HTML report reference
- New ban/release/expiry activity is tracked from this upgrade; historical transitions are not invented

### Fixed
- 24-hour counts now use indexed epoch timestamps instead of comparing incompatible date strings
- Legacy attack times are converted using the server's local timezone while retaining the original timestamp column
- iptables command construction no longer repeats the executable name
- Failed firewall operations no longer produce new quarantine/release records; repeat bans reapply the firewall rule
- Detection-only mode no longer creates new active quarantine records

### Upgrade Notes
- Back up /etc/banwatch before upgrading; migration is additive and preserves existing history
- Old wall-clock timestamps cannot disambiguate repeated daylight-saving hours; new events use unambiguous epoch times
- KPI references restart because their definitions changed; the first successful HTML report establishes a new reference
- Existing database/firewall discrepancies are reported, never automatically repaired or re-applied in bulk
- Without sendmail, GNU mail remains available as an HTML-only fallback; transport acceptance is not delivery confirmation

## [0.5.0] - 2026-08-30

### Added
- Shell installer for local checkouts or GitHub downloads, with configurable install paths and optional setup/systemd integration
- Report KPI changes compared with the previous saved report, persisted in SQLite report snapshots

### Changed
- Report generation date appears below Daily Report in the header
- Report footer uses the package version instead of a hardcoded version
- README introduces BanWatch as a lightweight Fail2ban alternative with UFW-like simplicity, with a quickstart, feature list, supported OS guidance, and installer documentation

### Fixed
- systemd startup waits for the double-forked daemon PID to become available
- Daemon process retains the flock lock for its lifetime

### Upgrade
- Run the installer from this release's extracted source archive, then restart the existing BanWatch service
- The installer moves runtime code to /usr/local/lib/banwatch; existing configuration, firewall rules, and history are preserved
- The report_snapshots table is created automatically on first database access; the first report has no comparison baseline

## [0.4.0] - 2026-08-21

### Added
- PostgreSQL signature for startup-packet probes (`no PostgreSQL user name specified`), requires `%h` in `log_line_prefix`

### Changed
- HTML report redesigned with email-client-safe inline styling (no external CSS, renders in Gmail/Outlook)

### Fixed
- Tail threads no longer die permanently on transient `database is locked` errors; per-line errors are logged and skipped
- SQLite database now runs in WAL mode with a 30s busy timeout, eliminating lock contention between tail threads

## [0.3.0] - 2026-08-15

### Added
- `banwatch scan` one-off backfill command to analyze existing log history
- PostgreSQL `pg_hba.conf` authentication-failure rule (critical)
- SSH signatures from real auth.log analysis: pam_unix failures with `rhost`, connection closed/reset during authentication, banner-exchange errors
- Web signatures from real access/error logs: `eval-stdin.php` RCE, `allow_url_include`/`php://input` probes, CONNECT tunnel attempts, sensitive-file scanning (`.env`, `.git`, cloud/CI secrets, AI-agent configs, shell dotfiles), encoded traversal variants, WordPress probing (`xmlrpc.php`, `wlwmanifest.xml`), phpinfo/Xdebug probes, generic `open() failed` and forbidden-rule hits

### Fixed
- Invalid UTF-8 bytes in log files are tolerated instead of crashing the tail threads

## [0.2.1] - 2026-08-15

### Fixed
- Repository forces LF line endings so the `banwatch` shebang survives a Windows checkout + scp copy

### Changed
- README: clarified install steps, Windows/scp gotchas, and systemd usage

## [0.2.0] - 2026-08-12

### Added
- Report emails sent via the system `mail` command instead of a local SMTP server
- Reports are emailed as HTML body with `BanWatch <hello@tuloss.com>` sender

## [0.1.0] - 2026-08-10

### Added
- Initial release: real-time log tailing, weighted rule matching, automatic quarantine via iptables/ufw/nftables
- Services: ssh, web, database, ftp, mail, vpn (39 auto-detected log paths)
- Allowlist, dry-run mode, ban duration with escalation, HTML/JSON/CSV reports, webhook digests, systemd unit generation, interactive setup wizard
