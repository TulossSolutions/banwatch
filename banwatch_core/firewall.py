import ipaddress
import json
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import List

from .utils import is_ipv6, validate_ip

BACKENDS = ("iptables", "ufw", "nftables", "cloudflare", "none")
NFT_CHAIN = "banwatch_input"
NFT_FORWARD_CHAIN = "banwatch_forward"


class Firewall:
    def __init__(self, backend: str, dry_run: bool = False, block_forward: bool = False, cloudflare: dict = None):
        self.backend = backend
        self.dry_run = dry_run
        self.block_forward = block_forward
        self.cloudflare = cloudflare or {}
        self._nft_base_ready = False
        self._nft_v6_ready = False
        self._nft_forward_ready = False

    def block(self, ip: str) -> bool:
        ip = validate_ip(ip)
        if self.dry_run:
            print(f"[banwatch dry-run] would block {ip}", file=sys.stderr)
            return True
        if self.backend == "iptables":
            return self._iptables_block(ip)
        if self.backend == "ufw":
            return self._ufw(["insert", "1", "deny", "from", ip])
        if self.backend == "nftables":
            return self._nft_block(ip)
        if self.backend == "cloudflare":
            return self._cf_block(ip)
        return False

    def unblock(self, ip: str) -> bool:
        ip = validate_ip(ip)
        if self.dry_run:
            print(f"[banwatch dry-run] would unblock {ip}", file=sys.stderr)
            return True
        if self.backend == "iptables":
            return self._iptables_unblock(ip)
        if self.backend == "ufw":
            return self._ufw(["delete", "deny", "from", ip])
        if self.backend == "nftables":
            return self._nft_unblock(ip)
        if self.backend == "cloudflare":
            return self._cf_unblock(ip)
        return True

    def _run(self, args: List[str], quiet: bool = False) -> int:
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode != 0 and not quiet:
                msg = (proc.stderr.strip() or proc.stdout.strip()).replace("\n", " ")
                print(f"[banwatch firewall] {args[0]} failed: {msg}", file=sys.stderr)
            return proc.returncode
        except subprocess.TimeoutExpired:
            if not quiet:
                print(f"[banwatch firewall] timeout running: {' '.join(args)}", file=sys.stderr)
            return 1
        except FileNotFoundError:
            if not quiet:
                print(f"[banwatch firewall] command not found: {args[0]}", file=sys.stderr)
            return 1

    def _iptables_cmd(self, ip: str) -> str:
        return "ip6tables" if is_ipv6(ip) else "iptables"

    def _iptables_chain_exists(self, cmd: str, chain: str) -> bool:
        return self._run([cmd, "-L", chain, "-n"], quiet=True) == 0

    def _iptables_rule(self, ip: str, chain: str = "INPUT") -> List[str]:
        return [chain, "-s", ip, "-j", "DROP"]

    def _iptables_block(self, ip: str) -> bool:
        cmd = self._iptables_cmd(ip)
        ok = True
        if self._run([cmd, "-C", *self._iptables_rule(ip, "INPUT")]) != 0:
            ok = self._run([cmd, "-I", "INPUT", "1", "-s", ip, "-j", "DROP"]) == 0
        if ok and self.block_forward and self._iptables_chain_exists(cmd, "DOCKER-USER"):
            if self._run([cmd, "-C", *self._iptables_rule(ip, "DOCKER-USER")], quiet=True) != 0:
                ok = self._run([cmd, "-I", "DOCKER-USER", "1", "-s", ip, "-j", "DROP"]) == 0
        return ok

    def _iptables_unblock(self, ip: str) -> bool:
        cmd = self._iptables_cmd(ip)
        ok = True
        if self._run([cmd, "-C", *self._iptables_rule(ip, "INPUT")]) == 0:
            ok = self._run([cmd, "-D", *self._iptables_rule(ip, "INPUT")]) == 0
        if self.block_forward and self._iptables_chain_exists(cmd, "DOCKER-USER"):
            if self._run([cmd, "-C", *self._iptables_rule(ip, "DOCKER-USER")], quiet=True) == 0:
                ok = (self._run([cmd, "-D", *self._iptables_rule(ip, "DOCKER-USER")]) == 0) and ok
        return ok

    def _ufw(self, args: List[str]) -> bool:
        return self._run(["ufw", *args]) == 0

    @staticmethod
    def _nft_has_rule(objects, chain: str, proto: str, set_name: str) -> bool:
        match = {"match": {"op": "==", "left": {"payload": {"protocol": proto, "field": "saddr"}}, "right": f"@{set_name}"}}
        return any(
            o.get("rule", {}).get("chain") == chain
            and match in o["rule"].get("expr", [])
            and {"drop": None} in o["rule"].get("expr", [])
            for o in objects
            if "rule" in o
        )

    def _nft_list_objects(self):
        try:
            proc = subprocess.run(
                ["nft", "-j", "list", "table", "inet", "banwatch"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode != 0:
                return []
            return json.loads(proc.stdout).get("nftables", [])
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return []

    def _nft_rule_exists(self) -> bool:
        return self._nft_has_rule(self._nft_list_objects(), NFT_CHAIN, "ip", "banned")

    def _nft_base(self, include_v6: bool = False):
        need_base = not self._nft_base_ready
        need_v6 = include_v6 and not self._nft_v6_ready
        need_fwd = self.block_forward and (not self._nft_forward_ready or (include_v6 and need_v6))
        if not (need_base or need_v6 or need_fwd):
            return

        if need_base:
            ok = (
                self._run(["nft", "add", "table", "inet", "banwatch"]) == 0
                and self._run(
                    ["nft", "add", "chain", "inet", "banwatch", NFT_CHAIN, "{ type filter hook input priority -10 ; policy accept ; }"]
                ) == 0
                and self._run(
                    ["nft", "add", "set", "inet", "banwatch", "banned", "{ type ipv4_addr ; }"]
                ) == 0
            )
            if ok and not self._nft_rule_exists():
                ok = self._run(
                    ["nft", "add", "rule", "inet", "banwatch", NFT_CHAIN, "ip saddr @banned counter drop"]
                ) == 0
            self._nft_base_ready = ok
            if not ok:
                return

        if need_v6:
            ok_v6 = self._run(
                ["nft", "add", "set", "inet", "banwatch", "banned6", "{ type ipv6_addr ; }"]
            ) == 0
            objects = self._nft_list_objects()
            if ok_v6 and not self._nft_has_rule(objects, NFT_CHAIN, "ip6", "banned6"):
                ok_v6 = self._run(
                    ["nft", "add", "rule", "inet", "banwatch", NFT_CHAIN, "ip6 saddr @banned6 counter drop"]
                ) == 0
            self._nft_v6_ready = ok_v6

        if self.block_forward and (not self._nft_forward_ready or (include_v6 and self._nft_v6_ready)):
            ok_fwd = self._run(
                ["nft", "add", "chain", "inet", "banwatch", NFT_FORWARD_CHAIN, "{ type filter hook forward priority -10 ; policy accept ; }"]
            ) == 0
            objects = self._nft_list_objects()
            if ok_fwd and not self._nft_has_rule(objects, NFT_FORWARD_CHAIN, "ip", "banned"):
                ok_fwd = self._run(
                    ["nft", "add", "rule", "inet", "banwatch", NFT_FORWARD_CHAIN, "ip saddr @banned counter drop"]
                ) == 0
            if ok_fwd and include_v6 and self._nft_v6_ready and not self._nft_has_rule(objects, NFT_FORWARD_CHAIN, "ip6", "banned6"):
                ok_fwd = self._run(
                    ["nft", "add", "rule", "inet", "banwatch", NFT_FORWARD_CHAIN, "ip6 saddr @banned6 counter drop"]
                ) == 0
            self._nft_forward_ready = ok_fwd

    def _nft_block(self, ip: str) -> bool:
        v6 = is_ipv6(ip)
        set_name = "banned6" if v6 else "banned"
        self._nft_base(include_v6=v6)
        rc = self._run(["nft", "add", "element", "inet", "banwatch", set_name, "{", ip, "}"])
        return rc == 0

    def _nft_unblock(self, ip: str) -> bool:
        v6 = is_ipv6(ip)
        set_name = "banned6" if v6 else "banned"
        self._nft_base(include_v6=v6)
        if not self._nft_contains(ip, set_name=set_name):
            return True
        return self._run(["nft", "delete", "element", "inet", "banwatch", set_name, "{", ip, "}"]) == 0

    def _nft_contains(self, ip: str, set_name: str = "banned") -> bool:
        proc = subprocess.run(
            ["nft", "list", "set", "inet", "banwatch", set_name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if ":" in ip:
            canonical = validate_ip(ip)
            tokens = re.findall(r"[0-9a-fA-F:]+", proc.stdout)
            for token in tokens:
                if ":" not in token:
                    continue
                try:
                    if validate_ip(token) == canonical:
                        return True
                except ValueError:
                    continue
            return False
        return bool(re.search(r'(?<![\d.])' + re.escape(ip) + r'(?![\d.])', proc.stdout))

    def _cf_endpoint(self) -> str:
        if self.cloudflare.get("zone_id"):
            return f"https://api.cloudflare.com/client/v4/zones/{self.cloudflare['zone_id']}/firewall/access_rules/rules"
        if self.cloudflare.get("account_id"):
            return f"https://api.cloudflare.com/client/v4/accounts/{self.cloudflare['account_id']}/firewall/access_rules/rules"
        raise ValueError("cloudflare requires zone_id or account_id")

    def _cf_request(self, method: str, url: str, payload: dict = None) -> dict:
        token = self.cloudflare.get("api_token", "")
        if not token:
            raise ValueError("cloudflare.api_token is required")
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                return json.loads(body)
            except ValueError:
                return {"success": False, "errors": [{"code": exc.code, "message": body}]}

    def _cf_block(self, ip: str) -> bool:
        try:
            target = "ip6" if is_ipv6(ip) else "ip"
            payload = {
                "mode": self.cloudflare.get("mode", "block"),
                "configuration": {"target": target, "value": ip},
                "notes": "banwatch",
            }
            resp = self._cf_request("POST", self._cf_endpoint(), payload)
            if resp.get("success"):
                return True
            errors = resp.get("errors") or []
            for err in errors:
                msg = str(err.get("message", "")).lower()
                if err.get("code") == 10009 or "duplicate" in msg:
                    return True
            print(f"[banwatch firewall] cloudflare block failed: {errors}", file=sys.stderr)
            return False
        except (OSError, ValueError, urllib.error.URLError) as exc:
            print(f"[banwatch firewall] cloudflare block error: {exc}", file=sys.stderr)
            return False

    def _cf_unblock(self, ip: str) -> bool:
        try:
            base = self._cf_endpoint()
            query = urllib.parse.urlencode({"configuration.value": ip, "notes": "banwatch", "per_page": 100})
            resp = self._cf_request("GET", f"{base}?{query}")
            if not resp.get("success"):
                print(f"[banwatch firewall] cloudflare lookup failed: {resp.get('errors')}", file=sys.stderr)
                return False
            ok = True
            for rule in resp.get("result") or []:
                rule_id = rule.get("id")
                if not rule_id:
                    continue
                del_resp = self._cf_request("DELETE", f"{base}/{rule_id}")
                if not del_resp.get("success"):
                    ok = False
                    print(f"[banwatch firewall] cloudflare delete failed: {del_resp.get('errors')}", file=sys.stderr)
            return ok
        except (OSError, ValueError, urllib.error.URLError) as exc:
            print(f"[banwatch firewall] cloudflare unblock error: {exc}", file=sys.stderr)
            return False

    def _parse_iptables_save(self, raw: str, chain: str, version: int):
        expected_prefix = 32 if version == 4 else 128
        found = set()
        for line in raw.splitlines():
            parts = shlex.split(line)
            if len(parts) == 6 and parts[:3] == ['-A', chain, '-s'] and parts[4:] == ['-j', 'DROP']:
                network = ipaddress.ip_network(parts[3], strict=False)
                if network.version == version and network.prefixlen == expected_prefix:
                    found.add(str(network.network_address))
        return found

    def _listed_rule_ips(self, prepare: bool = False, include_v6: bool = False):
        if self.backend in ('iptables', 'ufw'):
            if self.backend == 'ufw':
                state = subprocess.run(
                    ['ufw', 'status'], capture_output=True, text=True, timeout=10, check=True
                )
                if not any(line.strip() == 'Status: active' for line in state.stdout.splitlines()):
                    raise ValueError('ufw is not active')
            proc = subprocess.run(
                ['iptables-save', '-t', 'filter'], capture_output=True, text=True,
                timeout=10, check=True,
            )
            chain = 'INPUT' if self.backend == 'iptables' else 'ufw-user-input'
            found = self._parse_iptables_save(proc.stdout, chain, 4)
            if include_v6:
                proc6 = subprocess.run(
                    ['ip6tables-save', '-t', 'filter'], capture_output=True, text=True,
                    timeout=10, check=True,
                )
                chain6 = 'INPUT' if self.backend == 'iptables' else 'ufw6-user-input'
                found |= self._parse_iptables_save(proc6.stdout, chain6, 6)
            return found

        if self.backend == 'cloudflare':
            base = self._cf_endpoint()
            found = set()
            page = 1
            while True:
                query = urllib.parse.urlencode({"notes": "banwatch", "per_page": 100, "page": page})
                resp = self._cf_request("GET", f"{base}?{query}")
                if not resp.get("success"):
                    raise ValueError(f"cloudflare list failed: {resp.get('errors')}")
                for rule in resp.get("result") or []:
                    val = (rule.get("configuration") or {}).get("value")
                    if val:
                        try:
                            found.add(validate_ip(val))
                        except ValueError:
                            continue
                info = resp.get("result_info") or {}
                total_pages = int(info.get("total_pages", 1) or 1)
                if page >= total_pages:
                    break
                page += 1
            return found

        if self.backend != 'nftables':
            raise ValueError('firewall backend cannot list rules')

        def _parse_nft(raw):
            objects = json.loads(raw)['nftables']
            sets_v4 = [o['set'] for o in objects if 'set' in o and o['set'].get('name') == 'banned']
            sets_v6 = [o['set'] for o in objects if 'set' in o and o['set'].get('name') == 'banned6']
            chains = [o['chain'] for o in objects if 'chain' in o and o['chain'].get('name') == NFT_CHAIN and o['chain'].get('hook') == 'input']
            linked = self._nft_has_rule(objects, NFT_CHAIN, 'ip', 'banned')
            v6_ok = (not include_v6) or (bool(sets_v6) and self._nft_has_rule(objects, NFT_CHAIN, 'ip6', 'banned6'))
            fwd_ok = True
            if self.block_forward:
                fwd_chains = [o['chain'] for o in objects if 'chain' in o and o['chain'].get('name') == NFT_FORWARD_CHAIN and o['chain'].get('hook') == 'forward']
                fwd_v4 = self._nft_has_rule(objects, NFT_FORWARD_CHAIN, 'ip', 'banned')
                fwd_v6 = (not include_v6) or self._nft_has_rule(objects, NFT_FORWARD_CHAIN, 'ip6', 'banned6')
                fwd_ok = bool(fwd_chains) and fwd_v4 and fwd_v6
            return sets_v4, sets_v6, chains, linked, v6_ok, fwd_ok

        try:
            proc = subprocess.run(
                ['nft', '-j', 'list', 'table', 'inet', 'banwatch'],
                capture_output=True, text=True, timeout=10, check=True,
            )
        except subprocess.CalledProcessError:
            if not prepare:
                raise
            self._nft_base(include_v6=include_v6)
            proc = subprocess.run(
                ['nft', '-j', 'list', 'table', 'inet', 'banwatch'],
                capture_output=True, text=True, timeout=10, check=True,
            )
        sets_v4, sets_v6, chains, linked, v6_ok, fwd_ok = _parse_nft(proc.stdout)
        if (not sets_v4 or not chains or not linked or not v6_ok or not fwd_ok) and prepare:
            self._nft_base(include_v6=include_v6)
            proc = subprocess.run(
                ['nft', '-j', 'list', 'table', 'inet', 'banwatch'],
                capture_output=True, text=True, timeout=10, check=True,
            )
            sets_v4, sets_v6, chains, linked, v6_ok, fwd_ok = _parse_nft(proc.stdout)
        if not sets_v4 or not chains or not linked or not v6_ok or not fwd_ok:
            raise ValueError('nftables banwatch table is incomplete')
        self._nft_base_ready = True
        if include_v6:
            self._nft_v6_ready = True
        if self.block_forward:
            self._nft_forward_ready = True
        elems = {e for s in sets_v4 for e in s.get('elem', []) if isinstance(e, str)}
        if include_v6:
            elems |= {validate_ip(e) for s in sets_v6 for e in s.get('elem', []) if isinstance(e, str)}
        return elems

    def _restore_iptables(self, ips, cmd: str = 'iptables-restore', table_cmd: str = 'iptables', prefix: int = 32) -> bool:
        lines = ['*filter']
        for ip in ips:
            lines.append('-I INPUT 1 -s %s/%d -j DROP' % (ip, prefix))
        if self.block_forward and self._iptables_chain_exists(table_cmd, 'DOCKER-USER'):
            for ip in ips:
                lines.append('-I DOCKER-USER 1 -s %s/%d -j DROP' % (ip, prefix))
        lines.append('COMMIT')
        payload = '\n'.join(lines) + '\n'
        for args in (
            [cmd, '--test', '--noflush'],
            [cmd, '--noflush'],
        ):
            try:
                proc = subprocess.run(
                    args, input=payload, capture_output=True, text=True, timeout=30
                )
            except (OSError, subprocess.SubprocessError):
                return False
            if proc.returncode != 0:
                msg = (proc.stderr.strip() or proc.stdout.strip()).replace('\n', ' ')
                print('[banwatch firewall] %s failed: %s' % (cmd, msg), file=sys.stderr)
                return False
        return True

    def reconcile(self, active_ips):
        """Restore missing rules for active database quarantines without changing database state."""
        active = {validate_ip(ip) for ip in active_ips}
        include_v6 = any(is_ipv6(ip) for ip in active)
        result = {'expected': len(active), 'present': 0, 'missing': len(active), 'restored': 0}
        if self.dry_run or self.backend == 'none':
            result['status'] = 'detection only'
            return result
        try:
            before = self._listed_rule_ips(prepare=True, include_v6=include_v6)
            missing = sorted(
                active - before,
                key=lambda ip: (ipaddress.ip_address(ip).version, ipaddress.ip_address(ip)),
            )
            if missing:
                if self.backend == 'iptables':
                    v4_missing = [ip for ip in missing if not is_ipv6(ip)]
                    v6_missing = [ip for ip in missing if is_ipv6(ip)]
                    if v4_missing:
                        self._restore_iptables(v4_missing, 'iptables-restore', 'iptables', 32)
                    if v6_missing:
                        self._restore_iptables(v6_missing, 'ip6tables-restore', 'ip6tables', 128)
                else:
                    for ip in missing:
                        self.block(ip)
            after = self._listed_rule_ips(prepare=False, include_v6=include_v6)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            result['status'] = 'unverified'
            return result

        remaining = active - after
        result.update({
            'status': 'rules found' if not remaining else 'rules missing',
            'present': len(active & after),
            'missing': len(remaining),
            'restored': len((active & after) - (active & before)),
        })
        return result

    def audit(self, active_ips):
        """Read rule presence only; never repair or assert packet-path effectiveness."""
        if self.dry_run or self.backend == 'none':
            return {'status': 'detection only', 'present': 0, 'expected': len(active_ips)}
        try:
            active = {validate_ip(ip) for ip in active_ips}
            include_v6 = any(is_ipv6(ip) for ip in active)
            found = self._listed_rule_ips(prepare=False, include_v6=include_v6)
            missing = active - found
            return {'status': 'rules found' if not missing else 'rules missing',
                    'present': len(active & found), 'expected': len(active), 'missing': len(missing)}
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return {'status': 'unverified', 'expected': len(active_ips)}
