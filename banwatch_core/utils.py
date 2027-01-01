import ipaddress
import os
import socket
import sys
import threading
import time
from typing import List, Optional, Tuple

from .paths import CONFIG_DIR, REPORT_DIR


def sudo_check():
    if os.geteuid() != 0:
        print("BanWatch requires root privileges for firewall rules.")
        print("   Run with: sudo banwatch <command>")
        sys.exit(1)


def ensure_dirs():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    try:
        CONFIG_DIR.chmod(0o700)
        REPORT_DIR.chmod(0o750)
    except OSError:
        pass


def validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except (ipaddress.AddressValueError, ValueError) as e:
        raise ValueError(f"Invalid IP address: {ip}") from e


def is_ipv6(ip: str) -> bool:
    return ipaddress.ip_address(validate_ip(ip)).version == 6


def normalize_allowlist(entries: List[str]) -> List[str]:
    if not isinstance(entries, list):
        raise ValueError("allowlist must be a list")

    networks = []
    for entry in entries:
        try:
            networks.append(str(ipaddress.ip_network(str(entry).strip(), strict=False)))
        except (ipaddress.AddressValueError, ValueError) as e:
            raise ValueError(f"Invalid allowlist IP/CIDR entry: {entry}") from e
    return networks


def is_allowed_ip(ip: str, cfg: dict) -> bool:
    addr = ipaddress.ip_address(validate_ip(ip))
    for network in cfg.get("allowlist", []):
        net = ipaddress.ip_network(network, strict=False)
        if addr.version == net.version and addr in net:
            return True
    return False


CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")


def is_private_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(validate_ip(ip))
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or (addr.version == 4 and addr in CGNAT_NETWORK)
    )


KNOWN_BOTS = {
    "Google": ["Googlebot", "Googlebot-Image", "Googlebot-News", "Googlebot-Video",
               "Mediapartners-Google", "AdsBot-Google", "FeedFetcher-Google", "Google-InspectionTool"],
    "Bing": ["bingbot", "BingPreview", "msnbot"],
    "Yandex": ["YandexBot", "YandexImages", "YandexNews", "YandexMetrika"],
    "Baidu": ["Baiduspider"],
    "DuckDuckGo": ["DuckDuckBot"],
    "Apple": ["Applebot"],
    "Sogou": ["Sogou web spider"],
    "PetalBot": ["PetalBot"],
    "Yahoo": ["Slurp"],
    "Common Crawl": ["CCBot"],
    "Amazon": ["Amazonbot"],
    "OpenAI (GPTBot)": ["GPTBot", "ChatGPT-User", "OAI-SearchBot"],
    "Anthropic (ClaudeBot)": ["ClaudeBot", "Claude-Web", "anthropic-ai"],
    "Perplexity": ["PerplexityBot"],
    "Cohere": ["cohere-ai"],
    "Meta": ["Meta-ExternalAgent"],
    "ByteDance": ["Bytespider"],
}


KNOWN_BOT_DOMAINS = {
    "Google": (".googlebot.com", ".google.com"),
    "Bing": (".search.msn.com",),
    "Apple": (".applebot.apple.com",),
    "Yandex": (".yandex.ru", ".yandex.net", ".yandex.com"),
    "Baidu": (".baidu.com", ".baidu.jp"),
    "DuckDuckGo": (".duckduckgo.com",),
    "Yahoo": (".crawl.yahoo.net",),
    "Amazon": (".crawl.amazonbot.amazon",),
    "OpenAI (GPTBot)": (".openai.com",),
}

_BOT_RDNS_LOCK = threading.Lock()
_BOT_RDNS_CACHE = {}  # (ip, family) -> (expires_at, verified)
_BOT_RDNS_MAX_CACHE = 4096
_BOT_RDNS_NEGATIVE_TTL = 300


def match_known_bot_family(line: str) -> Optional[str]:
    """Return the matching known bot family name from a log line, or None."""
    low = line.lower()
    for family, agents in KNOWN_BOTS.items():
        if any(agent.lower() in low for agent in agents):
            return family
    return None


def is_known_bot(line: str) -> bool:
    """True if a log line carries a known legitimate bot user-agent."""
    return match_known_bot_family(line) is not None


def _verify_bot_rdns(ip: str, family: str) -> bool:
    suffixes = KNOWN_BOT_DOMAINS.get(family)
    if not suffixes:
        return False
    try:
        canonical = validate_ip(ip)
        host = socket.gethostbyaddr(canonical)[0].rstrip(".").lower()
        if not any(host.endswith(suffix) for suffix in suffixes):
            return False
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            try:
                resolved = validate_ip(info[4][0])
            except (IndexError, ValueError):
                continue
            if resolved == canonical:
                return True
        return False
    except (OSError, ValueError, socket.error):
        return False


def verify_known_bot(ip: str, line: str, verify_rdns: bool = True, cache_ttl: int = 3600) -> bool:
    """Check if a log line belongs to a known bot, optionally with forward-confirmed rDNS."""
    family = match_known_bot_family(line)
    if family is None:
        return False
    if not verify_rdns:
        return True
    try:
        canonical = validate_ip(ip)
    except ValueError:
        return False

    now = time.time()
    key: Tuple[str, str] = (canonical, family)
    with _BOT_RDNS_LOCK:
        cached = _BOT_RDNS_CACHE.get(key)
        if cached and cached[0] > now:
            return cached[1]

    verified = _verify_bot_rdns(canonical, family)
    ttl = cache_ttl if verified else min(cache_ttl, _BOT_RDNS_NEGATIVE_TTL)
    with _BOT_RDNS_LOCK:
        if len(_BOT_RDNS_CACHE) >= _BOT_RDNS_MAX_CACHE:
            expired = [k for k, (exp, _) in _BOT_RDNS_CACHE.items() if exp <= now]
            for k in expired:
                del _BOT_RDNS_CACHE[k]
            if len(_BOT_RDNS_CACHE) >= _BOT_RDNS_MAX_CACHE:
                _BOT_RDNS_CACHE.pop(next(iter(_BOT_RDNS_CACHE)), None)
        _BOT_RDNS_CACHE[key] = (now + ttl, verified)
    return verified
