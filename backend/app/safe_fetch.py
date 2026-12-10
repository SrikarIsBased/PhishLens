"""The only way PhishLens makes requests to user-supplied addresses.

Protections (SSRF):
  * http/https only, ports 80/443 only, hostname length and character checks
  * DNS resolved once; refused if ANY address is not globally routable
    (loopback, RFC 1918 private, link-local incl. 169.254.169.254 cloud metadata,
    CGNAT, multicast, reserved, IPv6 ULA / mapped / site-local ...)
  * the TCP connection goes to that checked IP (pinned), with the original
    Host header and TLS SNI + certificate check, so DNS rebinding can't swap it
  * HEAD only: no body is downloaded, nothing is rendered or executed
  * every redirect hop is validated again from scratch; hop and total time limits
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

ALLOWED_PORTS = {"http": 80, "https": 443}
HOP_TIMEOUT = 4.0
TOTAL_TIMEOUT = 10.0
MAX_REDIRECTS = 5
UA = "PhishLens/0.2 (+https://github.com/SrikarIsBased/PhishLens)"
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$", re.I)


class BlockedRequest(Exception):
    """The target is not allowed (private address, bad port, bad scheme ...)."""


@dataclass
class Target:
    scheme: str
    host: str
    port: int
    path: str
    ip: str


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def resolve_public(host: str, port: int) -> str:
    """Resolve host; return one address only if EVERY address is public."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise BlockedRequest(f"DNS lookup failed for {host}") from e
    ips = sorted({i[4][0].split("%")[0] for i in infos})
    if not ips:
        raise BlockedRequest(f"No address for {host}")
    bad = [ip for ip in ips if not is_public_ip(ip)]
    if bad:
        raise BlockedRequest(f"{host} resolves to a private or internal address")
    v4 = [ip for ip in ips if ":" not in ip]
    return (v4 or ips)[0]


def check_url(url: str) -> Target:
    """Validate scheme, port and host, and resolve to a pinned public IP."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_PORTS:
        raise BlockedRequest(f"Scheme '{scheme}' is not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise BlockedRequest("No hostname")
    try:
        port = parts.port or ALLOWED_PORTS[scheme]
    except ValueError as e:
        raise BlockedRequest("Invalid port") from e
    if port != ALLOWED_PORTS[scheme]:
        raise BlockedRequest(f"Port {port} is not allowed")
    try:
        ip_literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_literal = None
    if ip_literal is not None:
        if not is_public_ip(str(ip_literal)):
            raise BlockedRequest("Private or internal IP address")
        ip = str(ip_literal)
    else:
        if not _HOST_RE.match(host):
            raise BlockedRequest("Invalid hostname")
        ip = resolve_public(host, port)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return Target(scheme, host, port, path, ip)


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def head_once(t: Target, timeout: float) -> tuple[int, str | None]:
    """One HEAD request to the pinned IP. Returns (status, Location header)."""
    cls = _PinnedHTTPS if t.scheme == "https" else _PinnedHTTP
    conn = cls(t.host, t.port, t.ip, timeout)
    try:
        conn.request("HEAD", t.path, headers={"User-Agent": UA, "Accept": "*/*"})
        resp = conn.getresponse()
        return resp.status, resp.getheader("Location")
    finally:
        conn.close()


@dataclass
class ExpandResult:
    chain: list[str]
    stopped: str | None = None  # why we stopped early: "blocked: ...", "error", "too many redirects"


def expand(url: str) -> ExpandResult:
    """Follow redirects safely, validating every hop before connecting."""
    chain = [url]
    current = url
    start = time.monotonic()
    for _ in range(MAX_REDIRECTS + 1):
        remaining = TOTAL_TIMEOUT - (time.monotonic() - start)
        if remaining <= 0:
            return ExpandResult(chain, "timeout")
        try:
            target = check_url(current)
        except BlockedRequest as e:
            return ExpandResult(chain, f"blocked: {e}")
        try:
            status, location = head_once(target, min(HOP_TIMEOUT, remaining))
        except (OSError, http.client.HTTPException, ssl.SSLError):
            return ExpandResult(chain, "error")
        if status in (301, 302, 303, 307, 308) and location:
            current = urljoin(current, location)
            chain.append(current)
            continue
        return ExpandResult(chain)
    return ExpandResult(chain, "too many redirects")
