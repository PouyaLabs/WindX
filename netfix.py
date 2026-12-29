"""Getting through restrictive networks, mostly mobile carriers.

Two things go wrong there: the carrier's DNS returns a false address, and a filter reads the server
name in the first TLS message. So names are looked up over encrypted DNS, and that first message can
be split ("modes"). The engine does the same splitting itself for the tunnel; the local proxy here
does it for this app's own requests and for testing which mode gets through.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

log = logging.getLogger("netfix")

MODES = ("plain", "record", "tcp", "both")
LABELS = {"auto": "Automatic", "plain": "Off", "record": "Split TLS record",
          "tcp": "Split TCP packet", "both": "Split both"}
TLS_OPTIONS = {"plain": {}, "record": {"record_fragment": True}, "tcp": {"fragment": True},
               "both": {"fragment": True, "record_fragment": True}}
DOH = ("https://1.1.1.1/dns-query", "https://8.8.8.8/resolve", "https://9.9.9.9:5053/dns-query")
_NO_PROXY = urllib.request.ProxyHandler({})


# ---------- names ----------

def usable(ip: str) -> bool:
    """Filtering DNS typically answers with a private address such as 10.10.34.34."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _doh(server: str, host: str) -> Optional[str]:
    req = urllib.request.Request(f"{server}?name={host}&type=A", headers={"Accept": "application/dns-json"})
    with urllib.request.build_opener(_NO_PROXY).open(req, timeout=4) as r:
        doc = json.loads(r.read().decode())
    return next((a["data"] for a in doc.get("Answer") or [] if a.get("type") == 1 and usable(a["data"])), None)


def system_lookup(host: str) -> Optional[str]:
    try:
        return socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except OSError:
        return None


_cache: dict = {}  # host -> (address, when), so a ping scan doesn't ask again and again
_doh_blocked = float("-inf")  # when no resolver answered, so they aren't waited for again soon


def lookup(host: str) -> Optional[str]:
    """Encrypted DNS first; the system resolver only if none answers."""
    if re.fullmatch(r"[0-9.]+", host):  # already an address
        return host
    known = _cache.get(host)
    if known and time.monotonic() - known[1] < 600:
        return known[0]
    ip = _lookup(host)
    if ip:
        _cache[host] = (ip, time.monotonic())
    return ip


def _lookup(host: str) -> Optional[str]:
    global _doh_blocked
    if time.monotonic() - _doh_blocked > 120:
        failed = 0
        pool = ThreadPoolExecutor(max_workers=len(DOH))
        try:
            for done in as_completed([pool.submit(_doh, s, host) for s in DOH]):
                try:
                    if ip := done.result():
                        return ip
                except Exception:  # noqa: BLE001  (blocked or unreachable resolver)
                    failed += 1
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        if failed == len(DOH):
            _doh_blocked = time.monotonic()
    ip = system_lookup(host)
    return ip if ip and usable(ip) else None


# ---------- splitting the first TLS message ----------

def split_hello(data: bytes, host: str, mode: str) -> list:
    """The pieces to send, in order. The cut goes through the middle of the server name."""
    if mode == "plain" or len(data) < 10 or data[0] != 0x16:
        return [data]
    name = host.encode()
    at = data.find(name)
    cut = at + len(name) // 2 if at > 5 else len(data) // 2
    if mode == "tcp":
        return [data[:cut], data[cut:]]
    length = struct.unpack(">H", data[3:5])[0]
    body, rest = data[5:5 + length], data[5 + length:]
    cut -= 5
    if not 0 < cut < len(body):
        cut = len(body) // 2
    records = [data[:3] + struct.pack(">H", len(part)) + part for part in (body[:cut], body[cut:])]
    if mode == "record":
        return [records[0] + records[1] + rest]
    return [records[0], records[1] + rest]


# ---------- local proxy ----------

def _read(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while chunk := src.recv(65536):
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _serve(client: socket.socket, mode: str, resolve) -> None:
    upstream = None
    try:
        client.settimeout(20)
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 8192:
            chunk = client.recv(1024)
            if not chunk:
                return
            head += chunk
        verb, target = head.split(b" ", 2)[:2]
        if verb != b"CONNECT":
            return
        host, port = target.decode().rsplit(":", 1)
        ip = resolve(host)
        if not ip:
            raise OSError("lookup failed")
        upstream = socket.create_connection((ip, int(port)), timeout=10)
        upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        hello = _read(client, 5)
        hello += _read(client, struct.unpack(">H", hello[3:5])[0])
        for i, piece in enumerate(split_hello(hello, sni_of.get(host, host), mode)):
            if i:
                time.sleep(0.05)
            upstream.sendall(piece)
        client.settimeout(None)
        upstream.settimeout(None)
        threading.Thread(target=_pipe, args=(upstream, client), daemon=True).start()
        _pipe(client, upstream)
    except (OSError, ValueError, ConnectionError):
        pass
    finally:
        client.close()
        if upstream:
            upstream.close()


_ports: dict = {}
sni_of: dict = {}  # address -> server name, for connections made to an address
_lock = threading.Lock()


def proxy_port(mode: str) -> int:
    with _lock:
        if mode not in _ports:
            server = socket.create_server(("127.0.0.1", 0))

            def accept() -> None:
                while True:
                    conn, _ = server.accept()
                    threading.Thread(target=_serve, args=(conn, mode, lookup), daemon=True).start()

            threading.Thread(target=accept, daemon=True).start()
            _ports[mode] = server.getsockname()[1]
        return _ports[mode]


class Opener:
    """urllib opener for the API: direct first, then with the TLS message split."""

    ROUTES = (None, "both", "record")

    def __init__(self):
        self.route = None

    def open(self, req, timeout: float = 15):
        order = [self.route] + [r for r in self.ROUTES if r != self.route]
        error: Optional[Exception] = None
        for route in order:
            proxy = _NO_PROXY
            if route:
                proxy = urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{proxy_port(route)}"})
            try:
                response = urllib.request.build_opener(proxy).open(req, timeout=timeout)
            except urllib.error.HTTPError:
                self.route = route
                raise  # the server answered
            except OSError as e:
                error = e
                continue
            self.route = route
            return response
        raise error


# ---------- choosing a mode ----------

_TLS = ssl.create_default_context()


def handshake(host: str, mode: str, timeout: float = 6.0) -> Optional[int]:
    """Milliseconds for a verified TLS handshake with [host] in this mode, or None."""
    started = time.perf_counter()
    try:
        with socket.create_connection(("127.0.0.1", proxy_port(mode)), timeout=timeout) as s:
            s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\n\r\n".encode())
            if b" 200 " not in s.recv(128):
                return None
            with _TLS.wrap_socket(s, server_hostname=host):
                return max(1, round((time.perf_counter() - started) * 1000))
    except OSError:
        return None


def mode_order(hostnames: list, setting: str = "auto", last: str = "plain") -> list:
    """Modes to try, best first: those whose handshake gets through right now lead."""
    if setting in MODES:
        return [setting]
    base = [last] + [m for m in MODES if m != last] if last in MODES else list(MODES)
    hosts = hostnames[:2]
    with ThreadPoolExecutor(max_workers=len(base) * len(hosts) or 1) as pool:
        tried = {m: [pool.submit(handshake, h, m) for h in hosts] for m in base}
        passed = [m for m in base if any(f.result() is not None for f in tried[m])]
    return passed + [m for m in base if m not in passed]


def diagnose(hostnames: list) -> str:
    """A report to run on the failing connection, while disconnected."""
    lines = ["WindBro network test", time.strftime("%Y-%m-%d %H:%M")]
    for host in hostnames[:2]:
        system, secure = system_lookup(host), lookup(host)
        lines += ["", host, f"  system DNS:    {system or 'no answer'}"
                  + ("  (false answer)" if system and not usable(system) else ""),
                  f"  encrypted DNS: {secure or 'no answer'}"]
        if not secure:
            continue
        try:
            socket.create_connection((secure, 443), timeout=5).close()
            lines.append("  TCP 443:       ok")
        except OSError as e:
            lines.append(f"  TCP 443:       failed ({e}) - the address may be blocked")
            continue
        for mode in MODES:
            ms = handshake(host, mode)
            lines.append(f"  TLS {LABELS[mode]:18} {f'ok, {ms} ms' if ms else 'failed'}")
    for host in ("api.windscribe.com", "api.totallyacdn.com"):
        results = [f"{LABELS[m]}: {'ok' if handshake(host, m) else 'failed'}" for m in ("plain", "both")]
        lines += ["", host, "  " + ", ".join(results)]
    return "\n".join(lines)