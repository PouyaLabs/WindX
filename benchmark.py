"""Measures every protocol on the best servers with real requests to YouTube.

It runs its own copy of the engine with local listeners only: no network adapter, no administrator
password, and nothing else on the computer goes through it.
"""
from __future__ import annotations

import json
import logging
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median
from typing import Callable, Optional

import ikev2
from config_builder import build_test_config
from platform_utils import NO_WINDOW, write_private
from protocols import AVAILABLE, LABELS

log = logging.getLogger("benchmark")

SERVERS = 4
PING_URL = "https://www.youtube.com/generate_204"
PAGE_URL = "https://www.youtube.com/"
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CONNECT_SECONDS = 15.0     # how long a tunnel may take to carry its first request
PAGE_SECONDS = 6.0
PAGE_BYTES = 1_500_000


class Cancelled(Exception):
    pass


class NothingWorks(Exception):
    pass


@dataclass
class Sample:
    server: str
    speed: float = 0.0         # bytes per second; 0 = failed
    ping: Optional[int] = None
    error: str = ""


@dataclass
class Result:
    protocol: str
    samples: list = field(default_factory=list)

    @property
    def working(self) -> int:
        return sum(1 for s in self.samples if s.speed > 0)

    @property
    def speed(self) -> float:
        """Average over all the servers, so failing on one counts against the protocol."""
        return sum(s.speed for s in self.samples) / len(self.samples) if self.samples else 0.0

    @property
    def ping(self) -> float:
        values = [s.ping for s in self.samples if s.ping]
        return median(values) if values else float("inf")


def best_of(results: list) -> str:
    usable = [r for r in results if r.working]
    if not usable:
        raise NothingWorks("No protocol got through on this network.")
    return max(usable, key=lambda r: (r.speed, -r.ping)).protocol


def report(results: list) -> str:
    lines = ["WindBro protocol test", time.strftime("%Y-%m-%d %H:%M")]
    for r in results:
        ping = f"{r.ping:.0f} ms" if r.working else "-"
        lines.append(f"\n{LABELS[r.protocol]}: {r.working}/{len(r.samples)} servers, "
                     f"{r.speed / 1024:.0f} KB/s, {ping}")
        lines += [f"  {s.server}: " + (f"{s.speed / 1024:.0f} KB/s, {s.ping} ms" if s.speed else s.error)
                  for s in r.samples]
    return "\n".join(lines)


def _free_ports(n: int) -> list:
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(n)]
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


def _get(port: Optional[int], url: str, timeout: float, limit: int = 0, seconds: float = 0.0) -> int:
    proxy = f"http://127.0.0.1:{port}"
    proxies = {"http": proxy, "https": proxy} if port else {}  # None: Windows routes it (IKEv2)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept-Language": "en"})
    total, end = 0, time.monotonic() + seconds
    with opener.open(request, timeout=timeout) as response:
        while limit and total < limit and time.monotonic() < end:
            chunk = response.read1(65536)
            if not chunk:
                break
            total += len(chunk)
    return total


def first_reply(port: int, cancelled: Callable[[], bool]) -> int:
    """Waits for the tunnel to carry a request; then returns the time of one in ms."""
    deadline = time.monotonic() + CONNECT_SECONDS
    while True:
        if cancelled():
            raise Cancelled
        try:
            _get(port, PING_URL, 6)
            break
        except Exception:  # noqa: BLE001
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)
    started = time.monotonic()
    _get(port, PING_URL, 6)
    return max(1, round((time.monotonic() - started) * 1000))


def page_speed(port: int) -> float:
    started = time.monotonic()
    size = _get(port, PAGE_URL, 8, PAGE_BYTES, PAGE_SECONDS)
    if size < 2000:
        raise OSError("YouTube sent almost nothing")
    return size / max(time.monotonic() - started, 0.05)


def _why(e: Exception) -> str:
    return f"{type(e).__name__}: {getattr(e, 'reason', e)}"[:160]


def _round(engine: str, protocol: str, provider, servers: list, cancelled, tick) -> Result:
    """One protocol on all the servers, in one engine."""
    result = Result(protocol, [Sample(name) for name, _dc in servers])
    tunnels = {}
    for i, (_name, dc) in enumerate(servers):
        if cancelled():
            raise Cancelled
        try:
            tunnels[i] = provider.tunnel(protocol, dc)
        except Exception as e:  # noqa: BLE001
            result.samples[i].error = _why(e)
    proc = None
    try:
        if not tunnels:
            return result
        ports = dict(zip(tunnels, _free_ports(len(tunnels))))
        with tempfile.TemporaryDirectory() as tmp:
            path, log_path = Path(tmp) / "test.json", Path(tmp) / "test.log"
            config = build_test_config([(tunnels[i], ports[i]) for i in tunnels], str(log_path))
            write_private(path, json.dumps(config).encode())
            proc = subprocess.Popen([engine, "run", "-c", str(path)], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
            output: list = []
            reader = threading.Thread(target=lambda: output.extend(proc.stdout), daemon=True)
            reader.start()
            try:
                deadline = time.monotonic() + 10
                while True:
                    if proc.poll() is not None or time.monotonic() > deadline:
                        reader.join(1)
                        lines = b"".join(output).decode(errors="replace").strip().splitlines()
                        if proc.poll() is None:
                            lines.append("did not start in time")
                        raise OSError("engine: " + " | ".join(lines[-3:]))
                    if log_path.exists() and "sing-box started" in log_path.read_text(errors="ignore"):
                        break
                    time.sleep(0.2)

                # connect to all servers at once, then time the downloads one at a time
                def connect(i):
                    try:
                        return first_reply(ports[i], cancelled)
                    except Cancelled:
                        return None
                    except Exception as e:  # noqa: BLE001
                        result.samples[i].error = "did not connect: " + _why(e)
                        return None

                with ThreadPoolExecutor(max_workers=len(tunnels)) as pool:
                    pings = dict(zip(tunnels, pool.map(connect, list(tunnels))))
                for i, ping in pings.items():
                    if cancelled():
                        raise Cancelled
                    if ping is None:
                        continue
                    tick(f"{LABELS[protocol]} · {result.samples[i].server}")
                    try:
                        result.samples[i].speed, result.samples[i].ping = page_speed(ports[i]), ping
                    except Exception as e:  # noqa: BLE001
                        result.samples[i].error = "download failed: " + _why(e)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                reader.join(2)
                proc.stdout.close()
    except Cancelled:
        raise
    except Exception as e:  # noqa: BLE001
        for i in tunnels:
            result.samples[i].error = result.samples[i].error or _why(e)
    finally:
        for t in tunnels.values():
            t.close()
    return result


def _round_ike(protocol: str, provider, servers: list, cancelled, tick) -> Result:
    """IKEv2 moves the whole computer onto the VPN, so one server at a time."""
    result = Result(protocol, [Sample(name) for name, _dc in servers])
    for i, (name, dc) in enumerate(servers):
        if cancelled():
            raise Cancelled
        tick(f"{LABELS[protocol]} · {name}")
        sample = result.samples[i]
        try:
            ikev2.connect(provider.tunnel(protocol, dc))
            ping = first_reply(None, cancelled)
            sample.speed, sample.ping = page_speed(None), ping
        except Cancelled:
            raise
        except Exception as e:  # noqa: BLE001
            sample.error = _why(e)
        finally:
            ikev2.disconnect()
    return result


def run(engine: str, provider, servers: list, progress: Callable[[float, str], None],
        cancelled: Callable[[], bool], protocols: tuple = AVAILABLE) -> list:
    """servers: [(name, datacenter)]. progress gets (0..1, text). Blocking."""
    servers = servers[:SERVERS]
    results = []
    for n, protocol in enumerate(protocols):
        def tick(text, n=n):
            progress(n / len(protocols), text)
        tick(f"{LABELS[protocol]}: connecting")
        if protocol == "ikev2":
            result = _round_ike(protocol, provider, servers, cancelled, tick)
        else:
            result = _round(engine, protocol, provider, servers, cancelled, tick)
        log.info("%s: %d/%d, %.0f KB/s", protocol, result.working, len(result.samples), result.speed / 1024)
        results.append(result)
    progress(1.0, "Done")
    return results
