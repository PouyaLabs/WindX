"""Runs and supervises sing-box."""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

import elevated
import ikev2
from config_builder import build_config
import netfix
from net_utils import public_ip_via_tunnel, resolve_hosts
from paths import CONFIG_PATH, ENGINE_EXE, LOG_PATH, STOP_PATH
from platform_utils import NO_WINDOW, WINDOWS, write_private
from windscribe_api import ProxyCreds

log = logging.getLogger("engine")


class EngineError(Exception):
    pass


@dataclass
class ConnectTarget:
    label: str
    hostnames: list
    creds: ProxyCreds
    protocol: str = "proxy"
    make_tunnel: Optional[Callable] = None  # node number -> protocols.Tunnel; None = the HTTPS proxy hosts


def _log_tail(n: int = 15) -> str:
    try:
        return "\n".join(LOG_PATH.read_text(errors="ignore").splitlines()[-n:])
    except OSError:
        return ""


def app_process_names() -> list:
    exe = os.path.basename(sys.executable)
    names = ({exe.lower(), "python.exe", "pythonw.exe"} if WINDOWS
             else {exe, os.path.basename(os.path.realpath(sys.executable))})
    return sorted(names)


def reset_network() -> None:
    """Kill leftover engines and flush DNS. Safe to call anytime."""
    if not WINDOWS:  # the root supervisor ends its own engine; there is nothing to clean as a user
        return
    ikev2.disconnect()  # left up if the app was killed while it was connected
    subprocess.run(["taskkill", "/F", "/IM", "sing-box.exe"], capture_output=True, creationflags=NO_WINDOW)
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=NO_WINDOW)


class Engine:
    """on_event(kind, message): kinds are 'reconnecting', 'restored', 'lost'."""

    def __init__(self, on_event: Optional[Callable[..., None]] = None):
        self.proc: Optional[subprocess.Popen] = None
        self.on_event = on_event
        self.target: Optional[ConnectTarget] = None
        self._hosts: list = []
        self.tunnel = None
        self.ike = False  # Windows holds the VPN; there is no engine process
        self._stopping = False
        self._gen = 0
        self.mode_setting = "auto"
        self.mode = "plain"  # how the first TLS message is sent; see netfix

    @property
    def running(self) -> bool:
        return self.ike or (self.proc is not None and self.proc.poll() is None)

    def _emit(self, kind: str, msg: str = "") -> None:
        if self.on_event:
            self.on_event(kind, msg)

    def start(self, target: ConnectTarget) -> None:
        if not ENGINE_EXE.is_file():
            raise EngineError(f"Engine not found: {ENGINE_EXE}\nRun: python fetch_engine.py")
        os.chmod(ENGINE_EXE, 0o755) if not WINDOWS else None
        self.stop()
        reset_network()  # clear leftovers from an earlier crash
        self.target = target
        self._stopping = False
        if target.make_tunnel is None:
            self._hosts = resolve_hosts(target.hostnames)  # before the tunnel is up
            self._connect(netfix.mode_order(target.hostnames, self.mode_setting, self.mode))
        else:
            self._connect_tunnel()
        self._gen += 1
        threading.Thread(target=self._supervise, args=(self._gen,), daemon=True).start()

    def _connect(self, modes: list) -> None:
        """Windows tries each mode until traffic flows. Elsewhere every start asks for the
        password, so only the best one is used."""
        if not WINDOWS:
            modes = modes[:1]
        mine = self._gen
        error: Optional[Exception] = None
        for mode in modes:
            if self._gen != mine:  # cancelled
                return
            self.mode = mode
            try:
                self._launch()
                if len(modes) > 1:
                    public_ip_via_tunnel(timeout=8)
                return
            except OSError as e:  # the engine runs, but nothing got through
                log.warning("Nothing got through with mode %s: %s", mode, e)
                error = e
                self._kill()
        raise EngineError(f"No traffic got through this server on this network ({error}). "
                          "Try another location, or run Settings > Network test.")

    def _connect_tunnel(self) -> None:
        """One protocol (chosen by the test). Windows also tries a second server of the city."""
        mine = self._gen
        error: Optional[Exception] = None
        for node in (0, 1) if WINDOWS else (0,):
            if self._gen != mine:
                return
            try:
                self.tunnel = self.target.make_tunnel(node)
                if self._gen != mine:
                    return
                if isinstance(self.tunnel, ikev2.IkeTunnel):
                    ikev2.connect(self.tunnel)
                    self.ike = True
                    if self._gen != mine:  # cancelled while Windows was dialling
                        self._drop_ike()
                        return
                else:
                    self._launch()
                self._wait_for_traffic(mine)
                return
            except OSError as e:
                log.warning("Nothing got through server %d: %s", node + 1, e)
                error = e
                self._drop_ike()
                self._kill()
                self._close_tunnel()
        raise EngineError(f"No traffic got through ({error}). Try another location, or run the "
                          "protocol test again in Settings.")

    def _wait_for_traffic(self, mine: int, seconds: float = 25.0) -> None:
        deadline = time.time() + seconds  # OpenVPN takes a few round trips before it carries anything
        while self._gen == mine:
            try:
                public_ip_via_tunnel(timeout=6)
                return
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(1)

    def _drop_ike(self) -> None:
        if self.ike:
            ikev2.disconnect()
            self.ike = False

    def _watch_ike(self, gen: int) -> None:
        """Windows reports no exit like a process does, so ask it every few seconds."""
        while gen == self._gen and not self._stopping:
            time.sleep(3)
            if gen != self._gen or self._stopping or ikev2.connected():
                continue
            self._emit("reconnecting", "The IKEv2 connection dropped; reconnecting…")
            for attempt in range(3):
                time.sleep(1 + attempt * 2)
                if gen != self._gen or self._stopping:
                    return
                try:
                    ikev2.connect(self.tunnel)
                    if gen != self._gen or self._stopping:
                        ikev2.disconnect()
                        return
                    self._emit("restored")
                    break
                except OSError as e:
                    last = str(e)
            else:
                self.ike = False
                self._emit("lost", last)
                return

    def _close_tunnel(self) -> None:
        if self.tunnel is not None:
            self.tunnel.close()
            self.tunnel = None

    def _launch(self) -> None:
        t = self.target
        assert t is not None
        LOG_PATH.unlink(missing_ok=True)
        cfg = build_config(self._hosts, t.creds.username, t.creds.password, str(LOG_PATH), app_process_names(), mode=self.mode,
                           tunnel=self.tunnel)
        write_private(CONFIG_PATH, json.dumps(cfg, indent=2).encode())
        try:
            check = subprocess.run([str(ENGINE_EXE), "check", "-c", str(CONFIG_PATH)],
                                   capture_output=True, text=True, creationflags=NO_WINDOW)
            if check.returncode != 0:
                raise EngineError("Config check failed:\n" + (check.stdout + check.stderr).strip())
            if WINDOWS:
                self.proc = subprocess.Popen([str(ENGINE_EXE), "run", "-c", str(CONFIG_PATH)],
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                             creationflags=NO_WINDOW)
                deadline = time.time() + 20
            else:
                STOP_PATH.unlink(missing_ok=True)
                self.proc = elevated.start(str(ENGINE_EXE), str(CONFIG_PATH), str(STOP_PATH))
                deadline = time.time() + 120  # includes typing the password
            while time.time() < deadline:
                if self.proc.poll() is not None:
                    raise EngineError("Engine exited early:\n" + _log_tail() if WINDOWS or LOG_PATH.exists()
                                      else "Administrator permission was not given.")
                try:
                    if "sing-box started" in LOG_PATH.read_text(errors="ignore"):
                        return
                except OSError:
                    pass
                time.sleep(0.3)
            self._kill()
            raise EngineError("Engine did not start in time:\n" + _log_tail())
        finally:
            CONFIG_PATH.unlink(missing_ok=True)  # it holds the proxy credentials

    def _supervise(self, gen: int) -> None:
        if self.ike:
            return self._watch_ike(gen)
        while True:
            proc = self.proc
            if proc is None or gen != self._gen:
                return
            proc.wait()
            if self._stopping or gen != self._gen:
                return
            if not WINDOWS:  # restarting would pop a password dialog out of nowhere
                self._emit("lost", "Press Connect to start it again.")
                return
            # Until it is back, traffic is NOT protected (same limit as the original).
            self._emit("reconnecting", "The engine stopped; restarting…")
            for attempt in range(3):
                time.sleep(1 + attempt * 2)
                if self._stopping or gen != self._gen:
                    return
                try:
                    self._launch()
                    self._emit("restored")
                    break
                except Exception as e:  # noqa: BLE001
                    last = str(e)
            else:
                self._emit("lost", last)
                return

    def _kill(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            if not WINDOWS:  # a root process can't be signalled from here; ask its supervisor
                STOP_PATH.touch()
                try:
                    self.proc.wait(timeout=8)
                    return
                except subprocess.TimeoutExpired:
                    pass
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def stop(self) -> None:
        self._stopping = True
        self._gen += 1
        self._drop_ike()
        self._kill()
        self._close_tunnel()
        self.proc = None
