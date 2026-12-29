"""IKEv2 through the VPN client that is built into Windows (sing-box has no IKEv2).

The connection is a normal Windows VPN entry named "WindBro IKEv2": Windows carries all of the
computer's traffic, so there is no engine process and no local listener while it is up.
"""
from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass

import net_utils
from platform_utils import NO_WINDOW, WINDOWS

log = logging.getLogger("ikev2")

NAME = "WindBro IKEv2"

# the encryption settings Windscribe publishes for the Windows client
CREATE = f"""$ErrorActionPreference = 'Stop'
Remove-VpnConnection -Name '{NAME}' -Force -ErrorAction SilentlyContinue
Add-VpnConnection -Name '{NAME}' -ServerAddress $env:WINDBRO_SERVER -TunnelType Ikev2 `
  -AuthenticationMethod Eap -EncryptionLevel Maximum -RememberCredential -Force
Set-VpnConnectionIPsecConfiguration -ConnectionName '{NAME}' -AuthenticationTransformConstants GCMAES256 `
  -CipherTransformConstants GCMAES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 `
  -DHGroup ECP384 -PfsGroup ECP384 -Force
"""


@dataclass
class IkeTunnel:
    host: str
    username: str
    password: str

    def close(self) -> None:  # same shape as protocols.Tunnel; disconnect() ends the VPN itself
        pass


def _run(args: list, timeout: float, env: dict | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout,
                              env=env, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired as e:
        raise OSError(f"{args[0]} did not answer in {timeout:.0f} s") from e


def _last_lines(done: subprocess.CompletedProcess) -> str:
    lines = [x.strip() for x in (done.stdout + "\n" + done.stderr).splitlines() if x.strip()]
    return " | ".join(lines[:4])[:300]


def create(host: str) -> None:
    done = _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-Command", CREATE], 60, {**os.environ, "WINDBRO_SERVER": host})
    if done.returncode != 0:
        raise OSError("Windows could not create the IKEv2 connection: " + _last_lines(done))


def connect(tunnel: IkeTunnel) -> None:
    if not WINDOWS:
        raise OSError("IKEv2 is available on Windows and Android only.")
    disconnect()
    create(tunnel.host)
    done = _run(["rasdial", NAME, tunnel.username, tunnel.password], 45)
    if done.returncode != 0:
        disconnect()
        raise OSError(f"IKEv2 failed (Windows error {done.returncode}): {_last_lines(done)}")
    net_utils.system_route = True  # our own checks now go through the VPN like everything else


def disconnect() -> None:
    """Safe to call when nothing is connected."""
    net_utils.system_route = False
    if not WINDOWS:
        return
    try:
        _run(["rasdial", NAME, "/disconnect"], 20)
    except OSError as e:
        log.warning("Could not disconnect IKEv2: %s", e)


def connected() -> bool:
    try:
        return NAME in _run(["rasdial"], 10).stdout
    except OSError:
        return True  # unknown: don't tear a working connection down


def remove() -> None:
    _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
          f"Remove-VpnConnection -Name '{NAME}' -Force -ErrorAction SilentlyContinue"], 30)
